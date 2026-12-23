// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scheduler.js
//
// ===========================================================================
// THE SCHEDULER, ONE PROCESS AT A TIME (#49, 2026-09-22) — the plan's T1.
//
// `cluster/scheduler.ts` is driven through its constructor in the simulated
// world of `tests/scheduler_kit.js`: a virtual DATABASE clock with each
// node's own clock skewed from it by an hour, virtual timers, and a store,
// claims and leases of the shapes the real ones have. Nothing sleeps.
//
//   A. a registration missing a member, with two schedules, an unreadable
//      cron expression, or a taken id is refused WHOLE (STS-SCHED-0009);
//   B. requiring the module starts nothing, and a request worker starts
//      per-process jobs only and never leads;
//   C. an interval job runs ONCE PER SLOT by the database's clock — a local
//      clock an hour off changes nothing — and a job whose interval is a
//      setting follows the setting at runtime, 0 meaning off (the `|| n`
//      rule);
//   D. a cron job's slot and next time come from croner, in UTC;
//   E. the run lifecycle: succeeded with its summary; failed with
//      STS-SCHED-0001 while the other jobs still run; a run past its time
//      limit failed with STS-SCHED-0002, its claim given back and its late
//      result fenced out;
//   F. OFF MEANS OFF, and says why: scheduler.enabled, scheduler.disabledJobs
//      and a job's own predicate (the signer rotation's "off in development
//      mode") — never called, and every reason on the report;
//   G. manual runs: queued, run once at the next tick; a second request is
//      the same run; an unknown job (STS-SCHED-0004), a job that runs on its
//      schedule only (0005), a job that is off (0006) and an unknown realm
//      (0012) are refused;
//   H. the report: never run, running, succeeded, failed, off, queued and
//      overdue, with nextRunAt/nextRunInMs from the database clock;
//   I. a per-process job runs in every process that starts, a request worker
//      included, and writes its own row;
//   J. the run history, bounded PER JOB (#338): its last
//      scheduler.runHistoryCount runs or its last scheduler.runHistoryHours,
//      whichever keeps more — J1 the time bound, J2 the count, J3 the latest
//      run whatever its age, J4 failed runs inside the window, J5 command,
//      per-process and unregistered jobs' rows, J6 bounded batches each
//      written down before the next, J7 the expiry a start reads by, J8 the
//      pinning of a stopped job's kept runs, J9 the whole answers, which
//      go before their rows (#1651);
//   N. a removed realm (#338): a run still going there writes nothing back,
//      nothing runs there again, the report and Run now forget it, and the
//      sweep deletes the rows naming it;
//   O. a tick reads the queued manual runs and commands through an index
//      kept on write, never the run history (#623) — counted;
//   K. the real module: its own history job (a cluster job every ten
//      minutes, whose rows carry the #333 expiry) and the two P1 jobs are
//      registered by their owners, the realm-removal hook is wired, and the
//      singleton leads nothing at load. A finished interval run restored
//      into scheduler.runs is not held (#883);
//   P. a finished interval slot is learnt from one read per realm and is
//      not held; a second tick of that slot does not read again; an empty
//      answer runs the slot once; a failed read is asked again job by job,
//      holds back only the job it could not answer (STS-SCHED-0023, the
//      tick not failed) and is asked again at the next tick; an outage
//      stops the asking after two job reads; and an absence a reader with
//      no store answers is remembered for the slot (#883, its review);
//   Q. the run whose slot ends first goes first: a realm job every two
//      seconds in forty-one realms that the cap can never clear does not
//      starve a service job every second, and an hourly job still runs in
//      every realm inside its slot (2026-11-13, `ssf.internal-poll`);
//   R. a job filter on the report reads that job's own last slots from the
//      store, beside a newest window another job fills, on a node that
//      holds none of its finished rows — a leader that just took over
//      (2026-11-14, run 28's crash takeover step 3);
//   S. a run abandoned in place long ago is outside that report and is
//      found by its id, by one by-id read per realm — what the crash
//      takeover's step 4 asks (2026-11-14, run 43642810770).
//   T. one run of a job in a realm at a time (#1757): a Run now while the
//      scheduled run of the same job and realm is going waits
//      (STS-SCHED-0024, on its row, said once) and runs once it ends, and
//      the reverse — the next slot's run waits for a manual run and runs
//      inside its slot — on one node and across two, where only the
//      `exclusive|<job>|<realm>` claim knows of the other node's run.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const ROOT = path.join(__dirname, '..');
const kit = require('./scheduler_kit');

const log = require('bunyan').createLogger({ name: 'scheduler',
  level: process.env.LOG_LEVEL || 'info' });

const HOUR = 60 * 60 * 1000;

function baseJob(overrides) {
  log.debug('Entering baseJob().');
  log.debug('Leaving baseJob().');
  return Object.assign({
    id: 'test.job', title: 'A test job', describe: 'For the test.',
    owner: 'tests/scheduler.js', everyMs: function () { return 60000; },
    run: function () { return { ok: true }; }
  }, overrides || {});
}

function codeOfThrow(fn) {
  log.debug('Entering codeOfThrow().');
  try {
    fn();
    log.debug('Leaving codeOfThrow(). No throw.');
    return '';
  } catch (e) {
    log.debug('Caught in codeOfThrow(): ' + ((e && e.message) || e));
    const m = /STS-[A-Z]+-\d{4}/.exec(String(e.message));
    log.debug('Leaving codeOfThrow().');
    return m ? m[0] : 'threw: ' + e.message;
  }
}

async function run(t) {
  log.debug('Entering run().');
  // -------------------------------------------------------------------------
  t.log.info('=== A. registration is refused whole ===');
  {
    const w = kit.world({ clustered: false });
    const s = w.node('solo', { skewMs: HOUR }).scheduler;
    t.equal(codeOfThrow(function () {
      s.register(baseJob({ title: '' }));
    }), 'STS-SCHED-0009', 'a job with no title is refused');
    t.equal(codeOfThrow(function () {
      s.register(baseJob({ cron: '0 3 * * *' }));
    }), 'STS-SCHED-0009', 'a job with two schedules is refused');
    t.equal(codeOfThrow(function () {
      s.register(baseJob({ everyMs: undefined, cron: 'not a cron' }));
    }), 'STS-SCHED-0009', 'an unreadable cron expression is refused');
    t.equal(codeOfThrow(function () {
      s.register(baseJob({ id: 'NoDots' }));
    }), 'STS-SCHED-0009', 'an id that is not dot-separated words is refused');
    t.equal(codeOfThrow(function () {
      s.register(baseJob({ kind: 'per-process', everyMs: undefined,
                           manualOnly: true }));
    }), 'STS-SCHED-0009', 'a per-process job that is on demand only is ' +
                          'refused');
    s.register(baseJob());
    t.equal(codeOfThrow(function () { s.register(baseJob()); }),
            'STS-SCHED-0009', 'a second job with a taken id is refused');
    t.equal(s.jobIds().join(','), 'test.job',
            'and nothing refused was registered');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== B. where it runs ===');
  {
    const w = kit.world({ clustered: false });
    const node = w.node('solo');
    let calls = 0;
    node.scheduler.register(baseJob({ run: function () { calls++; } }));
    await w.advance(5 * 60000);
    t.equal(calls, 0, 'registering a job starts nothing: five minutes on, ' +
                      'before start(), it has never run');
    const worker = w.node('worker', { worker: true });
    let workerCalls = 0;
    let workerProcessCalls = 0;
    worker.scheduler.register(baseJob({ run: function () {
      workerCalls++;
    } }));
    worker.scheduler.register(baseJob({ id: 'test.per-process',
      kind: 'per-process', run: function () { workerProcessCalls++; } }));
    worker.scheduler.start('front');
    await w.advance(3 * 60000);
    t.check(!worker.scheduler.isLeading() && workerCalls === 0,
            'a request worker never leads and never runs a cluster job, ' +
            'even asked to start as a front process',
            JSON.stringify({ leading: worker.scheduler.isLeading(),
                             workerCalls: workerCalls }));
    t.check(workerProcessCalls >= 3,
            'but it runs its per-process jobs, once a slot',
            String(workerProcessCalls));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== C. once per slot, by the database clock ===');
  {
    const w = kit.world({ clustered: false });
    // An hour AHEAD, so a scheduler reading its own clock would think the
    // slots of the next hour were due now.
    const node = w.node('solo', { skewMs: HOUR });
    const slotsRun = [];
    node.scheduler.register(baseJob({ run: function (ctx) {
      slotsRun.push(Math.floor(ctx.nowMs() / 60000));
      return { at: ctx.nowMs() };
    } }));
    node.scheduler.start('front');
    await w.advance(5 * 60000 + 1000);
    const distinct = slotsRun.filter(function (v, i, a) {
      return a.indexOf(v) === i;
    });
    t.check(slotsRun.length === distinct.length &&
            slotsRun.length >= 5 && slotsRun.length <= 6,
            'five minutes of a one-minute job is five or six runs, one per ' +
            'slot, never two in one', JSON.stringify(slotsRun));
    const firstSlot = Math.floor((w.db - 5 * 60000 - 1000) / 60000);
    t.check(slotsRun[0] === firstSlot,
            'and the slots are the DATABASE\'s: the first run was in the ' +
            'slot the database clock was in, not the one an hour on',
            JSON.stringify({ first: slotsRun[0], expected: firstSlot }));
    const rows = w.runRows();
    t.check(rows.length === slotsRun.length && rows.every(function (r) {
      return r.state === 'succeeded' && r.attempt === 1 && r.fenceAt > 0;
    }), 'every slot is one run row, succeeded at attempt 1 with a fence',
    JSON.stringify(rows.map(function (r) {
      return [r.state, r.attempt, r.fenceAt > 0];
    })));

    // A job whose interval is a setting, changed at runtime; 0 is OFF.
    const w2 = kit.world({ clustered: false,
                           settings: { 'test.everyS': 120 } });
    const n2 = w2.node('solo');
    let hits = 0;
    n2.scheduler.register(baseJob({ id: 'test.set', everyMs: undefined,
      everySetting: 'test.everyS', everySettingUnit: 's',
      run: function () { hits++; } }));
    n2.scheduler.start('front');
    await w2.advance(10 * 60000);
    const at120 = hits;
    w2.settings['test.everyS'] = 30;
    await w2.advance(10 * 60000);
    const at30 = hits - at120;
    w2.settings['test.everyS'] = 0;
    await w2.advance(10 * 60000);
    const at0 = hits - at120 - at30;
    t.check(at120 >= 4 && at120 <= 6 && at30 >= 18 && at30 <= 21 &&
            at0 === 0,
            'an interval from a setting follows it at runtime: ~5 runs in ' +
            '10 min at 120 s, ~20 at 30 s, and NONE at 0',
            JSON.stringify({ at120: at120, at30: at30, at0: at0 }));
    const status = await n2.scheduler.status();
    const row = status.jobs.filter(function (j) {
      return j.id === 'test.set';
    })[0];
    t.check(row && row.state === 'off' &&
            /test\.everyS is 0/.test(row.offReason),
            'and at 0 the report says the job is off because the setting ' +
            'is 0 — not quietly running at a default',
            JSON.stringify(row && { state: row.state, why: row.offReason }));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== D. cron, through croner, in UTC ===');
  {
    // A tick of a minute: two simulated days of five-second ticks is a
    // slow test and proves nothing more.
    const w = kit.world({ clustered: false,
                          settings: { 'scheduler.tickS': 60 },
                          startAt: Date.UTC(2026, 8, 22, 2, 59, 0) });
    const node = w.node('solo', { skewMs: -HOUR });
    const ranAt = [];
    node.scheduler.register(baseJob({ id: 'test.cron', everyMs: undefined,
      cron: '0 3 * * *',
      run: function (ctx) { ranAt.push(new Date(ctx.nowMs()).toISOString()); }
    }));
    const before = await node.scheduler.status();
    const cronRow = before.jobs.filter(function (j) {
      return j.id === 'test.cron';
    })[0];
    t.check(cronRow && cronRow.nextRunState === 'overdue' &&
            cronRow.nextRunAt === '2026-09-21T03:00:00.000Z',
            'at 02:59 a cron job that has never run is OVERDUE for its most ' +
            'recent occurrence — yesterday\'s 03:00 UTC, a slot missed, ' +
            'which runs ONCE (the catch-up)',
            JSON.stringify(cronRow && { state: cronRow.nextRunState,
                                        at: cronRow.nextRunAt }));
    node.scheduler.start('front');
    await w.advance(2 * 24 * HOUR);
    const after = await node.scheduler.status();
    const later = after.jobs.filter(function (j) {
      return j.id === 'test.cron';
    })[0];
    t.check(ranAt.length === 3 && /T02:59:0/.test(ranAt[0]) &&
            /^2026-09-22T03:00:0/.test(ranAt[1]) &&
            /^2026-09-23T03:00:0/.test(ranAt[2]),
            'two days of "0 3 * * *" is the catch-up at start and then one ' +
            'run just after each 03:00 UTC, whatever this node\'s clock says',
            JSON.stringify(ranAt));
    t.check(later && later.nextRunAt === '2026-09-24T03:00:00.000Z' &&
            later.nextRunState === 'scheduled',
            'and the next run is the next occurrence, from croner',
            JSON.stringify(later && later.nextRunAt));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== E. the run lifecycle ===');
  {
    const w = kit.world({ clustered: false });
    const node = w.node('solo');
    let good = 0;
    node.scheduler.register(baseJob({ id: 'test.throws', run: function () {
      throw new Error('boom');
    } }));
    node.scheduler.register(baseJob({ id: 'test.good', run: function () {
      good++;
      return { counted: good };
    } }));
    let release = null;
    let lateWrites = 0;
    node.scheduler.register(baseJob({ id: 'test.slow', timeoutS: 30,
      everyMs: function () { return 10 * 60000; },
      run: function (ctx) {
        return new Promise(function (resolve) {
          release = function () {
            if (ctx.stillOwner()) {
              lateWrites++;
            }
            resolve('done late');
          };
        });
      } }));
    node.scheduler.start('front');
    await w.advance(3 * 60000);
    const rows = w.runRows();
    const threw = rows.filter(function (r) {
      return r.jobId === 'test.throws';
    });
    t.check(threw.length >= 3 && threw.every(function (r) {
      return r.state === 'failed' && r.errorCode === 'STS-SCHED-0001' &&
             /boom/.test(r.why);
    }), 'a job that throws is recorded failed, STS-SCHED-0001, with the ' +
        'reason — every slot', JSON.stringify(threw.map(function (r) {
      return [r.state, r.errorCode];
    })));
    t.check(good >= 3, 'and it stops neither the tick nor the other jobs',
            String(good));
    const okRow = rows.filter(function (r) { return r.jobId === 'test.good'; })
      .sort(function (a, b) { return b.endedAt - a.endedAt; })[0];
    t.check(okRow && okRow.state === 'succeeded' &&
            /"counted":/.test(String(okRow.result)),
            'a job that succeeds keeps its summary on the row',
            JSON.stringify(okRow && okRow.result));
    const slow = rows.filter(function (r) { return r.jobId === 'test.slow'; });
    t.check(slow.length === 1 && slow[0].state === 'failed' &&
            slow[0].errorCode === 'STS-SCHED-0002',
            'a run past its 30 s limit is recorded failed, STS-SCHED-0002',
            JSON.stringify(slow.map(function (r) {
              return [r.state, r.errorCode];
            })));
    const claimKey = Array.from(w.claimRows.keys()).filter(function (k) {
      return k.indexOf(slow[0].runId) >= 0;
    });
    t.check(claimKey.length === 0,
            'and its claim was given back', JSON.stringify(claimKey));
    if (release) {
      release();
    }
    await w.settle();
    t.check(lateWrites === 0,
            'and when it finally finishes, stillOwner() is false: its late ' +
            'result is fenced out', String(lateWrites));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== F. off means off, and says why ===');
  {
    const w = kit.world({ clustered: false });
    const node = w.node('solo');
    const calls = { a: 0, b: 0, c: 0 };
    node.scheduler.register(baseJob({ id: 'test.a', run: function () {
      calls.a++;
    } }));
    node.scheduler.register(baseJob({ id: 'test.b', run: function () {
      calls.b++;
    } }));
    node.scheduler.register(baseJob({ id: 'test.c',
      off: function () { return 'off in development mode'; },
      run: function () { calls.c++; } }));
    w.settings['scheduler.disabledJobs'] = 'test.b, test.nothing';
    node.scheduler.start('front');
    await w.advance(3 * 60000);
    t.check(calls.a >= 3 && calls.b === 0 && calls.c === 0,
            'a job named in scheduler.disabledJobs and a job whose own ' +
            'predicate says off are never called; the other runs',
            JSON.stringify(calls));
    const st = await node.scheduler.status();
    const byId = {};
    st.jobs.forEach(function (j) { byId[j.id] = j; });
    t.check(byId['test.b'].state === 'off' &&
            /scheduler\.disabledJobs/.test(byId['test.b'].offReason) &&
            byId['test.c'].state === 'off' &&
            byId['test.c'].offReason === 'off in development mode' &&
            byId['test.b'].nextRunState === 'off',
            'and the report says which reason, per job',
            JSON.stringify({ b: byId['test.b'].offReason,
                             c: byId['test.c'].offReason }));
    t.check(st.unknownDisabledIds.join(',') === 'test.nothing',
            'an id in scheduler.disabledJobs no job has is reported',
            JSON.stringify(st.unknownDisabledIds));
    w.settings['scheduler.enabled'] = false;
    const before = calls.a;
    await w.advance(3 * 60000);
    const st2 = await node.scheduler.status();
    t.check(calls.a === before && st2.jobs.every(function (j) {
      return j.state === 'off' && /scheduler\.enabled/.test(j.offReason);
    }), 'scheduler.enabled off: nothing runs, and every row says so',
    JSON.stringify({ before: before, after: calls.a }));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== G. manual runs ===');
  {
    const w = kit.world({ clustered: false });
    const node = w.node('solo');
    let manual = 0;
    let lastParams = null;
    node.scheduler.register(baseJob({ id: 'test.manual', manualOnly: true,
      everyMs: undefined, run: function (ctx) {
        manual++;
        lastParams = ctx.params;
      } }));
    node.scheduler.register(baseJob({ id: 'test.never', manual: false }));
    node.scheduler.register(baseJob({ id: 'test.realm', scope: 'realm',
      manualOnly: true, everyMs: undefined, run: function () {} }));
    node.scheduler.register(baseJob({ id: 'test.offjob',
      off: function () { return 'off in development mode'; } }));
    node.scheduler.start('front');
    await w.advance(60000);
    t.equal(manual, 0, 'a job on demand only never runs on its own');
    const first = node.scheduler.requestRun('test.manual',
                                            { params: { units: ['jose'] },
                                              requestedBy: 'alice' });
    const again = node.scheduler.requestRun('test.manual',
                                            { params: { units: ['jose'] } });
    t.check(first.ok && again.ok && again.runId === first.runId &&
            again.alreadyQueued,
            'a second request while one is queued is the same run',
            JSON.stringify({ first: first.runId, again: again.runId }));
    const queuedView = await node.scheduler.status();
    const qRow = queuedView.jobs.filter(function (j) {
      return j.id === 'test.manual';
    })[0];
    t.check(qRow.nextRunState === 'queued' &&
            qRow.queued[0].requestedBy === 'alice',
            'the report shows it queued, and by whom',
            JSON.stringify({ state: qRow.nextRunState }));
    await w.advance(10000);
    t.check(manual === 1 && lastParams && lastParams.units[0] === 'jose',
            'the next tick runs it once, with its parameters',
            JSON.stringify({ manual: manual, params: lastParams }));
    await w.advance(60000);
    t.equal(manual, 1, 'and never again');
    t.equal(node.scheduler.requestRun('test.nosuch', {}).errorCode,
            'STS-SCHED-0004', 'an unknown job is refused');
    t.equal(node.scheduler.requestRun('test.never', {}).errorCode,
            'STS-SCHED-0005', 'a job that runs on its schedule only is ' +
                              'refused');
    t.equal(node.scheduler.requestRun('test.offjob', {}).errorCode,
            'STS-SCHED-0006', 'a job that is off is refused, with the reason');
    t.equal(node.scheduler.requestRun('test.realm',
                                      { realm: 'nowhere' }).errorCode,
            'STS-SCHED-0012', 'a realm that does not exist is refused');
    // A JOB ONLY ITS OWNER QUEUES, AND A BOUND ON WHAT WAITS (#1651).
    node.scheduler.register(baseJob({ id: 'test.owned', manualOnly: true,
      everyMs: undefined, askedAt: 'the page that owns it', maxQueued: 2,
      run: function () {} }));
    const byHand = node.scheduler.requestRun('test.owned', {});
    t.check(byHand.errorCode === 'STS-SCHED-0005' &&
            /the page that owns it/.test(byHand.why),
            'a job with an askedAt is refused, naming where to ask',
            JSON.stringify(byHand));
    const owned = [1, 2, 3].map(function (n) {
      return node.scheduler.requestRun('test.owned', { askedByOwner: true,
        params: { n: n } });
    });
    t.check(owned[0].ok && owned[1].ok &&
            owned[2].errorCode === 'STS-SCHED-0025',
            'its owner queues it, up to its maxQueued',
            JSON.stringify(owned.map(function (o) {
              return o.errorCode || o.runId;
            })));
    ['', 7].forEach(function (askedAt) {
      let threw = '';
      try {
        node.scheduler.register(baseJob({ id: 'test.bad-asked',
          manualOnly: true, everyMs: undefined, askedAt: askedAt }));
      } catch (e) {
        threw = e.message;
      }
      t.check(/askedAt/.test(threw), 'an askedAt that names nothing is not ' +
              'a job', threw);
    });
    const inAcme = node.scheduler.requestRun('test.realm', { realm: 'acme' });
    t.check(inAcme.ok && inAcme.run.realm === 'acme' &&
            w.stores.get('acme').has(inAcme.runId),
            'a realm job\'s manual run is a row of that realm\'s store',
            JSON.stringify(inAcme.run && inAcme.run.realm));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== H. the report, in every state ===');
  {
    const w = kit.world({ clustered: false });
    const node = w.node('solo', { skewMs: 7 * 60000 });
    let hold = null;
    node.scheduler.register(baseJob({ id: 'test.never-run',
      everyMs: function () { return 24 * HOUR; } }));
    node.scheduler.register(baseJob({ id: 'test.ok',
      everyMs: function () { return 5 * 60000; } }));
    node.scheduler.register(baseJob({ id: 'test.bad',
      everyMs: function () { return 5 * 60000; },
      run: function () { throw new Error('bad'); } }));
    node.scheduler.register(baseJob({ id: 'test.hold',
      everyMs: function () { return 5 * 60000; },
      run: function () {
        return new Promise(function (resolve) { hold = resolve; });
      } }));
    const cold = await node.scheduler.status();
    const coldRow = cold.jobs.filter(function (j) {
      return j.id === 'test.ok';
    })[0];
    t.check(coldRow.lastRun === null && coldRow.nextRunState === 'due',
            'never run: no last run, and due now — before anybody leads',
            JSON.stringify({ last: coldRow.lastRun,
                             state: coldRow.nextRunState }));
    t.check(!cold.leader.known,
            'and no leader is known yet', JSON.stringify(cold.leader));
    await w.advance(4 * 60000);
    const unled = await node.scheduler.status();
    const lateRow = unled.jobs.filter(function (j) {
      return j.id === 'test.ok';
    })[0];
    t.check(lateRow.nextRunState === 'overdue' &&
            /no leader has ticked/.test(lateRow.overdueWhy),
            'due for longer than three ticks with no leader: OVERDUE, and why',
            JSON.stringify({ state: lateRow.nextRunState,
                             why: lateRow.overdueWhy }));
    node.scheduler.start('front');
    await w.advance(10000);
    const st = await node.scheduler.status();
    const by = {};
    st.jobs.forEach(function (j) { by[j.id] = j; });
    const slot5 = Math.floor(w.db / 300000);
    t.check(by['test.ok'].lastRun.state === 'succeeded' &&
            by['test.ok'].nextRunState === 'scheduled' &&
            by['test.ok'].nextRunAt ===
              new Date((slot5 + 1) * 300000).toISOString() &&
            by['test.ok'].nextRunInMs === (slot5 + 1) * 300000 - w.db,
            'succeeded: the next run is the next slot, as an absolute time ' +
            'and a duration by the DATABASE clock (this node\'s is 7 min off)',
            JSON.stringify({ at: by['test.ok'].nextRunAt,
                             inMs: by['test.ok'].nextRunInMs }));
    t.check(by['test.bad'].lastRun.state === 'failed' &&
            by['test.bad'].lastRun.errorCode === 'STS-SCHED-0001',
            'failed: its code on the last run',
            JSON.stringify(by['test.bad'].lastRun.errorCode));
    t.check(by['test.hold'].running && !by['test.hold'].lastRun &&
            by['test.hold'].nextRunState === 'running',
            'running: the running run, since when and on which node',
            JSON.stringify(by['test.hold'].running &&
                           by['test.hold'].running.nodeName));
    t.check(by['test.never-run'].lastRun && st.leader.known &&
            st.leader.thisProcess && st.leader.clustered === false,
            'and the leader is this process, not clustered',
            JSON.stringify(st.leader));
    if (hold) {
      hold();
    }
    await w.settle();
  }

  // -------------------------------------------------------------------------
  t.log.info('=== I. per-process jobs ===');
  {
    const w = kit.world({ clustered: false });
    const front = w.node('front');
    const workers = [w.node('front', { worker: true, pid: 2001 }),
                     w.node('front', { worker: true, pid: 2002 })];
    [front].concat(workers).forEach(function (n) {
      n.scheduler.register(baseJob({ id: 'test.eject', kind: 'per-process',
        run: function () { n.invoked.push(w.db); } }));
    });
    front.scheduler.start('front');
    workers.forEach(function (n) { n.scheduler.start('per-process'); });
    await w.advance(3 * 60000);
    t.check([front].concat(workers).every(function (n) {
      return n.invoked.length >= 3;
    }), 'a per-process job runs in every process — the front process and ' +
        'each request worker — once a slot',
    JSON.stringify([front].concat(workers).map(function (n) {
      return n.invoked.length;
    })));
    const st = await front.scheduler.status();
    const row = st.jobs.filter(function (j) {
      return j.id === 'test.eject';
    })[0];
    t.check(row.processes.length === 3 && row.processes.filter(function (p) {
      return p.worker;
    }).length === 2,
            'and each process has its own row on the report, read from the ' +
            'store', JSON.stringify(row.processes.map(function (p) {
              return [p.pid, p.worker, p.state];
            })));
    t.check(Array.from(w.claimRows.keys()).every(function (k) {
      return k.indexOf('test.eject') < 0;
    }), 'and it took no claim');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== J. the run history, bounded per job (#338) ===');
  {
    // J1. THE TIME BOUND KEEPS MORE: a job every minute for six hours, with
    // two hours and five runs kept, keeps the two hours.
    const w = kit.world({ clustered: false,
                          settings: { 'scheduler.runHistoryCount': 5,
                                      'scheduler.runHistoryHours': 2,
                                      'scheduler.tickS': 600 } });
    const node = w.node('solo');
    node.scheduler.register(baseJob({ id: 'test.minutely' }));
    node.scheduler.start('front');
    await w.advance(6 * HOUR);
    const before = w.runRows().length;
    const r1 = await node.scheduler.purgeHistory();
    const after = w.runRows();
    const oldest = Math.min.apply(null, after.map(function (row) {
      return row.endedAt;
    }));
    t.check(before >= 355 && after.length >= 118 && after.length <= 122 &&
            r1.removed === before - after.length && w.db - oldest <= 2 * HOUR,
            'J1. a job every minute for six hours, keeping 5 runs or 2 hours, ' +
            'keeps the two hours: whichever keeps more',
            JSON.stringify({ before: before, after: after.length,
                             removed: r1.removed }));

    // J2. THE COUNT KEEPS MORE: an hourly job for three days, keeping fifty
    // runs or one hour, keeps fifty.
    const w2 = kit.world({ clustered: false,
                           settings: { 'scheduler.runHistoryCount': 50,
                                       'scheduler.runHistoryHours': 1,
                                       'scheduler.tickS': 600 } });
    const n2 = w2.node('solo');
    n2.scheduler.register(baseJob({ id: 'test.hourly',
      everyMs: function () { return HOUR; } }));
    n2.scheduler.start('front');
    await w2.advance(3 * 24 * HOUR);
    const had = w2.runRows().length;
    await n2.scheduler.purgeHistory();
    t.check(had >= 70 && w2.runRows().length === 50,
            'J2. an hourly job for three days, keeping 50 runs or 1 hour, ' +
            'keeps its last fifty runs',
            JSON.stringify({ had: had, kept: w2.runRows().length }));

    // J3. THE LATEST RUN IS KEPT WHATEVER ITS AGE. Started a day into a
    // 90-day slot, so the thirty days below are all in the one slot and the
    // job runs once.
    const NINETY = 90 * 24 * HOUR;
    const w3 = kit.world({ clustered: false,
                           settings: { 'scheduler.runHistoryCount': 1,
                                       'scheduler.runHistoryHours': 0,
                                       'scheduler.tickS': 3600 },
                           startAt: Math.floor(Date.UTC(2026, 8, 22) / NINETY) *
                                    NINETY + 24 * HOUR });
    const n3 = w3.node('solo');
    n3.scheduler.register(baseJob({ id: 'test.rare',
      everyMs: function () { return 90 * 24 * HOUR; } }));
    n3.scheduler.start('front');
    await w3.advance(60000);
    await w3.advance(30 * 24 * HOUR);
    await n3.scheduler.purgeHistory();
    t.check(w3.runRows().length === 1,
            'J3. the LATEST run of a job is kept whatever its age: a 90-day ' +
            'job still shows when it last ran a month later',
            String(w3.runRows().length));

    // J4. A FAILED RUN INSIDE THE WINDOW IS KEPT: one run kept by count, an
    // hour by time, a job that fails every minute for three hours.
    const w4 = kit.world({ clustered: false,
                           settings: { 'scheduler.runHistoryCount': 1,
                                       'scheduler.runHistoryHours': 1,
                                       'scheduler.tickS': 600 } });
    const n4 = w4.node('solo');
    n4.scheduler.register(baseJob({ id: 'test.failing',
      run: function () { throw new Error('it fails'); } }));
    n4.scheduler.start('front');
    await w4.advance(3 * HOUR);
    await n4.scheduler.purgeHistory();
    const failed = w4.runRows();
    t.check(failed.length >= 58 && failed.length <= 62 &&
            failed.every(function (row) {
              return row.state === 'failed' && w4.db - row.endedAt <= HOUR;
            }),
            'J4. every failed run of the last hour is kept, and none older',
            JSON.stringify({ kept: failed.length }));

    // J5. A ROW OF A JOB NOBODY REGISTERS keeps the time rule only; command
    // rows go once finished and past the window; a per-process row that has
    // not been written for the window goes (a process that stopped), and a
    // fresh one stays; the leader's row always stays.
    const map = w4.stores.get('default');
    map.set('s-gone', { runId: 's-gone', kind: 'run', jobId: 'gone.job',
                        realm: 'default', state: 'succeeded',
                        endedAt: w4.db - 2 * HOUR });
    map.set('command|old', { runId: 'command|old', kind: 'command',
                             command: 'step-down', state: 'succeeded',
                             queuedAt: w4.db - 3 * HOUR,
                             endedAt: w4.db - 3 * HOUR });
    map.set('command|queued', { runId: 'command|queued', kind: 'command',
                                command: 'step-down', state: 'queued',
                                queuedAt: w4.db - 3 * HOUR });
    map.set('process|test.failing|default|n|1', { runId: 'process|x|1',
      kind: 'process', jobId: 'test.failing', realm: 'default',
      state: 'succeeded', endedAt: w4.db - 3 * HOUR });
    map.set('process|test.failing|default|n|2', { runId: 'process|x|2',
      kind: 'process', jobId: 'test.failing', realm: 'default',
      state: 'succeeded', endedAt: w4.db - 60000 });
    await n4.scheduler.purgeHistory();
    t.check(!map.has('s-gone') && !map.has('command|old') &&
            map.has('command|queued') &&
            !map.has('process|test.failing|default|n|1') &&
            map.has('process|test.failing|default|n|2') && map.has('leader'),
            'J5. an unregistered job\'s old run, a finished old command and a ' +
            'stopped process\'s row go; a queued command, a live process\'s ' +
            'row and the leader\'s row stay',
            JSON.stringify(Array.from(map.keys()).filter(function (k) {
              return !/^s-/.test(k);
            })));

    // J6. BOUNDED BATCHES, each written down before the next; what a run
    // leaves is the next run's.
    const w6 = kit.world({ clustered: false,
                           settings: { 'scheduler.runHistoryCount': 1,
                                       'scheduler.runHistoryHours': 0,
                                       'scheduler.tickS': 600 } });
    const n6 = w6.node('solo');
    n6.scheduler.register(baseJob({ id: 'test.minutely' }));
    n6.scheduler.start('front');
    await w6.advance(2 * HOUR);
    const pile = w6.runRows().length;
    const settlesBefore = w6.settles;
    const r6 = await n6.scheduler.purgeHistory({ batch: 10, maxBatches: 3 });
    t.check(r6.removed === 30 && r6.batches === 3 && r6.more === true &&
            w6.settles - settlesBefore === 3 &&
            w6.runRows().length === pile - 30,
            'J6. at most maxBatches batches of batch rows a run, each ' +
            'written down before the next, and the rest left for the next run',
            JSON.stringify({ r6: r6, settles: w6.settles - settlesBefore }));
    let stop = 0;
    const r6b = await n6.scheduler.purgeHistory({ batch: 10, maxBatches: 100,
      stillOwner: function () { stop += 1; return stop <= 2; } });
    t.check(r6b.removed === 20 && r6b.more === true,
            'J6. and a run that stops owning its run stops between batches',
            JSON.stringify(r6b));
    const r6c = await n6.scheduler.purgeHistory();
    t.check(w6.runRows().length === 1 && r6c.more === false,
            'J6. the next run finishes it: one run, the latest, is left',
            JSON.stringify({ left: w6.runRows().length, r6c: r6c }));

    // J9. A WHOLE ANSWER IS KEPT FOR LESS THAN ITS ROW (#1651): the newest
    // ten of a job in a realm, for an hour; the rows stay either way.
    const w9 = kit.world({ clustered: false,
                           settings: { 'scheduler.runHistoryCount': 100,
                                       'scheduler.runHistoryHours': 1,
                                       'scheduler.tickS': 600 } });
    const n9 = w9.node('solo');
    n9.scheduler.register(baseJob({ id: 'test.answers', everyMs: undefined,
                                    manualOnly: true, keepsAnswer: true }));
    n9.scheduler.start('front');
    await w9.advance(60000);
    const map9 = w9.stores.get('default');
    for (let i = 0; i < 14; i++) {
      map9.set('m-' + i, { runId: 'm-' + i, kind: 'run',
        jobId: 'test.answers', realm: 'default', state: 'succeeded',
        endedAt: w9.db - i * 60000, updatedAt: w9.db - i * 60000,
        result: 'summary ' + i, answer: { n: i } });
    }
    const answered = function () {
      return Array.from(map9.values()).filter(function (row) {
        return row.answer;
      }).map(function (row) {
        return row.answer.n;
      }).sort(function (a, b) {
        return a - b;
      }).join();
    };
    const r9 = await n9.scheduler.purgeHistory();
    t.check(r9.shed === 4 && r9.removed === 0 &&
            answered() === '0,1,2,3,4,5,6,7,8,9' &&
            map9.get('m-13').result === 'summary 13' &&
            map9.get('m-13').state === 'succeeded',
            'J9. the newest ten runs keep their whole answer, and the others ' +
            'keep their row without it',
            JSON.stringify({ r9: r9, answered: answered() }));
    await w9.advance(HOUR + 60000);
    const r9b = await n9.scheduler.purgeHistory();
    t.check(answered() === '' && map9.has('m-0') && map9.has('m-13') &&
            (await n9.scheduler.findRun('m-0', { answer: true })).answer ===
              null,
            'J9. and an hour later none does, with every row still there',
            JSON.stringify({ r9b: r9b, answered: answered() }));
    const r9c = await n9.scheduler.purgeHistory();
    t.check(r9c.shed === 0, 'J9. a row that has lost its answer is not ' +
            'written again', JSON.stringify(r9c));

    // J7. THE START READS LESS THAN THE STORE HOLDS: a row's expiry is past
    // the instant the purge could first drop it, and never before.
    const w7 = kit.world({ clustered: false,
                           settings: { 'scheduler.runHistoryCount': 5,
                                       'scheduler.runHistoryHours': 1,
                                       'scheduler.tickS': 600 } });
    const n7 = w7.node('solo');
    n7.scheduler.register(baseJob({ id: 'test.hourly',
      everyMs: function () { return HOUR; } }));
    n7.scheduler.register(baseJob({ id: 'test.manual', everyMs: undefined,
                                    manualOnly: true }));
    n7.scheduler.start('front');
    await w7.advance(3 * 24 * HOUR);
    const all = w7.runRows();
    const read = all.filter(function (row) {
      const at = n7.scheduler.expiryOf(row);
      return at === null || at > w7.db;
    });
    t.check(all.length >= 70 && read.length >= 5 && read.length <= 10,
            'J7. of three days of an hourly job, keeping 5 runs or 1 hour, a ' +
            'start reads back only the rows near the bound',
            JSON.stringify({ all: all.length, read: read.length }));
    await n7.scheduler.purgeHistory();
    t.check(w7.runRows().every(function (row) {
      return n7.scheduler.expiryOf(row) > w7.db + HOUR;
    }),
            'J7. and every row the purge keeps is read back by a start');
    const leaderRow = w7.stores.get('default').get('leader');
    t.check(n7.scheduler.expiryOf(leaderRow) === null &&
            n7.scheduler.expiryOf({ kind: 'run', jobId: 'test.hourly',
                                    state: 'running', startedAt: 1 }) ===
              null &&
            n7.scheduler.expiryOf({ kind: 'run', jobId: 'test.manual',
                                    state: 'succeeded', endedAt: 1 }) ===
              null &&
            n7.scheduler.expiryOf({ kind: 'run', jobId: 'nobody.knows',
                                    state: 'succeeded', endedAt: 1 }) === null,
            'J7. no expiry for the leader\'s row, a running run, an on-demand ' +
            'job\'s run or an unregistered job\'s: the purge decides those');

    // J8. A JOB THAT STOPPED RUNNING: its last runs age by time with no newer
    // run to push them out of the count, so the purge PINS each kept row
    // before a start would skip it.
    w7.settings['scheduler.disabledJobs'] = 'test.hourly';
    for (let i = 0; i < 48; i++) {
      await w7.advance(10 * 60000);
      await n7.scheduler.purgeHistory();
    }
    const stopped = w7.runRows().filter(function (row) {
      return row.jobId === 'test.hourly';
    });
    t.check(stopped.length === 5 && stopped.every(function (row) {
      return n7.scheduler.expiryOf(row) > w7.db + HOUR &&
             Number(row.keepUntil) > w7.db;
    }),
            'J8. eight hours after the job was switched off its last five ' +
            'runs are still kept, and pinned so a start still reads them',
            JSON.stringify(stopped.map(function (row) {
              return [row.endedAt, row.keepUntil];
            })));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== N. a removed realm\'s jobs and runs go with it (#338) ===');
  {
    const w = kit.world({ clustered: false,
                          realmIds: ['default', 'acme', 'gone'],
                          settings: { 'scheduler.tickS': 600 } });
    const node = w.node('solo');
    let release = null;
    const ranIn = [];
    node.scheduler.register(baseJob({ id: 'test.per-realm', scope: 'realm',
      run: function (ctx) {
        ranIn.push(ctx.realm);
        if (ctx.realm === 'gone' && !release) {
          return new Promise(function (resolve) { release = resolve; });
        }
        return { ok: true };
      } }));
    node.scheduler.start('front');
    await w.advance(5 * 60000);
    t.check(w.runRows('gone').length >= 1 && release,
            'N. precondition: the realm job ran in "gone", and a run there ' +
            'is still going', String(w.runRows('gone').length));
    w.stores.get('default').set('process|x|gone|n|1', { runId: 'process|x',
      kind: 'process', jobId: 'test.per-realm', realm: 'gone',
      state: 'succeeded', endedAt: w.db });
    w.removeRealm('gone');
    release({ ok: true });
    await w.advance(10 * 60000);
    t.equal(w.runRows('gone').length, 0,
            'N1. the run still going when its realm was removed writes ' +
            'nothing back into it, and no new run is made there');
    const st = await node.scheduler.status();
    t.check(st.jobs.filter(function (j) {
      return j.realm === 'gone';
    }).length === 0 && st.jobs.filter(function (j) {
      return j.id === 'test.per-realm';
    }).length === 2,
            'N2. the report lists the job in the realms that exist and not ' +
            'in the removed one', JSON.stringify(st.jobs.map(function (j) {
              return j.id + '@' + j.realm;
            })));
    const before = ranIn.filter(function (r) { return r === 'gone'; }).length;
    await w.advance(30 * 60000);
    t.equal(ranIn.filter(function (r) { return r === 'gone'; }).length, before,
            'N3. and it never runs there again');
    t.equal(node.scheduler.requestRun('test.per-realm',
                                      { realm: 'gone' }).errorCode,
            'STS-SCHED-0012', 'N4. a Run now in the removed realm is refused');
    t.check(w.logs.some(function (l) {
      return /STS-SCHED-0018/.test(l.m);
    }), 'N5. the outcome that was not written is logged with STS-SCHED-0018');
    const swept = await node.scheduler.purgeHistory();
    t.check(!w.stores.get('default').has('process|x|gone|n|1') &&
            swept.orphaned >= 1,
            'N6. the sweep deletes a row in the default realm\'s partition ' +
            'that names the removed realm, whatever its age',
            JSON.stringify(swept));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== L. a job shorter than a tick, and a quiet one (P5) ===');
  {
    const w = kit.world({ clustered: false,
                          settings: { 'scheduler.tickS': 60 } });
    const node = w.node('solo');
    let fast = 0;
    node.scheduler.register(baseJob({ id: 'test.fast',
      everyMs: function () { return 2000; },
      run: function () { fast++; } }));
    let quietRuns = 0;
    let failing = false;
    node.scheduler.register(baseJob({ id: 'test.quiet', kind: 'per-process',
      quiet: true, everyMs: function () { return 1000; },
      run: function () {
        quietRuns++;
        if (failing) {
          throw new Error('the pull failed');
        }
      } }));
    node.scheduler.start('front');
    await w.advance(20000);
    t.check(fast >= 8 && fast <= 11,
            'a cluster job every 2 s runs every 2 s under a 60 s tick — the ' +
            'next tick is the next due job, not the tick interval',
            String(fast));
    t.check(quietRuns >= 17,
            'and a per-process job every second runs every second',
            String(quietRuns));
    const rowOf = async function () {
      const st = await node.scheduler.status();
      const job = st.jobs.filter(function (j) {
        return j.id === 'test.quiet';
      })[0];
      return job && job.processes[0];
    };
    const first = await rowOf();
    t.check(first && first.state === 'succeeded' &&
            w.db - Date.parse(first.endedAt || 0) >= 15000,
            'a QUIET job\'s row is not rewritten while its outcome holds: ' +
            'the one on the report is from its first run',
            JSON.stringify(first && { state: first.state,
                                      endedAt: first.endedAt }));
    failing = true;
    await w.advance(3000);
    const failed = await rowOf();
    t.check(failed && failed.state === 'failed',
            'but a change of outcome is recorded at once',
            JSON.stringify(failed && failed.state));
    t.check(codeOfThrow(function () {
      node.scheduler.register(baseJob({ id: 'test.loud', quiet: true }));
    }) === 'STS-SCHED-0009',
            'and only a per-process job may be quiet');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== M. a queue, and a cap on runs going at once ===');
  {
    // Twelve hourly jobs in three realms fall due on the same second —
    // what 11:00:07 was in the cluster mode (2026-09-27). Each run holds
    // until the test releases it.
    const w = kit.world({ clustered: false, realmIds: ['default', 'acme',
                                                       'beta'],
                          settings: { 'scheduler.maxConcurrentRuns': 3 } });
    const node = w.node('solo');
    let going = 0;
    let most = 0;
    let done = 0;
    const waiting = [];
    const order = [];
    const hold = function (ctx) {
      going++;
      most = Math.max(most, going);
      order.push(ctx.trigger);
      return new Promise(function (resolve) {
        waiting.push(function () {
          going--;
          done++;
          resolve('ok');
        });
      });
    };
    for (let i = 0; i < 4; i++) {
      node.scheduler.register(baseJob({ id: 'test.hourly-' + i,
        scope: 'realm', everyMs: function () { return HOUR; }, run: hold }));
    }
    node.scheduler.register(baseJob({ id: 'test.asked', manualOnly: true,
      everyMs: undefined, run: hold }));
    node.scheduler.start('front');
    await w.advance(10000);
    t.check(going === 3 && most === 3,
            'twelve runs due at once: three start, the cap',
            JSON.stringify({ going: going, most: most }));
    const asked = node.scheduler.requestRun('test.asked', {});
    await w.advance(10000);
    t.check(going === 3, 'a tick with no free place starts nothing more',
            String(going));
    waiting.shift()();
    await kit.settle(20);
    t.check(going === 3 && done === 1,
            'a run that ends starts the next at once, not at the next tick',
            JSON.stringify({ going: going, done: done }));
    t.check(asked.ok && order[3] === 'manual',
            'and the one it starts is the person\'s Run now, ahead of the ' +
            'scheduled runs already waiting', JSON.stringify(order));
    while (waiting.length) {
      waiting.shift()();
      await kit.settle(20);
    }
    t.check(done === 13 && most === 3,
            'every run is made in the end, never more than three at once',
            JSON.stringify({ done: done, most: most }));

    // A GLOBAL JOB ANOTHER CELL RUNS TAKES NO PLACE IN THE LINE (#98): the
    // winner's run row is in the winner's database, so here the run stays due
    // and oldest. It asked for the claim on every tick, each ask holding a
    // place under the cap, and this cell's own jobs never had a turn.
    const cell = kit.world({ clustered: false,
                             realmIds: ['default', 'acme', 'beta'],
                             settings: { 'scheduler.maxConcurrentRuns': 2 } });
    const atB = cell.node('cell-b');
    atB.scheduler.runScopeOf = function (job) {
      return /^test\.global/.test(job.id) ? 'scheduler.run.global'
                                          : 'scheduler.run';
    };
    let asked2 = 0;
    const ownClaims = atB.scheduler.deps.claims;
    atB.scheduler.deps.claims = Object.assign({}, ownClaims, {
      claim: function (opts) {
        if (opts.scope === 'scheduler.run.global') {
          asked2++;
          return Promise.resolve({ ok: false, reason: 'used', existing: null });
        }
        return ownClaims.claim(opts);
      }
    });
    let ownRuns = 0;
    atB.scheduler.register(baseJob({ id: 'test.global-hourly', scope: 'realm',
      everyMs: function () { return HOUR; },
      run: function () {
        return Promise.resolve('never');
      } }));
    atB.scheduler.register(baseJob({ id: 'test.own-often', scope: 'service',
      everyMs: function () { return 60000; },
      run: function () {
        ownRuns++;
        return Promise.resolve('ok');
      } }));
    atB.scheduler.start('front');
    await cell.advance(5 * 60000);
    t.check(ownRuns >= 1,
            'a cell whose oldest due runs are global jobs another cell holds ' +
            'still runs its own', JSON.stringify({ ownRuns: ownRuns,
                                                   asked: asked2 }));
    t.check(asked2 <= 3,
            'and it asks for each lost claim once, not on every tick',
            String(asked2));

    const pooled = kit.world({ clustered: false, storeConnections: 4,
                               settings: { 'scheduler.maxConcurrentRuns':
                                           50 } });
    const small = pooled.node('solo');
    t.equal(small.scheduler.maxConcurrentRuns(), 3,
            'with a pool of four the cap is three whatever the setting ' +
            'says: one connection is always left for the requests');
    pooled.storeConnections = 1;
    t.equal(small.scheduler.maxConcurrentRuns(), 1,
            'and never below one');
    pooled.storeConnections = 0;
    pooled.settings['scheduler.maxConcurrentRuns'] = 2;
    t.equal(small.scheduler.maxConcurrentRuns(), 2,
            'with no pool the setting is the cap');
    // THE DEFAULT, 0 (rcbj, 2026-11-10): two runs, or one fewer than the
    // node's protocol request workers when that is more, so one worker is
    // left with no job body on it. The floor is the old cap of two: at one,
    // the memory mode's partner refresh queued until it timed out.
    pooled.settings['scheduler.maxConcurrentRuns'] = 0;
    const byWorkers = [0, 1, 2, 3, 6].map(function (n) {
      pooled.requestWorkers = n;
      return small.scheduler.maxConcurrentRuns();
    });
    t.equal(JSON.stringify(byWorkers), JSON.stringify([2, 2, 2, 2, 5]),
            'at 0 the cap is the larger of 2 and the request workers less ' +
            'one (0, 1, 2, 3 and 6 workers)');
    pooled.requestWorkers = 6;
    pooled.storeConnections = 4;
    t.equal(small.scheduler.maxConcurrentRuns(), 3,
            'and the pool still bounds it: six workers, a pool of four, 3');
    pooled.storeConnections = 0;
    pooled.settings['scheduler.maxConcurrentRuns'] = 2;
    t.equal(small.scheduler.maxConcurrentRuns(), 2,
            'a setting of 1 or more is used instead of the worker rule');
    pooled.requestWorkers = 0;
    // The pool is twice the node's request workers, never under four — the
    // size a node's processes open, and what the cap above is taken from.
    const poolMax = require(ROOT + '/persistence/persistence_postgres')
      .poolMax;
    t.check(poolMax(0) === 4 && poolMax(1) === 4 && poolMax(2) === 4 &&
            poolMax(4) === 8 && poolMax(12) === 24,
            'the postgres pool is twice the request workers, at least four',
            JSON.stringify([poolMax(0), poolMax(1), poolMax(2), poolMax(4),
                            poolMax(12)]));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== O. a tick reads the queued rows, not the history (#623) ===');
  {
    // Thousands of finished runs in two realms, two manual runs queued and
    // a step-down command — and a tick that must start the runs, obey the
    // command and walk none of the history. Counted, not timed: every
    // iteration of a partition (forEach, for…of, keys/values/entries) and
    // every row read by key is counted while the tick runs.
    const HISTORY = 5000;
    const w = kit.world({ clustered: true });
    const a = w.node('a');
    const b = w.node('b');
    let ran = 0;
    [a, b].forEach(function (node) {
      node.scheduler.register(baseJob({ id: 'test.manual', manualOnly: true,
        everyMs: undefined, run: function () {
          ran++;
        } }));
      node.scheduler.register(baseJob({ id: 'test.realm', scope: 'realm',
        manualOnly: true, everyMs: undefined, run: function () {
          ran++;
        } }));
      node.scheduler.start('front');
    });
    await w.advance(10000);
    const leader = w.leaderOf() === 'a' ? a : b;
    const other = leader === a ? b : a;
    t.check(!!w.leaderOf(), 'one of the two nodes leads');
    ['default', 'acme'].forEach(function (realmId) {
      const map = w.store.realmMap(realmId);
      for (let i = 0; i < HISTORY; i++) {
        map.set('s-old-' + i, { runId: 's-old-' + i, kind: 'run',
                                jobId: 'test.realm', realm: realmId,
                                trigger: i % 2 ? 'manual' : 'schedule',
                                state: 'succeeded', queuedAt: i,
                                endedAt: w.db - 1000 });
      }
    });
    // Queued on the node that does NOT lead, as a request worker or another
    // node would: the leader learns of the rows through the store's watch.
    const first = other.scheduler.requestRun('test.manual', {});
    const second = other.scheduler.requestRun('test.realm', { realm: 'acme' });
    t.check(first.ok && second.ok, 'two manual runs are queued on the node ' +
            'that does not lead', JSON.stringify([first, second]));
    let iterations = 0;
    let reads = 0;
    const counted = [];
    ['default', 'acme'].forEach(function (realmId) {
      const map = w.stores.get(realmId);
      ['forEach', 'keys', 'values', 'entries', Symbol.iterator]
        .forEach(function (name) {
          const real = map[name];
          map[name] = function () {
            iterations++;
            return real.apply(map, arguments);
          };
          counted.push([map, name, real]);
        });
      const get = map.get;
      map.get = function (k) {
        reads++;
        return get.call(map, k);
      };
      counted.push([map, 'get', get]);
    });
    const before = ran;
    await leader.scheduler.tick();
    await w.settle();
    counted.forEach(function (one) {
      one[0][one[1]] = one[2];
    });
    t.check(ran - before === 2,
            'the tick starts both queued manual runs, learnt through the ' +
            'store\'s watch', JSON.stringify({ ran: ran - before }));
    t.check(iterations === 0,
            'and iterates no partition of the run store: ' + (2 * HISTORY) +
            ' history rows were read by none of it (was every row of every ' +
            'realm, at every tick)',
            JSON.stringify({ iterations: iterations }));
    t.check(reads < 50,
            'it reads rows by key only: the queued ones, the leader\'s row ' +
            'and the runs it writes (' + reads + '), never the ' +
            (2 * HISTORY) + ' history rows', JSON.stringify({ reads: reads }));
    t.check(!leader.scheduler.requestRun('test.manual', {}).alreadyQueued,
            'a run that has ended is no longer "already queued"');
    // The index drops what it no longer needs once a tick has read it.
    await leader.scheduler.tick();
    await w.settle();
    const left = leader.scheduler.pending().filter(function (pair) {
      return pair.row.state === 'queued';
    });
    t.check(left.length <= 1,
            'and the index holds only what is still pending',
            JSON.stringify(left.map(function (p) { return p.row.runId; })));
    t.check(leader.scheduler.pendingRows.size <= 2,
            'its entries are the pending rows, not the history (' +
            leader.scheduler.pendingRows.size + ')');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== K. the real module ===');
  {
    const mod = require(ROOT + '/cluster/scheduler');
    t.check(!mod.scheduler.isLeading(),
            'the process\'s scheduler leads nothing at load: only server.js ' +
            'starts it');
    t.check(mod.jobIds().indexOf('scheduler.history') >= 0,
            'its own history job is registered', mod.jobIds().join(','));
    const history = mod.job('scheduler.history');
    t.check(history.kind === 'cluster' && history.scope === 'service' &&
            history.everyMs() === 10 * 60000,
            'as a CLUSTER job every ten minutes (#338)',
            JSON.stringify({ kind: history.kind, every: history.everyMs() }));
    const realmsModule = require(ROOT + '/common/realms');
    const handle = realmsModule.handleFor('scheduler.runs');
    // The bound the purge keeps for this job under the settings in force:
    // its last runHistoryCount runs (count + 1 intervals of ten minutes) or
    // its last runHistoryHours, whichever is longer. A literal here went
    // stale when the default fell from a day to an hour (#820).
    const config = require(ROOT + '/common/config');
    const keepMs = Math.max(
      Number(config.value('scheduler.runHistoryHours')) * HOUR,
      (Number(config.value('scheduler.runHistoryCount')) + 1) * 10 * 60000);
    const runExpiry = handle && typeof handle.expiresAt === 'function'
      ? handle.expiresAt({ kind: 'run', jobId: 'scheduler.history',
                           state: 'succeeded', endedAt: 1000 }) : undefined;
    t.check(handle && typeof handle.expiresAt === 'function' &&
            handle.expiresAt({ kind: 'leader', runId: 'leader' }) === null &&
            runExpiry > 1000 + keepMs,
            'the run store declares the #333 expiry, answered by the ' +
            'scheduler: none for the leader\'s row, past the bound for a run',
            JSON.stringify({ runExpiry: runExpiry, bound: 1000 + keepMs }));
    const forgotten = [];
    const realForget = mod.scheduler.forgetRealm;
    mod.scheduler.forgetRealm = function (id) {
      forgotten.push(id);
      return realForget.call(mod.scheduler, id);
    };
    const tmp = 's338-' + Date.now().toString(36);
    try {
      realmsModule.create({ id: tmp, name: 'Scheduler #338' });
      realmsModule.remove(tmp);
    } finally {
      mod.scheduler.forgetRealm = realForget;
    }
    t.check(forgotten.indexOf(tmp) >= 0,
            'realms.remove() tells the process\'s scheduler, in every ' +
            'process that applies a removal', JSON.stringify(forgotten));
    // A ROW ADMITTED FROM ANOTHER PROCESS (#623) — the change log's, or a
    // start's restore — reaches the scheduler's index through the store's
    // reconciler, and is admitted unchanged.
    const runId = 'm-k623-' + Date.now().toString(36);
    const row = { runId: runId, kind: 'run', jobId: 'scheduler.history',
                  realm: 'default', trigger: 'manual', state: 'queued',
                  queuedAt: 1 };
    handle.restore('default', runId, row);
    const indexed = mod.scheduler.pending().some(function (pair) {
      return pair.row.runId === runId;
    });
    const stored = mod.runStore.realmMap('default').get(runId);
    handle.remove('default', runId);
    t.check(indexed && stored && stored.state === 'queued',
            'a manual run restored or replicated into scheduler.runs is in ' +
            'the scheduler\'s index of the rows a tick reads, and stored as ' +
            'it came', JSON.stringify({ indexed: indexed }));
    const doneId = 's-883-done';
    handle.restore('default', doneId, {
      runId: doneId, kind: 'run', jobId: 'scheduler.history',
      realm: 'default', trigger: 'schedule', state: 'succeeded',
      endedAt: Date.now(), startedAt: Date.now() - 1000,
      queuedAt: Date.now() - 2000
    });
    t.check(!mod.runStore.realmMap('default').get(doneId) &&
            handle.restoreExpiring === false &&
            typeof handle.sortOf === 'function',
            'a finished interval run is not held on restore (#883), and ' +
            'the store declares restoreExpiring false and a sort',
            JSON.stringify({
              kept: !!mod.runStore.realmMap('default').get(doneId),
              restoreExpiring: handle.restoreExpiring,
              sortOf: typeof handle.sortOf }));
    require(ROOT + '/authn/authn');
    t.check(mod.jobIds().indexOf('authn.session-expiry') >= 0,
            'authn/authn registers authn.session-expiry at load',
            mod.jobIds().join(','));
    const job = mod.job('authn.session-expiry');
    t.check(job && job.kind === 'cluster' &&
            job.everySetting === 'authn.sessionSweepS',
            'as a cluster job whose interval is authn.sessionSweepS',
            JSON.stringify(job && { kind: job.kind,
                                    setting: job.everySetting }));
    const revocation = require(ROOT + '/common/pki_revocation');
    revocation.keepDirectoryCurrent();
    t.check(mod.jobIds().indexOf('pki.crl-directory-refresh') >= 0,
            'and pki_revocation registers pki.crl-directory-refresh when ' +
            'pki.start() asks it to keep the directory current',
            mod.jobIds().join(','));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== P. a finished interval slot is read, not held (#883) ===');
  {
    // One world per case: a slot marked finished in the first must not
    // answer the second. The clock is not advanced, so both ticks are the
    // same slot. `clustered: false` leads at start and arms no firing timer.
    function recallWorld(answer) {
      log.debug('Entering recallWorld().');
      const calls = [];
      const w = kit.world({
        clustered: false,
        readRuns: function (realmId, ids) {
          calls.push({ realmId: realmId, ids: ids.slice() });
          return answer(realmId, ids, w);
        }
      });
      log.debug('Leaving recallWorld().');
      return { w: w, calls: calls };
    }
    function finishedAnswer(realmId, ids) {
      log.debug('Entering finishedAnswer().');
      const map = new Map();
      ids.forEach(function (id) {
        map.set(id, {
          runId: id, kind: 'run', jobId: 'test.recall', realm: realmId,
          trigger: 'schedule', state: 'succeeded', endedAt: 1,
          startedAt: 1, queuedAt: 1
        });
      });
      log.debug('Leaving finishedAnswer().');
      return Promise.resolve(map);
    }
    const held = recallWorld(finishedAnswer);
    let ran = 0;
    const node = held.w.node('a');
    node.scheduler.register(baseJob({
      id: 'test.recall',
      run: function () {
        ran++;
      }
    }));
    node.scheduler.start('front');
    await node.scheduler.tick();
    await held.w.settle();
    const asked = held.calls[0] || { realmId: '', ids: [] };
    const kept = asked.ids.filter(function (id) {
      return held.w.store.realmMap('default').has(id);
    });
    t.check(held.calls.length === 1 && asked.realmId === 'default' &&
            asked.ids.length === 2 && ran === 0 && kept.length === 0,
            'one read of the default realm\'s current and previous slot, ' +
            'the slot does not run, and the finished body is not stored',
            JSON.stringify({ calls: held.calls.length, realm: asked.realmId,
                             ids: asked.ids.length, ran: ran, kept: kept }));
    await node.scheduler.tick();
    await held.w.settle();
    t.equal(held.calls.length, 1,
            'a second tick of the same slot does not read again');

    const empty = recallWorld(function () {
      return Promise.resolve(new Map());
    });
    let ranEmpty = 0;
    const emptyNode = empty.w.node('a');
    emptyNode.scheduler.register(baseJob({
      id: 'test.recall',
      run: function () {
        ranEmpty++;
      }
    }));
    emptyNode.scheduler.start('front');
    await emptyNode.scheduler.tick();
    await empty.w.settle();
    t.equal(ranEmpty, 1, 'an empty answer runs the slot');
    await emptyNode.scheduler.tick();
    await empty.w.settle();
    t.check(empty.calls.length === 1 && ranEmpty === 1,
            'and the same slot is not read or run again',
            JSON.stringify({ calls: empty.calls.length, ran: ranEmpty }));

    // A READ THAT FAILS HOLDS BACK ITS OWN JOB, NOT THE TICK (#883's
    // review). With one job the realm's batch is that job's read, so the
    // job is held back under STS-SCHED-0023 rather than the tick failing
    // under STS-SCHED-0013.
    const failed = recallWorld(function () {
      return Promise.reject(new Error('the store did not answer'));
    });
    let ranFailed = 0;
    const failedNode = failed.w.node('a');
    failedNode.scheduler.register(baseJob({
      id: 'test.recall',
      run: function () {
        ranFailed++;
      }
    }));
    failedNode.scheduler.start('front');
    await failedNode.scheduler.tick();
    await failed.w.settle();
    const logged = failed.w.logs.some(function (row) {
      return row.level === 'error' &&
        String(row.m).indexOf('STS-SCHED-0023') >= 0;
    });
    const tickFailed = failed.w.logs.some(function (row) {
      return String(row.m).indexOf('STS-SCHED-0013') >= 0;
    });
    t.check(ranFailed === 0 && logged && !tickFailed &&
            failed.calls.length === 1,
            'a failed read does not run the slot: the job is held back ' +
            'under STS-SCHED-0023 and the tick is not failed',
            JSON.stringify({ ran: ranFailed, logged: logged,
                             tickFailed: tickFailed,
                             calls: failed.calls.length,
                             logs: failed.w.logs }));
    await failedNode.scheduler.tick();
    await failed.w.settle();
    t.check(failed.calls.length === 2 && ranFailed === 0,
            'the failed read is asked again at the next tick',
            JSON.stringify({ calls: failed.calls.length, ran: ranFailed }));

    // P2. ONE JOB'S ROWS THE STORE CANNOT ANSWER: the other job runs. The
    // realm's batch fails because it holds the first job's rows; asked job
    // by job, only that job's read fails.
    let poison = '';
    const partial = recallWorld(function (realmId, ids) {
      if (ids.length > 2) {
        poison = poison || ids[0];
        return Promise.reject(new Error('one row would not open'));
      }
      if (ids.indexOf(poison) >= 0) {
        return Promise.reject(new Error('one row would not open'));
      }
      return Promise.resolve(new Map());
    });
    const ranPartial = { bad: 0, good: 0 };
    const partialNode = partial.w.node('a');
    partialNode.scheduler.register(baseJob({
      id: 'test.recall-bad',
      run: function () {
        ranPartial.bad++;
      }
    }));
    partialNode.scheduler.register(baseJob({
      id: 'test.recall-good',
      run: function () {
        ranPartial.good++;
      }
    }));
    partialNode.scheduler.start('front');
    await partialNode.scheduler.tick();
    await partial.w.settle();
    const partialLogged = partial.w.logs.filter(function (row) {
      return row.level === 'error' &&
        String(row.m).indexOf('STS-SCHED-0023') >= 0;
    });
    const partialTickFailed = partial.w.logs.some(function (row) {
      return String(row.m).indexOf('STS-SCHED-0013') >= 0;
    });
    t.check(ranPartial.good === 1 && ranPartial.bad === 0 &&
            partialLogged.length === 1 && !partialTickFailed &&
            partial.calls.length === 3 &&
            /1 run\(s\)/.test(String(partialLogged[0] &&
                                     partialLogged[0].m)),
            'P2. one job\'s rows the store cannot answer: the other job ' +
            'runs, that one is held back, and one STS-SCHED-0023 line ' +
            'names one run (the batch, then each job alone)',
            JSON.stringify({ ran: ranPartial, calls: partial.calls.length,
                             logs: partial.w.logs }));
    await partialNode.scheduler.tick();
    await partial.w.settle();
    t.check(ranPartial.good === 1 && ranPartial.bad === 0 &&
            partial.calls.length === 4,
            'and the next tick asks about the held-back job alone, and ' +
            'still does not run it or the other one again',
            JSON.stringify({ ran: ranPartial,
                             calls: partial.calls.length }));

    // P3. AN OUTAGE IS NOT ASKED JOB BY JOB FOR EVER: two job reads
    // failing in a row stop the asking for the tick.
    const down = recallWorld(function () {
      return Promise.reject(new Error('connection refused'));
    });
    let ranDown = 0;
    const downNode = down.w.node('a');
    ['one', 'two', 'three', 'four'].forEach(function (name) {
      downNode.scheduler.register(baseJob({
        id: 'test.recall-' + name,
        run: function () {
          ranDown++;
        }
      }));
    });
    downNode.scheduler.start('front');
    await downNode.scheduler.tick();
    await down.w.settle();
    const downLine = down.w.logs.filter(function (row) {
      return String(row.m).indexOf('STS-SCHED-0023') >= 0;
    });
    t.check(ranDown === 0 && down.calls.length === 3 &&
            downLine.length === 1 &&
            /4 run\(s\)/.test(String(downLine[0] && downLine[0].m)),
            'P3. with the store down: the batch and two jobs are asked, ' +
            'the other two are held back unasked, nothing runs, one line',
            JSON.stringify({ ran: ranDown, calls: down.calls.length,
                             logs: down.w.logs }));

    // P4. AN ABSENCE SAID BY NO STORE IS REMEMBERED FOR THE SLOT TOO: the
    // reader answering null is asked once a slot, not once a tick.
    const none = recallWorld(function () {
      return Promise.resolve(null);
    });
    let ranNone = 0;
    const noneNode = none.w.node('a');
    noneNode.scheduler.register(baseJob({
      id: 'test.recall',
      run: function () {
        ranNone++;
      }
    }));
    noneNode.scheduler.start('front');
    await noneNode.scheduler.tick();
    await none.w.settle();
    await noneNode.scheduler.tick();
    await none.w.settle();
    await noneNode.scheduler.tick();
    await none.w.settle();
    t.check(none.calls.length === 1 && ranNone === 1,
            'P4. a reader with no store is asked once for the slot over ' +
            'three ticks, and the slot runs once (the map decides)',
            JSON.stringify({ calls: none.calls.length, ran: ranNone }));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== Q. the run whose slot ends first goes first ===');
  {
    // What starved `ssf.internal-poll` (2026-11-13): a realm job every two
    // seconds (`report.drain`) in forty-one realms, each run taking 120 ms,
    // under a cap of two — about seventeen runs a second for some twenty a
    // second due, so the line never empties. Beside it a service job every
    // second, nice 0, as the poll is. Oldest-due first, each of the realm
    // job's runs was due from the start of its slot, at or before the
    // start of the poll's, and the poll's slot ended unrun every time.
    const realmIds = ['default'];
    for (let i = 0; i < 40; i++) {
      realmIds.push('r' + i);
    }
    const w = kit.world({ clustered: false, realmIds: realmIds,
                          settings: { 'scheduler.maxConcurrentRuns': 2 } });
    const node = w.node('solo');
    let drains = 0;
    let polls = 0;
    let drainEveryMs = 2000;
    const slots = new Set();
    node.scheduler.register(baseJob({ id: 'test.drain', scope: 'realm',
      nice: 10, everyMs: function () { return drainEveryMs; },
      run: function () {
        return new Promise(function (resolve) {
          node.scheduler.deps.setTimer(function () {
            drains++;
            resolve('drained');
          }, 120);
        });
      } }));
    node.scheduler.register(baseJob({ id: 'test.poll', nice: 0,
      everyMs: function () { return 1000; },
      run: function (ctx) {
        polls++;
        slots.add(Math.floor(ctx.nowMs() / 1000));
        return 'polled';
      } }));
    // An hourly job in every realm, due since the hour began: it waits
    // behind both, and runs once the line has room.
    let hourly = 0;
    node.scheduler.register(baseJob({ id: 'test.hourly', scope: 'realm',
      everyMs: function () { return HOUR; },
      run: function () {
        hourly++;
        return 'ok';
      } }));
    node.scheduler.start('front');
    await w.advance(30000);
    t.check(drains > 300,
            'Q1. the line is longer than the cap clears: the realm job runs ' +
            'flat out', JSON.stringify({ drains: drains }));
    t.check(polls >= 25 && slots.size >= 25,
            'Q2. and the job every second still runs in nearly every one of ' +
            'its thirty slots, ahead of runs whose slot ends later',
            JSON.stringify({ polls: polls, slots: slots.size,
                             drains: drains }));
    // The flood stops (its interval set to 0, which is off), and the hourly
    // job, which waited behind it, runs in the next minute.
    const hourlyDuringFlood = hourly;
    drainEveryMs = 0;
    await w.advance(60000);
    t.check(hourlyDuringFlood < realmIds.length &&
            hourly === realmIds.length,
            'Q3. and the hourly job, whose slot ends last, waited behind ' +
            'them and runs once in every realm when the line has room',
            JSON.stringify({ duringFlood: hourlyDuringFlood, hourly: hourly,
                             realms: realmIds.length }));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== R. a job filter reads the job\'s own slots (2026-11-14) ===');
  {
    // RUN 28's CRASH TAKEOVER: four seconds after node-b took over, its
    // `?job=authn.session-expiry` answered no succeeded run. Since #883 a
    // finished interval run is not resident on the node that did not write
    // it, and the newest window — twenty rows a realm across every job — is
    // filled within seconds by the one-second service jobs, so a
    // thirty-second job is almost never in it. The durable table here holds
    // six succeeded slots of a thirty-second job and, newer than all of
    // them, twenty rows of a one-second one, which are the whole window.
    const durable = new Map();
    const reads = [];
    let failReads = false;
    const w = kit.world({
      clustered: false,
      readRuns: function (realmId, ids) {
        reads.push({ realmId: realmId, ids: ids.slice() });
        if (failReads) {
          return Promise.reject(new Error('the store did not answer'));
        }
        const out = new Map();
        ids.forEach(function (id) {
          const row = durable.get(realmId + '\n' + id);
          if (row) {
            out.set(id, row);
          }
        });
        return Promise.resolve(out);
      },
      newestRuns: function (realmIds) {
        const rows = [];
        durable.forEach(function (row) {
          if (realmIds.indexOf(row.realm) >= 0) {
            rows.push(row);
          }
        });
        rows.sort(function (a, b) {
          return b.startedAt - a.startedAt;
        });
        return Promise.resolve(rows.slice(0, 20));
      }
    });
    const node = w.node('b');
    const slow = baseJob({ id: 'test.slow-sweep',
      everyMs: function () { return 30000; } });
    const fast = baseJob({ id: 'test.fast-poll',
      everyMs: function () { return 1000; } });
    node.scheduler.register(slow);
    node.scheduler.register(fast);
    const now = node.scheduler.nowMs();
    const slowSlot = Math.floor(now / 30000);
    const fastSlot = Math.floor(now / 1000);
    const runIdFor = function (job, realmId, n) {
      return node.scheduler['runIdFor'](node.scheduler.job(job.id),
                                        realmId, n);
    };
    const put = function (job, n, every) {
      const id = runIdFor(job, 'default', n);
      durable.set('default\n' + id, {
        runId: id, kind: 'run', jobId: job.id, realm: 'default',
        slot: n, dueAt: n * every, trigger: 'schedule', state: 'succeeded',
        attempt: 1, fenceAt: 1, queuedAt: n * every,
        startedAt: n * every + 10, endedAt: n * every + 20,
        nodeName: 'node-a'
      });
      return id;
    };
    const slowIds = [];
    for (let k = 1; k <= 6; k++) {
      slowIds.push(put(slow, slowSlot - k, 30000));
    }
    for (let k = 1; k <= 20; k++) {
      put(fast, fastSlot - k, 1000);
    }
    const resident = Array.from(w.store.realmMap('default').keys());
    const runs = await node.scheduler.recentRuns({ job: 'test.slow-sweep' });
    const got = runs.map(function (r) {
      return r.runId;
    });
    t.check(resident.length === 0 && runs.length === 6 &&
            slowIds.every(function (id) { return got.indexOf(id) >= 0; }) &&
            runs.every(function (r) {
              return r.jobId === 'test.slow-sweep' &&
                r.state === 'succeeded' && r.trigger === 'schedule';
            }),
            'R1. on a node holding none of its rows, the job filter answers ' +
            'all six of the thirty-second job\'s stored slots, though the ' +
            'newest window is twenty rows of a one-second job',
            JSON.stringify({ resident: resident.length, got: got,
                             want: slowIds }));
    const asked = reads[reads.length - 1] || { realmId: '', ids: [] };
    t.check(reads.length === 1 && asked.realmId === 'default' &&
            asked.ids.length === 20 &&
            asked.ids[0] === runIdFor(slow, 'default', slowSlot),
            'R2. one batch read of the default realm, of the job\'s current ' +
            'slot and the nineteen before it',
            JSON.stringify({ reads: reads.length, realm: asked.realmId,
                             ids: asked.ids.length }));
    const unfiltered = await node.scheduler.recentRuns({});
    t.check(reads.length === 1 && unfiltered.length === 20 &&
            unfiltered.every(function (r) {
              return r.jobId === 'test.fast-poll';
            }),
            'R3. with no job filter nothing is read by id: the list is the ' +
            'newest window, as before',
            JSON.stringify({ reads: reads.length,
                             listed: unfiltered.length }));
    const fastRuns = await node.scheduler.recentRuns({ outcome: 'succeeded',
                                                     job: 'test.fast-poll' });
    t.check(fastRuns.length === 20,
            'R4. the window still answers the job it holds',
            JSON.stringify({ listed: fastRuns.length }));
    failReads = true;
    const lost = await node.scheduler.recentRuns({ job: 'test.slow-sweep' });
    t.check(lost.length === 0,
            'R5. a slot read that fails answers what the window holds, and ' +
            'does not throw',
            JSON.stringify({ listed: lost.length }));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== S. a run abandoned long ago is found by its id ' +
             '(2026-11-14) ===');
  {
    // GITHUB ACTIONS RUN 43642810770's CRASH TAKEOVER: node-a left a run of
    // `ssf.internal-poll` (every second) running, node-b abandoned it in
    // place (STS-SCHED-0011) inside the bound, and step 4 of
    // `tests/tools/scheduler-takeover.js` never saw it: the job filter holds
    // the job's last twenty slots and a twenty-row window (R), and the row
    // was about six hundred slots back. Step 4 now asks `?run=`, which is
    // `findRun()`: one by-id read per realm, never a scan.
    const durable = new Map();
    const reads = [];
    const w = kit.world({
      clustered: false,
      readRuns: function (realmId, ids) {
        reads.push({ realmId: realmId, ids: ids.slice() });
        const out = new Map();
        ids.forEach(function (id) {
          const row = durable.get(realmId + '\n' + id);
          if (row) {
            out.set(id, row);
          }
        });
        return Promise.resolve(out);
      },
      newestRuns: function (realmIds) {
        const rows = [];
        durable.forEach(function (row) {
          if (realmIds.indexOf(row.realm) >= 0) {
            rows.push(row);
          }
        });
        rows.sort(function (a, b) {
          return b.startedAt - a.startedAt;
        });
        return Promise.resolve(rows.slice(0, 20));
      }
    });
    const node = w.node('b');
    const poll = baseJob({ id: 'test.internal-poll',
      everyMs: function () { return 1000; } });
    node.scheduler.register(poll);
    const now = node.scheduler.nowMs();
    const slotNow = Math.floor(now / 1000);
    const idOf = function (n) {
      return node.scheduler['runIdFor'](node.scheduler.job(poll.id),
                                        'default', n);
    };
    const put = function (n, fields) {
      const id = idOf(n);
      durable.set('default\n' + id, Object.assign({
        runId: id, kind: 'run', jobId: poll.id, realm: 'default',
        slot: n, dueAt: n * 1000, trigger: 'schedule', state: 'succeeded',
        attempt: 1, fenceAt: 1, queuedAt: n * 1000,
        startedAt: n * 1000 + 10, endedAt: n * 1000 + 20,
        nodeName: 'node-b'
      }, fields || {}));
      return id;
    };
    const left = put(slotNow - 600, {
      state: 'abandoned', nodeName: 'node-a', errorCode: 'STS-SCHED-0011',
      endedAt: now - 5000
    });
    for (let k = 1; k <= 30; k++) {
      put(slotNow - k);
    }
    const listed = await node.scheduler.recentRuns({ job: poll.id });
    t.check(!listed.some(function (r) { return r.runId === left; }),
            'S1. the job\'s report does not hold a run abandoned six hundred ' +
            'slots back: neither its last twenty slots nor the newest window',
            JSON.stringify({ listed: listed.length }));
    reads.length = 0;
    const found = await node.scheduler.findRun(left);
    t.check(found && found.runId === left && found.state === 'abandoned' &&
            found.errorCode === 'STS-SCHED-0011',
            'S2. findRun() answers it from the store, abandoned in place',
            JSON.stringify(found));
    t.check(reads.length >= 1 && reads.every(function (one) {
      return one.ids.length === 1 && one.ids[0] === left;
    }),
            'S3. and read it by its id alone, one read per realm asked',
            JSON.stringify(reads));
    reads.length = 0;
    const none = await node.scheduler.findRun(idOf(slotNow - 900));
    t.check(none === null && reads.every(function (one) {
      return one.ids.length === 1;
    }),
            'S4. a run nobody wrote is null, still read by id alone',
            JSON.stringify(reads));
    const takeover = require('./tools/scheduler-takeover');
    t.check(takeover.runSettled(left, found, []) === true &&
            takeover.runSettled(left, Object.assign({}, found,
              { state: 'running' }), []) === false &&
            takeover.runSettled(left, null, []) === false &&
            takeover.runSettled(left, null, [{ runId: 'x',
              abandonedOf: left }]) === true &&
            takeover.runSettled(left, Object.assign({}, found,
              { runId: 'another' }), []) === false,
            'S5. step 4 counts the run settled when it is abandoned in ' +
            'place by its id, or taken over in the job\'s runs, and not ' +
            'while it is still running, unknown, or another run');
    // As source, because the wait is a live cluster's: step 4's condition
    // asks the dead node's run by its id before the job's report.
    const text = require('fs').readFileSync(path.join(ROOT, 'tests', 'tools',
      'scheduler-takeover.js'), 'utf8').replace(/\s+/g, ' ');
    const wait = text.slice(text.indexOf('await until(\'the dead node'));
    t.check(/\/admin-api\/scheduler\?run=/.test(text) &&
            /^await until\('the dead node\\'s run to be taken over', async function \(\) \{ const detail = await runById\(base, one\.runId\);/
              .test(wait),
            'S6. step 4 of the crash takeover asks GET /admin-api/scheduler' +
            '?run= for the run it left behind before the job\'s report');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== T. one run of a job in a realm at a time (#1757) ===');
  {
    // A MANUAL RUN AND THE SCHEDULED RUN OF ONE REALM JOB OVERLAPPED: their
    // ids differ, so each won its own claim. Now a run also holds
    // `exclusive|<job>|<realm>` in the same claim table while it runs, and
    // the one that cannot have it waits (STS-SCHED-0024). A body here
    // counts how many runs of the job are going in its realm at once and
    // stays running until the test lets it end.
    const harness = function () {
      const h = { active: {}, max: {}, started: [], open: [] };
      h.job = baseJob({ id: 'test.exclusive', scope: 'realm',
        everyMs: function () { return 60000; },
        run: function (ctx) {
          const r = ctx.realm;
          h.active[r] = (h.active[r] || 0) + 1;
          h.max[r] = Math.max(h.max[r] || 0, h.active[r]);
          h.started.push({ realm: r, trigger: ctx.trigger,
                           runId: ctx.runId });
          return new Promise(function (resolve) {
            h.open.push({ realm: r, trigger: ctx.trigger, runId: ctx.runId,
                          end: function () {
                            h.active[r] -= 1;
                            resolve({ summary: 'done' });
                          } });
          });
        } });
      h.count = function (realm, trigger) {
        return h.started.filter(function (one) {
          return one.realm === realm && (!trigger || one.trigger === trigger);
        }).length;
      };
      h.end = function (realm, trigger) {
        const i = h.open.findIndex(function (one) {
          return one.realm === realm && one.trigger === trigger;
        });
        if (i >= 0) {
          h.open.splice(i, 1)[0].end();
        }
        return i >= 0;
      };
      return h;
    };
    const waitLines = function (w, runId) {
      return w.logs.filter(function (one) {
        return /STS-SCHED-0024/.test(String(one.m)) &&
               String(one.m).indexOf(runId) >= 0;
      }).length;
    };

    // ONE NODE.
    const w = kit.world({ clustered: false });
    const node = w.node('solo');
    const h = harness();
    let other = 0;
    node.scheduler.register(h.job);
    node.scheduler.register(baseJob({ id: 'test.exclusive-other',
      scope: 'realm', manualOnly: true, everyMs: undefined,
      run: function () { other += 1; } }));
    node.scheduler.start('front');
    await w.advance(1000);
    t.check(h.count('acme', 'schedule') === 1 &&
            h.count('default', 'schedule') === 1,
            'T0. the scheduled run of the slot is going in both realms',
            JSON.stringify(h.started));
    const manual = node.scheduler.requestRun('test.exclusive',
                                             { realm: 'acme' });
    const otherRun = node.scheduler.requestRun('test.exclusive-other',
                                               { realm: 'acme' });
    await w.advance(15000);
    t.check(manual.ok && h.count('acme', 'manual') === 0 &&
            h.max.acme === 1,
            'T1. one node: a Run now while the scheduled run of the same ' +
            'job in the same realm is going does not start',
            JSON.stringify({ started: h.started, max: h.max }));
    const queued = w.stores.get('acme').get(manual.runId);
    t.check(queued && queued.state === 'queued' &&
            queued.errorCode === 'STS-SCHED-0024' &&
            /still running/.test(queued.why) &&
            waitLines(w, manual.runId) === 1,
            'T2. it waits, queued, with STS-SCHED-0024 and the reason on its ' +
            'row, and says so once in three ticks',
            JSON.stringify({ row: queued, lines: waitLines(w, manual.runId) }));
    t.check(otherRun.ok && other === 1,
            'T3. another job in the same realm is not held by it',
            JSON.stringify({ other: other }));
    h.end('acme', 'schedule');
    await w.advance(10000);
    const ran = w.stores.get('acme').get(manual.runId);
    t.check(h.count('acme', 'manual') === 1 && h.max.acme === 1 &&
            ran && ran.state === 'running' && ran.errorCode === '',
            'T4. once the scheduled run ends, the manual run starts, alone, ' +
            'and its row no longer says it waits',
            JSON.stringify({ started: h.started, row: ran }));
    // THE REVERSE: a manual run going when the next slot falls due.
    h.end('acme', 'manual');
    h.end('default', 'schedule');
    const inDefault = node.scheduler.requestRun('test.exclusive', {});
    await w.advance(10000);
    t.check(inDefault.ok && h.count('default', 'manual') === 1,
            'T5. a manual run in the default realm is going',
            JSON.stringify(h.started));
    await w.advance(40000);
    const slot = node.scheduler['runIdFor'](node.scheduler.job(
      'test.exclusive'), 'default', node.scheduler['slotAt'](
      node.scheduler.job('test.exclusive'), node.scheduler.nowMs()).slot);
    t.check(h.count('default', 'schedule') === 1 && h.max.default === 1 &&
            h.count('acme', 'schedule') === 2 &&
            !w.stores.get('default').has(slot) && waitLines(w, slot) === 1,
            'T6. one node, the reverse: the next slot\'s scheduled run in ' +
            'that realm waits for it (said once, no row written), while the ' +
            'other realm\'s runs',
            JSON.stringify({ started: h.started, lines: waitLines(w, slot) }));
    h.end('default', 'manual');
    await w.advance(10000);
    t.check(h.count('default', 'schedule') === 2 && h.max.default === 1,
            'T7. and runs inside its slot once the manual run has ended',
            JSON.stringify(h.started));
    h.open.slice().forEach(function (one) {
      h.end(one.realm, one.trigger);
    });
    await w.advance(1000);
    node.scheduler.stop();

    // TWO NODES: the run in flight is the other node's, so nothing here
    // knows of it but the claim.
    const w2 = kit.world({});
    const a = w2.node('a');
    const b = w2.node('b');
    const h2 = harness();
    a.scheduler.register(h2.job);
    b.scheduler.register(Object.assign({}, h2.job));
    a.scheduler.start('front');
    b.scheduler.start('front');
    await w2.advance(1000);
    t.check(w2.leaderOf() === 'a' && h2.count('acme', 'schedule') === 1,
            'T8. two nodes: a leads, and its scheduled run in acme is going',
            JSON.stringify({ leader: w2.leaderOf(), started: h2.started }));
    await a.cluster.stepDown('ops.scheduler');
    await w2.advance(3000);
    const viaB = b.scheduler.requestRun('test.exclusive', { realm: 'acme' });
    await w2.advance(15000);
    t.check(w2.leaderOf() === 'b' && viaB.ok &&
            h2.count('acme', 'manual') === 0 && h2.max.acme === 1 &&
            w2.stores.get('acme').get(viaB.runId).errorCode ===
              'STS-SCHED-0024',
            'T9. b leads, and a Run now there waits for a\'s run, which only ' +
            'the claim tells it of',
            JSON.stringify({ leader: w2.leaderOf(), started: h2.started }));
    h2.end('acme', 'schedule');
    await w2.advance(10000);
    t.check(h2.count('acme', 'manual') === 1 && h2.max.acme === 1,
            'T10. once a\'s run has ended and given its hold back, b runs ' +
            'the manual run, alone',
            JSON.stringify(h2.started));
    // THE REVERSE, ACROSS THE NODES: b's manual run is going when b steps
    // down and a, leading again, reaches the next slot.
    h2.end('default', 'schedule');
    await b.cluster.stepDown('ops.scheduler');
    await w2.advance(40000);
    t.check(w2.leaderOf() === 'a' && h2.count('acme', 'schedule') === 1 &&
            h2.count('default', 'schedule') === 2 && h2.max.acme === 1,
            'T11. a leads again; its next scheduled run in acme waits for ' +
            'b\'s manual run, while default\'s runs',
            JSON.stringify({ leader: w2.leaderOf(), started: h2.started }));
    h2.end('acme', 'manual');
    await w2.advance(10000);
    t.check(h2.count('acme', 'schedule') === 2 && h2.max.acme === 1,
            'T12. and runs inside its slot once b\'s run has ended',
            JSON.stringify(h2.started));
    h2.open.slice().forEach(function (one) {
      h2.end(one.realm, one.trigger);
    });
    await w2.advance(1000);
    a.scheduler.stop();
    b.scheduler.stop();
  }

  // -------------------------------------------------------------------------
  t.log.info('=== U. two jobs of one exclusive group in a realm (#1392) ===');
  {
    // `signing.rotate` and `signing.rotate-now` each write a realm's key
    // generation, and a cluster job's body runs on a request worker: the
    // two overlapped. Jobs naming the same `exclusiveGroup` share the hold
    // of #1757, so one waits for the other across nodes. Each body counts
    // the group's runs going at once in its realm.
    const g = { active: {}, max: {}, started: [], open: [] };
    const body = function (ctx) {
      const r = ctx.realm;
      g.active[r] = (g.active[r] || 0) + 1;
      g.max[r] = Math.max(g.max[r] || 0, g.active[r]);
      g.started.push({ job: ctx.jobId, realm: r, trigger: ctx.trigger });
      return new Promise(function (resolve) {
        g.open.push({ realm: r, trigger: ctx.trigger, end: function () {
          g.active[r] -= 1;
          resolve({ summary: 'done' });
        } });
      });
    };
    const count = function (realm, trigger) {
      return g.started.filter(function (one) {
        return one.realm === realm && one.trigger === trigger;
      }).length;
    };
    const end = function (realm, trigger) {
      const i = g.open.findIndex(function (one) {
        return one.realm === realm && one.trigger === trigger;
      });
      if (i >= 0) {
        g.open.splice(i, 1)[0].end();
      }
    };
    const scheduled = baseJob({ id: 'test.group-scheduled', scope: 'realm',
      exclusiveGroup: 'test.group',
      everyMs: function () { return 60000; }, run: body });
    const onDemand = baseJob({ id: 'test.group-now', scope: 'realm',
      exclusiveGroup: 'test.group', manualOnly: true, everyMs: undefined,
      run: body });
    let refused = '';
    try {
      kit.world({ clustered: false }).node('bad').scheduler.register(
        baseJob({ id: 'test.group-bad', exclusiveGroup: 'Not A Group' }));
    } catch (e) {
      refused = String((e && e.message) || e);
    }
    t.check(/exclusiveGroup/.test(refused),
            'U0. a group that is not a job-shaped name is refused at ' +
            'registration', refused);
    const w3 = kit.world({});
    const a3 = w3.node('a');
    const b3 = w3.node('b');
    [a3, b3].forEach(function (n) {
      n.scheduler.register(Object.assign({}, scheduled));
      n.scheduler.register(Object.assign({}, onDemand));
    });
    a3.scheduler.start('front');
    b3.scheduler.start('front');
    await w3.advance(1000);
    t.check(w3.leaderOf() === 'a' && count('acme', 'schedule') === 1,
            'U1. a leads, and the scheduled job of the group runs in acme',
            JSON.stringify(g.started));
    await a3.cluster.stepDown('ops.scheduler');
    await w3.advance(3000);
    const asked = b3.scheduler.requestRun('test.group-now',
                                          { realm: 'acme' });
    await w3.advance(15000);
    t.check(w3.leaderOf() === 'b' && asked.ok &&
            count('acme', 'manual') === 0 && g.max.acme === 1 &&
            w3.stores.get('acme').get(asked.runId).errorCode ===
              'STS-SCHED-0024',
            'U2. b leads, and a run of the OTHER job of the group in acme ' +
            'waits for a\'s run, which only the claim tells it of',
            JSON.stringify({ leader: w3.leaderOf(), started: g.started }));
    end('acme', 'schedule');
    await w3.advance(10000);
    t.check(count('acme', 'manual') === 1 && g.max.acme === 1,
            'U3. once a\'s run has ended, b runs it, alone',
            JSON.stringify(g.started));
    g.open.slice().forEach(function (one) {
      end(one.realm, one.trigger);
    });
    await w3.advance(1000);
    a3.scheduler.stop();
    b3.scheduler.stop();
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'scheduler',
  describe: 'the scheduler in one process: registration, where it runs, ' +
            'once per slot by the database clock, cron, the run lifecycle, ' +
            'off states, manual runs, the report, per-process jobs, the ' +
            'bounded run history, removed realms, a tick that reads no ' +
            'history, a finished interval slot read once and not held (#883), ' +
            'the line ordered by the end of each run\'s slot, a job ' +
            'filter reading the job\'s own slots, a run found by its id, ' +
            'one run of a job in a realm at a time',
  run: run
};
