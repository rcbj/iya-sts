// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_async_build.js
//
// ===========================================================================
// A HIERARCHY ACT THAT RUNS AFTER ITS ANSWER (#1651).
//
// `build`, `build-scope` and `recertify` sent with `async` are runs of the
// on-demand job `pki.hierarchy-now`. Driven here with the REAL page module
// and the real certificate authority over `tests/scheduler_kit.js`'s
// simulated scheduler, so the queue, the ticks and a second build while one
// runs need no waiting on a clock:
//
//   A. an async build answers at once with a run and changes nothing; the run
//      is `queued`, then `done`, and its `answer` is what the same act
//      answers without `async`, the chain included and no private key;
//   B. an act refused for what it asks is refused at once, and one that
//      fails is a FAILED run with the reason, its code on the scheduler's
//      row and nowhere in the answer;
//   C. two builds asked together run one after the other; the same act asked
//      twice while it waits is one run; the sixth waiting is refused
//      (STS-SCHED-0025);
//   D. another realm's run, an unknown id and another job's run are not
//      answered (STS-PKI-0343);
//   E. the scheduler's own Run now refuses the job (STS-SCHED-0005), because
//      it would pass by two-person approval and a realm administrator's
//      reach, and the report offers no Run now for it;
//   F. with the job off, `async` runs in the request and answers as ever;
//   G. a run's row holds only the act's own members, whatever a body held;
//   H. a body run for the leader on a worker keeps its failure's own code;
//   I. the console follows a run to its answer, stops when the page has
//      moved on, gives up after five failed polls or thirty minutes, and
//      gives the form back when a sign-in begins;
//   J. a second attempt of a run that was kept builds nothing more, a run
//      that lost its ownership changes nothing (STS-PKI-0337), and two
//      realms' rebuilds of the process branch wait for each other.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const pki = require('../common/pki');
const keystore = require('../common/keystore');
const realms = require('../common/realms');
const errorCodes = require('../common/error_codes');
const pkiAdminModule = require('../admin-ui/pki_admin');
const ConsoleRuntime = require('../admin-ui/web_runtime');
const HttpStatus = require('../common/http_status');
const kit = require('./scheduler_kit');

const log = require('bunyan').createLogger({ name: 'pki_async_build',
  level: process.env.LOG_LEVEL || 'info' });

const STAMP = nodeCrypto.randomBytes(3).toString('hex');
const REALM = 'async-build-' + STAMP;
const OTHER = 'async-other-' + STAMP;
const JOB = pkiAdminModule.HIERARCHY_JOB;

// What the Management API document's model finds wrong with a run as it is
// answered, or ''. The gate answers 500 for anything this finds.
function runProblem(value) {
  log.debug('Entering runProblem().');
  const Ajv = require('ajv');
  const doc = require('../common/model_tables')
    .file('openapi.management.json');
  const ajv = new Ajv({ strict: false, allErrors: true });
  require('ajv-formats')(ajv);
  const validate = ajv.compile({
    allOf: [{ $ref: '#/components/schemas/PkiRun' }],
    components: doc.components });
  const ok = validate(JSON.parse(JSON.stringify(value)));
  log.debug('Leaving runProblem().');
  return ok ? '' : JSON.stringify(validate.errors).slice(0, 400);
}

// One page module over one simulated node. The kit's realms enter nothing,
// so the job's body is entered into the real realm here, as the real
// scheduler does.
function bench(settings, stubs) {
  log.debug('Entering bench().');
  const w = kit.world({ clustered: false, settings: settings,
                        realmIds: ['default', REALM, OTHER] });
  const node = w.node('solo');
  const s = node.scheduler;
  const seen = { going: 0, most: 0 };
  let body = null;
  const scheduler = {
    job: s.job.bind(s),
    requestRun: s.requestRun.bind(s),
    findRun: s.findRun.bind(s),
    register: function (spec) {
      body = spec.run;
      s.register(Object.assign({}, spec, { run: function (ctx) {
        seen.going += 1;
        seen.most = Math.max(seen.most, seen.going);
        return Promise.resolve(realms.run(realms.get(ctx.realm), function () {
          return spec.run(ctx);
        })).finally(function () {
          seen.going -= 1;
        });
      } }));
    }
  };
  const PkiAdmin = pkiAdminModule.PkiAdmin;
  const admin = new PkiAdmin(Object.assign(PkiAdmin.defaultDeps(), {
    scheduler: function () {
      return scheduler;
    } }, stubs ? { pki: Object.assign({}, pki, stubs) } : {}));
  admin.registerJobs();
  s.start('front');
  const as = function (realm, fn) {
    return realms.run(realms.get(realm), fn);
  };
  log.debug('Leaving bench().');
  return {
    w: w, s: s, seen: seen,
    act: function (realm, body) {
      return as(realm, function () {
        return admin.pkiAction(body, { requestedBy: 'alice' });
      });
    },
    run: function (realm, runId) {
      return as(realm, function () {
        return admin.hierarchyRun(runId);
      });
    },
    body: function (realm, ctx) {
      return as(realm, function () {
        return body(ctx);
      });
    },
    // Ticks until the run is over: the clock is the kit's, the signatures
    // are real, so the event loop is let turn between ticks.
    finish: async function (realm, runId) {
      for (let i = 0; i < 2000; i++) {
        const now = await as(realm, function () {
          return admin.hierarchyRun(runId);
        });
        if (now.answer) {
          return now;
        }
        await w.advance(i % 20 ? 1 : 5000);
        await new Promise(function (resolve) { setTimeout(resolve, 10); });
      }
      throw new Error('run ' + runId + ' did not finish');
    }
  };
}

async function sectionBuild(t) {
  log.debug('Entering sectionBuild().');
  t.log.info('=== A. an async build ===');
  const b = bench();
  const before = keystore.pkiFor(REALM).intermediate.certificatePem;
  const asked = await b.act(REALM, { action: 'build', async: true,
                                     organisation: 'Async' });
  t.check(asked.ok && asked.accepted && !!asked.runId && !asked.chain,
          'A1. it answers with a run and no chain', JSON.stringify(asked));
  t.equal(keystore.pkiFor(REALM).intermediate.certificatePem, before,
          'A2. and nothing has changed yet');
  const waiting = await b.run(REALM, asked.runId);
  t.check(waiting.ok && waiting.state === 'queued' && !waiting.answer &&
          waiting.action === 'build',
          'A3. the run is queued, with no answer', JSON.stringify(waiting));
  const over = await b.finish(REALM, asked.runId);
  const now = keystore.pkiFor(REALM).intermediate.certificatePem;
  t.check(over.state === 'done' && over.answer.ok && now !== before,
          'A4. it is done, and the hierarchy is a new one',
          JSON.stringify(over).slice(0, 400));
  const chain = over.answer.chain || { tiers: [] };
  t.check(chain.tiers.length === 3 && chain.organisation === 'Async' &&
          chain.tiers[1].certificatePem === now,
          'A5. its answer carries the chain it built',
          JSON.stringify(chain).slice(0, 300));
  t.check(JSON.stringify(over).indexOf('PRIVATE KEY') < 0,
          'A6. with no private key');
  const sync = await b.act(REALM, { action: 'build',
                                    organisation: 'Async' });
  const shape = function (one) {
    return String(one.why).replace(/\d+/g, 'N');
  };
  t.check(sync.ok && !sync.accepted &&
          Object.keys(sync).sort().join() ===
            Object.keys(over.answer).sort().join() &&
          shape(sync) === shape(over.answer),
          'A7. the same act without async answers in the request, in the ' +
          'same members and words',
          JSON.stringify([sync.why, over.answer.why]));
  const renewed = await b.act(REALM, { action: 'recertify', async: 'true',
                                       useCase: 'jose' });
  const after = await b.finish(REALM, renewed.runId);
  t.check(after.state === 'done' && /renewed under the same jose/
    .test(after.answer.why), 'A8. so does a renewal, asked as a form asks',
          JSON.stringify(after));
  const branch = await b.act(REALM, { action: 'build-scope', async: true });
  const built = await b.finish(REALM, branch.runId);
  t.check(built.state === 'done' && /branch was rebuilt/
    .test(built.answer.why), 'A9. and a branch', JSON.stringify(built));
  const old = await b.run(REALM, asked.runId);
  t.check(old.state === 'done' && old.answer.chain &&
          old.answer.chain.tiers[1].certificatePem === now,
          'A10. a run goes on answering the chain it built, not one since',
          JSON.stringify(old).slice(0, 300));
  t.equal([waiting, over, after, built].map(runProblem).join(''), '',
          'A11. a queued and a finished run match the model');
  // PAST THE HOUR ITS ANSWER IS KEPT: the row stays, and so does the 200.
  await b.w.advance(3600000 + 60000);
  await b.s.purgeHistory();
  const shed = await b.run(REALM, asked.runId);
  t.check(shed.state === 'done' && shed.answer.ok && !shed.answer.chain &&
          /no longer kept/.test(shed.answer.why),
          'A12. a run whose answer is no longer kept says so',
          JSON.stringify(shed).slice(0, 300));
  t.equal(runProblem(shed), '', 'A13. and matches the model');
  log.debug('Leaving sectionBuild().');
}

async function sectionRefused(t) {
  log.debug('Entering sectionRefused().');
  t.log.info('=== B. a refused act, and one that fails ===');
  const b = bench();
  const before = keystore.pkiFor(REALM).intermediate.certificatePem;
  const refusals = [
    [{ action: 'build', keyAlg: 'rsa-2048', signatureAlg: 'sha256-ecdsa' },
     'STS-PKI-0004'],
    [{ action: 'recertify', useCase: 'no-such-use' }, 'STS-PKI-0022'],
    [{ action: 'build-scope', scope: OTHER }, 'STS-PKI-0112']];
  for (const [body, code] of refusals) {
    const sync = await b.act(REALM, body);
    const asked = await b.act(REALM, Object.assign({ async: true }, body));
    t.check(!asked.ok && !asked.runId && errorCodes.codeOf(asked) === code &&
            asked.errors.join(' ') === sync.errors.join(' '),
            'B1. ' + body.action + ' refused for what it asks is refused at ' +
            'once, as without async', JSON.stringify([asked, sync]));
  }
  // The build itself fails, which only the run can find out.
  const failing = bench({}, { buildChain: function () {
    return Promise.resolve(errorCodes.mark({ ok: false,
      errors: ['The Intermediate CA could not be issued.'] },
                                           'STS-PKI-0006'));
  } });
  const asked = await failing.act(REALM, { action: 'build', async: true });
  const over = await failing.finish(REALM, asked.runId);
  t.check(over.ok && over.state === 'failed' && over.answer.ok === false &&
          /could not be issued/.test(over.answer.errors.join(' ')) &&
          !/STS-[A-Z]+-\d{4}/.test(JSON.stringify(over)),
          'B2. a build that fails is a failed run with the reason and no ' +
          'code', JSON.stringify(over));
  t.equal(runProblem(over), '', 'B5. and a failed run matches the model');
  const row = await failing.s.findRun(asked.runId);
  t.equal(row.errorCode, 'STS-PKI-0006',
          'B3. and the failure\'s own code on the scheduler\'s row');
  t.equal(keystore.pkiFor(REALM).intermediate.certificatePem, before,
          'B4. nothing was replaced');
  log.debug('Leaving sectionRefused().');
}

// THE SECOND ATTEMPT OF A RUN, AND A RUN THAT IS NO LONGER ITS OWNER'S. The
// body is called as the scheduler calls it, with the run context a takeover
// and a time limit would give.
async function sectionTakeover(t) {
  log.debug('Entering sectionTakeover().');
  t.log.info('=== J. a takeover, and a lost run ===');
  const b = bench();
  const attempt = function (runId, action, owner) {
    return b.body(REALM, { runId: runId, params: { action: action },
                           stillOwner: function () { return owner; } });
  };
  const tip = function () {
    return keystore.pkiFor(REALM).intermediate.certificatePem;
  };
  for (const action of ['build', 'build-scope']) {
    const runId = 'm-takeover-' + action;
    const first = await attempt(runId, action, true);
    const built = tip();
    const second = await attempt(runId, action, true);
    t.check(first.answer.ok && second.answer.ok && tip() === built,
            'J1. a second attempt of a ' + action + ' run that was kept ' +
            'builds nothing more', JSON.stringify(second).slice(0, 300));
    const other = await attempt(runId + '-2', action, true);
    t.check(other.answer.ok && tip() !== built,
            'J2. and another run does build');
  }
  for (const action of ['build', 'build-scope']) {
    const before = tip();
    let failed = null;
    try {
      await attempt('m-lost-' + action, action, false);
    } catch (e) {
      failed = e;
    }
    t.check(failed && failed.schedulerCode === 'STS-PKI-0337' &&
            tip() === before,
            'J3. a ' + action + ' run that lost its ownership changes nothing',
            String(failed));
  }

  // THE PROCESS BRANCH, asked for from two realms at once.
  let going = 0;
  let most = 0;
  const shared = bench({}, { buildScope: async function () {
    going += 1;
    most = Math.max(most, going);
    await new Promise(function (resolve) { setTimeout(resolve, 60); });
    going -= 1;
    return { ok: true };
  }, recertifyUseCase: function () {
    return Promise.resolve({ ok: true, recertified: 0 });
  } });
  const body = { action: 'build-scope', async: true,
                 scope: pki.PROCESS_SCOPE };
  const one = await shared.act(REALM, body);
  const two = await shared.act(OTHER, body);
  const ends = [await shared.finish(REALM, one.runId),
                await shared.finish(OTHER, two.runId)];
  t.check(ends.every(function (e) { return e.state === 'done'; }) &&
          most === 1, 'J4. two realms\' rebuilds of the process branch run ' +
          'one after the other', JSON.stringify([most, ends]).slice(0, 300));
  log.debug('Leaving sectionTakeover().');
}

async function sectionQueue(t) {
  log.debug('Entering sectionQueue().');
  t.log.info('=== C. several at once ===');
  const b = bench();
  const ask = function (name) {
    return b.act(REALM, { action: 'build', async: true,
                          organisation: name });
  };
  const all = await Promise.all(['q1', 'q2', 'q3', 'q4', 'q5'].map(ask));
  const again = await ask('q2');
  t.check(again.ok && again.alreadyQueued && again.runId === all[1].runId,
          'C1. the same act asked twice while it waits is one run',
          JSON.stringify(again));
  const sixth = await ask('q6');
  t.check(!sixth.ok && errorCodes.codeOf(sixth) === 'STS-SCHED-0025',
          'C2. the sixth waiting is refused', JSON.stringify(sixth));
  const elsewhere = await b.act(OTHER, { action: 'recertify', async: true,
                                         useCase: 'jose' });
  t.check(elsewhere.ok, 'C3. another realm\'s queue is its own',
          JSON.stringify(elsewhere));
  await b.finish(OTHER, elsewhere.runId);
  b.seen.most = b.seen.going;
  for (let i = 0; i < all.length; i++) {
    const over = await b.finish(REALM, all[i].runId);
    t.equal(over.state, 'done', 'C4. run ' + (i + 1) + ' finished');
  }
  t.equal(b.seen.most, 1, 'C5. one at a time');
  t.equal(keystore.pkiFor(REALM).organisation, 'q5',
          'C6. in the order they were asked');
  log.debug('Leaving sectionQueue().');
}

async function sectionReach(t) {
  log.debug('Entering sectionReach().');
  t.log.info('=== D, E, F, G, H. who may ask, and for what ===');
  const b = bench();
  const none = await b.run(REALM, 'm-nothing');
  t.check(!none.ok && errorCodes.codeOf(none) === 'STS-PKI-0343',
          'D1. an unknown run is not answered', JSON.stringify(none));
  const asked = await b.act(REALM, { action: 'recertify', async: true,
    useCase: 'jose', privateKeyPem: 'not-for-the-row', requestedBy: 'x' });
  const foreign = await b.run(OTHER, asked.runId);
  t.check(!foreign.ok && errorCodes.codeOf(foreign) === 'STS-PKI-0343',
          'D2. nor another realm\'s', JSON.stringify(foreign));
  b.s.register({ id: 'test.other-job', title: 'x', describe: 'x', owner: 'x',
                 kind: 'cluster', scope: 'realm', manualOnly: true,
                 run: function () { return {}; } });
  const other = b.s.requestRun('test.other-job', { realm: REALM });
  const wrong = await b.run(REALM, other.runId);
  t.check(other.ok && !wrong.ok, 'D3. nor another job\'s',
          JSON.stringify(wrong));
  const row = await b.s.findRun(asked.runId);
  t.equal(JSON.stringify(row.params),
          JSON.stringify({ action: 'recertify', useCase: 'jose' }),
          'G. the row holds the act\'s own members only');
  t.equal(row.requestedBy, 'alice', 'G2. and who asked');
  await b.finish(REALM, asked.runId);

  const byHand = b.s.requestRun(JOB, { realm: REALM,
    params: { action: 'build-scope', scope: '*process' } });
  t.check(!byHand.ok && byHand.errorCode === 'STS-SCHED-0005' &&
          /\/admin\/pki/.test(byHand.why),
          'E1. Run now refuses the job and says where to ask',
          JSON.stringify(byHand));
  const report = await b.s.status();
  const offered = report.jobs.filter(function (one) {
    return one.id === JOB && one.manual;
  });
  t.equal(offered.length, 0, 'E2. and the report offers none');

  const off = bench({ 'scheduler.disabledJobs': JOB });
  const inline = await off.act(REALM, { action: 'recertify', async: true,
                                        useCase: 'jose' });
  t.check(inline.ok && !inline.accepted && /renewed/.test(inline.why),
          'F. with the job off, the act runs in the request',
          JSON.stringify(inline));

  const later = Date.now() + 1e12;
  const delegated = await b.s.runDelegated({ jobId: JOB, realm: REALM,
    runId: 'r-1', params: { action: 'build', keyAlg: 'rsa-2048',
                            signatureAlg: 'sha256-ecdsa' },
    deadlineMs: later, grantUntilMs: later });
  t.check(delegated.ok === false && delegated.code === 'STS-PKI-0004',
          'H. a worker\'s run answers the leader the failure\'s own code',
          JSON.stringify(delegated));
  log.debug('Leaving sectionReach().');
}

// A console runtime whose polls answer from a list, and the form it follows
// a run under.
function follower(answers) {
  log.debug('Entering follower().');
  const line = { isConnected: true, removed: false,
                 setAttribute: function () {},
                 remove: function () { line.removed = true; } };
  const button = { disabled: false };
  const rt = new ConsoleRuntime({ location: { pathname: '/admin/pki' },
    window: { setTimeout: function (fn) { setImmediate(fn); } },
    document: { createElement: function () { return line; } } });
  let polls = 0;
  rt.apiJson = async function (method, path) {
    log.debug(method + ' ' + path);
    const one = answers[Math.min(polls, answers.length - 1)];
    polls += 1;
    if (one === 'leave') {
      line.isConnected = false;
      return { status: HttpStatus.OK, json: { ok: true, state: 'running' } };
    }
    return one;
  };
  const form = { appendChild: function () {},
                 querySelectorAll: function () { return [button]; } };
  log.debug('Leaving follower().');
  return { button: button, line: line, polls: function () { return polls; },
           follow: function () { return rt.followRun('m-1', form); } };
}

async function sectionConsole(t) {
  log.debug('Entering sectionConsole().');
  t.log.info('=== I. the console follows a run ===');
  const running = { status: HttpStatus.OK,
                    json: { ok: true, state: 'running' } };
  const down = { status: HttpStatus.SERVICE_UNAVAILABLE,
                 json: { ok: false, errors: ['busy'] } };
  const done = { status: HttpStatus.OK, json: { ok: true, state: 'done',
                                      answer: { ok: true, why: 'Built.' } } };
  const one = follower([running, down, down, running, done]);
  const said = await one.follow();
  t.check(said && said.why === 'Built.' && one.polls() === 5 &&
          one.button.disabled,
          'I1. to its answer, over a poll that fails, its button waiting',
          JSON.stringify([said, one.polls()]));
  const left = follower([running, 'leave', done]);
  t.equal(await left.follow(), null, 'I2. and stops when the page moved on');
  const dead = follower([down]);
  const gaveUp = await dead.follow();
  t.check(gaveUp && gaveUp.ok === false && dead.polls() === 5,
          'I3. and gives up after five failed polls',
          JSON.stringify([gaveUp, dead.polls()]));
  const gone = follower([{ status: HttpStatus.NOT_FOUND, json: { ok: false,
                                                errors: ['none'] } }]);
  const none = await gone.follow();
  const signedOut = follower([running, null]);
  const nothing = await signedOut.follow();
  t.check(nothing === null && signedOut.button.disabled === false &&
          signedOut.line.removed,
          'I5. a sign-in that begins gives the form back as it was');
  const endless = follower([running]);
  const stopped = await endless.follow();
  t.check(stopped.ok === false && endless.polls() === 600 &&
          /stopped asking/.test(stopped.errors[0]),
          'I6. a run that never ends is asked for thirty minutes',
          JSON.stringify([stopped, endless.polls()]));
  t.check(none && none.errors[0] === 'none' && gone.polls() === 1,
          'I4. a run that is not there ends it at once', JSON.stringify(none));
  log.debug('Leaving sectionConsole().');
}

async function run(t) {
  log.debug('Entering run().');
  const hadRoot = !!keystore.pkiFor(pki.SERVICE_SCOPE);
  try {
    for (const id of [REALM, OTHER]) {
      realms.create({ id: id, name: id });
      const made = await pki.ensureScope(id);
      t.check(made.ok, id + ' has a branch', JSON.stringify(made.errors));
    }
    await sectionBuild(t);
    await sectionRefused(t);
    await sectionTakeover(t);
    await sectionQueue(t);
    await sectionReach(t);
    await sectionConsole(t);
  } finally {
    // Whatever this file made, it removes, as pki_rebuild_recertifies.js.
    [REALM, OTHER].forEach(function (id) {
      keystore.attachPki(id, null);
      if (realms.get(id)) {
        realms.remove(id);
      }
    });
    if (!hadRoot && keystore.pkiFor(pki.SERVICE_SCOPE)) {
      keystore.attachPki(pki.SERVICE_SCOPE, null);
    }
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'pki_async_build',
  describe: 'A hierarchy build, branch rebuild or renewal sent with async ' +
            'is a run of the scheduler\'s, answered at once and polled to ' +
            'the answer the request would have given (#1651).',
  run: run
};
