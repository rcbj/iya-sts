// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scheduler_admin.ts
//
// ===========================================================================
// MONITORING → SCHEDULER (2026-09-22, #49): IS THE BACKGROUND WORK HAPPENING?
//
// `GET /admin/scheduler` draws what `cluster/scheduler.ts`'s `status()`
// answers: which process leads the scheduler and since when, then ONE ROW FOR
// EVERY REGISTERED JOB — including the ones that are off, with the reason, so
// a job that never runs is on the page rather than missing from it — with its
// kind and scope, its schedule, its last run (when, how long, and whether it
// succeeded, failed with its code, was abandoned or is running now), and the
// time to its next run as a duration AND an absolute time in UTC, both from
// the DATABASE's clock so every node draws the same figure. A per-process job
// has one sub-row per node and process. Below the jobs, the recent runs,
// filtered by job and outcome; `?run=<id>` is one run.
//
// **EVERYTHING ON IT IS READ FROM THE STORE**, never from this process's
// memory — the scheduler's header, point 5 — so the page is the same whichever
// process answers it.
//
// **NO SCRIPT** (the root CLAUDE.md: a console page with a script has to argue
// it, and this one cannot — a countdown is a nicety, not the page's job). The
// time to next run is worked out when the page is drawn and does not count
// down; the page says *as of* and has a Refresh link, and every duration is
// beside its absolute time, so a stale page cannot be misread.
//
// **TWO CONTROLS, BOTH REAL FORM BUTTONS, ADMIN WRITE ONLY.** *Run now*
// queues a run of a job that allows it — the leader starts it at its next
// tick, wherever the button was pressed — and *Step down* asks the leader to
// hand the scheduler to another node (D10), which only a clustered service
// has. Both are refused to a realm administrator for anything that is not
// their own realm's (`admin_scope.ts`'s `/admin/scheduler` rule): a
// service-scoped job and the step-down belong to the service.
//
// **A REALM ADMINISTRATOR** sees the service jobs read-only and their own
// realm's rows of the realm jobs, and nothing of any other realm.
//
// Rule 7: `GET /admin-api/scheduler` answers `schedulerView()`, the function
// the page's `?format=json` answers; `POST /admin-api/scheduler/run` and
// `/step-down` are `schedulerAction()`, the function the page's forms post to.
//
// TYPESCRIPT, AS A CLASS (#50): `caches_admin.ts`'s shape — dependencies
// through the constructor, `registerRoutes(app)` called by
// `common/protocol_stack.ts` (18i), and facades for the JavaScript callers.
// ===========================================================================

import admin = require('./admin');
import adminViews = require('../admin-core/admin_views');
import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import InstanceSlot = require('../common/instance_slot');
import schedulerModule = require('../cluster/scheduler');
// The page's renderer (#446): a `web_` module, loadable in a browser.
import SchedulerPage = require('./web_scheduler');
// Safe at the top: this module is built at 18i, long after everything
// `server_prose.ts` requires, and none of that requires this module.
import serverProse = require('../common/server_prose');

type Req = any;
type Json = any;

/**
 * The console path of Monitoring → Scheduler.
 */
const PAGE = '/admin/scheduler';

// ---------------------------------------------------------------------------
// WHAT AN ACTION SAYS WHEN IT IS ACCEPTED (#543 phase 2c), as templates the
// console's notice is matched against and refilled in the reader's
// language; `{{job}}` is a job's id. A REFUSAL's `errors` are not here:
// errors stay English (#539). The report's own sentences are
// `cluster/scheduler.ts`'s `SENTENCES`.
// ---------------------------------------------------------------------------
const MESSAGES = Object.freeze({
  steppedDown: 'The scheduler\'s leader was asked to stand down. It does ' +
    'so at its next tick, and another node takes the lead at its next ' +
    'heartbeat.',
  // Two templates rather than a sentence with a parenthesis spliced in: a
  // translation may not have a place for it where English does.
  queued: 'A run of {{job}} is queued. The scheduler\'s leader starts it ' +
    'at its next tick.',
  queuedAgain: 'A run of {{job}} is queued (one already was; this is it). ' +
    'The scheduler\'s leader starts it at its next tick.'
});

// The routes whose answers carry this module's prose (#543): an action's.
const PROSE_ROUTES = ['/admin-api/scheduler/:action'];

interface SchedulerAdminDeps {
  log: typeof helpers.log;
  admin: typeof admin;
  adminViews: typeof adminViews;
  errorCodes: typeof errorCodes;
  scheduler: typeof schedulerModule;
  parseBody: typeof helpers.parseBody;
}

/**
 * Monitoring → Scheduler: which process leads the scheduler, every registered
 * job with its last and next run, and the recent runs, all read from the store.
 */
class SchedulerAdmin {
  /**
   * See the module's `PAGE`.
   */
  static readonly PAGE = PAGE;

  /**
   * The routes whose answers carry this module's prose (#543).
   */
  static readonly PROSE_ROUTES = PROSE_ROUTES;

  /**
   * Extracts this module's share of the scheduler namespace (#543 phase
   * 2c): what an accepted action says. The jobs and the report's sentences
   * are `cluster/scheduler.ts`'s `prose()`.
   *
   * @returns key → English
   */
  static prose(): Record<string, string> {
    helpers.log.debug("Entering SchedulerAdmin.prose().");
    const out = serverProse.harvest('schedAdmin.message', MESSAGES,
                                    Object.keys(MESSAGES));
    helpers.log.debug("Leaving SchedulerAdmin.prose(). " +
                      Object.keys(out).length);
    return out;
  }

  /**
   * Builds an instance over the modules it depends on.
   *
   * @param deps - the console and the scheduler
   */
  constructor(private readonly deps: SchedulerAdminDeps) {
    deps.log.debug("Entering SchedulerAdmin.constructor().");
    deps.log.debug("Leaving SchedulerAdmin.constructor().");
  }

  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): SchedulerAdminDeps {
    helpers.log.debug("Entering SchedulerAdmin.defaultDeps().");
    helpers.log.debug("Leaving SchedulerAdmin.defaultDeps().");
    return {
      log: helpers.log,
      admin: admin,
      adminViews: adminViews,
      errorCodes: errorCodes,
      scheduler: schedulerModule,
      parseBody: helpers.parseBody
    };
  }

  // The realm a request is confined to: a realm administrator's own, or ''
  // for a service administrator (and for a caller with no console session,
  // which the gate has already let through, as a management API token is).
  /**
   * Answers the realm a request is confined to.
   *
   * @param req - the request
   * @returns a realm administrator's own realm, or '' for a service
   * administrator or a caller with no console session
   */
  confinedRealm(req: Req): string {
    const { log, adminViews } = this.deps;
    log.debug("Entering SchedulerAdmin.confinedRealm().");
    let state: Json = null;
    try {
      state = adminViews.gateStateFor(req);
    } catch (e) {
      log.debug("Caught in SchedulerAdmin.confinedRealm(): " +
                ((e && e.message) || e));
      state = null;
    }
    // A realm's own management API token (`mgmt-api/admin_api.ts` says so on
    // the response) is confined exactly as a realm administrator is.
    const tokenRealm = req && req.res && req.res.locals &&
                       req.res.locals.realmTokenOf;
    log.debug("Leaving SchedulerAdmin.confinedRealm().");
    if (tokenRealm) {
      return String(tokenRealm);
    }
    return state && state.authority === 'realm'
      ? String(state.identityRealm || '') : '';
  }

  private actorOf(req: Req): string {
    const { log, adminViews } = this.deps;
    log.debug("Entering SchedulerAdmin.actorOf().");
    let who = '';
    try {
      const state: Json = adminViews.gateStateFor(req);
      who = String((state && state.username) || '');
    } catch (e) {
      log.debug("Caught in SchedulerAdmin.actorOf(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving SchedulerAdmin.actorOf().");
    return who;
  }

  // -------------------------------------------------------------------------
  // THE VIEW MODEL: the report, or one run when `run` is named. One function
  // for the page's `?format=json` and for `GET /admin-api/scheduler`.
  // -------------------------------------------------------------------------
  /**
   * Builds the view model for the page's `?format=json` and `GET
   * /admin-api/scheduler`: the scheduler's report, or one run when the query
   * names `run`.
   *
   * @param req - the request, for the realm it is confined to
   * @param query - the query's values: `run`, and the job and outcome filters
   * @returns the report or the one run
   */
  async schedulerView(req: Req, query?: Json): Promise<Json> {
    const { log, scheduler, adminViews, admin } = this.deps;
    log.debug("Entering SchedulerAdmin.schedulerView().");
    const q = query || {};
    const realm = this.confinedRealm(req);
    const runId = SchedulerPage.firstOf(q.run);
    // PAGED BEFORE IT IS BUILT (#1766, 2026-11-14). The report built every
    // job view in every realm and every run's view, and this then kept one
    // page of each: a full walk of the page cost pages × rows, and grew
    // with the realms a run leaves standing (13 s a walk in run 29). Now
    // the scheduler hands each list's length to these two pagers before it
    // builds a view, and builds the slice they name. The paging is the one
    // `pagedRows()` would have made of the whole list, and so is the slice.
    // A request for one run builds neither list: it answers neither.
    let runsPaging: Json = null;
    let jobsPaging: Json = null;
    let everyJobId: string[] = [];
    const report: Json = await scheduler.status({
      realm: realm, job: SchedulerPage.firstOf(q.job),
      outcome: SchedulerPage.firstOf(q.outcome),
      pageJobs: function (total: number, ids: string[]): Json {
        everyJobId = ids;
        jobsPaging = runId ? { offset: 0, perPage: 0 }
          : adminViews.pagingOf(q, total, { noun: 'jobs', name: 'jobs' });
        return jobsPaging;
      },
      pageRuns: function (total: number): Json {
        runsPaging = runId ? { offset: 0, perPage: 0 }
          : adminViews.pagingOf(q, total, { noun: 'runs' });
        return runsPaging;
      }
    });
    report.confinedToRealm = realm || null;
    report.filters = { job: SchedulerPage.firstOf(q.job) || null,
                       outcome: SchedulerPage.firstOf(q.outcome) || null };
    if (runId) {
      const run = await scheduler.findRun(runId);
      const visible = run && (!realm || run.realm === realm ||
                              run.realm === realms.DEFAULT_ID);
      log.debug("Leaving SchedulerAdmin.schedulerView(). One run.");
      return { generatedAt: report.generatedAt, run: runId,
               found: !!visible, detail: visible ? run : null,
               leader: report.leader };
    }
    report.runsPaging = adminViews.pagingJson(runsPaging);
    Object.defineProperty(report, 'paging', { value: runsPaging,
                                              enumerable: false });
    // THE JOBS ARE PAGED TOO (2026-09-22, rcbj), on `jobsPage`, because the
    // list grows without a bound anybody sets: every owner registers its
    // jobs, and a REALM job has a row per realm — a service with fifty realms
    // has fifty rows of each. The runs list beside it has been paged since
    // it was written. Its own parameter, so the two move independently and
    // each keeps the other where the reader left it (`pageParamsOf()`).
    // EVERY job's id, before the page narrows the list: the runs filter's
    // menu is built from it, and a menu offering only the jobs on the
    // current page could not filter by any other. The scheduler lists them
    // in the jobs' order, each once (a Set there, where an `indexOf` here
    // was quadratic in the rows).
    report.jobsPaging = adminViews.pagingJson(jobsPaging);
    report.jobIds = everyJobId;
    // The page's settings, as every page that owns settings answers them
    // (#446): the page is drawn from this view alone. A realm's own
    // administrator is shown none, as the page never drew them one.
    if (!realm) {
      report.settings = admin.configSettingsJson(PAGE);
    }
    Object.defineProperty(report, 'jobsPagingRaw', {
      value: jobsPaging, enumerable: false });
    log.debug("Leaving SchedulerAdmin.schedulerView(). " +
              report.jobs.length + " job row(s).");
    return report;
  }

  // -------------------------------------------------------------------------
  // THE TWO ACTIONS: `{ action: 'run', job, realm?, params? }` and
  // `{ action: 'step-down' }`. Answers `{ ok, ... }` or `{ ok: false,
  // errorCode, errors }`. A realm administrator is refused a service job, a
  // job in another realm and the step-down (STS-SCHED-0007) — the console's
  // gate refuses it first through `admin_scope.ts`, and this says it again
  // for a caller that did not come through that gate.
  // -------------------------------------------------------------------------
  /**
   * Reads a Run now, and refuses one that could not run as asked: a job this
   * administrator may not run, params the job does not take, or an act whose
   * confirmation is missing (#3174).
   *
   * @param req - the request
   * @param body - `job`, `realm` and `params`
   * @returns `{ refusal }`, or `{ jobId, realm, service, params }`, where
   *   `service` says the job belongs to no realm
   */
  readRun(req: Req, body: Json): Json {
    const { log, scheduler } = this.deps;
    log.debug("Entering SchedulerAdmin.readRun().");
    const b = body || {};
    const jobId = String(b.job || '').trim();
    const job = scheduler.job(jobId);
    const realm = this.confinedRealm(req);
    const wanted = String(b.realm || '').trim() || realms.currentId();
    const refused = function (code: string, why: string): Json {
      log.debug("Entering refused(). " + code);
      log.debug("Leaving refused().");
      return { refusal: { ok: false, errorCode: code, errors: [why] } };
    };
    if (realm && job && (job.scope !== 'realm' || wanted !== realm)) {
      log.debug("Leaving SchedulerAdmin.readRun(). Confined.");
      return refused('STS-SCHED-0007', job.scope !== 'realm'
        ? jobId + ' runs for the whole service, which a realm ' +
          'administrator of "' + realm + '" does not administer.'
        : 'That run names the "' + wanted + '" realm, and a realm ' +
          'administrator of "' + realm + '" may run jobs in that realm ' +
          'only.');
    }
    // A SERVICE JOB RUNS IN NO REALM, so one named with it is not read; a
    // realm job's must exist, or it would be neither held nor refused here.
    const service = !!job && job.scope !== 'realm';
    if (job && !service && !realms.get(wanted)) {
      log.debug("Leaving SchedulerAdmin.readRun(). Unknown realm.");
      return refused('STS-SCHED-0012', 'There is no realm "' + wanted + '".');
    }
    let params: Json = b.params;
    if (typeof params === 'string' && params.trim()) {
      try {
        params = JSON.parse(params);
      } catch (e) {
        log.debug("Caught in SchedulerAdmin.readRun(): " +
                  ((e && e.message) || e));
        log.debug("Leaving SchedulerAdmin.readRun(). Bad params.");
        return refused('STS-ADMIN-0012', 'params is not JSON: ' +
                                         ((e && e.message) || e));
      }
    }
    // ONLY WHAT THE JOB SAYS A PERSON MAY SEND. A job's params are also how
    // its owner's own code tells it which key was revoked or who asked, and
    // a caller who could write those would act as that code.
    const takes = job && job.runParams;
    if (!params || typeof params !== 'object' || !takes) {
      params = null;
    }
    const stray = Object.keys(params || {}).filter(function (key: string) {
      return takes.indexOf(key) < 0;
    });
    if (stray.length) {
      log.debug("Leaving SchedulerAdmin.readRun(). Params it does not take.");
      return refused('STS-ADMIN-0012', jobId + ' takes no ' +
        stray.slice(0, 5).map(function (key: string): string {
          return '"' + key.slice(0, 40) + '"';
        }).join(', ') + ' here. Its params are: ' + takes.join(', ') + '.');
    }
    const lacking = job && job.unconfirmed && params
      ? job.unconfirmed(params) : null;
    if (lacking) {
      log.debug("Leaving SchedulerAdmin.readRun(). Unconfirmed.");
      return refused(lacking.errorCode, lacking.why);
    }
    log.debug("Leaving SchedulerAdmin.readRun().");
    return { jobId: jobId, realm: service ? realms.DEFAULT_ID : wanted,
             service: service, params: params };
  }

  /**
   * Takes one of the page's two actions: `run` a job now, or `step-down` the
   * leader.
   *
   * A realm administrator is refused a service job, a job in another realm and
   * the step-down (`STS-SCHED-0007`).
   * @param req - the request
   * @param body - `{ action: 'run', job, realm?, params? }` or `{ action:
   * 'step-down' }`
   * @param via - which surface asked
   * @returns `{ ok, ... }`, or `{ ok: false, errorCode, errors }`
   */
  schedulerAction(req: Req, body: Json, via: string): Json {
    const { log, scheduler } = this.deps;
    log.debug("Entering SchedulerAdmin.schedulerAction().");
    const b = body || {};
    const action = String(b.action || '').trim();
    const realm = this.confinedRealm(req);
    const actor = this.actorOf(req);
    if (action === 'step-down') {
      if (realm) {
        log.debug("Leaving SchedulerAdmin.schedulerAction(). Realm admin.");
        return { ok: false, errorCode: 'STS-SCHED-0007', errors: [
          'Handing the scheduler to another node is a service ' +
          'administrator\'s act.'] };
      }
      const answer = scheduler.requestStepDown({ requestedBy: actor,
                                                 via: via });
      log.debug("Leaving SchedulerAdmin.schedulerAction(). Step-down.");
      return answer.ok
        ? { ok: true, accepted: true, command: answer.command,
            leaderAtRequest: answer.leaderAtRequest,
            message: MESSAGES.steppedDown }
        : { ok: false, errorCode: answer.errorCode, errors: [answer.why] };
    }
    if (action !== 'run') {
      log.debug("Leaving SchedulerAdmin.schedulerAction(). Unknown action.");
      // THE SENTENCE IS THE SHAPE THE SUITE READS (`Unknown action "x".
      // <phrase>: <list>.`): `admin_api.js` checks every console action has
      // an operation from it, and `sts_admin_api_operations.js` compares the
      // list with the OpenAPI document.
      return { ok: false, errorCode: 'STS-ADMIN-0012', errors: [
        'Unknown action "' + action + '". The actions here are: run, ' +
        'step-down.'] };
    }
    const run = this.readRun(req, b);
    if (run.refusal) {
      log.debug("Leaving SchedulerAdmin.schedulerAction(). Refused.");
      return run.refusal;
    }
    const jobId = run.jobId;
    const answer = scheduler.requestRun(jobId, {
      realm: run.realm, params: run.params,
      requestedBy: actor, via: via,
      channel: /management API/.test(via) ? 'http' : 'console' });
    log.debug("Leaving SchedulerAdmin.schedulerAction(). " +
              (answer.ok ? 'Queued.' : 'Refused.'));
    return answer.ok
      ? { ok: true, accepted: true, runId: answer.runId,
          alreadyQueued: !!answer.alreadyQueued, run: answer.run,
          href: PAGE + '?run=' + encodeURIComponent(answer.runId),
          message: serverProse.fill(answer.alreadyQueued
            ? MESSAGES.queuedAgain : MESSAGES.queued, { job: jobId }) }
      : { ok: false, errorCode: answer.errorCode, status: answer.status,
          errors: [answer.why] };
  }

  /**
   * Registers `GET /admin/scheduler` and its actions.
   *
   * @param _app - the shared express app
   */
  registerRoutes(_app: { get: Function; post: Function }): void {
    const { log } = this.deps;
    log.debug("Entering SchedulerAdmin.registerRoutes().");
    log.debug("Leaving SchedulerAdmin.registerRoutes().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2): see
// `caches_admin.ts`.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<SchedulerAdmin>(
  'admin-ui/scheduler_admin',
  () => new SchedulerAdmin(SchedulerAdmin.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Monitoring → Scheduler, `/admin/scheduler`: is the background work happening?
 * Every job the scheduler knows, with its runs, read from the store so every
 * process draws the same page.
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  SchedulerAdmin: SchedulerAdmin,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: SchedulerAdmin): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  PAGE: PAGE,
  /**
   * The routes whose answers carry this module's prose (#543).
   */
  PROSE_ROUTES: PROSE_ROUTES,
  /**
   * What an accepted action says, by key (#543).
   */
  prose: SchedulerAdmin.prose,
  // For `mgmt-api/admin_api.ts` (rule 7): the page's own JSON and action.
  schedulerView: slot.forward('schedulerView'),
  readRun: slot.forward('readRun'),
  confinedRealm: slot.forward('confinedRealm'),
  schedulerAction: slot.forward('schedulerAction')
};
