// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cluster/scheduler.ts
//
// ===========================================================================
// ONE SCHEDULER FOR EVERY PERIODIC JOB IN THIS SERVICE, AND EACH JOB RUNS ON
// EXACTLY ONE NODE (2026-09-22, #49).
//
// rcbj's directive of 2026-09-21 (root CLAUDE.md, *Anything periodic is a
// scheduler job*): anything this service does periodically in the background
// is a job registered here, and no module starts a repeating timer of its own.
// Until this file every such job was a `setTimeout` chain or a `setInterval`
// in the module that owned it, each re-deriving "am I a worker", most of them
// running in EVERY process — request workers included — and one of them (the
// CRL directory refresh) with no coordination at all. The plan is on #49,
// with rcbj's answers D1 to D10; `cluster/CLAUDE.md`, *The scheduler*, is the
// short form.
//
// ---------------------------------------------------------------------------
// SEVEN THINGS ARE WORTH KNOWING BEFORE READING FURTHER.
//
// **1. TWO KINDS OF JOB.** A *cluster* job (the default) runs once for the
// whole service, on the scheduler's leader: a CRL refresh, the session-expiry
// sweep, a signer rotation. A *per-process* job runs in EVERY process that
// holds the state it cleans, because that state is reachable from no other —
// an in-memory cache's ejection, a process's own change-log pull. A
// per-process job takes no claim, and is still registered here, reported on
// /admin/scheduler (one row per node and process) and switched here.
//
// **2. THE LEADER IS A LEASE, AND A LEASE ALONE IS NOT ENOUGH.** One serving
// front process holds `ops.scheduler` (`cluster.lead()`), and only it looks
// for due cluster jobs. With clustering off it is this process at once. A
// lease can change hands while a run is in progress, so a run is ALSO claimed
// (`cluster_claims.claim()`, scope `scheduler.run`, value the run's id, for
// the run's time limit), and the claim's database time is written on the run
// row as its FENCE. An outcome is written only while the row still carries
// that fence: a node that paused past its claim and wakes to report loses to
// the attempt that took over. It is `oauth-oidc/backchannel_logout.ts`'s
// arrangement, and that file's header argues it; `cluster.withLease()` is not
// used because the runs are written through a coalesced `realms.map` flush,
// which the lease context does not reach.
//
// **3. A SLOT, NOT A TIMER.** An interval job's slots are the multiples of
// its interval on the DATABASE's clock, so every node computes the same slot
// and the same next time — which is what lets /admin/scheduler, drawn by any
// node, say when a job runs next — and a run's id is derived from (job,
// realm, slot), so two leaders reaching the same slot claim ONE row. A slot
// missed while nobody led runs ONCE when somebody does, because only the
// current slot is ever due. A cron job's slot is its most recent occurrence
// (croner computes it, D1, and nothing else). A job may say it runs only on
// demand.
//
// **4. NEVER AT REQUIRE TIME, NEVER IN A STANDBY, AND A WORKER NEVER
// SCHEDULES A CLUSTER JOB — BUT SINCE #408 IT RUNS ONE'S BODY.** Registering
// a job starts nothing. `start()` is called by `server.js` once the service's
// state is restored and before it binds — so an active-passive standby, which
// never gets that far, runs nothing — and by `common/request_worker.ts` in
// PER-PROCESS mode, which schedules per-process jobs and nothing else. The
// leader is still a front process and keeps the lease, the claims, the fences,
// the time limits and every run row; only the call to a cluster job's `run()`
// is handed to a ready request worker (`runClaimed()`, *WHERE A CLUSTER RUN
// RUNS*), because a job's synchronous work on the front's thread stops every
// listener the front holds (#408). A job that must run on the front says so
// with `onFront` and its reason.
//
// **5. EVERYTHING THE PAGE SAYS IS IN THE STORE.** Runs are rows of
// `scheduler.runs`, a persisted per-realm `realms.map` (a service-wide job's
// runs are the default realm's), so /admin/scheduler drawn by the front
// process of ANY node shows what the leader did. (By the front process since
// #617: a request worker no longer reads the history back at its start, and
// the page and its API are pinned to the front — see `runStore` below. Since
// #883 the front itself does not hold a finished interval run: it restores
// the rows with no expiry, recalls the current slot from the store, and the
// page asks for a bounded newest window.) So are the leader's own row (who
// leads, since when, when it last ticked), the per-process jobs' latest run
// in each process, and the queued commands — a manual run (#48's button) and
// a step-down — which are written by whichever process served the request
// and picked up by the leader at its next tick. Nothing here is answered out
// of one front process's memory that another would answer differently.
//
// **6. IT NEVER HOLDS THE THREAD.** A job's `run()` is asynchronous and is
// expected to yield: the cluster heartbeat is a JavaScript timer, and a job
// that blocks for a node's lifetime costs the node its membership
// (`STS-CLUSTER-0004`). A run past its time limit is recorded as failed and
// fenced out; the scheduler does not wait on it. **#408 found that sixteen
// of fifty-nine did not yield** (a key generation, a walk of every session,
// a CRL encoded per authority), and a time limit is a `Promise.race`, which
// cannot interrupt synchronous work on the thread it shares. That is why the
// work now runs on a request worker's thread: there a run past its limit is
// fenced out and the front's timer fires on time, because the front's thread
// was never the one held.
//
// **7. A JOB'S BODY LOGS ONLY WHEN SOMETHING IS WRONG.** Routine info from
// `run()` and from everything it calls is written at debug. A warning, an
// error, and an info line that carries an `STS-` code — a recorded failure,
// including an audit refusal — are written as asked. `common/job_log.ts`
// does it, around the three calls to `run()`. The run row on
// /admin/scheduler still records the summary. A run that succeeded writes
// no audit row, so the audit export does not send one; a failure and an
// abandonment do. Lines outside a body stay: who leads, a run held for
// load, an outcome that cannot be written.
//
// A LIBRARY (rule 3): it registers no route. It requires `cluster.js`,
// `cluster_claims.js` and `common/` leaves, and every job's owner requires it
// in the ordinary direction to register — so no slot (rule 3e) is needed.
// `admin-ui/scheduler_admin.ts` draws it, and `mgmt-api/admin_api.ts`
// answers it as JSON.
// ===========================================================================

import os = require('os');
import helpers = require('../common/helpers');
import JobLog = require('../common/job_log');
// The one place this service hashes and draws random values (#453).
import stsCrypto = require('../common/crypto');
import config = require('../common/config');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import cluster = require('./cluster');
import clusterClaims = require('./cluster_claims');
// The other two lazily-registered sweeps (2026-09-22). Both are LEAVES over
// config, realms and error_codes, so requiring them here closes no cycle —
// and registering their jobs at this module's load is what makes every
// process list the same jobs. See the block at the foot of this file.
import clusterCounters = require('./cluster_counters');
import usedAssertions = require('../common/used_assertions');
// This thread's identity (#364): a request worker is a thread of this
// process, so the pid alone no longer tells two of them apart.
import WorkerChannel = require('../common/worker_channel');
// A LEAF (#2614): this thread's name for the run lines, and the activity
// register every job body is entered in (`asJob()`).
import ThreadActivity = require('../common/thread_activity');
import WebKit = require('../admin-ui/web_kit');
import HttpStatus = require('../common/http_status');

type Json = any;

// The lease the leader holds.
/**
 * The lease the scheduler's leader holds; only its holder runs cluster jobs.
 */
const LEADER_LEASE = 'ops.scheduler';

// The claim scope a run is taken under.
/**
 * The claim scope a cluster run is claimed under, its value the run's id.
 */
const RUN_SCOPE = 'scheduler.run';

// The store's keys that are not runs.
const LEADER_KEY = 'leader';
const PROCESS_PREFIX = 'process|';
const COMMAND_PREFIX = 'command|';

// The states a run passes through. `queued` is a manual run nobody has taken
// yet; the three after `running` are final.
const STATES = ['queued', 'running', 'succeeded', 'failed', 'abandoned'];
const FINAL = ['succeeded', 'failed', 'abandoned'];

// How many (job, realm) pairs `tickOnce()` asks about before it lets the
// event loop run (2026-09-29): each costs the job's own `off()`, a hash and a
// store read, so fifty is a few milliseconds.
import ClusterProperties = require('./properties');
const TICK_YIELD_EVERY = ClusterProperties.TICK_YIELD_EVERY;

// A job's patience with a busy worker when its registration names none
// (#408): the middle of 0 to 19, the scale `nice(1)` uses. See
// `holdForLoad()`.
const DEFAULT_NICE = ClusterProperties.DEFAULT_NICE;
const MAX_NICE = ClusterProperties.MAX_NICE;

// A job id: lower-case words joined by dots and hyphens, as the ones in the
// plan are (`authn.session-expiry`, `signing.rotate`).
const JOB_ID = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)+$/;

// How long past its slot a due job may wait before the page calls it overdue:
// never less than this, and never less than three ticks.
const OVERDUE_FLOOR_MS = ClusterProperties.OVERDUE_FLOOR_MS;

// A BODY'S GRANT (#1305): how often the leader looks at a run in flight —
// a switch-off, and for a body on a request worker whether it still owns
// the run, renewing its grant if so — and how long one grant lasts there.
// Four renewals missed is a front thread that has not run a timer for
// twenty seconds, where the leader cannot stand behind anything it handed
// out; the body stops at its next step instead. `watchRun()` argues it.
const RUN_CHECK_MS = ClusterProperties.RUN_CHECK_MS;
const DELEGATED_GRANT_MS = ClusterProperties.DELEGATED_GRANT_MS;

// ---------------------------------------------------------------------------
// THE SENTENCES THE REPORT MAKES (#543 phase 2c), as templates, so that
// `common/server_prose.ts` can match one in an answer to `GET
// /admin-api/scheduler` and refill it in the reader's language. Each is
// filled where it is made, and the English that comes out is the English
// that was concatenated there before — byte for byte, since tests and the
// run rows compare it. A `{{span}}` is `WebKit.span()`'s figure, a
// `{{setting}}` a setting's name and a `{{cron}}` an expression: data, so
// carried over as they are. `since` is an ISO time, or `PARAMS.sinceStart`.
//
// **A TEMPLATE MATCHES ANY WHOLE STRING OF ITS SHAPE** on these routes,
// a run's result, a job's own off reason and an error among them, so each
// carries enough literal text to be nobody else's (#543 follow-up): it was
// 'every {{span}}' and '{{setting}} is 0', which refilled any string that
// began "every " or ended " is 0". The schedule's two interval sentences
// carry a parenthesis, as the cron one does, and the off reason says what
// a 0 does.
//
// NOT HERE, ON PURPOSE: a run's `why` (an abandoned attempt, a time limit, a
// job's own error) is failure text beside an STS-SCHED code, and errors stay
// English (#539); `requestRun()`'s and `requestStepDown()`'s refusals for
// the same reason; and a job's own `off()` reason, which each owner writes.
// ---------------------------------------------------------------------------
const SENTENCES = Object.freeze({
  // `scheduleText()`.
  onDemand: 'on demand only',
  cron: 'cron {{cron}} (UTC)',
  every: 'every {{span}} (a fixed interval)',
  everyFrom: 'every {{span}} (from {{setting}})',
  noInterval: 'no interval (0)',
  noIntervalFrom: 'no interval (0), from {{setting}}',
  // `nextRunOf()`'s `overdueWhy`.
  overdueTicking: 'the leader is ticking; a previous run may still be ' +
    'going, or its claim has not lapsed',
  overdueSilent: 'no leader has ticked since {{since}}',
  // `serviceOffReason()`: the scheduler's own three reasons a job is off.
  offScheduler: 'scheduler.enabled is off',
  offListed: 'named in scheduler.disabledJobs',
  offZero: '{{setting}} is 0, so the job is off',
  offZeroFixed: 'its interval is 0, so the job is off',
  // `clockSource()`: whose clock the report's figures are on.
  clockProcess: 'this process',
  clockDatabase: 'the database'
});

// The phrases that only ever appear INSIDE one of the sentences above.
const PARAMS = Object.freeze({
  sinceStart: 'this service started'
});

// The routes whose answers carry the scheduler namespace's prose (#543):
// the report, and a queued run's view in an action's answer.
const PROSE_ROUTES = ['/admin-api/scheduler', '/admin-api/scheduler/:action'];

/**
 * Fills one of the report's templates (#543).
 *
 * @param template - one of `SENTENCES`
 * @param params - name → value
 * @returns the sentence, in English
 */
function sentence(template: string, params?: Record<string, unknown>): string {
  helpers.log.debug("Entering sentence().");
  // Lazily: `server_prose` requires `config`, `crypto` and `i18n`, and this
  // module is reached from modules those load early.
  const serverProse = require('../common/server_prose');
  const out = serverProse.fill(template, params || {});
  helpers.log.debug("Leaving sentence().");
  return out;
}

// The shape of a registered job. `cluster/CLAUDE.md` describes each member.
interface JobSpec {
  id: string;
  title: string;
  describe: string;
  owner: string;
  kind?: 'cluster' | 'per-process';
  scope?: 'service' | 'realm';
  // Exactly one of the three.
  everyMs?: () => number;
  everySetting?: string;
  everySettingUnit?: 's' | 'ms' | 'min' | 'h' | 'days';
  cron?: string;
  manualOnly?: boolean;
  // A per-process job that runs OFTEN (#49 P5 — a process's change-log
  // pull): its run is recorded in the store only when its outcome changes,
  // or once a minute, rather than every time — a row per run would be a
  // write per second per process, replicated to every other.
  quiet?: boolean;
  // Why the job is off right now, or '' — asked per realm for a realm job.
  off?: (realmId: string) => string;
  // Whether an administrator may run it now.
  manual?: boolean;
  // WHERE AN ON-DEMAND JOB IS ASKED FOR, when only its owner may queue it
  // (#1651), or absent: Run now and `POST /admin-api/scheduler/run` then
  // refuse it (STS-SCHED-0005) and name this. For a job whose own act decides
  // who may ask — two-person approval, a realm administrator's reach — which
  // a run queued with hand-written parameters would pass by.
  askedAt?: string;
  // HOW MANY RUNS ASKED BY HAND MAY WAIT in one realm (#1651), or absent for
  // no bound. A run past it is refused (STS-SCHED-0025): for a job whose run
  // is long enough that a caller who does not wait could line up hours of it.
  maxQueued?: number;
  // What an administrator's Run now lacks to run with these params, as a
  // refusal `{ errorCode, why }`, or null (#3174). A job whose own page asks
  // for a typed confirmation asks for the same here, or Run now would be the
  // way round it. Its owner's own requests are not asked.
  unconfirmed?: (params: Json) => Json | null;
  // THE PARAMS AN ADMINISTRATOR'S Run now MAY SEND (#3174), by name. Absent:
  // none, and what is sent is not passed on. A job that reads another one
  // reads what its owner's own code queued, never a caller's word.
  runParams?: ReadonlyArray<string>;
  timeoutS?: number | (() => number);
  // WHY A CLUSTER JOB MUST RUN ON THE FRONT PROCESS'S THREAD (#408), or
  // absent: every other cluster job's `run()` is handed to a request worker.
  // A reason, never a flag — an empty one is refused (STS-SCHED-0009), so
  // the next reader can check the argument rather than trust it.
  onFront?: string;
  // HOW PATIENT A SCHEDULED RUN IS WITH A BUSY WORKER (#408): 0 is never
  // held, 19 the most patient, 10 by default. See `holdForLoad()`. An
  // on-demand job is an operator's act and is 0 whatever it says.
  nice?: number;
  // JOBS THAT MUST NOT RUN AT ONCE IN ONE REALM (#1392), or absent: the
  // job's own id. Every job naming the same group shares the hold a run
  // takes on its job in its realm (#1757), so a run of one waits while a
  // run of another is going, on this node or any other.
  exclusiveGroup?: string;
  // WHOSE HOLD A RUN TAKES when what it works on is not its own realm's
  // (#1651): the realm the hold is kept under, from the run's realm and
  // params. Two realms' runs over one shared thing then wait for each other.
  exclusiveRealm?: (realmId: string, params: Json) => string;
  // WHETHER THE RUN'S ROW KEEPS THE WHOLE `answer` member of what the body
  // resolved to (#1651), beside the summary of 500 characters. It is written
  // with the run's end, so whoever reads that the run is over reads what it
  // answered; `findRun(id, { answer: true })` gives it, and no list does.
  // The newest few are kept, for an hour (ANSWERS_KEPT, ANSWER_KEPT_MS).
  keepsAnswer?: boolean;
  // Runs the job. Resolves a small JSON summary, which the run row keeps.
  run: (ctx: RunContext) => Promise<Json> | Json;
}

// ---------------------------------------------------------------------------
// WHAT THE LEADER NEEDS OF THE PROCESS THAT RUNS A CLUSTER JOB'S BODY (#408).
// The front process's request pool fills it (`common/request_pool.js`'s
// `schedulerRunner()`); a test gives stubs. Absent — a request worker's own
// scheduler, a process with no pool — every run is inline, as before #408.
// ---------------------------------------------------------------------------
interface WorkerLoad {
  // The worker's id in the pool (its threadId).
  id: number;
  // Requests and operations in flight there now.
  inFlight: number;
  // Its event loop's recent delay in milliseconds, or null when it has not
  // reported one lately.
  lagMs: number | null;
  // Its name for a log line (#2614): `protocol worker 3 (thread 9)`.
  name?: string;
}

interface RunRunner {
  // The ready protocol-pool workers, with their load. Empty when there are
  // none (no pool, a pool that gave up, a store that does not coordinate).
  workers(): WorkerLoad[];
  // Runs one job's body in the named worker. Resolves `{ ok, result }` or
  // `{ ok: false, error, code }`, `{ unknownJob: true }` where that worker
  // has no such job registered, or `{ unknownRealm: true }` where it does
  // not know the run's realm yet; never rejects.
  run(workerId: number, request: Json): Promise<Json>;
  // Tells the worker running `runId` that it no longer owns the run, and
  // stops waiting for its answer.
  fence(runId: string): void;
  // Renews the grant of the body running `runId` until `untilMs` on this
  // process's clock, carrying the reason its job was switched off ('' while
  // it is on) (#1305). Keeps waiting for its answer.
  renew(runId: string, untilMs: number, off: string): void;
}

interface RunContext {
  realm: string;
  runId: string;
  trigger: string;
  params: Json;
  // Who asked for a run by hand, as the door that queued it knew them, and
  // where; '' for a scheduled run. A body names nobody out of its params.
  requestedBy: string;
  requestedVia: string;
  // True while this attempt still owns its run: this process still leads,
  // the run has not timed out, and the row still carries this attempt's
  // fence. A job asks before each step it cannot take back.
  stillOwner: () => boolean;
  // The database's clock, as of the tick that started the run, moved on by
  // this process's own clock since.
  nowMs: () => number;
  log: typeof helpers.log;
}

interface SchedulerDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  realms: { list(): Json[]; run(realm: Json, fn: () => any): any;
            get(id: string): Json; DEFAULT_ID: string };
  errorCodes: typeof errorCodes;
  audit: { record(event: Json): any };
  cluster: {
    enabled(): boolean;
    lead(name: string, handlers: Json): void;
    holds(name: string): boolean;
    stepDown(name: string, holdOffMs?: number): Promise<Json>;
    nodeId(): string;
    nodeName(): string;
    state(): Promise<Json>;
  };
  claims: {
    claim(opts: Json): Promise<Json>;
    release(handle: Json): Promise<Json>;
  };
  // The runs: a `realms.map`, or a test's stand-in with the same members.
  // `watch(fn)` (#623), where the store offers it, calls `fn(realmId, row)`
  // for every row it admits from another process — the change log's, and
  // a start's restore — so the scheduler's index of the rows a tick must
  // see learns of them. A store without it is one this process alone
  // writes (a test's), whose rows all pass through `writeRow()`.
  store: { realmMap(realmId: string): Map<string, Json>;
           watch?: (fn: (realmId: string, row: Json) => void) => void;
           // Drops a held key without journalling a delete (#883). False
           // when the key is still journalled: that absence would be written
           // as a delete of the durable row.
           dropHeld?: (realmId: string, key: string) => boolean;
           // Admits a row the tick read back, without journalling it.
           restoreRow?: (realmId: string, key: string, row: Json) => void };
  // The database's clock, where there is one; this process's otherwise.
  dbNow: () => Promise<number>;
  now: () => number;
  setTimer: (fn: () => void, ms: number) => Json;
  clearTimer: (handle: Json) => void;
  // Cron: the most recent occurrence at or before `ms`, and the next after.
  cronPrev: (expr: string, ms: number) => number | null;
  cronNext: (expr: string, ms: number) => number | null;
  // How many connections the store's pool holds, or 0 where there is no
  // pool (the memory store); the runs are kept to fewer than this.
  storeConnections?: () => number;
  // How many protocol request worker threads this process runs (the
  // threads a cluster run's body is handed to, #408), or 0. With
  // `scheduler.maxConcurrentRuns` at 0 the cap is one fewer than this,
  // and never under one.
  requestWorkers?: () => number;
  // Resolves once what this process has journalled is written down: the
  // history purge waits on it between batches, so one flush never carries
  // more than one batch of deletes (#338). Optional; a test has no store.
  settle?: () => Promise<Json>;
  // True when a finished interval run has a durable copy to drop from
  // memory against (#883). Absent, or false, keeps every row: a test's
  // store, and development, where the map is the only copy.
  persisted?: () => boolean;
  // The current and previous slot's rows, by the run id, from the durable
  // store (#883). Null means there is no store and the tick must not treat
  // a missing row as finished or as absent. A rejection fails the tick.
  readRuns?: (realmId: string, runIds: string[]) =>
    Promise<Map<string, Json> | null>;
  // The newest run rows of the named realms, for the page (#883). Null
  // means the list is whatever the map holds. The rows are not cached.
  newestRuns?: (realmIds: string[], limit: number) => Promise<Json[] | null>;
  host: string;
  pid: number;
  isRequestWorker: () => boolean;
  // Where a cluster job's body runs when it does not run here (#408); see
  // `RunRunner`. A function, so the pool is reached only when a run starts.
  runner?: () => RunRunner | null;
}

// ---------------------------------------------------------------------------
// WHICH OF TWO COPIES OF A ROW IS NEWER — the store's `mergeRow`, and the
// comparison every write here makes before it writes: (attempt, fence, final
// over running over queued, last update). A total order, so the merge
// converges; ties keep the stored copy. `backchannel_logout.ts`'s rank.
// ---------------------------------------------------------------------------
function stateRank(state: string): number {
  helpers.log.debug("Entering stateRank().");
  helpers.log.debug("Leaving stateRank().");
  return FINAL.indexOf(state) >= 0 ? 2 : (state === 'running' ? 1 : 0);
}

function rankOf(row: Json): number[] {
  helpers.log.debug("Entering rankOf().");
  const r = row || {};
  helpers.log.debug("Leaving rankOf().");
  return [Number(r.attempt) || 0, Number(r.fenceAt) || 0, stateRank(r.state),
          Number(r.updatedAt) || 0];
}

function compareRows(a: Json, b: Json): number {
  helpers.log.debug("Entering compareRows().");
  const x = rankOf(a);
  const y = rankOf(b);
  for (let i = 0; i < x.length; i++) {
    if (x[i] !== y[i]) {
      helpers.log.debug("Leaving compareRows().");
      return x[i] < y[i] ? -1 : 1;
    }
  }
  helpers.log.debug("Leaving compareRows(). Equal.");
  return 0;
}

// WHO IS TOLD OF A RUN ROW ADMITTED FROM OUTSIDE THIS PROCESS (#623): each
// scheduler built over `runStore` (the process's one, in practice). See
// `Scheduler.notePending()`.
const runWatchers = new Set<(realmId: string, row: Json) => void>();

// A FINISHED INTERVAL RUN (#883): the front does not keep its body. Null
// until the scheduler exists, and null for a row the purge keeps in memory
// — the leader, a queued or running run, a manual or cron run, a process
// row. A hot path (every admitted row): no Entering/Leaving pair.
function expiringRun(row: Json): boolean {
  if (!scheduler || !row || row.kind !== 'run') {
    return false;
  }
  if (FINAL.indexOf(row.state) < 0) {
    return false;
  }
  return scheduler.expiryOf(row) !== null;
}

// PER TRUST REALM, AT ITS DECLARATION (root CLAUDE.md, trust realms rule 2),
// PERSISTED where this service persists what it mints, TOMBSTONED — a
// removed run must not be brought back by a node holding an old copy — and
// MERGED by rank.
/**
 * The persisted, tombstoned, per-realm store of run rows, the leader's row,
 * per-process rows and queued commands; replicas merge by rank.
 */
const runStore = realms.map({
  persist: 'scheduler.runs',
  tombstone: true,
  // EVERY ROW THE STORE ADMITS FROM OUTSIDE THIS PROCESS — read back at a
  // start, or brought by the change log from another process — is shown to
  // the watchers (#623): the leader's index of the rows a tick has to see
  // (`Scheduler.notePending()`). A finished interval run is NOT held
  // (#883): the watchers learn it, any copy already held is dropped, and
  // `undefined` means the held value stays only when nothing was deleted.
  // Deleting and then returning `undefined` is what forgets a running row
  // this process was holding; returning `undefined` alone would keep it.
  // A hot path (every run row restored or replicated): no Entering/Leaving
  // pair.
  reconcile: {
    restore: function (key: string, incoming: Json, held: Json,
                       realmId: string, target?: Map<string, Json>):
        Json | undefined {
      runWatchers.forEach(function (fn): void {
        fn(realmId, incoming);
      });
      if (expiringRun(incoming)) {
        if (target && typeof target.delete === 'function') {
          target.delete(key);
        }
        return undefined;
      }
      return incoming;
    }
  },
  // NOT READ BACK BY A REQUEST WORKER (#617): the run history was 42,740 of
  // the 52,234 rows each of 8081's processes restored at every start, and in
  // a worker nothing reads it whole — /admin/scheduler and its API are
  // answered by the front process (`common/request_pool.js`,
  // NEVER_DISPATCHED). A worker still writes its per-process rows and a
  // queued manual run, and still applies every run row the change log
  // brings after its start. Point 5 above holds for the processes that draw
  // the page: every FRONT process, on any node.
  restoreInWorkers: false,
  // THE FRONT DOES NOT RESTORE A ROW THAT CARRIES AN EXPIRY (#883). The
  // 239,000 run rows were finished interval history with a future
  // expires_at. The leader, a queued or running run, a manual or cron run
  // and a process row have none (`expiryOf`) and are what a start reads.
  // The page's newest window is the sort index, not this map.
  restoreExpiring: false,
  // A hot path (every run row a flush writes): no Entering/Leaving pair.
  sortBy: function (row: Json): number | null {
    if (!row || row.kind !== 'run') {
      return null;
    }
    const at = Number(row.startedAt) || Number(row.queuedAt) ||
      Number(row.endedAt) || 0;
    return at > 0 ? at : null;
  },
  mergeRow: function (mine: Json, theirs: Json): Json {
    helpers.log.debug("Entering mergeRow().");
    helpers.log.debug("Leaving mergeRow().");
    return compareRows(mine, theirs) > 0 ? mine : theirs;
  },
  // WHEN A ROW IS PAST EVERY BOUND THE HISTORY PURGE KEEPS (#338), so a
  // start does not read it back (#333's hook). The process's own scheduler
  // answers, because the bound depends on the job's interval; it is reached
  // at FLUSH time, long after the declaration, so the forward reference is
  // safe. See `Scheduler.expiryOf()`.
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  expiresAt: function (row: Json): number | null {
    return scheduler ? scheduler.expiryOf(row) : null;
  }
});

// A quiet job's run is recorded at most this often while its outcome holds.
const QUIET_RECORD_MS = ClusterProperties.QUIET_RECORD_MS;

// ---------------------------------------------------------------------------
// EVERY RUN'S START AND END, LOGGED WITH WHERE IT RAN (#2614, 2026-12-10).
//
// A node-b request worker's loop blocked for 6–26 s at a time in CI, and
// nothing could say whether a job body was running on it then: the run row
// says `ranIn: 'worker'`, not which worker, and no line said when a body
// started or ended. Now each run — a cluster run where the leader hands it
// out (`runClaimed()`), a per-process run where it runs
// (`runInThisProcess()`) — logs its start and its end, naming the job, the
// realm, the node and the thread (`front`, or `protocol worker 3 (thread
// 9)`), and the end its start instant, outcome and duration.
//
// AT INFO ONLY FOR A RUN OF AT LEAST RUN_LOG_INFO_MS, AND AT DEBUG
// OTHERWISE. Both lines at info for every run would be a line per run of
// `oauth2.claim-sources-refresh` every minute in every realm (135 realms on
// testidp), and of every per-process job in every thread every few seconds
// — the per-event noise this service does not log. A body that could have
// blocked a loop for seconds is a run of at least that long, and its END
// line carries its start, so it lines up with an STS-STORE-0068 window
// without the start line. One still running when its thread blocked is
// named by the block report (STS-STORE-0192). A constant, as LAG_WARN_MS
// is: a diagnostic threshold on a log line that decides nothing.
// ---------------------------------------------------------------------------
const RUN_LOG_INFO_MS = ClusterProperties.RUN_LOG_INFO_MS;

// ---------------------------------------------------------------------------
// THE RUN HISTORY'S BOUND (#338). Measured on testidp on 2026-09-29: 126,160
// run rows and a thousand more every few minutes, restored into every
// process at every start, because the only bound was 5000 runs PER REALM and
// thirty days — and a per-minute job in each of 135 realms is 194,000 runs
// a day. The bound is per JOB now: its last `scheduler.runHistoryCount` runs
// or its last `scheduler.runHistoryHours`, whichever keeps more, and always
// its latest run. `purgeHistory()` enforces it in bounded batches; the
// constants below are its bounds and the margins of the restore's expiry.
// ---------------------------------------------------------------------------
// The history job's interval.
const HISTORY_PURGE_MS = ClusterProperties.HISTORY_PURGE_MS;
// Deletes per batch, and batches per run: a backlog larger than a run is the
// next run's, and a start skips most of it meanwhile (the expiry below).
const HISTORY_BATCH = ClusterProperties.HISTORY_BATCH;
const HISTORY_MAX_BATCHES = ClusterProperties.HISTORY_MAX_BATCHES;
// HOW LONG A RUN'S WHOLE ANSWER IS KEPT (#1651), which is less than its row.
// An on-demand run's row carries no expiry, so every front process holds the
// last `scheduler.runHistoryCount` of them for good, and an answer can carry
// a certificate chain with post-quantum signatures. The answer is for the
// caller that polls: the newest ANSWERS_KEPT of a job in a realm, for
// ANSWER_KEPT_MS, and `scheduler.history` takes it off the row after that.
const ANSWERS_KEPT = ClusterProperties.ANSWERS_KEPT;
const ANSWER_KEPT_MS = ClusterProperties.ANSWER_KEPT_MS;
// The expiry a row is written with is this far past the instant the purge
// would first be free to delete it, so a job that runs on every slot never
// has a kept row near its expiry — see `expiryOf()`.
const EXPIRY_SLACK_MS = ClusterProperties.EXPIRY_SLACK_MS;
// A KEPT row whose expiry is closer than this is PINNED: rewritten with
// `keepUntil` PIN_FOR_MS ahead, so a start does not skip a row the purge
// would keep — the latest run of a job that stopped running, a setting
// raised after the row was written.
const PIN_AHEAD_MS = ClusterProperties.PIN_AHEAD_MS;
const PIN_FOR_MS = ClusterProperties.PIN_FOR_MS;
// The page's newest window (#883): a few rows per realm, and the list the
// page actually draws. Filters apply to that window, and a job filter adds
// the job's own last JOB_SLOTS_PER_REALM slots, read by id (2026-11-14,
// `jobSlotRuns()`).
const NEWEST_PER_REALM = ClusterProperties.NEWEST_PER_REALM;
const NEWEST_WINDOW = ClusterProperties.NEWEST_WINDOW;
const JOB_SLOTS_PER_REALM = ClusterProperties.JOB_SLOTS_PER_REALM;

/**
 * The one scheduler for every periodic job (#49): a cluster job runs once for
 * the service on the leader, fenced by a claim per run; a per-process job
 * runs in every process that holds the state it cleans. Every run is a row in
 * the store, so any process reports the same figures.
 */
// How far a node's clock may drift from the database's before it is said.
const MAX_CLOCK_SKEW_MS = ClusterProperties.MAX_CLOCK_SKEW_MS;

// The fewest runs the default cap allows at once (maxConcurrentRuns()).
const MIN_DEFAULT_RUNS = ClusterProperties.MIN_DEFAULT_RUNS;

class Scheduler {
  /**
   * The leader's lease name.
   */
  static readonly LEADER_LEASE = LEADER_LEASE;
  /**
   * The claim scope of a cluster run.
   */
  static readonly RUN_SCOPE = RUN_SCOPE;
  /**
   * A run's states: queued, running, succeeded, failed and abandoned.
   */
  static readonly STATES = STATES;
  /**
   * Orders two copies of a run row by rank; the higher one wins a merge.
   */
  static readonly compareRows = compareRows;
  /**
   * The report's sentences, as templates (#543).
   */
  static readonly SENTENCES = SENTENCES;
  /**
   * The routes whose answers carry this module's prose (#543).
   */
  static readonly PROSE_ROUTES = PROSE_ROUTES;

  /**
   * Extracts the scheduler namespace (#543 phase 2c): every registered
   * job's `title` and `describe`, read from the REGISTRY of the process's
   * scheduler, and the report's templates.
   *
   * - The extractor loads the whole protocol stack first, whose build and
   *   wire steps register every job they own; a job registered only once
   *   the process STARTS (a change-log pull, the event-loop report, the SAML
   *   metadata refresher, the LDAP mirror's maintenance, the CRL directory
   *   refresh) is not in the registry then, so it is not in the catalog and
   *   is drawn in English.
   * - Each job's members are the literals its owner registered — a few of
   *   them concatenated with a module constant (a batch size, a lifetime),
   *   which is the same in every process. The change-log jobs' titles carry
   *   the tier the process was configured with, fixed for its life.
   * - A job's `owner` is a path and its `id` an identifier: neither is
   *   prose.
   *
   * @param registry - the scheduler to read; the process's when omitted
   * @returns key → English
   */
  static prose(registry?: Scheduler): Record<string, string> {
    helpers.log.debug("Entering Scheduler.prose().");
    const harvest = require('../common/server_prose').harvest;
    const from = registry || scheduler;
    const jobs = from.jobIds().map(function (id: string): Json {
      const job = from.job(id);
      return { id: id, title: job.title, describe: job.describe };
    });
    const out: Record<string, string> = Object.assign({},
      harvest('sched.jobs', jobs, ['title', 'describe']),
      harvest('sched.sentence', SENTENCES, Object.keys(SENTENCES)),
      harvest('sched.param', PARAMS, Object.keys(PARAMS)));
    helpers.log.debug("Leaving Scheduler.prose(). " +
                      Object.keys(out).length);
    return out;
  }

  private readonly jobs = new Map<string, JobSpec>();
  private started = '';            // '' | 'front' | 'per-process'
  private leading = false;
  private leadingSince = 0;
  private leaderToken = 0;
  private timer: Json = null;
  private processTimer: Json = null;
  private ticking: Promise<void> | null = null;
  // Runs this process is running now: runId -> { fence, realm, timedOut }.
  private readonly inFlight = new Map<string, Json>();
  // Whether the last tick left a due run waiting for a free place under
  // scheduler.maxConcurrentRuns, so a run that ends asks for another tick.
  private waiting = false;
  // Per-process jobs: `jobId|realm` -> the last slot this process ran.
  private readonly processSlots = new Map<string, number>();
  // A quiet job's last recorded outcome and when, per job and realm.
  private readonly quietRecorded = new Map<string, Json>();
  // When the leader's row was last written by a routine tick.
  private leaderRowAt = 0;
  // The database clock's offset from this process's, at the last reading.
  private clockOffset = 0;
  // -------------------------------------------------------------------------
  // THE ROWS A TICK HAS TO SEE, INDEXED (#623): every queued or running
  // MANUAL run and every queued COMMAND, `realm\nrunId` -> `{ realm, runId }`.
  // A tick read every row of `scheduler.runs` in every realm to find the
  // few a person had queued — 13–19 s of the front process's thread at some
  // ticks on 8081, whose history was some 42,000 rows — and the step-down
  // commands by reading the default realm's whole partition. Now a tick
  // reads the index and one row per entry: O(queued), not O(history).
  //
  // KEPT ON WRITE, CHECKED ON READ. An entry is ADDED wherever a row enters
  // the store — `writeRow()`, this process's only writer of run rows, and
  // the store's `watch()`, for a row read back at a start or brought by the
  // change log from another process (a manual run queued by a request
  // worker or by another node). It is never removed on write: `pending()`
  // reads each entry's row from the store and drops the entry whose row has
  // gone (the history purge, a tombstone, a removed realm) or has left the
  // pending states (it ran, it was obeyed). So no path that ENDS a row —
  // and there are several, some in other processes — needs to know the
  // index exists, and a stale entry costs one Map read.
  // -------------------------------------------------------------------------
  private readonly pendingRows = new Map<string, Json>();
  // -------------------------------------------------------------------------
  // THE RUNS SOMEBODY LEFT RUNNING (2026-11-03): `{ realm, runId }` of every
  // run row seen in the `running` state, kept exactly as `pendingRows` is —
  // added wherever a row enters the store, dropped on read once the row has
  // left that state — so `abandonOrphans()` reads O(running), never the
  // history. `orphanClaims` holds the runIds an orphan claim is out for.
  // -------------------------------------------------------------------------
  private readonly runningRows = new Map<string, Json>();
  private readonly orphanClaims = new Set<string>();
  // -------------------------------------------------------------------------
  // FINISHED INTERVAL SLOTS THE TICK ALREADY KNOWS (#883). The body is not
  // kept: a start does not restore it, and this process drops its own once
  // the flush has written it. The set is the current slot and the one before
  // it, pruned every tick, so it is one id per job and realm and not the
  // history. `slotAsked` is an id looked up and found absent, so the next
  // tick of the same slot does not ask again. `latestRun` is one row per
  // job and realm, for the page's last-run figure. `heldFinished` is a body
  // this process wrote and has not yet dropped.
  // -------------------------------------------------------------------------
  private readonly finishedSlots = new Set<string>();
  private readonly slotAsked = new Set<string>();
  // The current slots this tick's read could not answer (#883's review):
  // held back for this tick only, neither run nor taken as finished.
  private readonly unknownSlots = new Set<string>();
  private readonly heldFinished = new Set<string>();
  private readonly latestRun = new Map<string, Json>();
  // -------------------------------------------------------------------------
  // #408's BOOKKEEPING, all of it in memory and none of it a row: a run's
  // history is the store's, and these only say what this process is doing.
  //
  // `notInWorkers`: jobs a worker answered it has not registered (a job its
  // owner registers only in the front process, at `listen()` or at a first
  // use there). Run here from then on, for this process's life.
  // `heldSince`: on the LEADER, runId -> `{ since, logged }`, when a due
  // scheduled run was first held for load. The runId names the slot, so a
  // new slot is a new entry; an entry no tick saw again is dropped.
  // `deferredMs`: runId -> how long it was held, written on its running row.
  // `delegated`: in a WORKER, runId -> `{ realm, fenced, off, deadline,
  // grantUntil, lapsed }` for each body it is running for the leader, which
  // `stillOwner()` reads (#1305: `delegatedOwns()`).
  // -------------------------------------------------------------------------
  private readonly notInWorkers = new Set<string>();
  private readonly heldSince = new Map<string, Json>();
  private readonly deferredMs = new Map<string, number>();
  // A global job's run another cell holds the claim of: its runId, and the
  // instant that claim cannot outlast. See `attempt()`.
  private readonly claimedByAnotherCell = new Map<string, number>();
  private readonly delegated = new Map<string, Json>();
  // -------------------------------------------------------------------------
  // ONE RUN OF A JOB IN A REALM AT A TIME (#1757, rcbj 2026-11-15).
  // `exclusiveHolders`: `jobId|realm` -> the runId this process is
  // attempting or running for it, so a second attempt here waits without a
  // round trip. `exclusiveNoted`: the runIds already recorded as waiting
  // (STS-SCHED-0024), so a run that waits through many ticks says so once.
  // See `attempt()`.
  // -------------------------------------------------------------------------
  private readonly exclusiveHolders = new Map<string, string>();
  private readonly exclusiveNoted = new Set<string>();

  /**
   * Builds a scheduler from its dependencies.
   *
   * @param deps - the logger, settings, realms, cluster, claims, store and
   *   clock functions, and timers
   */
  constructor(private readonly deps: SchedulerDeps) {
    deps.log.debug("Entering Scheduler.constructor().");
    const self = this;
    if (deps.store && typeof deps.store.watch === 'function') {
      deps.store.watch(function (realmId: string, row: Json): void {
        self.notePending(realmId, row);
      });
    }
    deps.log.debug("Leaving Scheduler.constructor().");
  }

  /**
   * Returns the dependencies the process's scheduler is built from.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): SchedulerDeps {
    helpers.log.debug("Entering Scheduler.defaultDeps().");
    helpers.log.debug("Leaving Scheduler.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      realms: realms,
      errorCodes: errorCodes,
      audit: audit,
      cluster: cluster,
      claims: clusterClaims,
      store: {
        realmMap: function (realmId: string): Map<string, Json> {
          return runStore.realmMap(realmId);
        },
        watch: function (fn: (realmId: string, row: Json) => void): void {
          runWatchers.add(fn);
        },
        dropHeld: function (realmId: string, key: string): boolean {
          return runStore.dropHeld(realmId, key);
        },
        restoreRow: function (realmId: string, key: string,
                              row: Json): void {
          const handle = realms.handleFor('scheduler.runs');
          if (handle && typeof handle.restore === 'function') {
            handle.restore(realmId, key, row);
          }
        }
      },
      persisted: function (): boolean {
        return !!require('../persistence/persistence_minted').enabled();
      },
      readRuns: function (realmId: string, runIds: string[]):
          Promise<Map<string, Json> | null> {
        const minted = require('../persistence/persistence_minted');
        if (!minted.enabled()) {
          return Promise.resolve(null);
        }
        return minted.readMany('scheduler.runs', realmId, runIds);
      },
      newestRuns: function (realmIds: string[], limit: number):
          Promise<Json[] | null> {
        const minted = require('../persistence/persistence_minted');
        if (!minted.enabled() ||
            typeof minted.newestAsync !== 'function') {
          return Promise.resolve(null);
        }
        return Promise.all(realmIds.map(function (realmId: string):
            Promise<Json[]> {
          return minted.newestAsync('scheduler.runs', realmId, limit)
            .then(function (rows: Json): Json[] {
              return rows || [];
            }, function (e: Json): Json[] {
              helpers.log.debug('Caught in Scheduler.defaultDeps(): ' +
                                ((e && e.message) || e));
              return [];
            });
        })).then(function (pages: Json[][]): Json[] {
          const out: Json[] = [];
          pages.forEach(function (page: Json[]): void {
            page.forEach(function (row: Json): void {
              if (row && row.value && row.value.kind === 'run') {
                out.push(row.value);
              }
            });
          });
          return out;
        });
      },
      dbNow: Scheduler.databaseNow,
      settle: function (): Promise<Json> {
        // LAZILY, for storeConnections()'s reason. With nothing persisted
        // there is nothing to wait for.
        const minted = require('../persistence/persistence_minted');
        if (!minted.enabled()) {
          return Promise.resolve(null);
        }
        return minted.flushThrough(minted.generation());
      },
      storeConnections: function (): number {
        // A database store of either engine (#677).
        if (!require('../persistence/store_modes').isDatabase(
              config.value('persistence.mode'))) {
          return 0;
        }
        // LAZILY: the driver is persistence's to load, and a require here
        // at load time would put it ahead of that module.
        const workers =
          require('../common/process_memory').requestWorkers() +
          Math.max(0, Number(config.value('workers.surfaceCount')) || 0);
        return Number(require('../persistence/persistence_postgres')
          .poolMax(workers, config.value('persistence.poolSize'))) || 0;
      },
      requestWorkers: function (): number {
        // LAZILY, for storeConnections()'s reason. Only the PROTOCOL pool:
        // a surface worker never runs a job's body (#408).
        return Number(require('../common/process_memory')
          .requestWorkers()) || 0;
      },
      now: function (): number {
        return Date.now();
      },
      setTimer: function (fn: () => void, ms: number): Json {
        // OUTSIDE ANY REQUEST'S DIRECTORY BUDGET (#359): a job armed
        // lazily from a console request would otherwise carry that
        // request's AsyncLocalStorage slot into every run.
        const handle = require('../common/sync_query').outsideBudget(
          function () {
            return setTimeout(fn, Math.max(0, ms));
          });
        // Never the reason a process that is shutting down stays up.
        if (handle && typeof handle.unref === 'function') {
          handle.unref();
        }
        return handle;
      },
      clearTimer: function (handle: Json): void {
        clearTimeout(handle);
      },
      cronPrev: Scheduler.cronPrev,
      cronNext: Scheduler.cronNext,
      host: os.hostname(),
      pid: process.pid,
      isRequestWorker: function (): boolean {
        return !!process.env.STS_REQUEST_WORKER;
      },
      runner: function (): RunRunner | null {
        // FOUND IN THE REQUIRE CACHE AND NEVER REQUIRED (#408): `server.js`
        // loads the pool before it starts anything, so the front process
        // always finds it; a process that never loaded it (an in-process
        // test, a request worker, the parent project's Kerberos jobs) has no
        // workers to hand a run to, and loading the pool there would load
        // half its startup machinery for nothing.
        if (process.env.STS_REQUEST_WORKER) {
          return null;
        }
        let file = '';
        try {
          file = require.resolve('../common/request_pool');
        } catch (e) {
          helpers.log.debug("Caught in Scheduler.defaultDeps().runner(): " +
                            ((e && e.message) || e));
          return null;
        }
        const cached = require.cache[file];
        return cached && cached.exports &&
          typeof cached.exports.schedulerRunner === 'function'
          ? cached.exports.schedulerRunner() : null;
      }
    };
  }

  // The database's clock where the store has one (postgres), this process's
  // otherwise — which on a store nothing else shares is the same thing.
  // LAZY: `persistence.js` requires half the service.
  /**
   * Reads the database's clock where the store has one, this process's
   * otherwise; a failure falls back to this process's clock.
   *
   * @returns a promise of the time in milliseconds
   */
  // Is this node's clock near the database's (#1546, ASVS 5.0.0 16.2.2)? Audit
  // rows take their time from this clock. Said when it departs and when it
  // returns, as the state it is, not at every reading.
  private static clockFar = false;

  static noteClockSkew(databaseMs: number): void {
    helpers.log.debug("Entering Scheduler.noteClockSkew().");
    if (databaseMs > 0) {
      const far = Math.abs(Date.now() - databaseMs) > MAX_CLOCK_SKEW_MS;
      if (far !== Scheduler.clockFar) {
        Scheduler.clockFar = far;
        helpers.log.warn(far ? require('../common/error_codes')
          .tag('STS-SCHED-0022') + 'this node\'s clock differs from the ' +
          'database\'s by more than ' + (MAX_CLOCK_SKEW_MS / 1000) +
          ' seconds, so its audit timestamps are out of step. Check NTP.'
          : 'this node\'s clock agrees with the database\'s again.');
      }
    }
    helpers.log.debug("Leaving Scheduler.noteClockSkew().");
  }

  static databaseNow(): Promise<number> {
    helpers.log.debug("Entering Scheduler.databaseNow().");
    const persistence = require('../persistence/persistence');
    const store = persistence.clusterStore && persistence.clusterStore();
    if (!store || typeof store.clusterClock !== 'function') {
      helpers.log.debug("Leaving Scheduler.databaseNow(). Local clock.");
      return Promise.resolve(Date.now());
    }
    helpers.log.debug("Leaving Scheduler.databaseNow(). The store's.");
    return Promise.resolve().then(function (): Promise<number> {
      return store.clusterClock();
    }).then(function (ms: number): number {
      Scheduler.noteClockSkew(Number(ms));
      return Number(ms) || Date.now();
    }, function (e: Json): number {
      helpers.log.debug("Caught in Scheduler.databaseNow(): " +
                        ((e && e.message) || e));
      return Date.now();
    });
  }

  // CRON THROUGH CRONER, AND NOTHING ELSE THROUGH IT (D1). In UTC, so every
  // node reads an expression the same way whatever its container's zone.
  /**
   * Returns a cron expression's most recent occurrence at or before a time, in
   * UTC.
   *
   * @param expr - the cron expression
   * @param ms - the reference time, in milliseconds
   * @returns the occurrence in milliseconds, or null when there is none
   */
  static cronPrev(expr: string, ms: number): number | null {
    helpers.log.debug("Entering Scheduler.cronPrev().");
    const { Cron } = require('croner');
    const job = new Cron(expr, { paused: true, timezone: 'UTC' });
    // croner counts in WHOLE SECONDS and leaves the reference second out, so
    // an occurrence at exactly 03:00:00 is found from 03:00:01 and not from
    // 03:00:00.999. The reference is therefore the start of the NEXT second.
    const runs = job.previousRuns(1, new Date(Math.floor(ms / 1000) * 1000 +
                                              1000));
    job.stop();
    helpers.log.debug("Leaving Scheduler.cronPrev().");
    return runs && runs[0] ? runs[0].getTime() : null;
  }

  /**
   * Returns a cron expression's next occurrence after a time, in UTC.
   *
   * @param expr - the cron expression
   * @param ms - the reference time, in milliseconds
   * @returns the occurrence in milliseconds, or null when there is none
   * @throws Error when croner cannot read the expression
   */
  static cronNext(expr: string, ms: number): number | null {
    helpers.log.debug("Entering Scheduler.cronNext().");
    const { Cron } = require('croner');
    const job = new Cron(expr, { paused: true, timezone: 'UTC' });
    const next = job.nextRun(new Date(ms));
    job.stop();
    helpers.log.debug("Leaving Scheduler.cronNext().");
    return next ? next.getTime() : null;
  }

  // -------------------------------------------------------------------------
  // REGISTRATION. Refused WHOLE when a member is missing or malformed
  // (STS-SCHED-0009), and thrown: a job registered half-way would be a row on
  // the page that never runs, and a registration happens at require time,
  // where a throw is a programming error the first test finds.
  // -------------------------------------------------------------------------
  /**
   * Registers a job. Registering starts nothing.
   *
   * @param spec - the job: an id, title, describe, owner, run(), and exactly
   *   one of everyMs, everySetting, cron and manualOnly; optionally kind
   *   ('cluster' or 'per-process'), scope ('service' or 'realm') and off()
   * @returns the registered job, with its defaults filled in
   * @throws Error (STS-SCHED-0009) when a member is missing or malformed, or
   *   the id is taken
   */
  register(spec: JobSpec): JobSpec {
    const { log, errorCodes, cronNext } = this.deps;
    log.debug("Entering Scheduler.register(). " + (spec && spec.id));
    const problems: string[] = [];
    const s: Json = spec || {};
    if (!JOB_ID.test(String(s.id || ''))) {
      problems.push('an id of dot- or hyphen-separated lower-case words');
    }
    ['title', 'describe', 'owner'].forEach(function (name: string): void {
      if (!String(s[name] || '').trim()) {
        problems.push('a ' + name);
      }
    });
    if (typeof s.run !== 'function') {
      problems.push('a run() function');
    }
    const schedules = ['everyMs', 'everySetting', 'cron', 'manualOnly']
      .filter(function (name: string): boolean {
        return !!s[name];
      });
    if (schedules.length !== 1) {
      problems.push('exactly one of everyMs, everySetting, cron and ' +
                    'manualOnly');
    }
    if (s.everyMs && typeof s.everyMs !== 'function') {
      problems.push('everyMs as a function');
    }
    if (s.cron) {
      try {
        cronNext(String(s.cron), 0);
      } catch (e) {
        log.debug("Caught in Scheduler.register(): " +
                  ((e && e.message) || e));
        problems.push('a cron expression croner can read (' +
                      ((e && e.message) || e) + ')');
      }
    }
    if (s.kind && ['cluster', 'per-process'].indexOf(s.kind) < 0) {
      problems.push('a kind of cluster or per-process');
    }
    if (s.scope && ['service', 'realm'].indexOf(s.scope) < 0) {
      problems.push('a scope of service or realm');
    }
    if (s.askedAt !== undefined &&
        (typeof s.askedAt !== 'string' || !s.askedAt.trim() ||
         !s.manualOnly)) {
      problems.push('an askedAt that says where the job is asked for, on a ' +
                    'manualOnly job');
    }
    if (s.maxQueued !== undefined &&
        !(Number.isInteger(s.maxQueued) && s.maxQueued > 0)) {
      problems.push('a maxQueued of a whole number above 0');
    }
    if (s.quiet && s.kind !== 'per-process') {
      problems.push('no quiet flag: only a per-process job is recorded ' +
                    'quietly, because a cluster job\'s run row is its fence');
    }
    // A REASON TO STAY ON THE FRONT IS A SENTENCE (#408): `onFront: true`, or
    // an empty string, would be an exemption nobody can check.
    if (s.onFront !== undefined &&
        (typeof s.onFront !== 'string' || !s.onFront.trim())) {
      problems.push('an onFront that says why the job must run on the ' +
                    'front process, or no onFront');
    }
    if (s.onFront !== undefined && s.kind === 'per-process') {
      problems.push('no onFront: a per-process job always runs in the ' +
                    'process whose state it cleans');
    }
    if (s.exclusiveGroup !== undefined &&
        (!JOB_ID.test(String(s.exclusiveGroup)) ||
         s.kind === 'per-process')) {
      problems.push('an exclusiveGroup of dot- or hyphen-separated ' +
                    'lower-case words, on a cluster job');
    }
    if (s.nice !== undefined && !(Number.isInteger(s.nice) && s.nice >= 0 &&
                                  s.nice <= 19)) {
      problems.push('a nice of a whole number from 0 to 19');
    }
    if (s.kind === 'per-process' && s.manualOnly) {
      problems.push('a schedule: a per-process job cannot be on demand ' +
                    'only, because nothing queues a run in every process');
    }
    if (this.jobs.has(String(s.id))) {
      problems.push('an id no other job has ("' + s.id + '" is registered)');
    }
    if (problems.length) {
      log.debug("Leaving Scheduler.register(). Refused.");
      throw new Error(errorCodes.tag('STS-SCHED-0009') + 'scheduler: the ' +
                      'job "' + String(s.id || '') + '" was not registered. ' +
                      'It needs ' + problems.join('; ') + '.');
    }
    const job: JobSpec = Object.assign({ kind: 'cluster', scope: 'service',
                                         manual: true, nice: DEFAULT_NICE },
                                       s);
    // AN ON-DEMAND JOB IS AN OPERATOR'S ACT (a `*-now`), and an operator who
    // pressed a button is not made to wait for a busy worker.
    if (job.manualOnly) {
      job.nice = 0;
    }
    this.jobs.set(job.id, job);
    log.debug("Leaving Scheduler.register(). " + this.jobs.size +
              " job(s).");
    return job;
  }

  /**
   * Returns a registered job.
   *
   * @param id - the job's id
   * @returns the job, or null
   */
  job(id: string): JobSpec | null {
    const { log } = this.deps;
    log.debug("Entering Scheduler.job().");
    log.debug("Leaving Scheduler.job().");
    return this.jobs.get(String(id)) || null;
  }

  /**
   * Returns the ids of every registered job, sorted.
   *
   * @returns the ids
   */
  jobIds(): string[] {
    const { log } = this.deps;
    log.debug("Entering Scheduler.jobIds().");
    log.debug("Leaving Scheduler.jobIds().");
    return Array.from(this.jobs.keys()).sort();
  }

  // For tests: a registration forgotten, so a test can register its own.
  /**
   * Forgets a registration. For tests.
   *
   * @param id - the job's id
   * @returns true when a job was removed
   */
  unregister(id: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Scheduler.unregister().");
    log.debug("Leaving Scheduler.unregister().");
    return this.jobs.delete(String(id));
  }

  // -------------------------------------------------------------------------
  // THE CLOCK. Read from the database once a tick; between readings the
  // offset from this process's own clock carries it.
  // -------------------------------------------------------------------------
  private refreshClock(): Promise<number> {
    const { log, dbNow, now } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.refreshClock().");
    log.debug("Leaving Scheduler.refreshClock().");
    return dbNow().then(function (db: number): number {
      const local = now();
      self.clockOffset = Number(db) - local;
      return Number(db);
    });
  }

  /**
   * Returns the time by the database's clock, carried between readings by its
   * offset from this process's clock.
   *
   * @returns the time in milliseconds
   */
  nowMs(): number {
    const { log, now } = this.deps;
    log.debug("Entering Scheduler.nowMs().");
    log.debug("Leaving Scheduler.nowMs().");
    return now() + this.clockOffset;
  }

  private setting(key: string): number {
    const { log, config } = this.deps;
    log.debug("Entering Scheduler.setting(). " + key);
    log.debug("Leaving Scheduler.setting().");
    return Number(config.value(key));
  }

  // How many cluster runs this leader may have going at once (rcbj,
  // 2026-11-10): TWO, or one fewer than the node's protocol request worker
  // threads when that is more. A cluster run's body is handed to the
  // least-loaded protocol worker (#408), so a cap of N - 1 leaves at least one
  // worker answering requests with no job body on it. THE FLOOR IS TWO, the
  // cap before that day: at one, a node with no worker or one worker ran one
  // job at a time, and in the memory mode the fifteen-second partner refresh
  // queued behind every other job until the RP conformance plan's refresh
  // modules timed out (the starvation #1571 fixed, back). `scheduler.maxConcurrentRuns` at
  // its default of 0 means exactly that; a value of 1 or more is an
  // operator's own cap and is used instead (read directly — 0 is a legal
  // value, the root CLAUDE.md's `|| n` rule).
  //
  // AND NEVER EVERY CONNECTION the store's pool holds, whichever of the two
  // decided. Each run holds one while it claims and works, and a leader
  // whose runs held them all would leave every request in this process
  // waiting on the store — which is what 11:00:07 was. So at least one is
  // always left, whatever the setting says.
  /**
   * Returns how many cluster runs the leader may have going at once:
   * `scheduler.maxConcurrentRuns` when it is 1 or more, otherwise the larger
   * of 2 and one fewer than the protocol request workers; always leaving one
   * store connection free.
   *
   * @returns the limit, at least 1
   */
  maxConcurrentRuns(): number {
    const { log } = this.deps;
    log.debug("Entering Scheduler.maxConcurrentRuns().");
    const setting = this.setting('scheduler.maxConcurrentRuns');
    let n: number;
    if (setting >= 1) {
      n = Math.floor(setting);
    } else {
      const workers = this.deps.requestWorkers ?
        Number(this.deps.requestWorkers()) || 0 : 0;
      n = Math.max(MIN_DEFAULT_RUNS, workers - 1);
    }
    const pool = this.deps.storeConnections ?
      Number(this.deps.storeConnections()) || 0 : 0;
    if (pool > 0) {
      n = Math.min(n, Math.max(1, pool - 1));
    }
    log.debug("Leaving Scheduler.maxConcurrentRuns(). " + n + ".");
    return n;
  }

  private tickMs(): number {
    const { log } = this.deps;
    log.debug("Entering Scheduler.tickMs().");
    log.debug("Leaving Scheduler.tickMs().");
    return Math.max(1000, this.setting('scheduler.tickS') * 1000);
  }

  // -------------------------------------------------------------------------
  // HOW LONG UNTIL THE NEXT TICK (#49 P5): until the earliest slot boundary
  // of any job of that kind that is on, and never longer than
  // scheduler.tickS — which is still how late a queued manual run can be,
  // and how often the leader's own row is refreshed. A job whose interval is
  // shorter than a tick (the back-channel logout sweep's ten seconds, a
  // change-log pull's one) is therefore run on its own interval rather than
  // rounded up to the tick. Floored at 100 ms so that a boundary crossed
  // while a tick ran cannot spin.
  // -------------------------------------------------------------------------
  /**
   * Returns how long until the next tick of one kind of job: until the earliest
   * slot boundary of such a job that is on, at most `scheduler.tickS` and at
   * least 100 ms.
   *
   * @param kind - 'cluster' or 'per-process'
   * @returns the delay in milliseconds
   */
  nextDelayMs(kind: string): number {
    const { log } = this.deps;
    log.debug("Entering Scheduler.nextDelayMs(). " + kind);
    const at = this.nowMs();
    let soonest = this.tickMs();
    const self = this;
    Array.from(this.jobs.values()).forEach(function (job: JobSpec): void {
      const isPer = job.kind === 'per-process';
      if ((kind === 'per-process') !== isPer || job.manualOnly) {
        return;
      }
      if (self.offReason(job, realms.DEFAULT_ID) &&
          job.scope !== 'realm') {
        return;
      }
      const slot = self.slotAt(job, at);
      if (!slot || !(Number(slot.nextAt) > 0)) {
        return;
      }
      // A few milliseconds past the boundary, so the slot has moved on.
      const wait = Number(slot.nextAt) - at + 5;
      if (wait < soonest) {
        soonest = wait;
      }
    });
    const answer = Math.max(100, soonest);
    log.debug("Leaving Scheduler.nextDelayMs(). " + answer + "ms.");
    return answer;
  }

  // -------------------------------------------------------------------------
  // A JOB'S SCHEDULE, IN MILLISECONDS — or 0 for a job with no interval.
  // Read directly from its setting: 0 is a legal value there and means OFF
  // (the root CLAUDE.md's `|| n` rule), which `offReason()` reports.
  // -------------------------------------------------------------------------
  /**
   * Returns a job's interval, from `everyMs()` or its setting.
   *
   * @param job - the job
   * @returns the interval in milliseconds, 0 for a job with none
   */
  intervalMs(job: JobSpec): number {
    const { log, config } = this.deps;
    log.debug("Entering Scheduler.intervalMs(). " + job.id);
    let ms = 0;
    if (typeof job.everyMs === 'function') {
      ms = Number(job.everyMs()) || 0;
    } else if (job.everySetting) {
      const value = Number(config.value(job.everySetting));
      const unit = job.everySettingUnit || 's';
      const factor = unit === 'ms' ? 1 : unit === 's' ? 1000
        : unit === 'min' ? 60000 : unit === 'h' ? 3600000 : 86400000;
      ms = value > 0 ? value * factor : 0;
    }
    log.debug("Leaving Scheduler.intervalMs(). " + ms);
    return ms;
  }

  // The slot a cluster job is due for at `at`, and when the next one starts:
  // `{ slot, startsAt, nextAt }`, or null when it has none (on demand only,
  // or an interval of 0).
  /**
   * Returns the slot a job is due for at a time, and when the next starts.
   *
   * @param job - the job
   * @param at - the time, in milliseconds by the database's clock
   * @returns `{ slot, startsAt, nextAt }`, or null for a job on demand only or
   *   with an interval of 0
   */
  slotAt(job: JobSpec, at: number): Json {
    const { log, cronPrev, cronNext } = this.deps;
    log.debug("Entering Scheduler.slotAt(). " + job.id);
    if (job.manualOnly) {
      log.debug("Leaving Scheduler.slotAt(). On demand only.");
      return null;
    }
    if (job.cron) {
      const prev = cronPrev(job.cron, at);
      const next = cronNext(job.cron, at);
      log.debug("Leaving Scheduler.slotAt(). Cron.");
      return prev === null ? { slot: null, startsAt: null, nextAt: next }
        : { slot: prev, startsAt: prev, nextAt: next };
    }
    const every = this.intervalMs(job);
    if (!(every > 0)) {
      log.debug("Leaving Scheduler.slotAt(). No interval.");
      return null;
    }
    const slot = Math.floor(at / every);
    log.debug("Leaving Scheduler.slotAt(). Interval.");
    return { slot: slot, startsAt: slot * every, nextAt: (slot + 1) * every };
  }

  // In words, for the page and the API.
  /**
   * Describes a job's schedule in words, for the page and the API.
   *
   * @param job - the job
   * @returns the description
   */
  scheduleText(job: JobSpec): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.scheduleText().");
    let text: string;
    if (job.manualOnly) {
      text = sentence(SENTENCES.onDemand);
    } else if (job.cron) {
      text = sentence(SENTENCES.cron, { cron: job.cron });
    } else {
      // Four templates rather than a sentence and a suffix: a translation
      // may not put the setting at the end.
      const every = this.intervalMs(job);
      const from = !!job.everySetting;
      text = every > 0
        ? sentence(from ? SENTENCES.everyFrom : SENTENCES.every,
                   { span: Scheduler.span(every),
                     setting: job.everySetting })
        : sentence(from ? SENTENCES.noIntervalFrom : SENTENCES.noInterval,
                   { setting: job.everySetting });
    }
    log.debug("Leaving Scheduler.scheduleText().");
    return text;
  }

  // "4 min 12 s", "2 h 5 min", "90 d" — two units at most. The kit's since
  // #446, so the Scheduler page drawn in a browser says it the same way.
  /**
   * Formats a duration in at most two units, such as "4 min 12 s".
   *
   * @param ms - the duration in milliseconds
   * @returns the text
   */
  static span(ms: number): string {
    helpers.log.debug("Entering Scheduler.span().");
    helpers.log.debug("Leaving Scheduler.span().");
    return WebKit.span(ms);
  }

  // -------------------------------------------------------------------------
  // WHY A JOB IS OFF, or ''. Three reasons, in the order the page names them:
  // the scheduler itself, the job's own id in `scheduler.disabledJobs`, and
  // whatever the job says (its interval setting at 0, a mode predicate).
  // -------------------------------------------------------------------------
  /**
   * Says why a job is off: the scheduler disabled, the job named in
   * `scheduler.disabledJobs`, an interval of 0, or the job's own `off()`.
   *
   * @param job - the job
   * @param realmId - the realm asked about; the default realm when omitted
   * @returns the reason, or '' when the job is on
   */
  offReason(job: JobSpec, realmId?: string): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.offReason(). " + job.id);
    const whole = this.serviceOffReason(job);
    if (whole) {
      log.debug("Leaving Scheduler.offReason(). " + whole);
      return whole;
    }
    const own = this.ownOffReason(job, realmId);
    log.debug("Leaving Scheduler.offReason(). " + (own || 'on'));
    return own;
  }

  // The first three of `offReason()`'s reasons, which are the same in every
  // realm — so `tickOnce()` asks them once per job rather than once per job
  // AND realm. With four hundred realms that was a quarter of a minute of
  // setting resolution on the thread at every slot boundary (2026-09-29).
  /**
   * Says why a job is off in every realm: the scheduler disabled, the job
   * named in `scheduler.disabledJobs`, or an interval of 0.
   *
   * @param job - the job
   * @returns the reason, or '' when none of the three holds
   */
  serviceOffReason(job: JobSpec): string {
    const { log, config } = this.deps;
    log.debug("Entering Scheduler.serviceOffReason(). " + job.id);
    if (!config.value('scheduler.enabled')) {
      log.debug("Leaving Scheduler.serviceOffReason(). The scheduler is off.");
      return sentence(SENTENCES.offScheduler);
    }
    if (this.disabledIds().indexOf(job.id) >= 0) {
      log.debug("Leaving Scheduler.serviceOffReason(). Listed.");
      return sentence(SENTENCES.offListed);
    }
    if (!job.manualOnly && !job.cron && !(this.intervalMs(job) > 0)) {
      log.debug("Leaving Scheduler.serviceOffReason(). No interval.");
      // A job with no setting has a sentence of its own, not 'its interval'
      // put where a setting's name goes.
      return job.everySetting
        ? sentence(SENTENCES.offZero, { setting: job.everySetting })
        : sentence(SENTENCES.offZeroFixed);
    }
    log.debug("Leaving Scheduler.serviceOffReason(). None.");
    return '';
  }

  // The job's own `off()` for one realm — the only reason that can differ
  // from one realm to the next.
  private ownOffReason(job: JobSpec, realmId?: string): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.ownOffReason(). " + job.id);
    let own = '';
    if (typeof job.off === 'function') {
      try {
        own = String(job.off(String(realmId || realms.DEFAULT_ID)) || '');
      } catch (e) {
        log.debug("Caught in Scheduler.ownOffReason(): " +
                  ((e && e.message) || e));
        own = 'its own check failed: ' + ((e && e.message) || e);
      }
    }
    log.debug("Leaving Scheduler.ownOffReason(). " + (own || 'on'));
    return own;
  }

  /**
   * Returns the job ids named in `scheduler.disabledJobs`.
   *
   * @returns the ids
   */
  disabledIds(): string[] {
    const { log, config } = this.deps;
    log.debug("Entering Scheduler.disabledIds().");
    const raw = String(config.value('scheduler.disabledJobs') || '');
    log.debug("Leaving Scheduler.disabledIds().");
    return raw.split(',').map(function (one: string): string {
      return one.trim();
    }).filter(Boolean);
  }

  private timeoutMsOf(job: JobSpec): number {
    const { log } = this.deps;
    log.debug("Entering Scheduler.timeoutMsOf().");
    const own = typeof job.timeoutS === 'function' ? job.timeoutS()
      : job.timeoutS;
    const s = Number(own) > 0 ? Number(own)
      : this.setting('scheduler.runTimeoutS');
    log.debug("Leaving Scheduler.timeoutMsOf().");
    return Math.max(1000, s * 1000);
  }

  // The realms a job is due in: the default one for a service job, every one
  // for a realm job.
  private realmIdsFor(job: JobSpec): string[] {
    const { log, realms } = this.deps;
    log.debug("Entering Scheduler.realmIdsFor().");
    log.debug("Leaving Scheduler.realmIdsFor().");
    return job.scope === 'realm'
      ? realms.list().map(function (one: Json): string {
        return String(one.id);
      })
      : [realms.DEFAULT_ID];
  }

  private storeOf(realmId: string): Map<string, Json> {
    const { log, store } = this.deps;
    log.debug("Entering Scheduler.storeOf().");
    log.debug("Leaving Scheduler.storeOf().");
    return store.realmMap(String(realmId || realms.DEFAULT_ID));
  }

  // WRITE A ROW, unless the store already holds a newer copy — the merge's
  // comparison made here too, so this process's own copy never goes back.
  private writeRow(realmId: string, row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Scheduler.writeRow(). " + row.runId + " " + row.state);
    // NEVER INTO A REALM THAT IS GONE (#338): `realmMap()` of a removed id
    // makes a fresh partition, so a run that ended after its realm was
    // removed would put the realm's history back, with nothing left to ever
    // delete it.
    if (!this.realmDefined(realmId)) {
      log.debug("Leaving Scheduler.writeRow(). The realm is gone.");
      return Object.assign({}, row);
    }
    const map = this.storeOf(realmId);
    const held = map.get(row.runId);
    row.updatedAt = Math.max(this.nowMs(),
                             (held && Number(held.updatedAt) + 1) || 0);
    if (held && compareRows(row, held) < 0) {
      log.debug("Leaving Scheduler.writeRow(). A newer copy stands.");
      return Object.assign({}, held);
    }
    map.set(row.runId, Object.assign({}, row));
    this.notePending(realmId, row);
    // A finished interval body stays until the flush has it, then the tick
    // drops it (#883). Dropping it while it is still journalled would delete
    // the durable row.
    if (row.kind === 'run' && FINAL.indexOf(row.state) >= 0 &&
        this.expiryOf(row) !== null) {
      this.heldFinished.add(String(realmId || realms.DEFAULT_ID) + '\n' +
                            String(row.runId));
    }
    log.debug("Leaving Scheduler.writeRow().");
    return row;
  }

  // Whether a row is one a tick has to see: a manual run not yet ended, or
  // a command not yet obeyed (#623).
  // A hot path (every row written or admitted): no Entering/Leaving pair.
  private static isPending(row: Json): boolean {
    if (!row) {
      return false;
    }
    if (row.kind === 'run') {
      return row.trigger === 'manual' &&
        (row.state === 'queued' || row.state === 'running');
    }
    return row.kind === 'command' && row.state === 'queued';
  }

  // ADDS a row to the index of the rows a tick has to see, if it is one
  // (#623; see `pendingRows`). Never removes: `pending()` does that.
  // A hot path (every row written, and every run row a start reads back or
  // the change log brings): no Entering/Leaving pair.
  private notePending(realmId: string, row: Json): void {
    if (!row || !row.runId) {
      return;
    }
    const realm = String(realmId || realms.DEFAULT_ID);
    const key = realm + '\n' + String(row.runId);
    if (row.kind === 'run' && row.state === 'running') {
      this.runningRows.set(key, { realm: realm, runId: String(row.runId) });
    }
    if (row.kind === 'run' && FINAL.indexOf(row.state) >= 0) {
      this.finishedSlots.add(String(row.runId));
      this.noteLatest(realm, row);
    }
    if (!Scheduler.isPending(row)) {
      return;
    }
    this.pendingRows.set(key, { realm: realm, runId: String(row.runId) });
  }

  // THE LATEST FINISHED RUN OF ONE JOB IN ONE REALM (#883), kept when the
  // body is not. A hot path (every finished row): no Entering/Leaving pair.
  private noteLatest(realmId: string, row: Json): void {
    if (!row || row.kind !== 'run' || !row.jobId) {
      return;
    }
    const key = String(row.jobId) + '|' + String(row.realm || realmId);
    const held = this.latestRun.get(key);
    const ended = Number(row.endedAt) || Number(row.startedAt) ||
      Number(row.queuedAt) || 0;
    const heldEnded = held ? (Number(held.endedAt) || Number(held.startedAt) ||
      Number(held.queuedAt) || 0) : -1;
    if (!held || ended >= heldEnded) {
      this.latestRun.set(key, Object.assign({}, row));
    }
  }

  // THE ROWS A TICK HAS TO SEE, read through the index (#623): each entry's
  // row as the store holds it now, copied, as `{ realm, row }`. An entry
  // whose row has gone or is no longer pending is dropped here; one whose
  // realm is not defined in this process is kept and skipped — its realm
  // may be a new one whose row has not arrived yet (a removed realm's are
  // dropped by `forgetRealm()`). Linear in the entries, never in the
  // history.
  private pending(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.pending().");
    const out: Json[] = [];
    Array.from(this.pendingRows.entries()).forEach(function (pair: Json[]) {
      const entry = pair[1];
      if (!self.realmDefined(entry.realm)) {
        return;
      }
      const row = self.storeOf(entry.realm).get(entry.runId);
      if (!Scheduler.isPending(row)) {
        self.pendingRows.delete(pair[0]);
        return;
      }
      out.push({ realm: entry.realm, row: Object.assign({}, row) });
    });
    log.debug("Leaving Scheduler.pending(). " + out.length + ".");
    return out;
  }

  // Whether a realm is defined in this process: the default one always.
  private realmDefined(realmId: string): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering Scheduler.realmDefined().");
    const id = String(realmId || realms.DEFAULT_ID);
    log.debug("Leaving Scheduler.realmDefined().");
    return id === realms.DEFAULT_ID || !!realms.get(id);
  }

  // -------------------------------------------------------------------------
  // A REALM WAS REMOVED (#338). A realm job is not registered per realm — it
  // is registered once and runs in every realm `realms.list()` names — so a
  // removed realm stops having scheduled runs the moment it leaves the list,
  // in every process that applies the removal (`realms.remove()`, called
  // here for a removal made on another node by `persistence.js`). Its run
  // history is its own partition of the run store, which the removal purges
  // with every other store's. What is left is this process's own memory of
  // the realm, and a run of it still going here: forgotten and fenced out
  // respectively, so the run's outcome cannot write the realm back.
  // -------------------------------------------------------------------------
  /**
   * Forgets a removed realm: its per-process slots and quiet records, and
   * fences out any run of it still going in this process.
   *
   * @param realmId - the removed realm's id
   * @returns how many runs in flight were fenced out
   */
  forgetRealm(realmId: string): number {
    const { log } = this.deps;
    const id = String(realmId || '');
    log.debug("Entering Scheduler.forgetRealm(). " + id);
    let fenced = 0;
    this.inFlight.forEach(function (flight: Json): void {
      if (flight.realm === id) {
        flight.realmGone = true;
        fenced += 1;
      }
    });
    // A BODY RUNNING ELSEWHERE IS TOLD (#408) — the leader's side — and a
    // body this process runs for a leader is fenced here — the worker's
    // side, which hears of the removal through its own `realms.onRemove()`.
    this.fenceDelegatedRuns(function (flight: Json): boolean {
      return flight.realm === id;
    });
    this.delegated.forEach(function (one: Json): void {
      if (one.realm === id) {
        one.fenced = true;
      }
    });
    const suffix = '|' + id;
    const prefix = id + '\n';
    const pendingRows = this.pendingRows;
    Array.from(pendingRows.keys()).forEach(function (key: string): void {
      if (key.startsWith(prefix)) {
        pendingRows.delete(key);
      }
    });
    const runningRows = this.runningRows;
    Array.from(runningRows.keys()).forEach(function (key: string): void {
      if (key.startsWith(prefix)) {
        runningRows.delete(key);
      }
    });
    [this.processSlots, this.quietRecorded].forEach(function (m) {
      Array.from(m.keys()).forEach(function (key: string): void {
        if (key.endsWith(suffix)) {
          m.delete(key);
        }
      });
    });
    const latestRun = this.latestRun;
    Array.from(latestRun.keys()).forEach(function (key: string): void {
      if (key.endsWith(suffix)) {
        latestRun.delete(key);
      }
    });
    const heldFinished = this.heldFinished;
    Array.from(heldFinished).forEach(function (key: string): void {
      if (key.startsWith(prefix)) {
        heldFinished.delete(key);
      }
    });
    log.debug("Leaving Scheduler.forgetRealm(). " + fenced + " fenced.");
    return fenced;
  }

  private runIdFor(job: JobSpec, realmId: string, slot: number): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.runIdFor().");
    const digest = stsCrypto.digest('sha256',
      job.id + '\n' + realmId + '\n' + String(slot), 'base64url')
      .slice(0, 22);
    log.debug("Leaving Scheduler.runIdFor().");
    return 's-' + digest;
  }

  private who(): Json {
    const { log, cluster, host, pid } = this.deps;
    log.debug("Entering Scheduler.who().");
    let nodeId = '';
    let nodeName = '';
    try {
      nodeId = String(cluster.nodeId() || '');
      nodeName = String(cluster.nodeName() || '');
    } catch (e) {
      log.debug("Caught in Scheduler.who(): " + ((e && e.message) || e));
    }
    log.debug("Leaving Scheduler.who().");
    return { node: nodeId, nodeName: nodeName || host, host: host, pid: pid };
  }

  // -------------------------------------------------------------------------
  // STARTING. `server.js` calls `start('front')` once the service's state is
  // restored; `common/request_worker.ts` calls `start('per-process')`. A
  // front process contends for the lease; with clustering off `lead()`
  // answers at once. Idempotent.
  // -------------------------------------------------------------------------
  /**
   * Starts the scheduler: a front process contends for the leader's lease and
   * runs per-process jobs; a request worker runs per-process jobs only.
   * Idempotent.
   *
   * @param role - 'front' or 'per-process'
   * @returns true when started by this call, false when already started
   */
  start(role?: string): boolean {
    const { log, cluster, isRequestWorker } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.start(). " + role);
    if (this.started) {
      log.debug("Leaving Scheduler.start(). Already started.");
      return false;
    }
    const perProcessOnly = role === 'per-process' || isRequestWorker();
    this.started = perProcessOnly ? 'per-process' : 'front';
    this.scheduleProcessTick(0);
    if (perProcessOnly) {
      log.info('scheduler: running ' + this.perProcessJobs().length +
               ' per-process job(s) in this process (' +
               WorkerChannel.processTag() + '). Cluster jobs run on the ' +
               'scheduler\'s leader, which a request worker never is.');
      log.debug("Leaving Scheduler.start(). Per-process only.");
      return true;
    }
    cluster.lead(LEADER_LEASE, {
      onGain: function (token: number): void {
        self.gainLeadership(token);
      },
      onLose: function (): void {
        self.loseLeadership();
      }
    });
    log.debug("Leaving Scheduler.start().");
    return true;
  }

  /**
   * Stops the scheduler's timers and gives up leading in this instance.
   */
  stop(): void {
    const { log, clearTimer } = this.deps;
    log.debug("Entering Scheduler.stop().");
    this.started = '';
    this.leading = false;
    if (this.timer) {
      clearTimer(this.timer);
      this.timer = null;
    }
    if (this.processTimer) {
      clearTimer(this.processTimer);
      this.processTimer = null;
    }
    log.debug("Leaving Scheduler.stop().");
  }

  /**
   * Says whether this process is the scheduler's leader.
   *
   * @returns true when leading
   */
  isLeading(): boolean {
    const { log } = this.deps;
    log.debug("Entering Scheduler.isLeading().");
    log.debug("Leaving Scheduler.isLeading().");
    return this.leading;
  }

  private gainLeadership(token: number): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.gainLeadership(). token=" + token);
    if (!this.started || this.started !== 'front') {
      log.debug("Leaving Scheduler.gainLeadership(). Not started here.");
      return;
    }
    this.leading = true;
    this.leaderToken = Number(token) || 0;
    this.leadingSince = this.nowMs();
    log.info('scheduler: this process (' + process.pid + ') leads the ' +
             'scheduler' + (token ? ' (lease token ' + token + ')' : ', and ' +
             'nothing else could: this service is not clustered') + '. ' +
             this.clusterJobs().length + ' cluster job(s), ' +
             this.perProcessJobs().length + ' per-process.');
    // THE CATCH-UP IS THE FIRST TICK: runs that were claimed or running on a
    // node that went are re-claimed once their claims lapse, and every job
    // due in its current slot runs — once, whatever was missed.
    this.refreshClock().then(function (): void {
      self.writeLeaderRow('gained');
    }, function (e: Json): void {
      log.debug("Caught in Scheduler.gainLeadership(): " +
                ((e && e.message) || e));
    }).then(function (): void {
      self.scheduleTick(0);
    });
    log.debug("Leaving Scheduler.gainLeadership().");
  }

  private loseLeadership(): void {
    const { log, clearTimer } = this.deps;
    log.debug("Entering Scheduler.loseLeadership().");
    if (!this.leading) {
      log.debug("Leaving Scheduler.loseLeadership(). Was not leading.");
      return;
    }
    this.leading = false;
    if (this.timer) {
      clearTimer(this.timer);
      this.timer = null;
    }
    // A NEW LEADER MEASURES ITS OWN HOLDS (#408), and a run this process
    // handed to a worker is told it no longer owns it, so its next
    // `stillOwner()` there answers false as it would have here.
    this.heldSince.clear();
    this.deferredMs.clear();
    this.fenceDelegatedRuns(function (): boolean {
      return true;
    });
    log.warn('scheduler: this process (' + process.pid + ') no longer leads ' +
             'the scheduler. ' + this.inFlight.size + ' run(s) still going ' +
             'here are fenced out from now on.');
    log.debug("Leaving Scheduler.loseLeadership().");
  }

  private writeLeaderRow(event: string): void {
    const { log } = this.deps;
    log.debug("Entering Scheduler.writeLeaderRow(). " + event);
    const me = this.who();
    this.writeRow(realms.DEFAULT_ID, {
      runId: LEADER_KEY, kind: 'leader', node: me.node,
      nodeName: me.nodeName, host: me.host, pid: me.pid,
      token: this.leaderToken, since: this.leadingSince,
      lastTickAt: this.nowMs(), event: event,
      clustered: this.clustered()
    });
    log.debug("Leaving Scheduler.writeLeaderRow().");
  }

  private clustered(): boolean {
    const { log, cluster } = this.deps;
    log.debug("Entering Scheduler.clustered().");
    let on = false;
    try {
      on = !!cluster.enabled();
    } catch (e) {
      log.debug("Caught in Scheduler.clustered(): " + ((e && e.message) || e));
    }
    log.debug("Leaving Scheduler.clustered().");
    return on;
  }

  private clusterJobs(): JobSpec[] {
    const { log } = this.deps;
    log.debug("Entering Scheduler.clusterJobs().");
    log.debug("Leaving Scheduler.clusterJobs().");
    return Array.from(this.jobs.values()).filter(function (job: JobSpec) {
      return job.kind !== 'per-process';
    });
  }

  private perProcessJobs(): JobSpec[] {
    const { log } = this.deps;
    log.debug("Entering Scheduler.perProcessJobs().");
    log.debug("Leaving Scheduler.perProcessJobs().");
    return Array.from(this.jobs.values()).filter(function (job: JobSpec) {
      return job.kind === 'per-process';
    });
  }

  // THE LEADER'S TIMER — the scheduler's own, and the one timer every
  // periodic job in the service now hangs off.
  private scheduleTick(delayMs: number): void {
    const { log, setTimer, clearTimer } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.scheduleTick().");
    if (!this.leading) {
      log.debug("Leaving Scheduler.scheduleTick(). Not leading.");
      return;
    }
    if (this.timer) {
      clearTimer(this.timer);
    }
    this.timer = setTimer(function (): void {
      self.timer = null;
      self.tick().then(function (): void {
        self.scheduleTick(self.nextDelayMs('cluster'));
      }, function (e: Json): void {
        log.debug("Caught in Scheduler.scheduleTick(): " +
                  ((e && e.message) || e));
        self.scheduleTick(self.nextDelayMs('cluster'));
      });
    }, Math.max(0, delayMs));
    log.debug("Leaving Scheduler.scheduleTick().");
  }

  // -------------------------------------------------------------------------
  // THE CURRENT AND PREVIOUS INTERVAL SLOT, WITHOUT THE HISTORY (#883).
  // A start does not restore a finished interval run, so the row that says
  // this slot already ran is not in the map. One read per realm asks for
  // the current slot and the one before it. The previous slot is for the
  // page's last run after a restart; the tick still runs only the current
  // one. A cron row has no expiry and stays restored, so it is not asked.
  // -------------------------------------------------------------------------
  // Each realm's ids come as ONE GROUP PER JOB (the current slot, and the
  // one before it), so a read that fails can be asked again job by job and
  // hold back only the job whose rows the store cannot answer (#883's
  // review).
  private slotIdsAt(at: number): Map<string, string[][]> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.slotIdsAt().");
    const byRealm = new Map<string, string[][]>();
    this.clusterJobs().forEach(function (job: JobSpec): void {
      if (job.cron || job.manualOnly || self.serviceOffReason(job)) {
        return;
      }
      const slot = self.slotAt(job, at);
      if (!slot || slot.slot === null || !(Number(slot.slot) >= 0)) {
        return;
      }
      const n = Number(slot.slot);
      self.realmIdsFor(job).forEach(function (realmId: string): void {
        if (self.ownOffReason(job, realmId)) {
          return;
        }
        let groups = byRealm.get(realmId);
        if (!groups) {
          groups = [];
          byRealm.set(realmId, groups);
        }
        const ids = [self.runIdFor(job, realmId, n)];
        if (n > 0) {
          ids.push(self.runIdFor(job, realmId, n - 1));
        }
        groups.push(ids);
      });
    });
    log.debug("Leaving Scheduler.slotIdsAt(). " + byRealm.size +
              " realm(s).");
    return byRealm;
  }

  // Drop slot ids the clock has moved past. `latestRun` is one row per job
  // and realm and is not pruned here.
  private pruneSlotMemory(needed: Map<string, string[][]>): void {
    const { log } = this.deps;
    log.debug("Entering Scheduler.pruneSlotMemory().");
    const keep = new Set<string>();
    needed.forEach(function (groups: string[][]): void {
      groups.forEach(function (ids: string[]): void {
        ids.forEach(function (id: string): void {
          keep.add(id);
        });
      });
    });
    const finished = this.finishedSlots;
    Array.from(finished).forEach(function (id: string): void {
      if (!keep.has(id)) {
        finished.delete(id);
      }
    });
    const asked = this.slotAsked;
    Array.from(asked).forEach(function (id: string): void {
      if (!keep.has(id)) {
        asked.delete(id);
      }
    });
    log.debug("Leaving Scheduler.pruneSlotMemory().");
  }

  // A running or queued row the batch read found. Not journalled: it is
  // already in the store. A test's store has no restore, so the map is set
  // directly and the index learns the row the same way a write does.
  private admitRecalled(realmId: string, runId: string, row: Json): void {
    const { log } = this.deps;
    log.debug("Entering Scheduler.admitRecalled(). " + runId);
    const copy = Object.assign({}, row, { runId: row.runId || runId });
    const restore = this.deps.store && this.deps.store.restoreRow;
    if (typeof restore === 'function') {
      restore(realmId, runId, copy);
      log.debug("Leaving Scheduler.admitRecalled().");
      return;
    }
    this.storeOf(realmId).set(runId, copy);
    this.notePending(realmId, copy);
    log.debug("Leaving Scheduler.admitRecalled().");
  }

  // -------------------------------------------------------------------------
  // WHAT THE STORE SAYS OF THE CURRENT SLOTS, ONE JOB'S FAILURE ITS OWN
  // (#883's review, 2026-11-13). Two things changed:
  //
  //   * AN ABSENCE IS REMEMBERED WHATEVER SAID IT. An id the store answered
  //     with no row was remembered in `slotAsked`; an id asked of NO store
  //     (the reader answers null: development, a store with no minted
  //     persistence) was not, so every tick asked again, in every realm.
  //     Both are now remembered for the slot and forgotten with it
  //     (`pruneSlotMemory()`, the invalidation `finishedSlots` has).
  //     Remembering asks nothing of the due loop, which reads the map and
  //     `finishedSlots` and never `slotAsked`: with no store the map is the
  //     only copy, as before.
  //   * A READ THAT FAILS HOLDS BACK ITS OWN JOBS, NOT THE TICK. The read
  //     is one batch per realm, and a rejection used to fail the whole tick
  //     (STS-SCHED-0013): one row the store could not answer stopped every
  //     job in every realm, manual runs included. Now that realm's ids are
  //     asked again ONE JOB AT A TIME; a job whose read still fails is held
  //     back this tick (`unknownSlots`, which the due loop skips, so its
  //     slot is neither run twice nor taken as finished) and asked about
  //     again at the next; the rest run. Two job reads failing in a row is
  //     an outage rather than a row, so the rest of the tick asks nothing
  //     more and holds back every job it has not heard about. One
  //     STS-SCHED-0023 line a tick says what was held back.
  // -------------------------------------------------------------------------
  private async recallFinishedSlots(at: number): Promise<void> {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.recallFinishedSlots().");
    this.unknownSlots.clear();
    const needed = this.slotIdsAt(at);
    this.pruneSlotMemory(needed);
    const read = this.deps.readRuns;
    // No reader: the map is the only copy (a test). Do not touch it here.
    // The due loop reads the current slot by key, as it always did.
    if (typeof read !== 'function') {
      log.debug("Leaving Scheduler.recallFinishedSlots(). No reader.");
      return;
    }
    const heldBack: string[] = [];
    let firstWhy = '';
    let outage = false;
    const realmIds = Array.from(needed.keys());
    for (let i = 0; i < realmIds.length; i++) {
      const realmId = realmIds[i];
      const map = this.storeOf(realmId);
      const groups = (needed.get(realmId) || [])
        .map(function (ids: string[]): string[] {
          return ids.filter(function (id: string): boolean {
            return !(map.has(id) || self.finishedSlots.has(id) ||
                     self.slotAsked.has(id));
          });
        })
        .filter(function (ids: string[]): boolean {
          return ids.length > 0;
        });
      if (!groups.length) {
        continue;
      }
      if (outage) {
        groups.forEach(function (ids: string[]): void {
          self.holdBackSlot(ids, heldBack);
        });
        continue;
      }
      const ask: string[] = [];
      groups.forEach(function (ids: string[]): void {
        ask.push.apply(ask, ids);
      });
      try {
        this.learnSlots(realmId, ask, await read(realmId, ask));
        continue;
      } catch (e) {
        log.debug("Caught in Scheduler.recallFinishedSlots(): " +
                  (((e as Json) && (e as Json).message) || e));
        firstWhy = firstWhy || this.sentenceOf(e);
      }
      // The realm's batch failed: one job at a time. A batch of one job
      // was that job's read already.
      if (groups.length === 1) {
        this.holdBackSlot(groups[0], heldBack);
        continue;
      }
      let failedInARow = 0;
      for (let g = 0; g < groups.length; g++) {
        if (failedInARow >= 2) {
          this.holdBackSlot(groups[g], heldBack);
          continue;
        }
        try {
          this.learnSlots(realmId, groups[g],
                          await read(realmId, groups[g]));
          failedInARow = 0;
        } catch (e) {
          log.debug("Caught in Scheduler.recallFinishedSlots(): " +
                    (((e as Json) && (e as Json).message) || e));
          firstWhy = firstWhy || this.sentenceOf(e);
          failedInARow++;
          this.holdBackSlot(groups[g], heldBack);
        }
      }
      if (failedInARow >= 2) {
        outage = true;
      }
    }
    if (heldBack.length) {
      log.error(errorCodes.tag('STS-SCHED-0023') + 'scheduler: the store ' +
                'could not say whether ' + heldBack.length + ' run(s) of ' +
                'the current slot had already run (' + firstWhy + '), so ' +
                'they were held back this tick and are asked about again ' +
                'at the next; every other run went on. Held back: ' +
                heldBack.slice(0, 10).join(', ') +
                (heldBack.length > 10 ? ', and more' : '') + '.');
    }
    log.debug("Leaving Scheduler.recallFinishedSlots().");
  }

  // What one read answered about some slot ids. Null is no store: an
  // absence all the same, remembered for the slot (#883's review).
  private learnSlots(realmId: string, ask: string[],
                     got: Map<string, Json> | null): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.learnSlots(). " + realmId);
    if (got == null) {
      ask.forEach(function (id: string): void {
        self.slotAsked.add(id);
      });
      log.debug("Leaving Scheduler.learnSlots(). No store.");
      return;
    }
    if (!(got instanceof Map)) {
      log.debug("Leaving Scheduler.learnSlots(). Not a map.");
      throw new Error('the slot read for realm ' + realmId +
                      ' did not answer a map');
    }
    ask.forEach(function (id: string): void {
      const row = got.get(id);
      if (!row) {
        self.slotAsked.add(id);
        return;
      }
      if (row.kind === 'run' && FINAL.indexOf(row.state) >= 0) {
        self.finishedSlots.add(id);
        self.noteLatest(realmId, row);
        return;
      }
      self.admitRecalled(realmId, id, row);
    });
    log.debug("Leaving Scheduler.learnSlots().");
  }

  // One job's current slot held back for this tick. The previous slot's id
  // only feeds the page, so it is neither held nor named.
  private holdBackSlot(ids: string[], heldBack: string[]): void {
    const { log } = this.deps;
    log.debug("Entering Scheduler.holdBackSlot().");
    if (ids.length) {
      this.unknownSlots.add(ids[0]);
      heldBack.push(ids[0]);
    }
    log.debug("Leaving Scheduler.holdBackSlot().");
  }

  // An error as the end of a sentence.
  private sentenceOf(e: unknown): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.sentenceOf().");
    log.debug("Leaving Scheduler.sentenceOf().");
    return String(((e as Json) && (e as Json).message) || e)
      .replace(/\.+$/, '');
  }

  // A finished interval body this process wrote, once the flush has it.
  // Walks `heldFinished` only. A key still journalled stays: deleting it
  // would be written as a delete of the durable row. Absent, or false,
  // `persisted` keeps every row — a test's store, and development, where
  // the map is the only copy.
  private releaseFinishedHistory(): void {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.releaseFinishedHistory().");
    const drop = this.deps.store && this.deps.store.dropHeld;
    const persisted = this.deps.persisted;
    if (typeof drop !== 'function' || typeof persisted !== 'function' ||
        !persisted()) {
      log.debug("Leaving Scheduler.releaseFinishedHistory(). Kept.");
      return;
    }
    Array.from(this.heldFinished).forEach(function (key: string): void {
      const cut = key.indexOf('\n');
      if (cut < 0) {
        self.heldFinished.delete(key);
        return;
      }
      const realmId = key.slice(0, cut);
      const runId = key.slice(cut + 1);
      if (!self.storeOf(realmId).has(runId)) {
        self.heldFinished.delete(key);
        return;
      }
      if (drop(realmId, runId)) {
        self.heldFinished.delete(key);
      }
    });
    log.debug("Leaving Scheduler.releaseFinishedHistory().");
  }

  // -------------------------------------------------------------------------
  // ONE TICK OF THE LEADER. Serialised: a tick that is still going when the
  // next is asked for is the one that answers.
  // -------------------------------------------------------------------------
  /**
   * Runs one tick of the leader: obeys queued commands and starts due cluster
   * runs. Serialised: a call during a tick gets that tick's promise, and a
   * failure is logged rather than rejected.
   *
   * @returns a promise that settles when the tick ends
   */
  tick(): Promise<void> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.tick().");
    if (this.ticking) {
      log.debug("Leaving Scheduler.tick(). One is running.");
      return this.ticking;
    }
    this.ticking = this.tickOnce().catch(function (e: Json): void {
      log.error(errorCodes.tag('STS-SCHED-0013') + 'scheduler: a tick ' +
                'failed: ' + ((e && e.message) || e) + '. It is tried again ' +
                'at the next one.');
    }).then(function (): void {
      self.ticking = null;
    });
    log.debug("Leaving Scheduler.tick().");
    return this.ticking;
  }

  private async tickOnce(): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering Scheduler.tickOnce().");
    if (!this.leading) {
      log.debug("Leaving Scheduler.tickOnce(). Not leading.");
      return;
    }
    await this.refreshClock();
    // A tick can come sooner than scheduler.tickS now (the next due job
    // decides), so the row the page and a takeover read is refreshed at most
    // once a tick interval — which is the staleness they already allow.
    if (this.deps.now() - this.leaderRowAt >= this.tickMs() - 50) {
      this.leaderRowAt = this.deps.now();
      this.writeLeaderRow('tick');
    }
    if (await this.obeyCommands()) {
      log.debug("Leaving Scheduler.tickOnce(). Stood down.");
      return;
    }
    const at = this.nowMs();
    // THE CURRENT SLOT, LEARNT WITHOUT HOLDING THE HISTORY (#883). A start
    // does not restore a finished interval run, so the row that says this
    // slot already ran is not in the map. One read per realm covers the
    // current slot and the one before it. A read that fails holds back
    // only the jobs it could not answer (STS-SCHED-0023): treating them as
    // finished would skip the work, and as absent would run it twice.
    await this.recallFinishedSlots(at);
    this.releaseFinishedHistory();
    const self = this;
    // A QUEUE, AND AT MOST scheduler.maxConcurrentRuns RUNS AT ONCE
    // (2026-09-27). A slot is a multiple of the interval, so every hourly job
    // in every realm falls due on the same second: with sixty-eight realms
    // the cluster mode's leader asked for some three hundred claims at
    // 11:00:07, each needing one of the postgres pool's four connections,
    // and for ninety seconds nothing else on that node could reach the store
    // — LDAPS timed out, a provider command was never delivered. So a tick
    // lines up everything due — a person's Run now first, then scheduled
    // runs whose slot ends first (below) — and starts only as many as there
    // is room for.
    // The rest are not claimed, so they are still due at the next tick, and
    // a run that ends asks for that tick at once.
    const line: Json[] = [];
    this.queuedManualRuns().forEach(function (pair: Json): void {
      const job = self.job(pair.row.jobId);
      if (job) {
        line.push({ job: job, realm: pair.realm, row: pair.row });
      }
    });
    // WHAT IS DUE, ASKED WITHOUT HOLDING THE THREAD (2026-09-29). Every
    // realm job is asked about in every realm, so this loop is jobs × realms
    // long; with four hundred realms it held the event loop for 16–36 s at
    // each minute's boundary, and a request that arrived then failed as
    // "fetch failed" once the server's keep-alive timer fired late. So what
    // is the same in every realm — the three service-wide reasons and the
    // slot — is asked once per job, and the loop yields to the event loop
    // every TICK_YIELD_EVERY realms. `at` is fixed above, so a yield changes
    // no slot; a claim is still fenced, so a leadership lost meanwhile
    // changes nothing either.
    const scheduled: Json[] = [];
    let since = 0;
    for (const job of this.clusterJobs()) {
      if (this.serviceOffReason(job)) {
        continue;
      }
      const slot = this.slotAt(job, at);
      if (!slot || slot.slot === null) {
        continue;
      }
      for (const realmId of this.realmIdsFor(job)) {
        if (++since >= TICK_YIELD_EVERY) {
          since = 0;
          await new Promise(function (resolve: (v?: unknown) => void): void {
            setImmediate(resolve);
          });
        }
        if (this.ownOffReason(job, realmId)) {
          continue;
        }
        const runId = this.runIdFor(job, realmId, slot.slot);
        const row = this.storeOf(realmId).get(runId);
        if ((row && FINAL.indexOf(row.state) >= 0) ||
            (!row && this.finishedSlots.has(runId)) ||
            (!row && this.unknownSlots.has(runId))) {
          continue;
        }
        scheduled.push({ job: job, realm: realmId,
                         endsAt: slot.nextAt, row: row || {
          runId: runId, kind: 'run', jobId: job.id, realm: realmId,
          slot: slot.slot, dueAt: slot.startsAt, trigger: 'schedule',
          params: null, requestedBy: '', state: 'queued', attempt: 0,
          fenceAt: 0, queuedAt: at
        } });
      }
    }
    // THE RUN WHOSE SLOT ENDS FIRST GOES FIRST (2026-11-13), then the
    // lower `nice`, then the older. It was oldest-due first, and that
    // starved every job with a short interval as soon as the line was
    // longer than the cap could clear: a realm job every two seconds in
    // eighty realms (`report.drain`) is forty runs a second, the memory
    // mode runs them inline under a cap of two, and on a loaded machine
    // the line never emptied. Each of those runs was due from the start of
    // ITS slot, at or before the start of `ssf.internal-poll`'s one-second
    // slot, so the poll was always behind them; its slot ended unrun, the
    // next began behind the next two seconds' runs, and a run 23 broadcast
    // went undelivered for thirty seconds (`sts_broadcast_announcement`).
    // A run not started before its slot ends is never started (only the
    // current slot is due), so the slot's end is the deadline the order is
    // for: an hourly job waiting a few seconds loses nothing, a one-second
    // job waiting one loses its run. Under a line the cap can never clear
    // something still waits, but it is the run with the most time left.
    scheduled.sort(function (a: Json, b: Json): number {
      const endA = a.endsAt === null || a.endsAt === undefined ? Infinity
        : Number(a.endsAt);
      const endB = b.endsAt === null || b.endsAt === undefined ? Infinity
        : Number(b.endsAt);
      if (endA !== endB) {
        return endA < endB ? -1 : 1;
      }
      const niceA = Number(a.job.nice) || 0;
      const niceB = Number(b.job.nice) || 0;
      if (niceA !== niceB) {
        return niceA - niceB;
      }
      return (Number(a.row.dueAt) || 0) - (Number(b.row.dueAt) || 0);
    });
    const cap = this.maxConcurrentRuns();
    this.waiting = false;
    const seen = new Set<string>();
    line.concat(scheduled).forEach(function (one: Json): void {
      seen.add(one.row.runId);
      if (self.inFlight.has(one.row.runId)) {
        return;
      }
      if (Number(self.claimedByAnotherCell.get(one.row.runId)) > at) {
        return;
      }
      // THE CAP FIRST, THEN THE HOLD (#408). A run waiting for the cap is
      // not asked about load, so the instant it was first held is kept: were
      // the hold asked first, a run whose bound had just been reached but
      // found the cap full would be forgotten as "no longer held" and held
      // again from zero at the next tick, which under steady load could
      // postpone it past its bound indefinitely.
      if (self.inFlight.size >= cap) {
        self.waiting = true;
        return;
      }
      // HELD FOR LOAD (#408), BEFORE THE CLAIM: what waits is not claimed,
      // so it is still due at the next tick, exactly as a run waiting for
      // the cap is — and a held run does not take a place under the cap.
      if (self.holdForLoad(one.job, one.row)) {
        return;
      }
      self.attempt(one.job, one.realm, one.row);
    });
    // A HELD RUN NO TICK SAW AGAIN is forgotten: its slot moved on, its job
    // was switched off, or its realm went. A run of the next slot is a new
    // runId, so its bound is measured from its own first due.
    Array.from(this.heldSince.keys()).forEach(function (runId: string) {
      if (!seen.has(runId)) {
        self.heldSince.delete(runId);
      }
    });
    Array.from(this.deferredMs.keys()).forEach(function (runId: string) {
      if (!seen.has(runId) && !self.inFlight.has(runId)) {
        self.deferredMs.delete(runId);
      }
    });
    Array.from(this.claimedByAnotherCell.keys()).forEach(function (
      runId: string): void {
      if (!seen.has(runId)) {
        self.claimedByAnotherCell.delete(runId);
      }
    });
    Array.from(this.exclusiveNoted).forEach(function (runId: string): void {
      if (!seen.has(runId) && !self.inFlight.has(runId)) {
        self.exclusiveNoted.delete(runId);
      }
    });
    this.abandonOrphans(at);
    log.debug("Leaving Scheduler.tickOnce().");
  }

  // -------------------------------------------------------------------------
  // A RUN A DEAD NODE LEFT RUNNING IN A SLOT THAT HAS PASSED (2026-11-03).
  //
  // A takeover (`runClaimed()`) happens only when a tick attempts the row
  // again, and a tick attempts only the CURRENT slot's run. A run's claim
  // lasts its timeout and a second (600 s by default) while many jobs fall
  // due every two minutes, so the slot a crash left `running` had always
  // moved on before its claim lapsed: no tick looked at the row again, and
  // it stayed `running` in the history for good, with no `abandoned` beside
  // it — the crash takeover's step 4 (`tests/tools/scheduler-takeover.js`)
  // waited its whole bound for one, on 2026-11-03.
  //
  // So the leader looks, each tick, at the rows `runningRows` holds: a
  // scheduled run of a cluster job, attempted by nobody here, whose slot is
  // not the current one, and past its expected end (started, plus its
  // timeout, plus the claim's second). Its claim is asked for — which is
  // the proof: it is granted only once the runner's claim has lapsed, so a
  // slow run still holding its claim is left alone — and, if the row is
  // still that attempt, it is recorded ABANDONED (STS-SCHED-0011, as a
  // takeover records it) and the claim given back. The slot is not run
  // again: its time has passed, and the job's next slot is already due.
  // The current slot's row is left to the takeover path, which runs it.
  // -------------------------------------------------------------------------
  private abandonOrphans(at: number): void {
    const { log, claims, audit, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.abandonOrphans().");
    Array.from(this.runningRows.entries()).forEach(function (pair: Json[]) {
      const entry = pair[1];
      if (!self.realmDefined(entry.realm)) {
        return;
      }
      const row = self.storeOf(entry.realm).get(entry.runId);
      if (!row || row.kind !== 'run' || row.state !== 'running') {
        self.runningRows.delete(pair[0]);
        return;
      }
      if (row.trigger !== 'schedule' || self.inFlight.has(row.runId) ||
          self.orphanClaims.has(row.runId)) {
        return;
      }
      const job = self.job(row.jobId);
      if (!job || (job.kind && job.kind !== 'cluster')) {
        return;
      }
      if (at < (Number(row.startedAt) || 0) + self.timeoutMsOf(job) + 1000) {
        return;
      }
      const slot = self.slotAt(job, at);
      if (slot && slot.slot !== null &&
          self.runIdFor(job, entry.realm, slot.slot) === row.runId) {
        return;
      }
      self.orphanClaims.add(row.runId);
      claims.claim({ scope: self.runScopeOf(job), value: row.runId,
                     realm: entry.realm, ttlMs: 30000 })
        .then(function (answer: Json): void {
          if (!answer.ok) {
            return;
          }
          const stored = self.storeOf(entry.realm).get(row.runId);
          if (stored && stored.state === 'running' &&
              Number(stored.fenceAt) === Number(row.fenceAt)) {
            self.writeRow(entry.realm, Object.assign({}, stored, {
              state: 'abandoned', endedAt: self.nowMs(),
              errorCode: 'STS-SCHED-0011',
              why: 'The attempt on ' + (stored.nodeName || stored.node ||
                   '?') + ' (pid ' + stored.pid + ') stopped holding its ' +
                   'claim before it finished, and its slot passed; the ' +
                   'job\'s next slot runs instead.',
              abandonedOf: stored.runId }));
            audit.record({ action: 'scheduler.run', protocol: 'scheduler',
                           channel: 'internal', target: job.id,
                           errorCode: 'STS-SCHED-0011', outcome: 'failure',
                           summarised: true,
                           summary: 'Scheduler run ' + stored.runId + ' of ' +
                                    job.id + ' was abandoned: its node ' +
                                    'stopped and its slot passed.',
                           detail: { runId: stored.runId,
                                     realm: entry.realm, node: stored.node,
                                     pid: stored.pid } });
            log.warn(errorCodes.tag('STS-SCHED-0011') + 'scheduler: run ' +
                     stored.runId + ' of ' + job.id + ' was left running ' +
                     'on ' + (stored.nodeName || stored.node || '?') +
                     ' and its slot has passed; it is recorded abandoned.');
          }
          claims.release(answer.handle);
        })
        .catch(function (e: Json): void {
          log.error(errorCodes.tag('STS-SCHED-0013') + 'scheduler: run ' +
                    row.runId + ' of ' + job.id + ' could not be checked ' +
                    'for abandonment: ' +
                    String((e && e.message) || e).replace(/\.+$/, '') + '.');
        })
        .then(function (): void {
          self.orphanClaims.delete(row.runId);
        });
    });
    log.debug("Leaving Scheduler.abandonOrphans().");
  }

  // Every queued manual run in every realm, oldest first — from the index
  // of the rows a tick has to see (#623), never a read of the history.
  private queuedManualRuns(): Json[] {
    const { log } = this.deps;
    log.debug("Entering Scheduler.queuedManualRuns().");
    const out: Json[] = this.pending().filter(function (pair: Json): boolean {
      return pair.row.kind === 'run';
    });
    out.sort(function (a: Json, b: Json): number {
      return Number(a.row.queuedAt) - Number(b.row.queuedAt);
    });
    log.debug("Leaving Scheduler.queuedManualRuns(). " + out.length + ".");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE SCOPE A RUN IS CLAIMED UNDER (#98). A cluster job claims its run in
  // its own cell's database; a job whose work is the GLOBAL tier's
  // (`persistence/tiers.js`, GLOBAL_JOBS) claims it under the global run
  // scope when the service is deployed as cells, which the tiered driver
  // keeps in the global database — so one cell runs each slot rather than
  // every cell rotating the same key. Required lazily: the scheduler is a
  // library loaded before the cells are.
  // -------------------------------------------------------------------------
  private runScopeOf(job: JobSpec): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.runScopeOf().");
    const tiers = require('../persistence/tiers');
    let multi = false;
    try {
      multi = require('../common/cells').isMulti();
    } catch (e) {
      log.debug("Caught in Scheduler.runScopeOf(): " +
                (((e as Json) && (e as Json).message) || e));
    }
    const scope = multi && tiers.isGlobalJob(job.id) ?
      tiers.GLOBAL_RUN_SCOPE :
      RUN_SCOPE;
    log.debug("Leaving Scheduler.runScopeOf(). " + scope);
    return scope;
  }

  // -------------------------------------------------------------------------
  // ONE ATTEMPT AT ONE RUN: claim it, write it running with the claim's time
  // as its fence, run it with a time limit, and write the outcome only if
  // the fence still stands. Not awaited by the tick: a slow job does not
  // hold up the others.
  // -------------------------------------------------------------------------
  private attempt(job: JobSpec, realmId: string, row: Json): void {
    const { log, claims, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.attempt(). " + job.id + " " + row.runId);
    if (this.inFlight.has(row.runId)) {
      log.debug("Leaving Scheduler.attempt(). Running here already.");
      return;
    }
    // ONE RUN OF A JOB IN A REALM AT A TIME (#1757). A manual run and the
    // scheduled run of the same job in the same realm have different ids,
    // so each won its own claim and the two bodies overlapped; a job whose
    // body is not safe under overlap (`federation.partner-refresh` before
    // #1756) did its work twice. So beside the run's own claim a run holds
    // one more claim of the same kind, `exclusive|<job>|<realm>`, for the
    // run's time limit, and gives it back when it ends. A run that cannot
    // have it WAITS, as a run waiting for the cap does: it is not claimed,
    // so it is still due at the next tick — a manual run until it runs, a
    // scheduled one until its slot ends, after which only the next slot is
    // due (the scheduler's rule: a missed slot is not run late). Here first,
    // with no round trip, for a run this process is already attempting or
    // running; the claim decides between nodes. It lapses with the run's
    // own claim, so a crashed node's hold ends when its run can be taken
    // over.
    const holdRealm = this.holdRealmOf(job, realmId, row);
    const exclusiveKey = this.exclusiveKeyOf(job, holdRealm);
    const holder = this.exclusiveHolders.get(exclusiveKey);
    if (holder && holder !== row.runId) {
      this.noteExclusiveWait(job, realmId, row, holder);
      log.debug("Leaving Scheduler.attempt(). Another run of it is here.");
      return;
    }
    this.exclusiveHolders.set(exclusiveKey, row.runId);
    const dropHolder = function (): void {
      if (self.exclusiveHolders.get(exclusiveKey) === row.runId) {
        self.exclusiveHolders.delete(exclusiveKey);
      }
    };
    const timeoutMs = this.timeoutMsOf(job);
    // Held while the claim is being asked, so the next tick does not ask too.
    this.inFlight.set(row.runId, { fence: 0, realm: realmId,
                                   timedOut: false, asking: true });
    const scope = this.runScopeOf(job);
    claims.claim({ scope: scope, value: row.runId,
                   realm: realmId,
                   ttlMs: timeoutMs + 1000 }).then(function (answer: Json) {
      if (!answer.ok) {
        dropHolder();
        self.inFlight.delete(row.runId);
        // THE CELL THAT LOSES A GLOBAL JOB'S CLAIM NEVER SEES THE RUN END
        // (#98, 2026-11-06). The winner writes the run's row in its OWN
        // database, so here it stays due, the oldest due of everything, and
        // first in every tick's line: cell B asked 413 times for one job's
        // claim, each ask holding a place under scheduler.maxConcurrentRuns
        // (2 by default), and scim-client.deliver never had a turn in 150 s.
        // The claim cannot be won before its lifetime ends, so it is not
        // asked for until then. A cluster job's row is shared within the
        // cell, so its scope is left as it was.
        if (answer.reason === 'used' && scope !== RUN_SCOPE) {
          self.claimedByAnotherCell.set(row.runId,
                                        self.nowMs() + timeoutMs + 1000);
        }
        if (answer.reason === 'store') {
          log.warn(errorCodes.tag('STS-SCHED-0008') + 'scheduler: the ' +
                   'claim store could not be asked about run ' + row.runId +
                   ' of ' + job.id + ' (' + (answer.why || '') + '). It is ' +
                   'not started until it can be.');
        }
        return;
      }
      return claims.claim({ scope: scope, value: 'exclusive|' + exclusiveKey,
                            realm: holdRealm, ttlMs: timeoutMs + 1000 })
        .then(function (exclusive: Json): Json {
          if (!exclusive.ok) {
            // The run's own claim goes back, so the run can be attempted
            // again once the other run of the job has ended.
            dropHolder();
            self.inFlight.delete(row.runId);
            claims.release(answer.handle);
            if (exclusive.reason === 'store') {
              log.warn(errorCodes.tag('STS-SCHED-0008') + 'scheduler: the ' +
                       'claim store could not be asked about run ' +
                       row.runId + ' of ' + job.id + ' (' +
                       (exclusive.why || '') + '). It is not started ' +
                       'until it can be.');
            } else {
              self.noteExclusiveWait(job, realmId, row, '');
            }
            return undefined;
          }
          return self.runClaimed(job, realmId, row, answer, timeoutMs,
                                 exclusive.handle);
        });
    }).catch(function (e: Json): void {
      dropHolder();
      self.inFlight.delete(row.runId);
      log.error(errorCodes.tag('STS-SCHED-0013') + 'scheduler: run ' +
                row.runId + ' of ' + job.id + ' could not be started: ' +
                String((e && e.message) || e).replace(/\.+$/, '') + '.');
    });
    log.debug("Leaving Scheduler.attempt().");
  }

  // THE HOLD A RUN TAKES IN ITS REALM (#1757): its job's id, or the
  // `exclusiveGroup` it shares with other jobs (#1392). For a job with no
  // group the key is what it always was, so a node of an earlier build sees
  // the hold. A grouped job's key is the group's, which an earlier build
  // never takes or asks about: while a cluster runs both builds, a grouped
  // job here and the same job on an older node do not exclude each other
  // (the signing jobs' merges still decide every key set; `proposeKeySet()`
  // keeps a next-key race to one winner).
  private exclusiveKeyOf(job: JobSpec, realmId: string): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.exclusiveKeyOf().");
    const group = job.exclusiveGroup ? 'group:' + job.exclusiveGroup
      : String(job.id);
    log.debug("Leaving Scheduler.exclusiveKeyOf().");
    return group + '|' + String(realmId);
  }

  // The realm a run's hold is kept under: its own, unless its job says what
  // it works on belongs to another (`exclusiveRealm`, #1651).
  private holdRealmOf(job: JobSpec, realmId: string, row: Json): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.holdRealmOf().");
    log.debug("Leaving Scheduler.holdRealmOf().");
    return job.exclusiveRealm
      ? String(job.exclusiveRealm(realmId, (row && row.params) || {}))
      : realmId;
  }

  // A RUN THAT WAITS FOR ANOTHER RUN OF ITS JOB IN ITS REALM (#1757),
  // recorded once per run: one info line with STS-SCHED-0024, and on a
  // manual run's queued row the code and the reason, which the page and the
  // API show beside it until it runs (the run's own start clears both). A
  // scheduled run's row is not written while it waits: it is not stored
  // until it starts, and a queued row its slot left behind would stay for
  // good. The tick is asked again as soon as a run ends.
  private noteExclusiveWait(job: JobSpec, realmId: string, row: Json,
                            holder: string): void {
    const { log, errorCodes, realms } = this.deps;
    log.debug("Entering Scheduler.noteExclusiveWait(). " + row.runId);
    this.waiting = true;
    const why = 'Another run of ' + (job.exclusiveGroup
      ? 'the ' + job.exclusiveGroup + ' jobs' : job.id) +
      (realmId !== realms.DEFAULT_ID ? ' in "' + realmId + '"' : '') +
      (holder ? ' (' + holder + ')' : ' on another node') +
      ' was still running; this run waits until it ends.';
    if (row.trigger === 'manual' && row.state === 'queued') {
      const stored = this.storeOf(realmId).get(row.runId);
      if (stored && stored.state === 'queued' &&
          stored.errorCode !== 'STS-SCHED-0024') {
        this.writeRow(realmId, Object.assign({}, stored, {
          errorCode: 'STS-SCHED-0024', why: why }));
      }
    }
    if (!this.exclusiveNoted.has(row.runId)) {
      this.exclusiveNoted.add(row.runId);
      log.info(errorCodes.tag('STS-SCHED-0024') + 'scheduler: run ' +
               row.runId + ' of ' + job.id + ' waits: ' + why);
    }
    log.debug("Leaving Scheduler.noteExclusiveWait().");
  }

  private runClaimed(job: JobSpec, realmId: string, row: Json, answer: Json,
                     timeoutMs: number,
                     exclusiveHandle?: Json): Promise<void> {
    const { log, audit, realms, setTimer, clearTimer, claims } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.runClaimed(). " + row.runId);
    // The run's hold on its job in its realm (#1757), given back however
    // the run ends, so the run that waited for it starts at the next tick.
    const exclusiveKey = this.exclusiveKeyOf(job,
      this.holdRealmOf(job, realmId, row));
    const giveBackExclusive = function (): void {
      if (self.exclusiveHolders.get(exclusiveKey) === row.runId) {
        self.exclusiveHolders.delete(exclusiveKey);
      }
      if (exclusiveHandle) {
        claims.release(exclusiveHandle);
      }
    };
    // A REALM REMOVED BETWEEN THE TICK AND THE CLAIM (#338): nothing is run
    // for it. It used to run in the DEFAULT realm instead (`realms.get()`
    // answering null fell back to it), so a removed realm's krbtgt rotation
    // would have rotated the default realm's.
    if (!this.realmDefined(realmId)) {
      this.inFlight.delete(row.runId);
      claims.release(answer.handle);
      giveBackExclusive();
      log.info(errorCodes.tag('STS-SCHED-0018') + 'scheduler: run ' +
               row.runId + ' of ' + job.id + ' was not started: the realm "' +
               realmId + '" has been removed.');
      log.debug("Leaving Scheduler.runClaimed(). The realm is gone.");
      return Promise.resolve();
    }
    const fence = Number(answer.claimedAt) || this.nowMs();
    const stored = this.storeOf(realmId).get(row.runId) || row;
    const me = this.who();
    // A ROW STILL MARKED RUNNING BY SOMEBODY ELSE whose claim this attempt has
    // just been able to take: that attempt lost its claim before it finished.
    // It is recorded as ABANDONED, under a row of its own, and this attempt
    // is the next one.
    if (stored.state === 'running' && Number(stored.fenceAt) &&
        Number(stored.fenceAt) !== fence) {
      this.writeRow(realmId, Object.assign({}, stored, {
        runId: stored.runId + ':' + (Number(stored.attempt) || 1),
        state: 'abandoned', endedAt: this.nowMs(),
        errorCode: 'STS-SCHED-0011',
        why: 'The attempt on ' + (stored.nodeName || stored.node || '?') +
             ' (pid ' + stored.pid + ') stopped holding its claim before it ' +
             'finished; attempt ' + ((Number(stored.attempt) || 1) + 1) +
             ' took it over.',
        abandonedOf: stored.runId }));
      audit.record({ action: 'scheduler.run', protocol: 'scheduler',
                     channel: 'internal', target: job.id,
                     errorCode: 'STS-SCHED-0011', outcome: 'failure',
                     summarised: true,
                     summary: 'Scheduler run ' + stored.runId + ' of ' +
                              job.id + ' was abandoned and taken over.',
                     detail: { runId: stored.runId, realm: realmId,
                               node: stored.node, pid: stored.pid } });
    }
    // WHERE THE BODY RUNS (#408), decided now rather than at the tick, so
    // the load it is decided on is the load the run meets.
    const runner = this.runnerFor(job);
    const loads = runner ? runner.workers() : [];
    const target = runner ? Scheduler.leastLoaded(loads) : null;
    // ITS NAME FOR THE RUN LINES (#2614): which worker, not just "worker".
    const targetName = target === null ? 'front'
      : String((loads.filter(function (one: WorkerLoad): boolean {
          return one.id === target;
        })[0] || {}).name || 'request worker (thread ' + target + ')');
    const heldMs = Number(this.deferredMs.get(row.runId)) || 0;
    this.deferredMs.delete(row.runId);
    const running = Object.assign({}, stored, {
      state: 'running', fenceAt: fence,
      attempt: (Number(stored.attempt) || 0) + 1,
      node: me.node, nodeName: me.nodeName, host: me.host, pid: me.pid,
      startedAt: this.nowMs(), endedAt: 0, errorCode: '', why: '',
      result: null, takenOver: stored.state === 'running',
      ranIn: target ? 'worker' : 'front', deferredMs: heldMs
    });
    this.writeRow(realmId, running);
    // `switchedOff` (#1305): the reason the job was switched off while this
    // ran, or '' — `watchRun()` sets it, and both halves read it.
    const flight: Json = { fence: fence, realm: realmId, timedOut: false,
                           asking: false, runner: target ? runner : null,
                           switchedOff: '', ended: false, watch: null };
    this.inFlight.set(row.runId, flight);
    const startedLocal = this.deps.now();
    // The instant, on this process's clock, the time limit falls at: a body
    // on a worker stops owning the run there by itself (#1305).
    flight.deadline = startedLocal + timeoutMs;
    const runWords = Scheduler.runWords(row.runId, job.id, realmId);
    const startedIso = new Date(running.startedAt).toISOString();
    Scheduler.logRun(log, 'scheduler: ' + runWords + ' started on node ' +
                     me.nodeName + ', in ' + targetName + '.', -1);
    const ctx: RunContext = {
      realm: realmId, runId: row.runId, trigger: running.trigger,
      params: running.params || null,
      requestedBy: String(running.requestedBy || ''),
      requestedVia: String(running.requestedVia || ''),
      stillOwner: function (): boolean {
        return self.flightOwns(row.runId, realmId, flight) &&
               !flight.switchedOff;
      },
      nowMs: function (): number {
        return self.nowMs();
      },
      log: log
    };
    let timeoutHandle: Json = null;
    const timedOut = new Promise(function (resolve: (v: Json) => void) {
      timeoutHandle = setTimer(function (): void {
        flight.timedOut = true;
        // A BODY IN A WORKER IS TOLD (#408): its `stillOwner()` answers
        // false from now on, and this process stops waiting for its answer.
        // The front's thread is free either way — the work is not on it.
        if (flight.runner) {
          flight.runner.fence(row.runId);
        }
        resolve({ timedOut: true });
      }, timeoutMs);
    });
    const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
    const inline = function (): Json {
      return realms.run(realm, function (): Json {
        // Routine info from the body is debug (common/job_log.ts).
        return Scheduler.asJob(job, function (): Json {
          return job.run(ctx);
        }, realmId);
      });
    };
    const work = Promise.resolve().then(function (): Json {
      if (!target) {
        return inline();
      }
      return self.runInWorker(runner as RunRunner, target, job, running,
                              flight, inline);
    }).then(function (result: Json): Json {
      // A body on a worker sent its `why` beside its summary (#1313).
      return { ok: true, result: result,
               why: flight.delegatedWhy || Scheduler.whyOf(result) };
    }, function (e: Json): Json {
      return { ok: false, error: e };
    });
    this.watchRun(job, row.runId, realmId, flight);
    log.debug("Leaving Scheduler.runClaimed(). Running.");
    return Promise.race([work, timedOut]).then(function (outcome: Json) {
      clearTimer(timeoutHandle);
      flight.ended = true;
      clearTimer(flight.watch);
      flight.watch = null;
      self.inFlight.delete(row.runId);
      giveBackExclusive();
      // A place is free: start what the last tick left waiting, now rather
      // than at the next tick. Only after a run that RAN, so a store that
      // refuses every claim is not asked again in a loop.
      if (self.waiting && self.leading) {
        self.tick();
      }
      const endedAt = self.nowMs();
      // THE END LINE (#2614), before any outcome is written or refused: a
      // body sent back by its worker ran here after all.
      const tookMs = self.deps.now() - startedLocal;
      Scheduler.logRun(log, 'scheduler: ' + runWords + ' ' +
                       (outcome.timedOut ? 'timed out' : outcome.ok
                         ? 'succeeded' : 'failed') + ' on node ' +
                       me.nodeName + ', in ' +
                       (target !== null && !flight.runner ? 'front'
                         : targetName) + ': started ' + startedIso +
                       ', ran ' + tookMs + ' ms.', tookMs);
      if (flight.realmGone || !self.realmDefined(realmId)) {
        log.info(errorCodes.tag('STS-SCHED-0018') + 'scheduler: the ' +
                 'outcome of run ' + row.runId + ' of ' + job.id + ' is not ' +
                 'written: the realm "' + realmId + '" was removed while it ' +
                 'ran.');
        return;
      }
      const live = self.storeOf(realmId).get(row.runId);
      if (!live || Number(live.fenceAt) !== fence) {
        log.warn(errorCodes.tag('STS-SCHED-0003') + 'scheduler: the ' +
                 'outcome of run ' + row.runId + ' of ' + job.id + ' was ' +
                 'fenced out — another attempt took it over — and is not ' +
                 'written.');
        return;
      }
      const final: Json = Object.assign({}, live, {
        endedAt: endedAt, durationMs: self.deps.now() - startedLocal });
      // A BODY THE WORKER SENT BACK (#408: a job it has not registered, a
      // realm it does not know yet) ran here after all, and the row says so.
      if (target && !flight.runner) {
        final.ranIn = 'front';
      }
      let errorCode = '';
      if (outcome.timedOut) {
        errorCode = 'STS-SCHED-0002';
        final.state = 'failed';
        final.why = 'It was still running after its time limit of ' +
                    Scheduler.span(timeoutMs) + '.';
        claims.release(answer.handle);
      } else if (!outcome.ok) {
        // A worker that ended under the run names its own code (#408); a
        // job that failed, wherever it ran, is STS-SCHED-0001.
        errorCode = (outcome.error && outcome.error.schedulerCode) ||
          'STS-SCHED-0001';
        final.state = 'failed';
        final.why = String((outcome.error && outcome.error.message) ||
                           outcome.error || 'it failed');
      } else {
        final.state = 'succeeded';
        final.result = Scheduler.summaryOf(outcome.result);
        if (job.keepsAnswer) {
          final.answer = flight.delegatedAnswer ||
            (outcome.result && outcome.result.answer) || null;
          if (!flight.delegatedAnswer) {
            final.result = Scheduler.summaryOf(
              Scheduler.withoutAnswer(outcome.result));
          }
        }
        // A SUCCESS THAT DID LESS THAN A WHOLE RUN SAYS SO (#1313): a body
        // may answer a `why` beside its counts — the minted expiry purge
        // skipping its orphan check while the global registry is down —
        // and the row carries it, as a switch-off's does, with no code.
        final.why = String(outcome.why || '');
      }
      // SWITCHED OFF WHILE IT RAN (#1305): not a failure — the body was
      // told it no longer owned the run and stopped where it could — but
      // the row says why it may have done less than a whole run.
      if (flight.switchedOff && (!final.why || final.state === 'succeeded')) {
        final.why = 'It was switched off while it ran (' +
                    String(flight.switchedOff).replace(/\.+$/, '') +
                    '), and its body was told it no longer owned the run.' +
                    (final.why ? ' ' + final.why : '');
      }
      final.errorCode = errorCode;
      self.writeRow(realmId, final);
      // A success is the run row. The audit row is what the syslog
      // destination exports, so a run that succeeded writes none. A
      // failure does, and an abandonment is recorded above.
      if (errorCode) {
        audit.record({
          action: 'scheduler.run', protocol: 'scheduler',
          channel: 'internal', target: job.id, errorCode: errorCode,
          outcome: 'failure', summarised: true,
          summary: 'Scheduler run ' + row.runId + ' of ' + job.id +
                   (realmId !== realms.DEFAULT_ID ? ' in "' + realmId + '"'
                     : '') + ' ' + final.state + ' (' + final.trigger +
                   ', attempt ' + final.attempt + ').',
          detail: { runId: row.runId, realm: realmId,
                    trigger: final.trigger, attempt: final.attempt,
                    durationMs: final.durationMs, why: final.why || '' }
        });
        log.warn(errorCodes.tag(errorCode) + 'scheduler: ' + job.id + ' ' +
                 'failed: ' + final.why);
      }
    });
  }

  // -------------------------------------------------------------------------
  // WHERE A CLUSTER RUN RUNS (#408).
  //
  // A cluster job's `run()` was called inline on the leader, which is a front
  // process — the thread that answers the main port, LDAPS and the KDC — and
  // sixteen of them did synchronous work for tens of milliseconds to minutes.
  // So the leader keeps everything that decides a run (the lease, the claim,
  // the fence, the time limit, the run row) and hands the BODY to a ready
  // request worker, which loads the same stack and registers the same jobs.
  // That needs nothing new to be correct, because a cluster job already runs
  // on whichever node leads and its effects already reach every other process
  // through the store; a request worker is one more process against it
  // (`common/CLAUDE.md`, *A WORKER IS ANOTHER PROCESS AGAINST THE STORE*):
  //
  //   * its writes are journalled and replicated like any worker's, and the
  //     worker announces their commit before it answers the run
  //     (`request_worker.ts`'s `runSchedulerJob()`), so the pool's
  //     read-your-write generation moves for them before the outcome is
  //     written and a reader on another worker is synced;
  //   * a key set or a hierarchy it makes goes up the pool's key and PKI
  //     channels, as one made by a request does (`receivePublishedKeys()`
  //     adopts a newer generation and broadcasts it);
  //   * a directory connection it ends is closed by the front, which holds
  //     the socket, over the channel (`ldap/ldap_server.js`'s remote dropper
  //     sends `{ ldapDrop }` when no response is in flight).
  //
  // WHICH WORKER: the ready protocol-pool worker with the fewest requests in
  // flight, then the shortest event-loop delay (`leastLoaded()`). Not a
  // surface worker: those are kept for a person waiting on a console page.
  //
  // NO WORKER — none configured, a pool that gave up, a store that does not
  // coordinate (where there are no workers at all), or a job a worker has not
  // registered — means the run is inline, exactly as before #408. A job that
  // must not move says so with `onFront` and its reason.
  // -------------------------------------------------------------------------
  private runnerFor(job: JobSpec): RunRunner | null {
    const { log } = this.deps;
    log.debug("Entering Scheduler.runnerFor(). " + job.id);
    if (job.kind === 'per-process' || job.onFront ||
        this.notInWorkers.has(job.id) ||
        typeof this.deps.runner !== 'function') {
      log.debug("Leaving Scheduler.runnerFor(). Here.");
      return null;
    }
    let runner: RunRunner | null = null;
    try {
      runner = this.deps.runner();
    } catch (e) {
      log.debug("Caught in Scheduler.runnerFor(): " +
                ((e && e.message) || e));
      runner = null;
    }
    log.debug("Leaving Scheduler.runnerFor().");
    return runner;
  }

  /**
   * Picks the worker with the fewest requests in flight, then the shortest
   * recent event-loop delay, then the lowest id.
   *
   * @param loads - the ready workers and their load
   * @returns the chosen worker's id, or null when there is none
   */
  static leastLoaded(loads: WorkerLoad[]): number | null {
    helpers.log.debug("Entering Scheduler.leastLoaded().");
    const list = Array.isArray(loads) ? loads.slice() : [];
    if (!list.length) {
      helpers.log.debug("Leaving Scheduler.leastLoaded(). None.");
      return null;
    }
    list.sort(function (a: WorkerLoad, b: WorkerLoad): number {
      const busy = (Number(a.inFlight) || 0) - (Number(b.inFlight) || 0);
      if (busy) {
        return busy;
      }
      const lag = (Number(a.lagMs) || 0) - (Number(b.lagMs) || 0);
      return lag || (Number(a.id) - Number(b.id));
    });
    helpers.log.debug("Leaving Scheduler.leastLoaded(). " + list[0].id);
    return list[0].id;
  }

  // ONE BODY IN ONE WORKER. Resolves the job's result, or rejects with an
  // Error the outcome reads (`schedulerCode` naming a worker that ended).
  private runInWorker(runner: RunRunner, target: number, job: JobSpec,
                      running: Json, flight: Json,
                      inline: () => Json): Promise<Json> {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.runInWorker(). " + running.runId + " -> " +
              target);
    const request = {
      jobId: job.id, realm: running.realm, runId: running.runId,
      trigger: running.trigger, params: running.params || null,
      requestedBy: String(running.requestedBy || ''),
      requestedVia: String(running.requestedVia || ''),
      // The database clock's offset from this process's: a worker is a
      // thread of this process and reads the same local clock, so the offset
      // is all it needs for `ctx.nowMs()` to answer what it would here.
      clockOffsetMs: this.clockOffset,
      // WHAT THE BODY MAY CLAIM BY ITSELF (#1305), as instants on this
      // process's clock, which the worker thread shares: the time limit, past
      // which nothing the leader could send would make it the owner, and the
      // first grant, which `watchRun()` renews while the leader stands
      // behind it.
      deadlineMs: Number(flight.deadline) || 0,
      grantUntilMs: this.deps.now() + DELEGATED_GRANT_MS
    };
    log.debug("Leaving Scheduler.runInWorker().");
    return runner.run(target, request).then(function (answer: Json): Json {
      const a = answer || {};
      if (a.unknownJob) {
        // REGISTERED ONLY IN THE FRONT PROCESS: its owner registers it at
        // `listen()` or at a first use there. It runs here, now and for the
        // rest of this process's life, and says so once.
        self.notInWorkers.add(job.id);
        flight.runner = null;
        log.warn(errorCodes.tag('STS-SCHED-0020') + 'scheduler: ' + job.id +
                 ' is not registered in request worker ' + target + ', so ' +
                 'it runs on this front process\'s thread, now and from now ' +
                 'on. Register it at its owner\'s load, or give it an ' +
                 'onFront reason.');
        return inline();
      }
      if (a.unknownRealm) {
        // A REALM CREATED A MOMENT AGO that the worker has not caught up
        // with: this run only is inline, and the next is handed over again.
        // Unless it was removed meanwhile, when nothing is run (#338: the
        // inline call would otherwise fall back to the default realm).
        flight.runner = null;
        if (!self.realmDefined(running.realm)) {
          const gone: Json = new Error('the realm "' + running.realm +
                                       '" was removed before it ran');
          gone.schedulerCode = 'STS-SCHED-0018';
          throw gone;
        }
        log.info('scheduler: request worker ' + target + ' does not know ' +
                 'the realm "' + running.realm + '" yet, so run ' +
                 running.runId + ' of ' + job.id + ' runs on this front ' +
                 'process\'s thread.');
        return inline();
      }
      if (a.ok) {
        // The summary crossed the channel as text, so the body's `why`
        // crossed beside it (#1313, runDelegated()).
        flight.delegatedWhy = String(a.why || '');
        flight.delegatedAnswer = a.answer || null;
        return a.result;
      }
      const e: Json = new Error(String(a.error || 'it failed'));
      if (a.code) {
        e.schedulerCode = String(a.code);
      }
      throw e;
    });
  }

  // Tells every worker running a body this process handed it, of the runs
  // `which` picks, that it no longer owns the run.
  private fenceDelegatedRuns(which: (flight: Json) => boolean): void {
    const { log } = this.deps;
    log.debug("Entering Scheduler.fenceDelegatedRuns().");
    this.inFlight.forEach(function (flight: Json, runId: string): void {
      if (flight.runner && which(flight)) {
        try {
          flight.runner.fence(runId);
        } catch (e) {
          // The pool's own failure to reach a worker is its to report; the
          // run is fenced out here by its row either way.
          log.debug("Caught in Scheduler.fenceDelegatedRuns(): " +
                    ((e && e.message) || e));
        }
      }
    });
    log.debug("Leaving Scheduler.fenceDelegatedRuns().");
  }

  // Whether this process still owns a run it is attempting: it leads, the
  // run has not timed out, its realm is defined, and the row still carries
  // this attempt's fence. A HOT PATH, so no Entering/Leaving pair: a job
  // asks `stillOwner()` before each step, thousands of times in one run of
  // a paged sweep, and the pair would drown the log.
  private flightOwns(runId: string, realmId: string, flight: Json): boolean {
    const live = this.storeOf(realmId).get(runId);
    return this.leading && !flight.timedOut && !flight.realmGone &&
           !!live && Number(live.fenceAt) === Number(flight.fence);
  }

  // -------------------------------------------------------------------------
  // A RUN IN FLIGHT, LOOKED AT EVERY RUN_CHECK_MS (#1305).
  //
  // Two things the leader decided only at the tick, and which a body that
  // runs for minutes outlives:
  //
  //   * ON/OFF. A run is started only while its job is on, and nothing asked
  //     again. Now the leader asks `serviceOffReason()` — the scheduler
  //     switched off, the job named in `scheduler.disabledJobs`, its
  //     interval set to 0: an operator's three switches — and once one
  //     answers, the run's `stillOwner()` answers false wherever its body
  //     runs, so the body stops at its next step it cannot take back. NOT
  //     the job's own `off()`: that is usually "nothing to do" (no Claims
  //     Provider registered, no post-login activity running), which a body's
  //     own work makes true halfway through; a job whose own switch must
  //     stop a run reads it itself. The run is still recorded as it ends —
  //     a switch-off is no failure — with a `why` saying it was switched off.
  //   * OWNERSHIP, ON A WORKER. A body on a request worker learnt it had lost
  //     the run only from a `{ schedulerFence }` — sent at the time limit, on
  //     a lost lease, on a removed realm — and a fence that never came (this
  //     thread stuck, the message lost, a takeover seen through the change
  //     log, which sent none) left it owning a run another node had claimed.
  //     So the body's ownership is now a GRANT the leader renews: here, at
  //     each check, the leader asks what its own `stillOwner()` asks, and
  //     renews the grant for DELEGATED_GRANT_MS if it still owns the run —
  //     or fences it if not, which is the takeover case's fence. A worker
  //     whose grant runs out stops owning the run by itself
  //     (`delegatedOwns()`, STS-SCHED-0021), and its time limit is its own
  //     too. Nothing the worker decides needs a message to arrive: a lost
  //     one can only make it stop sooner.
  //
  // A TIMER OF ONE RUN, NOT A PERIODIC ONE (root CLAUDE.md, *Anything
  // periodic is a scheduler job*): it is armed when the run starts and
  // cleared when it ends, like the run's time limit — a timeout inside one
  // operation. It is re-armed by `checkRun()`'s caller below, so it is a
  // chain only for one run's life.
  // -------------------------------------------------------------------------
  private watchRun(job: JobSpec, runId: string, realmId: string,
                   flight: Json): void {
    const { log, setTimer } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.watchRun(). " + runId);
    if (flight.ended) {
      log.debug("Leaving Scheduler.watchRun(). It has ended.");
      return;
    }
    flight.watch = setTimer(function (): void {
      flight.watch = null;
      if (flight.ended) {
        return;
      }
      if (self.checkRun(job, runId, realmId, flight)) {
        self.watchRun(job, runId, realmId, flight);
      }
    }, RUN_CHECK_MS);
    log.debug("Leaving Scheduler.watchRun().");
  }

  // One look at a run in flight. Returns whether to look again.
  private checkRun(job: JobSpec, runId: string, realmId: string,
                   flight: Json): boolean {
    const { log, now } = this.deps;
    log.debug("Entering Scheduler.checkRun(). " + runId);
    if (!flight.switchedOff) {
      const off = this.serviceOffReason(job);
      if (off) {
        flight.switchedOff = off;
        // NOT A FAILURE, so no code: an operator's switch doing its job.
        log.info('scheduler: ' + job.id + ' was switched off (' +
                 off.replace(/\.+$/, '') + ') while run ' + runId +
                 ' ran; it no longer owns the run, and stops at its next ' +
                 'step.');
      }
    }
    const runner = flight.runner as RunRunner | null;
    if (!runner) {
      // INLINE, or sent back by the worker: `stillOwner()` reads the flight
      // here, so there is nothing to send — only the switch-off to see.
      log.debug("Leaving Scheduler.checkRun(). Inline.");
      return true;
    }
    if (!this.flightOwns(runId, realmId, flight)) {
      // Most of these were fenced already (the time limit, a lost lease, a
      // removed realm) and the fence is idempotent. The one that was not is
      // the row another attempt has taken over, seen through the change
      // log: the outcome is not written either way (STS-SCHED-0003).
      try {
        runner.fence(runId);
      } catch (e) {
        log.debug("Caught in Scheduler.checkRun(): " +
                  ((e && e.message) || e));
      }
      log.debug("Leaving Scheduler.checkRun(). No longer owned: fenced.");
      return false;
    }
    try {
      runner.renew(runId, now() + DELEGATED_GRANT_MS,
                   String(flight.switchedOff || ''));
    } catch (e) {
      // The pool's own failure to reach a worker is its to report, and a
      // grant not renewed runs out by itself there.
      log.debug("Caught in Scheduler.checkRun(): " + ((e && e.message) || e));
    }
    log.debug("Leaving Scheduler.checkRun(). Renewed.");
    return true;
  }

  // -------------------------------------------------------------------------
  // A RUN HELD FOR LOAD, AND NEVER FOR LONG — "nice" (#408, rcbj).
  //
  // A scheduled run handed to a worker that is already busy competes with
  // that worker's requests. So a due SCHEDULED run waits while even the
  // least-loaded worker is heavy — `scheduler.niceBusyThreshold` requests in
  // flight, or an event-loop delay of `scheduler.niceLagMs` in its last
  // report — and is held at most min(scheduler.niceMaxDeferS × nice / 19,
  // half the job's interval), measured from when it was FIRST held, not reset
  // by each tick. Past that it runs whatever the load: a job that never ran
  // because its workers were always busy would be a security control
  // silently off (a key never rotated, a session never expired).
  //
  // Never held: a manual run and an on-demand job (an operator's act), a job
  // of nice 0, a job on the front, and every run where there is no worker.
  // **INLINE RUNS ARE NOT HELD**, deliberately: the signal is a worker's
  // queue, which the front has no equivalent of, and the front's own loop
  // delay is mostly the scheduler's and the requests' I/O it exists to do;
  // a service with no worker is development, or a degraded pool, where
  // holding a run would only postpone the same work on the same thread.
  //
  // The hold happens BEFORE the claim, so a held run is not claimed and is
  // still due at the next tick — a tick comes at least every scheduler.tickS.
  // -------------------------------------------------------------------------
  private holdForLoad(job: JobSpec, row: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering Scheduler.holdForLoad(). " + row.runId);
    const nice = Number(job.nice) || 0;
    if (row.trigger !== 'schedule' || job.manualOnly || nice <= 0) {
      log.debug("Leaving Scheduler.holdForLoad(). Never held.");
      return false;
    }
    const runner = this.runnerFor(job);
    const loads = runner ? runner.workers() : [];
    if (!loads.length) {
      log.debug("Leaving Scheduler.holdForLoad(). Inline: not held.");
      return false;
    }
    const bestId = Scheduler.leastLoaded(loads);
    const best = loads.filter(function (one: WorkerLoad): boolean {
      return one.id === bestId;
    })[0];
    const held = this.heldSince.get(row.runId);
    const now = this.deps.now();
    if (!this.isHeavy(best)) {
      if (held) {
        this.heldSince.delete(row.runId);
        this.deferredMs.set(row.runId, Math.max(0, now - held.since));
        log.info('scheduler: run ' + row.runId + ' of ' + job.id + ' was ' +
                 'held ' + (now - held.since) + ' ms for load and now runs.');
      }
      log.debug("Leaving Scheduler.holdForLoad(). Not heavy.");
      return false;
    }
    const bound = this.holdBoundMs(job, nice);
    const since = held ? held.since : now;
    if (!held) {
      this.heldSince.set(row.runId, { since: since });
    }
    const waited = now - since;
    if (waited >= bound) {
      this.heldSince.delete(row.runId);
      this.deferredMs.set(row.runId, Math.max(0, waited));
      // NOT A FAILURE, so no code: the bound doing its job.
      log.info('scheduler: run ' + row.runId + ' of ' + job.id + ' runs ' +
               'although every request worker is busy (the least loaded ' +
               'has ' + best.inFlight + ' in flight' +
               (best.lagMs !== null ? ', a ' + best.lagMs + ' ms loop delay'
                 : '') + '): it was held ' + waited + ' ms, its bound (nice ' +
               nice + ').');
      log.debug("Leaving Scheduler.holdForLoad(). Forced through.");
      return false;
    }
    if (!held) {
      log.info('scheduler: run ' + row.runId + ' of ' + job.id + ' is held ' +
               'for load: the least loaded request worker has ' +
               best.inFlight + ' in flight' +
               (best.lagMs !== null ? ', a ' + best.lagMs + ' ms loop delay'
                 : '') + '. It runs when one is lighter, or in ' + bound +
               ' ms at most (nice ' + nice + ').');
    }
    log.debug("Leaving Scheduler.holdForLoad(). Held.");
    return true;
  }

  // Whether a worker is too busy for a patient run: either signal will do.
  private isHeavy(load: WorkerLoad): boolean {
    const { log } = this.deps;
    log.debug("Entering Scheduler.isHeavy().");
    const busy = this.setting('scheduler.niceBusyThreshold');
    const lag = this.setting('scheduler.niceLagMs');
    // 0 SWITCHES A SIGNAL OFF (the `|| n` rule: read directly, 0 is legal).
    const heavy = (busy > 0 && Number(load.inFlight) >= busy) ||
      (lag > 0 && load.lagMs !== null && Number(load.lagMs) >= lag);
    log.debug("Leaving Scheduler.isHeavy(). " + heavy);
    return heavy;
  }

  // The longest a run of this job is held: its share of
  // scheduler.niceMaxDeferS, and never more than half its interval — a job
  // held longer than that could meet its next slot still waiting.
  private holdBoundMs(job: JobSpec, nice: number): number {
    const { log } = this.deps;
    log.debug("Entering Scheduler.holdBoundMs(). " + job.id);
    const max = Math.max(0, this.setting('scheduler.niceMaxDeferS')) * 1000;
    let bound = Math.floor(max * Math.min(nice, MAX_NICE) / MAX_NICE);
    const slot = this.slotAt(job, this.nowMs());
    const interval = slot && Number(slot.nextAt) > Number(slot.startsAt)
      ? Number(slot.nextAt) - Number(slot.startsAt) : 0;
    if (interval > 0) {
      bound = Math.min(bound, Math.floor(interval / 2));
    }
    log.debug("Leaving Scheduler.holdBoundMs(). " + bound);
    return bound;
  }

  // -------------------------------------------------------------------------
  // THE WORKER'S HALF (#408): a body the leader handed this process. The run
  // row, the claim and the time limit are the leader's; this only runs the
  // job and answers. `stillOwner()` answers true only while ALL of these hold
  // (#1305, `delegatedOwns()`): no fence came — the leader sends one on its
  // time limit, on losing its lease, on the realm's removal, on seeing
  // another attempt take the row over, and the realm's removal here sets it
  // too (`forgetRealm()`); the job was not switched off, as the leader's
  // last renewal said; the time limit has not passed; and the leader's last
  // grant has not run out. The last two need no message to arrive.
  // -------------------------------------------------------------------------
  /**
   * Runs a cluster job's body for the leader, in this process.
   *
   * @param request - `{ jobId, realm, runId, trigger, params, clockOffsetMs,
   *   deadlineMs, grantUntilMs }`; the two instants on this process's clock
   * @returns a promise of `{ ok: true, result }`, `{ ok: false, error, code }`
   *   `{ unknownJob: true }` or `{ unknownRealm: true }`; never rejects
   */
  runDelegated(request: Json): Promise<Json> {
    const { log, realms, now } = this.deps;
    const self = this;
    const r = request || {};
    const runId = String(r.runId || '');
    log.debug("Entering Scheduler.runDelegated(). " + runId);
    const job = this.jobs.get(String(r.jobId || ''));
    if (!job || job.kind === 'per-process') {
      log.debug("Leaving Scheduler.runDelegated(). Not registered here.");
      return Promise.resolve({ unknownJob: true });
    }
    const realm = realms.get(String(r.realm || ''));
    if (!realm) {
      // NOT YET HERE, rather than gone: the leader checked the realm is
      // defined just before it handed the run over, so a worker without it
      // is one the realm's creation has not reached yet. The leader runs this
      // run itself (`unknownRealm`), and hands the next one over again.
      log.debug("Leaving Scheduler.runDelegated(). No such realm here.");
      return Promise.resolve({ unknownRealm: true });
    }
    // A REQUEST WITHOUT ITS INSTANTS OWNS NOTHING: 0 is in the past, so a
    // leader that sent none is answered with a body that stops at its first
    // step, never with one that owns the run for ever.
    const one: Json = { realm: realm.id || String(r.realm), fenced: false,
                        off: '', deadline: Number(r.deadlineMs) || 0,
                        grantUntil: Number(r.grantUntilMs) || 0,
                        lapsed: false, jobId: job.id };
    this.delegated.set(runId, one);
    const offset = Number(r.clockOffsetMs) || 0;
    const ctx: RunContext = {
      realm: String(r.realm), runId: runId,
      trigger: String(r.trigger || 'schedule'), params: r.params || null,
      requestedBy: String(r.requestedBy || ''),
      requestedVia: String(r.requestedVia || ''),
      stillOwner: function (): boolean {
        return self.delegatedOwns(runId, one);
      },
      nowMs: function (): number {
        return now() + offset;
      },
      log: log
    };
    log.debug("Leaving Scheduler.runDelegated(). Running.");
    return Promise.resolve().then(function (): Json {
      return realms.run(realm, function (): Json {
        // Routine info from the body is debug (common/job_log.ts).
        return Scheduler.asJob(job, function (): Json {
          return job.run(ctx);
        }, realm.id || String(r.realm));
      });
    }).then(function (result: Json): Json {
      // The leader keeps a summary of at most 500 characters; the same
      // reduction made here means what crosses the channel is text, which a
      // structured clone always carries.
      return { ok: true, why: Scheduler.whyOf(result),
               result: Scheduler.summaryOf(job.keepsAnswer
                 ? Scheduler.withoutAnswer(result) : result),
               answer: (job.keepsAnswer && result && result.answer) || null };
    }, function (e: Json): Json {
      // A body that names its own failure (`schedulerCode`) keeps it across
      // the channel, as it does when it runs inline (#1651).
      return { ok: false, error: String((e && e.message) || e),
               code: String((e && e.schedulerCode) || '') };
    }).then(function (answer: Json): Json {
      self.delegated.delete(runId);
      return answer;
    });
  }

  /**
   * Marks a body this process runs for the leader as no longer owned.
   *
   * @param runId - the run
   * @returns true when this process was running it
   */
  fenceDelegated(runId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Scheduler.fenceDelegated(). " + runId);
    const one = this.delegated.get(String(runId || ''));
    if (one) {
      one.fenced = true;
    }
    log.debug("Leaving Scheduler.fenceDelegated(). " + !!one);
    return !!one;
  }

  /**
   * Renews the grant of a body this process runs for the leader (#1305), and
   * carries whether its job has been switched off.
   *
   * @param runId - the run
   * @param untilMs - the grant's end, on this process's clock
   * @param off - why the job was switched off, or '' while it is on
   * @returns true when this process was running it
   */
  renewDelegated(runId: string, untilMs: number, off?: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Scheduler.renewDelegated(). " + runId);
    const one = this.delegated.get(String(runId || ''));
    if (one) {
      // Never shortened: two renewals that cross keep the later end.
      one.grantUntil = Math.max(Number(one.grantUntil) || 0,
                                Number(untilMs) || 0);
      if (off && !one.off) {
        one.off = String(off);
      }
    }
    log.debug("Leaving Scheduler.renewDelegated(). " + !!one);
    return !!one;
  }

  // Whether a body this process runs for the leader still owns its run
  // (#1305). Once it does not, it never does again: a fence, a switch-off,
  // the time limit and a lapsed grant are each final, so a renewal that
  // arrives late cannot hand back a run the body has already stopped
  // owning. A HOT PATH, as `flightOwns()` is: no Entering/Leaving pair.
  private delegatedOwns(runId: string, one: Json): boolean {
    if (one.fenced || one.off) {
      return false;
    }
    const at = this.deps.now();
    if (at >= Number(one.deadline)) {
      // The time limit: the leader records it (STS-SCHED-0002).
      one.fenced = true;
      return false;
    }
    if (at >= Number(one.grantUntil)) {
      one.fenced = true;
      one.lapsed = true;
      const { log, errorCodes } = this.deps;
      log.warn(errorCodes.tag('STS-SCHED-0021') + 'scheduler: ' +
        'run ' + runId + ' of ' + one.jobId + ' no longer owns its run in ' +
        'this request worker: the leader has not renewed its grant for ' +
        Scheduler.span(DELEGATED_GRANT_MS) + '. Its body stops at its next ' +
        'step; the leader, or the next attempt, decides the run.');
      return false;
    }
    return true;
  }

  // A job's answer, kept small: the row is replicated and drawn on a page.
  /**
   * Reduces a job's result to text of at most 500 characters for its run row.
   *
   * @param result - what the job's run() returned
   * @returns the text, or null for no result
   */
  /**
   * The `why` a body that succeeded answered beside its result (#1313), or
   * '' — a string member `why` of an object result, at most 500 characters.
   * @param result - what the body resolved to
   * @returns the text, or ''
   */
  /**
   * Runs a job's body with its log lines at debug (`common/job_log.ts`) and
   * the job AMBIENT as the audit source's actor (`job:<id>`, #2050): a
   * directory write a job makes names the job on the audit row its
   * consequences write, as a request's names its caller.
   *
   * @param job - the job
   * @param fn - its body
   * @returns what the body returns
   */
  static asJob(job: Json, fn: () => Json, realmId?: string): Json {
    helpers.log.debug("Entering Scheduler.asJob().");
    const id = String((job && job.id) || '');
    helpers.log.debug("Leaving Scheduler.asJob().");
    return JobLog.during(function (): Json {
      return audit.withSource({ actor: 'job:' + id }, function (): Json {
        // AN ACTIVITY OF THIS THREAD while it runs (#2614), so a blocked
        // loop's report names the body.
        return ThreadActivity.during(id, String(realmId || ''), fn);
      });
    });
  }

  /**
   * A run's start or end as a log line: at info for a run of at least
   * RUN_LOG_INFO_MS, at debug otherwise (see RUN_LOG_INFO_MS).
   *
   * @param log - the logger
   * @param text - the line
   * @param durationMs - the run's duration, or -1 for a start
   */
  static logRun(log: Json, text: string, durationMs: number): void {
    log.debug("Entering Scheduler.logRun().");
    if (durationMs >= RUN_LOG_INFO_MS) {
      log.info(text);
    } else {
      log.debug(text);
    }
    log.debug("Leaving Scheduler.logRun().");
  }

  /**
   * The words naming a run for its start and end lines.
   *
   * @param runId - the run, or '' for a per-process run (whose key names
   *   the process, which the line names anyway)
   * @param jobId - its job
   * @param realmId - its realm
   * @returns e.g. `run 12 of pki.crl in realm acme`
   */
  static runWords(runId: string, jobId: string, realmId: string): string {
    helpers.log.debug("Entering Scheduler.runWords().");
    helpers.log.debug("Leaving Scheduler.runWords().");
    return 'run ' + (runId ? runId + ' ' : '') + 'of ' + jobId +
      (realmId && realmId !== realms.DEFAULT_ID ? ' in realm ' + realmId
        : '');
  }

  // A result without the `answer` its row keeps apart (`keepsAnswer`).
  static withoutAnswer(result: Json): Json {
    helpers.log.debug("Entering Scheduler.withoutAnswer().");
    if (!result || typeof result !== 'object') {
      helpers.log.debug("Leaving Scheduler.withoutAnswer(). None.");
      return result;
    }
    const out = Object.assign({}, result);
    delete out.answer;
    helpers.log.debug("Leaving Scheduler.withoutAnswer().");
    return out;
  }

  static whyOf(result: Json): string {
    helpers.log.debug("Entering Scheduler.whyOf().");
    if (!result || typeof result !== 'object' ||
        typeof result.why !== 'string' || !result.why) {
      helpers.log.debug("Leaving Scheduler.whyOf(). None.");
      return '';
    }
    const text = result.why;
    helpers.log.debug("Leaving Scheduler.whyOf().");
    return text.length > 500 ? text.slice(0, 497) + '...' : text;
  }

  static summaryOf(result: Json): Json {
    helpers.log.debug("Entering Scheduler.summaryOf().");
    if (result === undefined || result === null) {
      helpers.log.debug("Leaving Scheduler.summaryOf(). None.");
      return null;
    }
    let text = '';
    try {
      text = typeof result === 'string' ? result : JSON.stringify(result);
    } catch (e) {
      helpers.log.debug("Caught in Scheduler.summaryOf(): " +
                        ((e && e.message) || e));
      text = String(result);
    }
    helpers.log.debug("Leaving Scheduler.summaryOf().");
    return text.length > 500 ? text.slice(0, 497) + '...' : text;
  }

  // -------------------------------------------------------------------------
  // PER-PROCESS JOBS: every process runs them itself, each process keeps the
  // last slot it ran, and its latest run is written to the store under a key
  // naming the node and the process — so the page drawn anywhere shows every
  // process's row.
  // -------------------------------------------------------------------------
  private scheduleProcessTick(delayMs: number): void {
    const { log, setTimer, clearTimer } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.scheduleProcessTick().");
    if (!this.started || !this.perProcessJobs().length) {
      log.debug("Leaving Scheduler.scheduleProcessTick(). Nothing to run.");
      return;
    }
    if (this.processTimer) {
      clearTimer(this.processTimer);
    }
    this.processTimer = setTimer(function (): void {
      self.processTimer = null;
      self.processTick().then(function (): void {
        self.scheduleProcessTick(self.nextDelayMs('per-process'));
      }, function (e: Json): void {
        log.debug("Caught in Scheduler.scheduleProcessTick(): " +
                  ((e && e.message) || e));
        self.scheduleProcessTick(self.nextDelayMs('per-process'));
      });
    }, Math.max(0, delayMs));
    log.debug("Leaving Scheduler.scheduleProcessTick().");
  }

  /**
   * Runs every per-process job whose slot this process has not yet run, and
   * records each process's latest run in the store.
   *
   * @returns a promise that settles when done
   */
  async processTick(): Promise<void> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.processTick().");
    await this.refreshClock().catch(function (e: Json): void {
      log.debug("Caught in Scheduler.processTick(): " +
                ((e && e.message) || e));
    });
    const at = this.nowMs();
    const jobs = this.perProcessJobs();
    for (let i = 0; i < jobs.length; i++) {
      const job = jobs[i];
      const realmIds = self.realmIdsFor(job);
      for (let j = 0; j < realmIds.length; j++) {
        const realmId = realmIds[j];
        if (self.offReason(job, realmId)) {
          continue;
        }
        const slot = self.slotAt(job, at);
        const key = job.id + '|' + realmId;
        if (!slot || slot.slot === null ||
            self.processSlots.get(key) === slot.slot) {
          continue;
        }
        self.processSlots.set(key, slot.slot);
        await self.runInThisProcess(job, realmId, slot);
      }
    }
    log.debug("Leaving Scheduler.processTick().");
  }

  private async runInThisProcess(job: JobSpec, realmId: string,
                                 slot: Json): Promise<void> {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.runInThisProcess(). " + job.id);
    const me = this.who();
    const key = PROCESS_PREFIX + job.id + '|' + realmId + '|' +
                (me.node || me.host) + '|' + me.pid +
                // A worker THREAD shares the pid (#364): its thread id too.
                (WorkerChannel.inWorkerThread() ? '.' + WorkerChannel.id()
                                                : '');
    const startedAt = this.nowMs();
    const startedLocal = this.deps.now();
    const realm = realms.get(realmId) || realms.get(realms.DEFAULT_ID);
    let outcome: Json;
    // THE START AND END LINES (#2614): a per-process run runs here, so this
    // thread is where.
    const runWords = Scheduler.runWords('', job.id, realmId);
    const where = 'on node ' + me.nodeName + ', in ' + ThreadActivity.label();
    Scheduler.logRun(log, 'scheduler: per-process ' + runWords +
                     ' started ' + where + '.', -1);
    try {
      const result = await realms.run(realm, function (): Json {
        // Routine info from the body is debug (common/job_log.ts).
        return Scheduler.asJob(job, function (): Json {
          return job.run({
            realm: realmId, runId: key, trigger: 'schedule', params: null,
            requestedBy: '', requestedVia: '',
            stillOwner: function (): boolean {
              return !!self.started;
            },
            nowMs: function (): number {
              return self.nowMs();
            },
            log: log
          });
        }, realmId);
      });
      outcome = { state: 'succeeded', errorCode: '',
                  why: Scheduler.whyOf(result),
                  result: Scheduler.summaryOf(result) };
    } catch (e) {
      log.warn(errorCodes.tag('STS-SCHED-0015') + 'scheduler: the ' +
               'per-process job ' + job.id + ' failed in this process: ' +
               String((e && e.message) || e).replace(/\.+$/, '') + '.');
      outcome = { state: 'failed', errorCode: 'STS-SCHED-0015',
                  why: String((e && e.message) || e), result: null };
    }
    const tookMs = this.deps.now() - startedLocal;
    Scheduler.logRun(log, 'scheduler: per-process ' + runWords + ' ' +
                     outcome.state + ' ' + where + ': started ' +
                     new Date(startedAt).toISOString() + ', ran ' + tookMs +
                     ' ms.', tookMs);
    if (job.quiet) {
      const recordKey = job.id + '|' + realmId;
      const last = this.quietRecorded.get(recordKey);
      if (last && last.state === outcome.state &&
          this.deps.now() - last.at < QUIET_RECORD_MS) {
        log.debug("Leaving Scheduler.runInThisProcess(). Quiet: not " +
                  "recorded.");
        return;
      }
      this.quietRecorded.set(recordKey, { state: outcome.state,
                                          at: this.deps.now() });
    }
    this.writeRow(realms.DEFAULT_ID, Object.assign({
      runId: key, kind: 'process', jobId: job.id, realm: realmId,
      slot: slot.slot, dueAt: slot.startsAt, nextAt: slot.nextAt,
      trigger: 'schedule', node: me.node, nodeName: me.nodeName,
      host: me.host, pid: me.pid, worker: this.started === 'per-process',
      startedAt: startedAt, endedAt: this.nowMs(),
      durationMs: this.deps.now() - startedLocal, attempt: 0, fenceAt: 0
    }, outcome));
    log.debug("Leaving Scheduler.runInThisProcess().");
  }

  // -------------------------------------------------------------------------
  // MANUAL RUNS (#48's button, and every job's Run now). A queued row,
  // written by whichever process served the request, picked up by the leader
  // at its next tick — so it runs once, on the leader, wherever it was
  // asked. A second request for the same job and realm while one is queued
  // is the same run. Answers `{ ok, runId, run }` or `{ ok: false,
  // errorCode, why }`; the caller answers 202 or 400.
  // -------------------------------------------------------------------------
  /**
   * Queues a manual run for the leader to pick up at its next tick; a request
   * matching one already queued is that run.
   *
   * @param jobId - the job's id
   * @param opts - `realm` (for a realm-scoped job), `params`, `requestedBy`,
   *   `via`, `channel`, and `askedByOwner`, which a job with an `askedAt`
   *   needs
   * @returns `{ ok: true, runId, run }`, or `{ ok: false, errorCode, status,
   *   why }` for an unknown or off job, one not run by hand, or an unknown
   *   realm
   */
  requestRun(jobId: string, opts?: Json): Json {
    const { log, realms } = this.deps;
    log.debug("Entering Scheduler.requestRun(). " + jobId);
    const o = opts || {};
    const job = this.job(jobId);
    if (!job) {
      log.debug("Leaving Scheduler.requestRun(). Unknown job.");
      return { ok: false, errorCode: 'STS-SCHED-0004', status:
        HttpStatus.NOT_FOUND,
               why: 'No job "' + String(jobId) + '" is registered. The ' +
                    'jobs are ' + this.jobIds().join(', ') + '.' };
    }
    if (job.manual === false || job.kind === 'per-process') {
      log.debug("Leaving Scheduler.requestRun(). Not by hand.");
      return { ok: false, errorCode: 'STS-SCHED-0005', status:
        HttpStatus.BAD_REQUEST,
               why: job.id + ' runs on its schedule only' +
                    (job.kind === 'per-process'
                      ? ': it is a per-process job, which every process ' +
                        'runs for itself.' : '.') };
    }
    if (job.askedAt && o.askedByOwner !== true) {
      log.debug("Leaving Scheduler.requestRun(). Its owner's to ask.");
      return { ok: false, errorCode: 'STS-SCHED-0005', status:
        HttpStatus.BAD_REQUEST,
               why: job.id + ' is not run from here: ask for it at ' +
                    job.askedAt + '.' };
    }
    const realmId = job.scope === 'realm'
      ? String(o.realm || realms.DEFAULT_ID) : realms.DEFAULT_ID;
    if (job.scope === 'realm' && !realms.get(realmId)) {
      log.debug("Leaving Scheduler.requestRun(). Unknown realm.");
      return { ok: false, errorCode: 'STS-SCHED-0012', status:
        HttpStatus.BAD_REQUEST,
               why: 'There is no realm "' + realmId + '".' };
    }
    const off = this.offReason(job, realmId);
    if (off) {
      log.debug("Leaving Scheduler.requestRun(). Off.");
      return { ok: false, errorCode: 'STS-SCHED-0006', status:
        HttpStatus.BAD_REQUEST,
               why: job.id + ' is off: ' + off + '.' };
    }
    const params = o.params && typeof o.params === 'object' ? o.params : null;
    const paramsText = JSON.stringify(params);
    // The index of the rows a tick has to see (#623) holds every queued
    // manual run, so this is not a read of the realm's whole history either.
    let existing: Json = null;
    let waiting = 0;
    this.pending().forEach(function (pair: Json): void {
      const row = pair.row;
      if (pair.realm !== String(realmId || realms.DEFAULT_ID) ||
          row.kind !== 'run' || row.jobId !== job.id ||
          row.state !== 'queued') {
        return;
      }
      waiting += 1;
      if (!existing && JSON.stringify(row.params || null) === paramsText) {
        existing = row;
      }
    });
    if (existing) {
      log.debug("Leaving Scheduler.requestRun(). Already queued.");
      return { ok: true, runId: existing.runId, alreadyQueued: true,
               run: this.runView(existing) };
    }
    if (job.maxQueued && waiting >= job.maxQueued) {
      log.debug("Leaving Scheduler.requestRun(). Too many wait.");
      return { ok: false, errorCode: 'STS-SCHED-0025', status:
        HttpStatus.SERVICE_UNAVAILABLE,
               why: waiting + ' runs of ' + job.id + ' are already waiting ' +
                    'in this realm. Ask again when one has finished.' };
    }
    const row = this.writeRow(realmId, {
      runId: 'm-' + stsCrypto.randomBytes(12).toString('base64url'),
      kind: 'run', jobId: job.id, realm: realmId, slot: null,
      dueAt: this.nowMs(), trigger: 'manual', params: params,
      requestedBy: String(o.requestedBy || ''),
      requestedVia: String(o.via || ''), state: 'queued', attempt: 0,
      fenceAt: 0, queuedAt: this.nowMs()
    });
    this.deps.audit.record({
      action: 'scheduler.run', protocol: 'scheduler',
      channel: o.channel || 'console', actor: String(o.requestedBy || ''),
      target: job.id,
      // `automatic`: a run the service asked for itself (a data key's
      // encryptions reaching the rotation point, ASVS 5.0.0 11.3.4), which
      // nobody queued by hand.
      summary: 'A run of ' + job.id + ' was ' +
               (o.automatic ? 'requested automatically' : 'queued by hand') +
               (o.via ? (o.automatic ? ' by ' : ' at ') + o.via : '') + '.',
      detail: { runId: row.runId, realm: realmId }
    });
    log.debug("Leaving Scheduler.requestRun(). Queued " + row.runId + ".");
    return { ok: true, runId: row.runId, run: this.runView(row) };
  }

  // -------------------------------------------------------------------------
  // STEPPING DOWN (D10): a command row the leader obeys at its next tick —
  // wherever the request was answered, which behind a balancer is any node.
  // -------------------------------------------------------------------------
  /**
   * Queues a command asking the scheduler's leader to stand down, obeyed at its
   * next tick on whichever node leads.
   *
   * @param opts - `requestedBy`, `via` and `channel`
   * @returns `{ ok: true, command, leaderAtRequest }`, or `{ ok: false, ... }`
   *   when the service is not clustered
   */
  requestStepDown(opts?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Scheduler.requestStepDown().");
    const o = opts || {};
    if (!this.clustered()) {
      log.debug("Leaving Scheduler.requestStepDown(). Not clustered.");
      return { ok: false, errorCode: 'STS-SCHED-0010', status:
        HttpStatus.BAD_REQUEST,
               why: 'This service is not clustered, so there is no other ' +
                    'node to hand the scheduler to.' };
    }
    const leader = this.storeOf(realms.DEFAULT_ID).get(LEADER_KEY) || null;
    const row = this.writeRow(realms.DEFAULT_ID, {
      runId: COMMAND_PREFIX + stsCrypto.randomBytes(9).toString('base64url'),
      kind: 'command', command: 'step-down', state: 'queued',
      requestedBy: String(o.requestedBy || ''),
      requestedVia: String(o.via || ''), queuedAt: this.nowMs(),
      leaderAtRequest: leader ? { node: leader.node, pid: leader.pid,
                                  token: leader.token } : null,
      attempt: 0, fenceAt: 0
    });
    this.deps.audit.record({
      action: 'scheduler.step-down', protocol: 'scheduler',
      channel: o.channel || 'console', actor: String(o.requestedBy || ''),
      target: LEADER_LEASE,
      summary: 'The scheduler\'s leader was asked to stand down' +
               (o.via ? ' at ' + o.via : '') + '.',
      detail: { command: row.runId }
    });
    log.debug("Leaving Scheduler.requestStepDown().");
    return { ok: true, command: row.runId, leaderAtRequest:
             row.leaderAtRequest };
  }

  // Answers true when this process stood down, so the tick stops there.
  private async obeyCommands(): Promise<boolean> {
    const { log, cluster } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.obeyCommands().");
    // From the index (#623): this read the default realm's whole partition
    // — every service job's run history — at every tick.
    const queued: Json[] = this.pending().filter(function (pair: Json) {
      return pair.realm === realms.DEFAULT_ID && pair.row.kind === 'command';
    }).map(function (pair: Json): Json {
      return pair.row;
    });
    if (!queued.length) {
      log.debug("Leaving Scheduler.obeyCommands(). None.");
      return false;
    }
    queued.forEach(function (row: Json): void {
      self.writeRow(realms.DEFAULT_ID, Object.assign(row, {
        state: 'succeeded', endedAt: self.nowMs(),
        obeyedBy: self.who() }));
    });
    const answer = await cluster.stepDown(LEADER_LEASE);
    if (!answer || !answer.ok) {
      log.warn(errorCodes.tag('STS-SCHED-0014') + 'scheduler: asked to ' +
               'stand down, and could not (' +
               ((answer && (answer.why || answer.reason)) || 'no answer') +
               ').');
      log.debug("Leaving Scheduler.obeyCommands(). Could not.");
      return false;
    }
    log.info('scheduler: this process stood down as the scheduler\'s ' +
             'leader, as asked; another node takes it at its next heartbeat.');
    log.debug("Leaving Scheduler.obeyCommands(). Stood down.");
    return true;
  }

  // -------------------------------------------------------------------------
  // THE RUN HISTORY, BOUNDED PER JOB (#338).
  //
  // A run row is KEPT while any of these holds, and deleted otherwise:
  //
  //   * it is one of its job's last `scheduler.runHistoryCount` finished
  //     runs in its realm, or the LATEST of them whatever the setting says
  //     (a job that runs every ninety days still shows when it last ran);
  //   * it ended within `scheduler.runHistoryHours` — which is what keeps a
  //     FAILED run inside the window: nothing in the window is ever dropped
  //     to make room;
  //   * it is not finished: a queued or running row is never touched.
  //
  // Whichever of the first two keeps more, per job — the owner's rule on
  // #338. A run of a job no process here registers (a build that dropped
  // it) keeps only the time rule: there is no job to show a latest run for.
  // A command row goes once finished and past the window; a per-process
  // row once it has not been written for the window or three of its
  // intervals, whichever is longer (a process that stopped leaves its row
  // behind, keyed by its pid); the leader's row never. And a row in the
  // default realm's partition that names a realm no longer defined — a
  // per-process realm job's row — goes whatever its age: that is the
  // orphan half of the sweep.
  //
  // It is a CLUSTER job, `scheduler.history`, every HISTORY_PURGE_MS. The
  // deletes are journalled like any other write, so every process drops the
  // rows from memory as it applies them; they go in batches of
  // HISTORY_BATCH, the job waiting for each to be written down before the
  // next, and at most HISTORY_MAX_BATCHES a run. What a run leaves is the
  // next run's.
  //
  // THE START DOES NOT RESTORE AN EXPIRING ROW (#883). A finished interval
  // run carries an expiry (`expiryOf()`), the front's restore leaves it in
  // the table, and this job only walks the rows the process holds. The
  // table's bound for that history is the expiry — the slack past the later
  // of the time bound and (count + 1) intervals — and the minted expiry
  // purge is what deletes it. A row with no expiry (a manual or cron run,
  // the leader's, a process row, a run written before #338) is what this
  // walk trims. The purge still PINS a kept row whose expiry is within
  // PIN_AHEAD_MS — rewrites it with `keepUntil` a day ahead — when a job
  // stopped running, or a bound was raised after the row was written.
  // -------------------------------------------------------------------------
  private historyBounds(): Json {
    const { log } = this.deps;
    log.debug("Entering Scheduler.historyBounds().");
    const count = this.setting('scheduler.runHistoryCount');
    const hours = this.setting('scheduler.runHistoryHours');
    log.debug("Leaving Scheduler.historyBounds().");
    return { count: count >= 1 ? Math.floor(count) : 1,
             keepMs: hours > 0 ? hours * 3600000 : 0 };
  }

  // The interval a per-process row is rewritten at, at the least.
  private processEveryMs(job: JobSpec): number {
    const { log } = this.deps;
    log.debug("Entering Scheduler.processEveryMs().");
    log.debug("Leaving Scheduler.processEveryMs().");
    return job.quiet ? Math.max(QUIET_RECORD_MS, this.intervalMs(job))
      : (this.intervalMs(job) || this.tickMs());
  }

  // The instant a row ended, for every rule here. A HOT PATH — once per row
  // of every flush and every purge — so no Entering/Leaving pair.
  private static endedOf(row: Json): number {
    return Number(row.endedAt) || Number(row.queuedAt) ||
           Number(row.updatedAt) || 0;
  }

  /**
   * The instant after which a run-store row is past every bound the history
   * purge keeps, for the store's `expiresAt` hook (#333): a start does not
   * read it back. Never earlier than the purge would delete it, give or take
   * the pinning `purgeHistory()` does for a job that stopped running.
   *
   * @param row - the stored row
   * @returns epoch milliseconds, or null for a row that does not expire —
   *   the leader's, a process row, a queued or running one, one of a job
   *   not registered here, one of a job with no interval
   */
  expiryOf(row: Json): number | null {
    // A HOT PATH: every row a flush writes. No Entering/Leaving pair.
    if (!row || typeof row !== 'object') {
      return null;
    }
    const pinned = Number(row.keepUntil) || 0;
    const ended = Scheduler.endedOf(row);
    const bounds = this.historyBounds();
    let at: number | null = null;
    if (row.kind === 'command') {
      at = row.state === 'queued' || !ended ? null
        : ended + bounds.keepMs + EXPIRY_SLACK_MS;
    } else if (row.kind === 'process') {
      // #883: one row per process. A non-null expiry would leave it out of
      // the front's restore, and the page would show no process until the
      // job ran again. The history walk still deletes a stale one.
      at = null;
    } else if (row.kind === 'run' && FINAL.indexOf(row.state) >= 0 &&
               ended) {
      const job = this.jobs.get(String(row.jobId));
      const every = job && !job.manualOnly && !job.cron
        ? this.intervalMs(job) : 0;
      // The count rule lets the row go once `count` newer runs have ended,
      // which a job on its schedule does in (count + 1) intervals at the
      // soonest; a manual run only makes that sooner, which keeps longer.
      at = every > 0 ? ended + Math.max(bounds.keepMs,
                                        (bounds.count + 1) * every) +
                       EXPIRY_SLACK_MS : null;
    }
    if (at === null) {
      return null;
    }
    return Math.max(at, pinned);
  }

  // What the purge would do now, without doing it: `{ deletes, pins, sheds }`,
  // each a list of `{ realm, key, row }`. A shed row is kept without its
  // whole answer.
  private historyPlan(now: number): Json {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.historyPlan().");
    const bounds = this.historyBounds();
    const deletes: Json[] = [];
    const pins: Json[] = [];
    const sheds: Json[] = [];
    const defined = new Set<string>(realms.list().map(function (r: Json) {
      return String(r.id);
    }));
    // A HOT PATH, once per kept row: no Entering/Leaving pair.
    const keep = function (realmId: string, key: string, row: Json): void {
      const expiry = self.expiryOf(row);
      if (expiry !== null && expiry < now + PIN_AHEAD_MS) {
        pins.push({ realm: realmId, key: key, row: row });
      }
    };
    defined.forEach(function (realmId: string): void {
      const byJob = new Map<string, Json[]>();
      self.storeOf(realmId).forEach(function (row: Json, key: string): void {
        if (!row || row.kind === 'leader' || key === LEADER_KEY) {
          return;
        }
        const ended = Scheduler.endedOf(row);
        // THE ORPHANS: a row naming a realm that is gone.
        if (row.realm && !defined.has(String(row.realm)) &&
            (row.kind === 'process' || FINAL.indexOf(row.state) >= 0)) {
          deletes.push({ realm: realmId, key: key, row: row });
          return;
        }
        if (row.kind === 'command') {
          if (row.state !== 'queued' && now - ended > bounds.keepMs) {
            deletes.push({ realm: realmId, key: key, row: row });
          } else {
            keep(realmId, key, row);
          }
          return;
        }
        if (row.kind === 'process') {
          const job = self.jobs.get(String(row.jobId));
          const window = job ? Math.max(bounds.keepMs,
                                        3 * self.processEveryMs(job))
            : bounds.keepMs;
          if (now - ended > window) {
            deletes.push({ realm: realmId, key: key, row: row });
          } else {
            keep(realmId, key, row);
          }
          return;
        }
        if (row.kind !== 'run' || FINAL.indexOf(row.state) < 0) {
          return;
        }
        const group = String(row.jobId) + '|' + String(row.realm || realmId);
        if (!byJob.has(group)) {
          byJob.set(group, []);
        }
        byJob.get(group).push({ key: key, row: row, ended: ended });
      });
      byJob.forEach(function (rows: Json[]): void {
        rows.sort(function (a: Json, b: Json): number {
          return (b.ended - a.ended) ||
                 ((Number(b.row.updatedAt) || 0) -
                  (Number(a.row.updatedAt) || 0));
        });
        const registered = self.jobs.has(String(rows[0].row.jobId));
        rows.forEach(function (one: Json, i: number): void {
          const byCount = registered && i < bounds.count;
          const byTime = now - one.ended <= bounds.keepMs;
          if (byCount || byTime) {
            keep(realmId, one.key, one.row);
            if (one.row.answer && (i >= ANSWERS_KEPT ||
                                   now - one.ended > ANSWER_KEPT_MS)) {
              sheds.push({ realm: realmId, key: one.key, row: one.row });
            }
          } else {
            deletes.push({ realm: realmId, key: one.key, row: one.row });
          }
        });
      });
    });
    log.debug("Leaving Scheduler.historyPlan(). " + deletes.length +
              " to delete, " + pins.length + " to pin, " + sheds.length +
              " to shed.");
    return { deletes: deletes, pins: pins, sheds: sheds };
  }

  /**
   * Deletes the run history past its bound — per job, the last
   * `scheduler.runHistoryCount` runs or the last `scheduler.runHistoryHours`,
   * whichever keeps more, and always the latest — with the rows that name a
   * removed realm, in batches written down one at a time; and pins a kept
   * row whose expiry is near. It also takes the whole answer off a kept row
   * once it is past its own bound (#1651). The body of the
   * `scheduler.history` job.
   *
   * @param opts - `at`, the instant (now by default); `stillOwner()`, asked
   *   between batches; `batch` and `maxBatches`, for a test
   * @returns a promise of `{ removed, orphaned, pinned, shed, more, batches }`
   */
  async purgeHistory(opts?: Json): Promise<Json> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.purgeHistory().");
    const o = opts || {};
    const now = Number(o.at) || this.nowMs();
    const batch = Number(o.batch) > 0 ? Number(o.batch) : HISTORY_BATCH;
    const maxBatches = Number(o.maxBatches) > 0 ? Number(o.maxBatches)
      : HISTORY_MAX_BATCHES;
    const stillOwner = typeof o.stillOwner === 'function' ? o.stillOwner
      : function (): boolean { return true; };
    const settle = this.deps.settle || function (): Promise<Json> {
      return Promise.resolve(null);
    };
    const plan = this.historyPlan(now);
    const defined = new Set<string>(this.deps.realms.list().map(
      function (r: Json): string { return String(r.id); }));
    const out = { removed: 0, orphaned: 0, pinned: 0, shed: 0, more: false,
                  batches: 0 };
    let next = 0;
    while (next < plan.deletes.length) {
      if (out.batches >= maxBatches || !stillOwner()) {
        out.more = true;
        break;
      }
      const slice = plan.deletes.slice(next, next + batch);
      next += slice.length;
      out.batches += 1;
      slice.forEach(function (one: Json): void {
        self.storeOf(one.realm).delete(one.key);
        out.removed += 1;
        if (one.row.realm && !defined.has(String(one.row.realm))) {
          out.orphaned += 1;
        }
      });
      // ONE BATCH PER FLUSH: what was journalled is written down before the
      // next batch is, so no transaction carries the whole backlog.
      await settle();
    }
    // THE PINS, bounded like a batch: rare by construction (see above).
    plan.pins.slice(0, batch).forEach(function (one: Json): void {
      if (!stillOwner()) {
        return;
      }
      self.writeRow(one.realm, Object.assign({}, one.row, {
        keepUntil: now + PIN_FOR_MS }));
      out.pinned += 1;
    });
    // THE ANSWERS, bounded like a batch too. The row stays.
    plan.sheds.slice(0, batch).forEach(function (one: Json): void {
      if (!stillOwner()) {
        return;
      }
      const lighter = Object.assign({}, self.storeOf(one.realm).get(one.key) ||
                                        one.row);
      delete lighter.answer;
      self.writeRow(one.realm, lighter);
      out.shed += 1;
    });
    if (out.pinned || out.shed) {
      await settle();
    }
    log.debug("Leaving Scheduler.purgeHistory(). " + out.removed +
              " removed, " + out.pinned + " pinned, " + out.shed + " shed.");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE REPORT, which /admin/scheduler draws and GET /admin-api/scheduler
  // answers field for field. Read from the STORE, with the next run worked
  // out from the DATABASE's clock, so every process on every node draws the
  // same figures. `realmId` confines it to one realm's realm-scoped rows (a
  // realm administrator's view), with the service jobs shown read-only.
  // -------------------------------------------------------------------------
  /**
   * Builds the report `/admin/scheduler` draws and the API answers: the
   * leader, every job's view, recent runs and queued commands, read from the
   * store on the database's clock.
   *
   * @param opts - `realm` confines it to one realm's realm-scoped rows; also
   *   the filters of recentRuns(); `pageJobs(total, everyJobId)` and
   *   `pageRuns(total)`, each answering `{ offset, perPage }`, name the
   *   slice of each list to build (#1766), and without them every row is
   * @returns a promise of the report
   */
  async status(opts?: Json): Promise<Json> {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.status().");
    const o = opts || {};
    await this.refreshClock().catch(function (e: Json): void {
      log.debug("Caught in Scheduler.status(): " + ((e && e.message) || e));
    });
    const at = this.nowMs();
    const onlyRealm = o.realm ? String(o.realm) : '';
    const leaderRow = this.storeOf(realms.DEFAULT_ID).get(LEADER_KEY) || null;
    const leader = await this.leaderView(leaderRow, at);
    // THE ROWS ARE LISTED, THEN PAGED, THEN BUILT (#1766, 2026-11-14). A
    // job view reads that job's run rows in its realm, so building every
    // (job, realm) pair and slicing afterwards cost every realm's store once
    // per job for one page of fifty: 13 s a walk in run 29, with the realms
    // the suite leaves standing. The pairs are cheap to list; with a
    // `pageJobs(total, everyJobId)` the caller says which slice it answers
    // and only those views are built, and the realm stores they need are
    // read once each (`runsByJob`). Without one, every pair, as before.
    const pairs: Array<{ job: JobSpec; realmId: string }> = [];
    const everyJobId: string[] = [];
    const seenJob = new Set<string>();
    this.jobIds().forEach(function (id: string): void {
      const job = self.jobs.get(id);
      const realmIds = self.realmIdsFor(job).filter(function (r: string) {
        return !onlyRealm || job.scope === 'service' || r === onlyRealm;
      });
      realmIds.forEach(function (realmId: string): void {
        pairs.push({ job: job, realmId: realmId });
        if (!seenJob.has(job.id)) {
          seenJob.add(job.id);
          everyJobId.push(job.id);
        }
      });
    });
    let shownPairs = pairs;
    if (typeof o.pageJobs === 'function') {
      const asked = o.pageJobs(pairs.length, everyJobId) || {};
      const from = Math.max(0, Number(asked.offset) || 0);
      shownPairs = pairs.slice(from, from + Math.max(0, Number(asked.perPage)
                                                    || 0));
    }
    const runsByJob = new Map<string, Map<string, Json[]>>();
    const jobs: Json[] = shownPairs.map(function (pair): Json {
      return self.jobView(pair.job, pair.realmId, at, leader, onlyRealm,
                          runsByJob);
    });
    // The runs likewise: listed and ordered from the rows, paged by
    // `pageRuns(total)`, and only the rows shown turned into views.
    const runRows = await this.recentRunRows(o, at);
    let shownRuns = runRows;
    if (typeof o.pageRuns === 'function') {
      const asked = o.pageRuns(runRows.length) || {};
      const from = Math.max(0, Number(asked.offset) || 0);
      shownRuns = runRows.slice(from, from + Math.max(0, Number(asked.perPage)
                                                      || 0));
    }
    const runs = shownRuns.map(function (row: Json): Json {
      return self.runView(row);
    });
    const out = {
      generatedAt: new Date(at).toISOString(),
      nowMs: at,
      clock: this.clockSource(),
      answeredBy: this.who(),
      leader: leader,
      tickS: this.setting('scheduler.tickS'),
      enabled: !!this.deps.config.value('scheduler.enabled'),
      unknownDisabledIds: this.disabledIds().filter(function (id: string) {
        return !self.jobs.has(id);
      }),
      jobs: jobs,
      runs: runs,
      commands: this.commandViews()
    };
    log.debug("Leaving Scheduler.status(). " + jobs.length + " row(s).");
    return out;
  }

  private clockSource(): string {
    const { log } = this.deps;
    log.debug("Entering Scheduler.clockSource().");
    let source = sentence(SENTENCES.clockProcess);
    try {
      const persistence = require('../persistence/persistence');
      const store = persistence.clusterStore && persistence.clusterStore();
      if (store && typeof store.clusterClock === 'function') {
        source = sentence(SENTENCES.clockDatabase);
      }
    } catch (e) {
      log.debug("Caught in Scheduler.clockSource(): " + ((e && e.message) ||
                                                           e));
    }
    log.debug("Leaving Scheduler.clockSource().");
    return source;
  }

  private async leaderView(row: Json, at: number): Promise<Json> {
    const { log, cluster } = this.deps;
    log.debug("Entering Scheduler.leaderView().");
    const clustered = this.clustered();
    let lease: Json = null;
    if (clustered) {
      try {
        const state = await cluster.state();
        lease = ((state && state.leases) || []).filter(function (l: Json) {
          return l.name === LEADER_LEASE;
        })[0] || null;
      } catch (e) {
        log.debug("Caught in Scheduler.leaderView(): " + ((e && e.message) ||
                                                           e));
      }
    }
    const me = this.who();
    const view: Json = {
      clustered: clustered,
      known: !!row,
      node: row ? row.node : '',
      nodeName: row ? row.nodeName : '',
      host: row ? row.host : '',
      pid: row ? row.pid : null,
      since: row && row.since ? new Date(row.since).toISOString() : null,
      token: lease ? Number(lease.token) : (row ? row.token : 0),
      leaseHolder: lease ? lease.holder : '',
      leaseAcquiredAt: lease && lease.acquiredAt
        ? new Date(Number(lease.acquiredAt)).toISOString() : null,
      leaseExpiresAt: lease && lease.expiresAt
        ? new Date(Number(lease.expiresAt)).toISOString() : null,
      lastTickAt: row && row.lastTickAt
        ? new Date(row.lastTickAt).toISOString() : null,
      lastTickAgoMs: row && row.lastTickAt ? Math.max(0, at - row.lastTickAt)
        : null,
      thisProcess: !!row && row.pid === me.pid &&
                   String(row.node || '') === String(me.node || '') &&
                   this.leading,
      live: !!row && row.lastTickAt &&
            at - row.lastTickAt <= Math.max(3 * this.tickMs(),
                                            OVERDUE_FLOOR_MS)
    };
    log.debug("Leaving Scheduler.leaderView().");
    return view;
  }

  // Every run row of one job in one realm, newest first. A finished
  // interval body is not resident (#883); `latestRun` keeps one of it so
  // lastRun does not depend on the page's window.
  //
  // `byRealm` (#1766): a report's index of each realm's run rows by job,
  // filled the first time a realm is asked, so a page of views reads each
  // realm's store once rather than once per job. The rows are in the
  // store's order either way, so the answer is the same.
  private runsOf(jobId: string, realmId: string,
                 byRealm?: Map<string, Map<string, Json[]>>): Json[] {
    const { log } = this.deps;
    log.debug("Entering Scheduler.runsOf().");
    let out: Json[] = [];
    const seen = new Set<string>();
    if (byRealm) {
      let index = byRealm.get(realmId);
      if (!index) {
        const built = new Map<string, Json[]>();
        this.storeOf(realmId).forEach(function (row: Json): void {
          if (row && (row.kind === 'run') && row.realm === realmId) {
            const key = String(row.jobId);
            const list = built.get(key);
            if (list) {
              list.push(row);
            } else {
              built.set(key, [row]);
            }
          }
        });
        byRealm.set(realmId, built);
        index = built;
      }
      out = (index.get(String(jobId)) || []).filter(function (row: Json) {
        return row.jobId === jobId;
      });
      out.forEach(function (row: Json): void {
        seen.add(String(row.runId));
      });
    } else {
      this.storeOf(realmId).forEach(function (row: Json): void {
        if (row && (row.kind === 'run') && row.jobId === jobId &&
            row.realm === realmId) {
          out.push(row);
          seen.add(String(row.runId));
        }
      });
    }
    const latest = this.latestRun.get(String(jobId) + '|' +
                                       String(realmId));
    if (latest && !seen.has(String(latest.runId))) {
      out.push(latest);
    }
    out.sort(function (a: Json, b: Json): number {
      return (Number(b.startedAt) || Number(b.queuedAt) || 0) -
             (Number(a.startedAt) || Number(a.queuedAt) || 0);
    });
    log.debug("Leaving Scheduler.runsOf(). " + out.length + ".");
    return out;
  }

  private jobView(job: JobSpec, realmId: string, at: number, leader: Json,
                  onlyRealm: string,
                  byRealm?: Map<string, Map<string, Json[]>>): Json {
    const { log } = this.deps;
    log.debug("Entering Scheduler.jobView(). " + job.id + " " + realmId);
    const off = this.offReason(job, realmId);
    const view: Json = {
      id: job.id, title: job.title, describe: job.describe,
      owner: job.owner, kind: job.kind, scope: job.scope, realm: realmId,
      readOnly: !!onlyRealm && job.scope === 'service',
      schedule: {
        text: this.scheduleText(job),
        everyMs: job.cron || job.manualOnly ? null : this.intervalMs(job),
        setting: job.everySetting || null,
        cron: job.cron || null,
        manualOnly: !!job.manualOnly
      },
      state: off ? 'off' : 'enabled',
      offReason: off || null,
      manual: job.manual !== false && job.kind !== 'per-process' &&
        !job.askedAt,
      timeoutMs: this.timeoutMsOf(job),
      // Where a cluster run's body goes (#408): a request worker, or the
      // front process with the reason its owner gave.
      runsOn: job.kind === 'per-process' ? 'every-process'
        : (job.onFront || this.notInWorkers.has(job.id) ? 'front'
          : 'worker'),
      onFront: job.onFront || (this.notInWorkers.has(job.id)
        ? 'not registered in the request workers' : null),
      nice: Number(job.nice) || 0
    };
    if (job.kind === 'per-process') {
      view.processes = this.processViews(job, realmId, at);
      view.lastRun = null;
      view.running = null;
      view.queued = [];
      const next = this.slotAt(job, at);
      view.nextRunAt = off || !next ? null : new Date(next.nextAt)
        .toISOString();
      view.nextRunInMs = off || !next ? null : Math.max(0, next.nextAt - at);
      view.nextRunState = off ? 'off' : (next ? 'scheduled' : 'manual-only');
      log.debug("Leaving Scheduler.jobView(). Per-process.");
      return view;
    }
    const runs = this.runsOf(job.id, realmId, byRealm);
    const finished = runs.filter(function (row: Json): boolean {
      return FINAL.indexOf(row.state) >= 0;
    });
    const running = runs.filter(function (row: Json): boolean {
      return row.state === 'running';
    })[0] || null;
    const queued = runs.filter(function (row: Json): boolean {
      return row.state === 'queued' && row.trigger === 'manual';
    });
    view.lastRun = finished.length ? this.runView(finished.sort(
      function (a: Json, b: Json): number {
        return (Number(b.endedAt) || 0) - (Number(a.endedAt) || 0);
      })[0]) : null;
    view.running = running ? this.runView(running) : null;
    view.queued = queued.map(this.runView.bind(this));
    this.nextRunOf(job, realmId, at, leader, view, off);
    log.debug("Leaving Scheduler.jobView().");
    return view;
  }

  // THE NEXT RUN, and the one word that says what kind of figure it is.
  private nextRunOf(job: JobSpec, realmId: string, at: number, leader: Json,
                    view: Json, off: string): void {
    const { log } = this.deps;
    log.debug("Entering Scheduler.nextRunOf().");
    view.nextRunAt = null;
    view.nextRunInMs = null;
    // The pair is set together and cleared together: a reason without the
    // time it explains would be a stale sentence on a job that is not late.
    view.overdueSince = null;
    view.overdueWhy = null;
    if (off) {
      view.nextRunState = 'off';
      log.debug("Leaving Scheduler.nextRunOf(). Off.");
      return;
    }
    if (view.queued.length) {
      view.nextRunState = 'queued';
      view.nextRunAt = new Date(Number(view.queued[0].queuedAtMs) || at)
        .toISOString();
      view.nextRunInMs = 0;
      log.debug("Leaving Scheduler.nextRunOf(). Queued.");
      return;
    }
    const slot = this.slotAt(job, at);
    if (!slot) {
      view.nextRunState = 'manual-only';
      log.debug("Leaving Scheduler.nextRunOf(). On demand only.");
      return;
    }
    const currentId = slot.slot === null ? null
      : this.runIdFor(job, realmId, slot.slot);
    const current = currentId ? this.storeOf(realmId).get(currentId) : null;
    // A finished interval body is not in the map (#883). The tick already
    // learnt this slot, so the next run is the next slot, not an overdue one.
    const knownFinished = !current && !!currentId &&
      this.finishedSlots.has(currentId);
    if (slot.slot === null || knownFinished ||
        (current && current.state !== 'queued')) {
      view.nextRunState = current && current.state === 'running'
        ? 'running' : 'scheduled';
      view.nextRunAt = slot.nextAt === null ? null
        : new Date(slot.nextAt).toISOString();
      view.nextRunInMs = slot.nextAt === null ? null
        : Math.max(0, slot.nextAt - at);
      log.debug("Leaving Scheduler.nextRunOf(). Scheduled.");
      return;
    }
    // Due in this slot and not run yet.
    view.nextRunAt = new Date(slot.startsAt).toISOString();
    view.nextRunInMs = 0;
    const late = at - slot.startsAt;
    if (late > Math.max(3 * this.tickMs(), OVERDUE_FLOOR_MS)) {
      view.nextRunState = 'overdue';
      view.overdueSince = new Date(slot.startsAt).toISOString();
      view.overdueWhy = leader && leader.live
        ? sentence(SENTENCES.overdueTicking)
        : sentence(SENTENCES.overdueSilent,
                   { since: leader && leader.lastTickAt ||
                            PARAMS.sinceStart });
    } else {
      view.nextRunState = 'due';
    }
    log.debug("Leaving Scheduler.nextRunOf(). " + view.nextRunState + ".");
  }

  // A run row's instant as `runView()` writes it: the ISO text, or null for
  // no instant. One function, so the order recentRunRows() sorts the rows in
  // is the order of the views' own text. Called per row; no log pair.
  /**
   * Answers a stored instant as `runView()` writes it.
   *
   * @param ms - milliseconds since the epoch, or anything falsy
   * @returns the ISO text, or null
   */
  static isoOf(ms: Json): string | null {
    return Number(ms) ? new Date(Number(ms)).toISOString() : null;
  }

  /**
   * Returns a run row as the page and the API show it, times as ISO strings.
   *
   * @param row - the stored row
   * @returns the view
   */
  runView(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Scheduler.runView().");
    const iso = Scheduler.isoOf;
    const out = {
      runId: row.runId, jobId: row.jobId || null, realm: row.realm || null,
      trigger: row.trigger || 'schedule', state: row.state,
      attempt: Number(row.attempt) || 0, fenceAt: Number(row.fenceAt) || 0,
      node: row.node || '', nodeName: row.nodeName || '', host: row.host || '',
      pid: row.pid || null, worker: !!row.worker,
      dueAt: iso(row.dueAt), queuedAt: iso(row.queuedAt),
      queuedAtMs: Number(row.queuedAt) || null,
      startedAt: iso(row.startedAt), endedAt: iso(row.endedAt),
      durationMs: row.durationMs === undefined ? null
        : Number(row.durationMs),
      requestedBy: row.requestedBy || '', requestedVia: row.requestedVia || '',
      params: row.params || null, takenOver: !!row.takenOver,
      abandonedOf: row.abandonedOf || null,
      // Where its body ran and how long it was held for load (#408): rows
      // written before #408 carry neither, and read as the front and none.
      ranIn: row.ranIn || (row.kind === 'run' ? 'front' : null),
      deferredMs: Number(row.deferredMs) || 0,
      errorCode: row.errorCode || '', why: row.why || '',
      result: row.result === undefined ? null : row.result
    };
    log.debug("Leaving Scheduler.runView().");
    return out;
  }

  private processViews(job: JobSpec, realmId: string, at: number): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.processViews().");
    const out: Json[] = [];
    this.storeOf(realms.DEFAULT_ID).forEach(function (row: Json): void {
      if (row && row.kind === 'process' && row.jobId === job.id &&
          row.realm === realmId) {
        const view: Json = self.runView(row);
        view.nextRunAt = row.nextAt ? new Date(row.nextAt).toISOString()
          : null;
        view.nextRunInMs = row.nextAt ? Math.max(0, row.nextAt - at) : null;
        // A process that has not run since two slots ago has probably gone
        // — or, for a QUIET job, which is recorded once a minute while its
        // outcome holds, since two of those.
        const every = job.quiet ? QUIET_RECORD_MS
          : (self.intervalMs(job) || self.tickMs());
        view.stale = at - (Number(row.endedAt) || 0) > 2 * every +
                     2 * self.tickMs();
        out.push(view);
      }
    });
    out.sort(function (a: Json, b: Json): number {
      return String(a.nodeName + a.pid).localeCompare(String(b.nodeName +
                                                             b.pid));
    });
    log.debug("Leaving Scheduler.processViews(). " + out.length + ".");
    return out;
  }

  private commandViews(): Json[] {
    const { log } = this.deps;
    log.debug("Entering Scheduler.commandViews().");
    const out: Json[] = [];
    this.storeOf(realms.DEFAULT_ID).forEach(function (row: Json): void {
      if (row && row.kind === 'command') {
        out.push({ id: row.runId, command: row.command, state: row.state,
                   requestedBy: row.requestedBy || '',
                   queuedAt: row.queuedAt
                     ? new Date(row.queuedAt).toISOString() : null,
                   endedAt: row.endedAt
                     ? new Date(row.endedAt).toISOString() : null,
                   leaderAtRequest: row.leaderAtRequest || null,
                   obeyedBy: row.obeyedBy || null });
      }
    });
    out.sort(function (a: Json, b: Json): number {
      return String(b.queuedAt).localeCompare(String(a.queuedAt));
    });
    log.debug("Leaving Scheduler.commandViews().");
    return out.slice(0, 20);
  }

  // Whether a run row passes the page's filters. `partition` is the realm
  // whose map held it; a window row is filtered as its own realm.
  private acceptsRun(row: Json, partition: string, o: Json): boolean {
    const { log, realms } = this.deps;
    log.debug("Entering Scheduler.acceptsRun().");
    let ok = true;
    if (!row || row.kind !== 'run') {
      ok = false;
    } else if (o.realm && partition !== String(o.realm) &&
               partition !== realms.DEFAULT_ID) {
      ok = false;
    } else if (o.realm && partition === realms.DEFAULT_ID &&
               String(o.realm) !== realms.DEFAULT_ID) {
      const job = this.jobs.get(row.jobId);
      if (job && job.scope === 'realm') {
        ok = false;
      }
    }
    if (ok && o.job && row.jobId !== String(o.job)) {
      ok = false;
    }
    if (ok && o.outcome && row.state !== String(o.outcome)) {
      ok = false;
    }
    log.debug("Leaving Scheduler.acceptsRun(). " + ok);
    return ok;
  }

  // The realms the newest-window read asks. A filter names that realm and
  // the default one, which holds the service jobs.
  private newestRealmIds(o: Json): string[] {
    const { log, realms } = this.deps;
    log.debug("Entering Scheduler.newestRealmIds().");
    const all = realms.list().map(function (realm: Json): string {
      return String(realm.id);
    });
    let ids = all;
    if (o.realm) {
      const want = String(o.realm);
      ids = all.filter(function (id: string): boolean {
        return id === want || id === realms.DEFAULT_ID;
      });
      if (!ids.length) {
        ids = [want];
      }
    }
    log.debug("Leaving Scheduler.newestRealmIds(). " + ids.length + ".");
    return ids;
  }

  // Recent runs, newest first, filtered by job, realm and outcome.
  // With no newest reader — a test, or minted persistence off — the list is
  // every resident row, uncapped, which is the whole history there. With
  // one, the resident rows win by id over a bounded window, and the page
  // draws at most NEWEST_WINDOW. The window is not written into the map.
  //
  // A JOB FILTER READS THAT JOB'S OWN SLOTS (2026-11-14). The newest window
  // is twenty rows a realm across EVERY job, and the filter was applied to
  // it afterwards, so in the default realm — where the one-second and
  // two-second service jobs fill those twenty rows within seconds — a
  // thirty-second job was almost never in it. Since #883 a finished
  // interval run is not resident (the leader drops the body it wrote once
  // the flush has it, a follower is never handed one), so the window was
  // all `?job=authn.session-expiry` had: run 28's cluster crash takeover
  // found no succeeded run of it on the new leader four seconds after it
  // took over (step 3, `tests/tools/scheduler-takeover.js`), and from #883
  // on the step had passed on two lucky slots where it once saw a hundred.
  // A run's id is its slot's (`runIdFor()`), so the job's last slots are
  // read by id, one batch per realm, beside the window.
  /**
   * Returns recent runs, newest first.
   *
   * @param opts - filters: `realm`, `job` and `outcome`
   * @param at - the instant by the database's clock whose slots a job
   *   filter reads back from; now when omitted
   * @returns a promise of the runs' views
   */
  async recentRuns(opts: Json, at?: number): Promise<Json[]> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.recentRuns().");
    const rows = await this.recentRunRows(opts, at);
    log.debug("Leaving Scheduler.recentRuns(). " + rows.length + ".");
    return rows.map(function (row: Json): Json {
      return self.runView(row);
    });
  }

  // THE ROWS recentRuns() ANSWERS, in its order, before any becomes a view
  // (#1766): the report pages these and builds the views of one page. The
  // order is the views' own — newest by the ISO text of `startedAt`, else
  // `queuedAt`, as `runView()` writes them — read from the row.
  private async recentRunRows(opts: Json, at?: number): Promise<Json[]> {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.recentRunRows().");
    const o = opts || {};
    const byId = new Map<string, Json>();
    realms.list().forEach(function (realm: Json): void {
      const id = String(realm.id);
      if (o.realm && id !== String(o.realm) && id !== realms.DEFAULT_ID) {
        return;
      }
      self.storeOf(id).forEach(function (row: Json): void {
        if (!self.acceptsRun(row, id, o)) {
          return;
        }
        byId.set(String(row.runId), row);
      });
    });
    let windowed = false;
    const newest = this.deps.newestRuns;
    if (typeof newest === 'function') {
      try {
        const extra = await newest(this.newestRealmIds(o), NEWEST_PER_REALM);
        if (Array.isArray(extra)) {
          windowed = true;
          extra.forEach(function (row: Json): void {
            if (!row || !row.runId || byId.has(String(row.runId))) {
              return;
            }
            const partition = String(row.realm || realms.DEFAULT_ID);
            if (!self.acceptsRun(row, partition, o)) {
              return;
            }
            byId.set(String(row.runId), row);
          });
        }
      } catch (e) {
        // The list was not read. The resident rows are what the page shows,
        // uncapped, rather than an empty window that reads as no history.
        log.debug("Caught in Scheduler.recentRunRows(): " +
                  ((e && e.message) || e));
        windowed = false;
      }
    }
    if (await this.jobSlotRuns(o, Number(at) || this.nowMs(), byId)) {
      windowed = true;
    }
    // Each key worked out once, not once per comparison; the sort is
    // stable, so rows with one key keep the order they were gathered in.
    const keyed = Array.from(byId.values()).map(function (row: Json): Json {
      return { row: row,
               key: String(Scheduler.isoOf(row.startedAt) ||
                           Scheduler.isoOf(row.queuedAt) || '') };
    });
    keyed.sort(function (a: Json, b: Json): number {
      return b.key.localeCompare(a.key);
    });
    const out = keyed.map(function (one: Json): Json {
      return one.row;
    });
    const shown = windowed ? out.slice(0, NEWEST_WINDOW) : out;
    log.debug("Leaving Scheduler.recentRunRows(). " + shown.length + ".");
    return shown;
  }

  // The filtered job's last JOB_SLOTS_PER_REALM interval slots, read by id
  // from the durable store into `byId` (see recentRuns()). Nothing for no
  // job filter, a job not registered here, a per-process, cron or manual
  // job (their finished rows carry no expiry and are resident), or no
  // reader. Answers whether any read reached a store, so the caller caps
  // the list. A failed read is that realm's loss only. Not cached.
  private async jobSlotRuns(o: Json, at: number,
                            byId: Map<string, Json>): Promise<boolean> {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.jobSlotRuns().");
    const read = this.deps.readRuns;
    const job = o.job ? this.jobs.get(String(o.job)) : null;
    if (!job || typeof read !== 'function' || job.kind === 'per-process' ||
        job.cron || job.manualOnly) {
      log.debug("Leaving Scheduler.jobSlotRuns(). Nothing to read.");
      return false;
    }
    const slot = this.slotAt(job, at);
    if (!slot || slot.slot === null || !(Number(slot.slot) >= 0)) {
      log.debug("Leaving Scheduler.jobSlotRuns(). No slot.");
      return false;
    }
    const wanted = new Set<string>(this.newestRealmIds(o));
    const realmIds = this.realmIdsFor(job).filter(function (id: string) {
      return wanted.has(id);
    });
    let reached = false;
    for (const realmId of realmIds) {
      const ids: string[] = [];
      for (let k = 0; k < JOB_SLOTS_PER_REALM; k++) {
        const n = Number(slot.slot) - k;
        if (n < 0) {
          break;
        }
        const id = this.runIdFor(job, realmId, n);
        if (!byId.has(id)) {
          ids.push(id);
        }
      }
      if (!ids.length) {
        continue;
      }
      let got: Map<string, Json> | null = null;
      try {
        got = await read(realmId, ids);
      } catch (e) {
        log.debug("Caught in Scheduler.jobSlotRuns(): " +
                  (((e as Json) && (e as Json).message) || e));
        continue;
      }
      if (!(got instanceof Map)) {
        continue;
      }
      reached = true;
      got.forEach(function (row: Json, id: string): void {
        if (!row || byId.has(String(row.runId || id))) {
          return;
        }
        const copy = Object.assign({}, row, { runId: row.runId || id });
        if (!self.acceptsRun(copy, realmId, o)) {
          return;
        }
        byId.set(String(copy.runId), copy);
      });
    }
    log.debug("Leaving Scheduler.jobSlotRuns(). " + reached);
    return reached;
  }

  // One run by id, in whichever realm holds it. The map first, then the one
  // remembered row per job, then one read per realm. A row found in the
  // store is not cached: the page asked, and the map stays the operational
  // rows. Null from the reader is no store. A failed read is logged and the
  // page says the run was not found.
  /**
   * Finds a run by id, in whichever realm holds it.
   *
   * @param runId - the run's id
   * @param opts - `answer: true` for the whole answer a `keepsAnswer`
   *   job's row keeps
   * @returns a promise of the run's view, or null
   */
  async findRun(runId: string, opts?: Json): Promise<Json | null> {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering Scheduler.findRun().");
    const id = String(runId);
    const view = function (row: Json): Json {
      const out = self.runView(row);
      return opts && opts.answer
        ? Object.assign(out, { answer: row.answer || null }) : out;
    };
    let found: Json = null;
    realms.list().forEach(function (realm: Json): void {
      if (found) {
        return;
      }
      const row = self.storeOf(String(realm.id)).get(id);
      if (row && (row.kind === 'run' || row.kind === 'process')) {
        found = view(row);
      }
    });
    if (!found) {
      this.latestRun.forEach(function (row: Json): void {
        if (found || !row || String(row.runId) !== id) {
          return;
        }
        if (row.kind === 'run' || row.kind === 'process') {
          found = view(row);
        }
      });
    }
    if (found) {
      log.debug("Leaving Scheduler.findRun(). Found.");
      return found;
    }
    const read = this.deps.readRuns;
    if (typeof read !== 'function') {
      log.debug("Leaving Scheduler.findRun(). None.");
      return null;
    }
    const list = realms.list();
    for (let i = 0; i < list.length; i++) {
      const realmId = String(list[i].id);
      let got: Map<string, Json> | null = null;
      try {
        got = await read(realmId, [id]);
      } catch (e) {
        log.debug("Caught in Scheduler.findRun(): " +
                  ((e && e.message) || e));
        log.debug("Leaving Scheduler.findRun(). Not read.");
        return null;
      }
      if (got == null) {
        log.debug("Leaving Scheduler.findRun(). No store.");
        return null;
      }
      const row = got.get(id);
      if (row && (row.kind === 'run' || row.kind === 'process')) {
        log.debug("Leaving Scheduler.findRun(). Found in the store.");
        return view(row);
      }
    }
    log.debug("Leaving Scheduler.findRun(). None.");
    return null;
  }

  // For tests: forget what this instance holds in memory.
  /**
   * Stops the scheduler and forgets what this instance holds in memory. For
   * tests.
   */
  resetForTests(): void {
    const { log } = this.deps;
    log.debug("Entering Scheduler.resetForTests().");
    this.stop();
    this.inFlight.clear();
    this.processSlots.clear();
    this.finishedSlots.clear();
    this.slotAsked.clear();
    this.unknownSlots.clear();
    this.heldFinished.clear();
    this.latestRun.clear();
    this.ticking = null;
    log.debug("Leaving Scheduler.resetForTests().");
  }
}

// ---------------------------------------------------------------------------
// THE ONE SCHEDULER OF THIS PROCESS. Every job's owner registers with it at
// require time; `server.js` and `common/request_worker.ts` start it.
// ---------------------------------------------------------------------------
/**
 * The one scheduler of this process, which every job's owner registers with.
 */
const scheduler = new Scheduler(Scheduler.defaultDeps());

// The scheduler's own housekeeping is a job like any other: the run
// history's bound, and the rows of removed realms (#338).
scheduler.register({
  id: 'scheduler.history',
  title: 'Scheduler run history',
  describe: 'Keeps, per job, its last scheduler.runHistoryCount runs or its ' +
            'last scheduler.runHistoryHours, whichever is more, and always ' +
            'its latest run; deletes the rest — and every row naming a ' +
            'realm that was removed — in batches of ' + HISTORY_BATCH +
            ', at most ' + HISTORY_MAX_BATCHES + ' a run.',
  owner: 'cluster/scheduler.ts',
  // #408, #883: it deletes the null-expiry rows only a front process
  // restores. A request worker does not read `scheduler.runs` back
  // (`restoreInWorkers: false`, #617), so in a worker it would find a
  // fraction of those rows and keep the rest. Finished interval runs are
  // left to the minted expiry purge. The reason names "restores":
  // tests/scheduler_workers.js F requires that word.
  onFront: 'it deletes the null-expiry rows only a front process ' +
           'restores (scheduler.runs is not read back by a request ' +
           'worker, #617), and finished interval runs are left to the ' +
           'minted expiry purge (#883)',
  everyMs: function (): number {
    return HISTORY_PURGE_MS;
  },
  run: function (ctx: RunContext): Promise<Json> {
    return scheduler.purgeHistory({ stillOwner: ctx.stillOwner })
      .then(function (result: Json): Json {
        if (result.removed || result.pinned) {
          helpers.log.info('scheduler: ' + result.removed + ' run row(s) ' +
                           'past the history bound deleted (' +
                           result.orphaned + ' of removed realms), ' +
                           result.pinned + ' kept row(s) pinned' +
                           (result.more ? '; more remain for the next run'
                             : '') + '.');
        }
        return result;
      }, function (e: Json): Json {
        helpers.log.warn(errorCodes.tag('STS-SCHED-0017') + 'scheduler: ' +
                         'purging the run history failed: ' +
                         ((e && e.message) || e) + '. The next run tries ' +
                         'again.');
        throw e;
      });
  }
});

// A REALM THAT GOES TAKES ITS RUNS WITH IT (#338): its partition of the run
// store is purged with every other store's; what this process remembers of
// it, and a run of it going here, are `forgetRealm()`'s. Fired in every
// process that applies the removal, the one that made it and every other.
realms.onRemove(function (id: string): void {
  scheduler.forgetRealm(id);
});

// ---------------------------------------------------------------------------
// THE THREE SHARED-TABLE SWEEPS, REGISTERED HERE SO EVERY PROCESS LISTS THEM
// FROM THE START (2026-09-22) rather than from its first claim, count or
// assertion. Each owner still has its own lazy call for the process that
// reaches the store first; this is what makes the job list the SAME in every
// process, which is what `/admin/scheduler` and `GET /admin-api/scheduler`
// are compared on — they are answered by different workers, so a job
// registered on first use appeared on one door and not the other
// (`sts_scheduler`, in `single-node`, once per job).
//
// Registered from HERE rather than at each owner's own load because two of
// the three require this module back; calling them with the instance is what
// keeps that from being a cycle.
// ---------------------------------------------------------------------------
clusterClaims.ensurePurgeJob(scheduler);
clusterCounters.ensureWindowPurgeJob(scheduler);
usedAssertions.ensurePurgeJob(scheduler);
// #2373's review: the replaced key pairs whose CRL listing failed, drained
// by a realm job. `person_assertions.js` does not require this module, so
// the require closes no cycle; should a load order ever reach here while it
// is half built, the module registers the job itself as it finishes.
const personAssertionsModule = require('../common/person_assertions');
if (typeof personAssertionsModule.ensureListingJob === 'function') {
  personAssertionsModule.ensureListingJob(scheduler);
}
// #2373's follow-up: the TLS certificate revocations owed, made by a realm
// job. NOT required from here: that module loads `pki.js` and its
// neighbours, whose load-time effects belong to the require order, so it is
// registered here only if it is loaded already, and otherwise by the module
// itself as it finishes loading.
const tlsClientCached = require.cache[
  require.resolve('../common/tls_client_certificates')];
if (tlsClientCached && tlsClientCached.loaded &&
    typeof tlsClientCached.exports.ensureOwedJob === 'function') {
  tlsClientCached.exports.ensureOwedJob(scheduler);
}
// #2220: the shared secrets' rotation and refresh, for the same reason —
// required here, because `cluster_secrets.ts` does not require this module
// and so the require closes no cycle.
require('./cluster_secrets').ensureJobs(scheduler);

/**
 * One scheduler for every periodic job in this service (#49), each job run on
 * exactly one node or, for a per-process job, in every process.
 *
 * The functions exported beside `Scheduler` are the process's scheduler's
 * methods, bound.
 * @namespace
 */
export = {
  Scheduler: Scheduler,
  scheduler: scheduler,
  LEADER_LEASE: LEADER_LEASE,
  RUN_SCOPE: RUN_SCOPE,
  runStore: runStore,
  /**
   * The routes whose answers carry the scheduler namespace's prose (#543).
   */
  PROSE_ROUTES: PROSE_ROUTES,
  /**
   * The scheduler namespace's English, by key (#543): every registered
   * job's title and description, and the report's templates.
   */
  prose: (): Record<string, string> => Scheduler.prose(),
  register: scheduler.register.bind(scheduler) as Scheduler['register'],
  start: scheduler.start.bind(scheduler) as Scheduler['start'],
  stop: scheduler.stop.bind(scheduler) as Scheduler['stop'],
  status: scheduler.status.bind(scheduler) as Scheduler['status'],
  requestRun: scheduler.requestRun.bind(scheduler) as Scheduler['requestRun'],
  requestStepDown: scheduler.requestStepDown.bind(scheduler) as
    Scheduler['requestStepDown'],
  findRun: scheduler.findRun.bind(scheduler) as Scheduler['findRun'],
  recentRuns: scheduler.recentRuns.bind(scheduler) as Scheduler['recentRuns'],
  job: scheduler.job.bind(scheduler) as Scheduler['job'],
  serviceOffReason: scheduler.serviceOffReason.bind(scheduler) as
    Scheduler['serviceOffReason'],
  runDelegated: scheduler.runDelegated.bind(scheduler) as
    Scheduler['runDelegated'],
  fenceDelegated: scheduler.fenceDelegated.bind(scheduler) as
    Scheduler['fenceDelegated'],
  renewDelegated: scheduler.renewDelegated.bind(scheduler) as
    Scheduler['renewDelegated'],
  jobIds: scheduler.jobIds.bind(scheduler) as Scheduler['jobIds']
};
