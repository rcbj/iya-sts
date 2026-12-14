// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: thread_activity.ts
//
// ---------------------------------------------------------------------------
// WHICH THREAD THIS IS, AND WHAT IT IS DOING (#2614, 2026-12-10).
//
// `sts_realm_administrators` ran out of its 300 s budget in cluster mode
// because one of node-b's request workers kept blocking its event loop for
// 6–26 s at a time. `persistence.js` measured the blocks (STS-STORE-0068),
// but every thread logged as pid 1, `sts-persistence`, so the line could not
// say WHICH thread was blocked — the front process or which request worker —
// and nothing said what that thread was running. This module answers both:
//
//   * `label()` names this thread: `front`, or `protocol worker 3 (thread
//     9)` / `surfaces worker 1 (thread 12)` from what the pool handed the
//     worker (`request_pool.js`'s fork(): STS_REQUEST_WORKER_POOL and
//     STS_REQUEST_WORKER_SLOT). `workerLabel()` is the same name built by the
//     pool's side, so the scheduler's run lines and the block report name a
//     worker the same way.
//   * AN ACTIVITY REGISTER: what is in flight on THIS thread — each request
//     the app is handling (`watchApp()`, method and path, never the query
//     string) and each scheduler job body (`during()`, from
//     `Scheduler.asJob()`) — and the few longest that finished since the
//     last report.
//
// THE REPORT IS AFTER THE FACT, BECAUSE IT HAS TO BE. A blocked loop runs
// nothing, this module included; the block is only seen when the loop is
// free again (`perf_hooks.monitorEventLoopDelay()`, read every 10 s by
// `persistence.event-loop-lag`). By then the request that held the loop may
// have finished. So a finished activity is not just dropped: the KEEP
// longest that finished in the window are kept, and the report lists those
// beside what is still in flight. A synchronous block of N ms inside one
// activity makes that activity at least N ms long, so it ranks at the top.
// A span counts time spent waiting (on the database, on another worker) as
// well as time spent blocking, which the report line says.
//
// PER THREAD, AND NOTHING IS SHARED. Each worker thread loads its own copy
// of this module (a worker_threads isolate shares no JavaScript objects with
// another), so the register below is the thread's own and needs no
// coordination; nothing here is sent across a thread or written to a store.
//
// CHEAP ON THE HOT PATH. Per request: a Map set and a Map delete, two
// listeners on the response, and one clock read at each end. The label of a
// request (its sanitised path) is built only when it is reported or when it
// enters the KEEP longest, never for every request.
//
// A LEAF: it requires `worker_threads`, `perf_hooks` and `bunyan`, and
// nothing of this service, so `request_pool.js`, `app.js`, `persistence.js`
// and the scheduler may all require it without joining a cycle.
// ---------------------------------------------------------------------------

import workerThreads = require('worker_threads');
import perfHooks = require('perf_hooks');
import bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'sts-thread-activity' });

// How many of the longest finished activities a window keeps, and how many
// of each list a report names.
const KEEP = 5;
// A path segment longer than this is not echoed: a handle or a token can be
// a path segment (`/gnap/token/:handle`), and a log line is not where it
// belongs. A realm id (the segment after `realm`) is kept.
import CommonProperties = require('./properties');
const SEGMENT_MAX = CommonProperties.SEGMENT_MAX;
// And a path is cut here, so a report line stays a line.
const PATH_MAX = CommonProperties.PATH_MAX;

interface Entry {
  kind: string;
  // A job's id, or '' for a request.
  id: string;
  // The job's realm, or ''.
  realm: string;
  // The request, while it is in flight; its label is built from it when it
  // is reported, not when it starts.
  req: any;
  since: number;
}

interface Activity {
  kind: string;
  what: string;
  ms: number;
}

interface Report {
  thread: string;
  inFlightCount: number;
  inFlight: Activity[];
  longest: Activity[];
}

// THIS THREAD'S register. Module state, which is per thread (see the
// header).
const live = new Map<number, Entry>();
let nextToken = 1;
// The KEEP longest finished in the current window, longest first.
let longest: Activity[] = [];

class ThreadActivity {
  /**
   * This thread's name for a log line: `front`, or the request worker's pool
   * and position and its thread id.
   *
   * @returns the name
   */
  static label(): string {
    log.debug('Entering ThreadActivity.label().');
    if (workerThreads.isMainThread) {
      log.debug('Leaving ThreadActivity.label(). The front.');
      return 'front';
    }
    if (!process.env.STS_REQUEST_WORKER) {
      log.debug('Leaving ThreadActivity.label(). Another thread.');
      return 'thread ' + workerThreads.threadId;
    }
    const pool = String(process.env.STS_REQUEST_WORKER_POOL || '');
    // `protocol-3`: the pool, a hyphen and the position (fork()).
    const slot = String(process.env.STS_REQUEST_WORKER_SLOT || '');
    const at = slot.lastIndexOf('-');
    const position = at >= 0 ? slot.slice(at + 1) : '';
    log.debug('Leaving ThreadActivity.label().');
    return ThreadActivity.workerLabel(pool, position,
                                      workerThreads.threadId);
  }

  /**
   * A request worker's name, as `label()` gives it inside the worker: built
   * here for the pool's side, which knows the worker by its table entry.
   *
   * @param pool - the pool's name (`protocol` or `surfaces`)
   * @param slot - its position in the pool, or null
   * @param threadId - its thread id
   * @returns e.g. `protocol worker 3 (thread 9)`
   */
  static workerLabel(pool: string, slot: number | string | null,
                     threadId: number): string {
    log.debug('Entering ThreadActivity.workerLabel().');
    const position = slot === null || slot === undefined || slot === ''
      ? '' : String(slot) + ' ';
    log.debug('Leaving ThreadActivity.workerLabel().');
    return (pool || 'request') + ' worker ' + position + '(thread ' +
      threadId + ')';
  }

  // HOT PATH, once per request and per job body: no Entering/Leaving pair,
  // which would put two debug lines on every request for a register that
  // is read once every ten seconds.
  /**
   * Starts an activity on this thread.
   *
   * @param kind - `request` or `job`
   * @param id - a job's id, or ''
   * @param realm - a job's realm, or ''
   * @param req - the request, for a request
   * @returns the token `end()` takes
   */
  static begin(kind: string, id: string, realm: string, req?: any): number {
    const token = nextToken++;
    live.set(token, { kind: kind, id: id || '', realm: realm || '',
                      req: req || null, since: perfHooks.performance.now() });
    return token;
  }

  // HOT PATH, as begin(). Idempotent: a response's `finish` and `close`
  // both end its request, and the second finds nothing.
  /**
   * Ends an activity, keeping it when it is one of the window's longest.
   *
   * @param token - what `begin()` answered
   */
  static end(token: number): void {
    const entry = live.get(token);
    if (!entry) {
      return;
    }
    live.delete(token);
    const ms = Math.round(perfHooks.performance.now() - entry.since);
    if (longest.length >= KEEP && ms <= longest[longest.length - 1].ms) {
      return;
    }
    // Only now is its label built — at most KEEP times a window once the
    // list is full of anything longer.
    const done = { kind: entry.kind, what: ThreadActivity.whatOf(entry),
                   ms: ms };
    let at = longest.length;
    while (at > 0 && longest[at - 1].ms < ms) {
      at--;
    }
    longest.splice(at, 0, done);
    if (longest.length > KEEP) {
      longest.length = KEEP;
    }
  }

  /**
   * Runs a job body as an activity of this thread, ended when it returns or,
   * for a promise, when it settles. What `fn` answers is answered.
   *
   * @param id - the job's id
   * @param realm - its realm
   * @param fn - the body
   * @returns what `fn` returns (a promise settles as `fn`'s does)
   */
  static during(id: string, realm: string, fn: () => any): any {
    log.debug('Entering ThreadActivity.during(). ' + id);
    const token = ThreadActivity.begin('job', id, realm);
    let out: any;
    try {
      out = fn();
    } catch (e) {
      // Ended, and thrown on: the body's failure is its caller's to record.
      log.debug('Caught in ThreadActivity.during(): ' +
                ((e && (e as any).message) || e));
      ThreadActivity.end(token);
      log.debug('Leaving ThreadActivity.during(). Threw.');
      throw e;
    }
    if (!out || typeof out.then !== 'function') {
      ThreadActivity.end(token);
      log.debug('Leaving ThreadActivity.during(). Returned.');
      return out;
    }
    log.debug('Leaving ThreadActivity.during(). A promise.');
    return out.then(function (value: any): any {
      ThreadActivity.end(token);
      return value;
    }, function (e: any): any {
      // Ended, and rejected on, for the reason above.
      log.debug('Caught in ThreadActivity.during(): ' +
                ((e && e.message) || e));
      ThreadActivity.end(token);
      throw e;
    });
  }

  /**
   * Makes every request this express app handles an activity of the thread
   * that handles it. Wraps `app.handle`, which `app(req, res)` calls, so it
   * registers no middleware and so nothing goes above the realm one.
   *
   * @param app - the express application
   */
  static watchApp(app: any): void {
    log.debug('Entering ThreadActivity.watchApp().');
    const handle = app.handle;
    if (typeof handle !== 'function' || handle.stsWatched) {
      log.debug('Leaving ThreadActivity.watchApp(). Nothing to watch.');
      return;
    }
    // HOT PATH, once per request: no Entering/Leaving pair (see begin()).
    const watched: any = function handleWatched(this: any, req: any,
                                                res: any,
                                                callback: any): any {
      const token = ThreadActivity.begin('request', '', '', req);
      const ended = function (): void {
        ThreadActivity.end(token);
      };
      if (res && typeof res.once === 'function') {
        res.once('finish', ended);
        res.once('close', ended);
      }
      return handle.call(this, req, res, callback);
    };
    watched.stsWatched = true;
    app.handle = watched;
    log.debug('Leaving ThreadActivity.watchApp().');
  }

  /**
   * What this thread has in flight, and the longest that finished since the
   * last reset. `exclude` names a job left out (the reporting job itself).
   *
   * @param exclude - a job id to leave out, or ''
   * @param reset - whether to start the next window's longest
   * @returns the report
   */
  static report(exclude: string, reset: boolean): Report {
    log.debug('Entering ThreadActivity.report().');
    const now = perfHooks.performance.now();
    const flying: { entry: Entry; ms: number }[] = [];
    live.forEach(function (entry: Entry): void {
      if (exclude && entry.kind === 'job' && entry.id === exclude) {
        return;
      }
      flying.push({ entry: entry, ms: Math.round(now - entry.since) });
    });
    flying.sort(function (a, b): number {
      return b.ms - a.ms;
    });
    // Labels for the KEEP oldest only.
    const named = flying.slice(0, KEEP).map(function (one): Activity {
      return { kind: one.entry.kind, what: ThreadActivity.whatOf(one.entry),
               ms: one.ms };
    });
    const out: Report = {
      thread: ThreadActivity.label(), inFlightCount: flying.length,
      inFlight: named,
      longest: longest.filter(function (one: Activity): boolean {
        return !(exclude && one.kind === 'job' &&
                 one.what.split(' ')[0] === exclude);
      }).slice()
    };
    if (reset) {
      longest = [];
    }
    log.debug('Leaving ThreadActivity.report().');
    return out;
  }

  /**
   * A report as the end of one log line.
   *
   * @param report - what `report()` answered
   * @returns the text
   */
  static describe(report: Report): string {
    log.debug('Entering ThreadActivity.describe().');
    const list = function (items: Activity[]): string {
      return items.length ? items.map(function (one: Activity): string {
        return (one.kind === 'job' ? 'job ' : '') + one.what + ' (' +
          one.ms + ' ms)';
      }).join(', ') : 'nothing';
    };
    const more = report.inFlightCount - report.inFlight.length;
    log.debug('Leaving ThreadActivity.describe().');
    return 'in flight: ' + list(report.inFlight) +
      (more > 0 ? ' and ' + more + ' more' : '') +
      '; the longest that finished in the window: ' +
      list(report.longest) + '.';
  }

  /**
   * A path as a log line may carry it: no query string or fragment, a long
   * segment (a handle, a token) replaced by its length, the realm id kept.
   *
   * @param raw - the request's URL
   * @returns the path
   */
  static pathOf(raw: string): string {
    log.debug('Entering ThreadActivity.pathOf().');
    let path = String(raw || '');
    const cut = path.search(/[?#]/);
    if (cut >= 0) {
      path = path.slice(0, cut);
    }
    const parts = path.split('/');
    for (let i = 0; i < parts.length; i++) {
      const realmId = i > 0 && parts[i - 1] === 'realm';
      if (!realmId && parts[i].length > SEGMENT_MAX) {
        parts[i] = '{' + parts[i].length + ' characters}';
      }
    }
    path = parts.join('/');
    if (path.length > PATH_MAX) {
      path = path.slice(0, PATH_MAX) + '...';
    }
    log.debug('Leaving ThreadActivity.pathOf().');
    return path;
  }

  /**
   * Forgets every activity: for a test.
   */
  static resetForTest(): void {
    log.debug('Entering ThreadActivity.resetForTest().');
    live.clear();
    longest = [];
    log.debug('Leaving ThreadActivity.resetForTest().');
  }

  /**
   * An entry's label: `GET /realm/acme/admin-api/users` for a request, the
   * job's id and realm for a job.
   *
   * @param entry - a register entry
   * @returns the label
   */
  static whatOf(entry: Entry): string {
    log.debug('Entering ThreadActivity.whatOf().');
    if (entry.kind === 'job') {
      log.debug('Leaving ThreadActivity.whatOf(). A job.');
      return entry.id + (entry.realm && entry.realm !== 'default'
        ? ' in realm ' + entry.realm : '');
    }
    const req = entry.req || {};
    log.debug('Leaving ThreadActivity.whatOf(). A request.');
    return String(req.method || '?') + ' ' +
      ThreadActivity.pathOf(req.originalUrl || req.url || '');
  }
}

export = ThreadActivity;
