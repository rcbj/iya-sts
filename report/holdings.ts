// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: holdings.ts
//
// ---------------------------------------------------------------------------
// THE FINISHED REPORTS ONE PERSON HOLDS (ASVS 5.0.0 5.2.4, #2321).
//
// Each result is capped (`report.asyncMaxBytes`) and kept for
// `report.artifactRetentionS`, but nothing capped a person's TOTAL: a
// report user could pile up results for a day, bounded only by the act
// budget. `report.artifactsPerPerson` and `report.artifactBytesPerPerson`
// bound how many results, and how many bytes, one person holds at once.
//
// COUNTED FROM A TALLY, NOT A SCAN. Asking "how many results does this
// person hold" of the job rows walks every job of the realm. So each person
// has one row in `report.control` (the realm map the reporter stamp lives
// in), `holdings:<owner>`, naming the jobs whose result they hold and each
// one's size: `{ jobs: { <id>: <bytes> } }`. Its size is bounded by the cap
// itself, so reading it is a constant cost, and adding or removing a job is
// keyed by the job's id — idempotent, so a retry or a second pass never
// counts twice.
//
// ONE WRITER. Results are written only by `reportRunOne()` and dropped only
// by `reportRetainWork()`, both under the drain's fence on one process at a
// time (`report/CLAUDE.md`, *The six jobs, and the lease*), so the row has
// one writer and the replicated map's last-writer-wins never loses an add.
// A reader anywhere — the API's submit on any worker or node — reads the
// row as replicated.
//
// THE RETENTION PASS RECONCILES IT. `reportRetainWork()` already walks the
// realm's jobs; at its end `rewriteFromJobs()` rewrites each owner's row
// from the completed jobs it found, so a tally a crash left behind (a
// result stored and the process gone before the tally was written, or a
// lease change mid-run) is right again within one pass. A row is written
// only when it differs.
//
// Checked three times: when a job is queued (`reportSubmit()`: held results
// plus queued and running jobs at the count, or the bytes already at the
// cap), when it starts (`reportRunOne()`, before a row is read), and before
// its result is stored (the result's own size added). Each refusal is
// STS-REPORT-0063, `quota_exceeded`, HTTP 429.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import stores = require('./stores');

const log = bunyan.createLogger({ name: 'sts-report-holdings' });

const PREFIX = 'holdings:';

interface Held {
  count: number;
  bytes: number;
  jobs: Record<string, number>;
}

/**
 * The finished reports each person holds, as a tally per person beside the
 * job rows.
 */
class ReportHoldings {
  /** The code every refusal of the quota carries. */
  static readonly CODE = 'STS-REPORT-0063';

  private static key(owner: string): string {
    log.debug("Entering ReportHoldings.key().");
    log.debug("Leaving ReportHoldings.key().");
    return PREFIX + String(owner || '');
  }

  // A row's jobs as numbers, whatever was stored.
  private static jobsOf(row: any): Record<string, number> {
    log.debug("Entering ReportHoldings.jobsOf().");
    const out: Record<string, number> = {};
    const jobs = row && row.jobs && typeof row.jobs === 'object'
      ? row.jobs : {};
    Object.keys(jobs).forEach(function (id: string): void {
      out[id] = Math.max(0, Number(jobs[id]) || 0);
    });
    log.debug("Leaving ReportHoldings.jobsOf().");
    return out;
  }

  /**
   * What one person holds now.
   *
   * @param owner - the job owner (the token's subject)
   * @returns the count, the bytes and the jobs
   */
  static of(owner: string): Held {
    log.debug("Entering ReportHoldings.of().");
    const jobs = ReportHoldings.jobsOf(stores.controlGet(
      ReportHoldings.key(owner)));
    const ids = Object.keys(jobs);
    let bytes = 0;
    ids.forEach(function (id: string): void {
      bytes += jobs[id];
    });
    log.debug("Leaving ReportHoldings.of().");
    return { count: ids.length, bytes: bytes, jobs: jobs };
  }

  // The row written, or removed when it holds nothing.
  private static write(owner: string, jobs: Record<string, number>): void {
    log.debug("Entering ReportHoldings.write().");
    if (!Object.keys(jobs).length) {
      stores.controlDelete(ReportHoldings.key(owner));
      log.debug("Leaving ReportHoldings.write(). Empty.");
      return;
    }
    stores.controlSet(ReportHoldings.key(owner), { jobs: jobs });
    log.debug("Leaving ReportHoldings.write().");
  }

  /**
   * Records a stored result. Keyed by the job, so recording it twice counts
   * it once.
   *
   * @param owner - the job owner
   * @param jobId - the job
   * @param bytes - the result's size
   */
  static add(owner: string, jobId: string, bytes: number): void {
    log.debug("Entering ReportHoldings.add().");
    const jobs = ReportHoldings.of(owner).jobs;
    jobs[String(jobId)] = Math.max(0, Number(bytes) || 0);
    ReportHoldings.write(owner, jobs);
    log.debug("Leaving ReportHoldings.add().");
  }

  /**
   * Forgets a result that has gone: expired or its job removed.
   *
   * @param owner - the job owner
   * @param jobId - the job
   */
  static remove(owner: string, jobId: string): void {
    log.debug("Entering ReportHoldings.remove().");
    const jobs = ReportHoldings.of(owner).jobs;
    if (!(String(jobId) in jobs)) {
      log.debug("Leaving ReportHoldings.remove(). Not held.");
      return;
    }
    delete jobs[String(jobId)];
    ReportHoldings.write(owner, jobs);
    log.debug("Leaving ReportHoldings.remove().");
  }

  /**
   * The refusal when one more result of `adding` bytes would pass a
   * person's quota, or null.
   *
   * @param owner - the job owner
   * @param limits - `artifactsPerPerson()` and `artifactBytesPerPerson()`
   * @param pending - jobs of theirs queued or running, counted as results to
   *   come (0 when the job asking is one of them)
   * @param adding - the bytes the result being stored adds (0 before it is
   *   built: then the bytes already held must leave room)
   * @returns `{ ok: false, code, error, description }`, or null
   */
  static refusal(owner: string, limits: any, pending: number,
                 adding: number): any {
    log.debug("Entering ReportHoldings.refusal().");
    const held = ReportHoldings.of(owner);
    const most = Number(limits.artifactsPerPerson());
    const mostBytes = Number(limits.artifactBytesPerPerson());
    const count = held.count + Math.max(0, Number(pending) || 0);
    const tooMany = count + 1 > most;
    const tooBig = adding > 0 ? held.bytes + adding > mostBytes
      : held.bytes >= mostBytes;
    if (!tooMany && !tooBig) {
      log.debug("Leaving ReportHoldings.refusal(). Within.");
      return null;
    }
    const description = tooMany
      ? 'This account already holds ' + held.count + ' report results' +
        (pending ? ' and has ' + pending + ' more queued or running' : '') +
        ', and may hold at most ' + most + ' (report.artifactsPerPerson). ' +
        'A result is released when it expires (report.artifactRetentionS).'
      : 'This account\'s report results already hold ' + held.bytes +
        ' bytes' + (adding > 0 ? ' and this one is ' + adding : '') +
        ', and they may hold at most ' + mostBytes +
        ' (report.artifactBytesPerPerson). A result is released when it ' +
        'expires (report.artifactRetentionS).';
    log.debug("Leaving ReportHoldings.refusal(). Over.");
    return { ok: false, code: ReportHoldings.CODE, error: 'quota_exceeded',
             description: description };
  }

  /**
   * Rewrites every owner's tally from the jobs: what a retention pass that
   * already walked them hands in. Writes only a row that differs.
   *
   * @param jobs - the realm's job rows, as `stores.listJobs()` answers
   * @returns how many rows were rewritten
   */
  // NOT `reconcile()` (#2382): `tests/no_full_directory_walk_in_jobs.js`
  // follows a job's calls by bare name and stops at a name defined in more
  // than three files, and a fourth `reconcile` hid SCIM's walk from it.
  static rewriteFromJobs(jobs: any[]): number {
    log.debug("Entering ReportHoldings.rewriteFromJobs().");
    const truth: Record<string, Record<string, number>> = {};
    (jobs || []).forEach(function (job: any): void {
      const owner = String((job && job.owner) || '');
      if (!owner) {
        return;
      }
      truth[owner] = truth[owner] || {};
      if (job.status === 'completed' && job.byteSize != null) {
        truth[owner][String(job.id)] = Math.max(0, Number(job.byteSize) || 0);
      }
    });
    // AN OWNER WITH NO JOB LEFT is held to nothing (#2373's review): a
    // tally a crash left after the last of its jobs was removed would
    // otherwise be read for ever, since only owners with jobs were walked.
    stores.controlKeys(PREFIX).forEach(function (key: string): void {
      const owner = key.slice(PREFIX.length);
      if (owner && !truth[owner]) {
        truth[owner] = {};
      }
    });
    let rewritten = 0;
    Object.keys(truth).forEach(function (owner: string): void {
      const now = ReportHoldings.of(owner).jobs;
      const want = truth[owner];
      const same = Object.keys(now).length === Object.keys(want).length &&
        Object.keys(want).every(function (id: string): boolean {
          return now[id] === want[id];
        });
      if (!same) {
        ReportHoldings.write(owner, want);
        rewritten += 1;
      }
    });
    log.debug("Leaving ReportHoldings.rewriteFromJobs(). " + rewritten +
              ".");
    return rewritten;
  }
}

export = ReportHoldings;
