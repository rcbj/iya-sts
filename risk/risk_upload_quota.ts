// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risk/risk_upload_quota.ts
//
// ===========================================================================
// HOW MANY DATASET UPLOADS ONE PERSON, AND ONE REALM, HAS IN PROGRESS
// (ASVS 5.0.0 5.2.4, #2321, 2026-11-30).
//
// Each upload is capped (`risk.uploadMaxBytes`, 2 GiB by default) and the
// directory keeps a reserve, but nothing capped a person's TOTAL: an
// administrator could start any number of 2 GiB uploads at once, each one
// holding its file on disk until its import ends. ASVS 5.2.4 asks for a
// per-user quota on the number and the size of the files a user has
// stored; for this surface "stored" is "in progress", because an upload's
// file is deleted when its import ends (`risk_upload.ts`, rule 5). So an
// upload takes a LEASE before a byte of its file is written, and gives it
// back when the file goes:
//
//   * `risk.uploadsInProgressPerPerson` / `risk.uploadBytesInProgressPerPerson`
//     — uploads and bytes in progress for one person (the door's actor), in
//     the realm the upload came through;
//   * `risk.uploadsInProgressPerRealm` / `risk.uploadBytesInProgressPerRealm`
//     — the same for everybody in that realm together.
//
// The bytes a lease counts are the request's declared length, or
// `risk.uploadMaxBytes` when it declared none — the same figure the free
// space is checked against, because it is the most the file can become.
// Over either limit the upload is refused, STS-RISK-0059, HTTP 429, before
// its file is opened.
//
// ---------------------------------------------------------------------------
// AGREED BY EVERY PROCESS AND NODE, AT A CONSTANT COST. An upload can arrive
// on any request worker of any node, so a count held in one process would be
// a count per process. On a store every node shares the lease is a spend
// against `cluster/cluster_counters.js`'s BUDGET (`sts_cluster_budgets`, one
// row per person and one per realm): ONE conditional upsert that adds this
// upload's one and its bytes only when the totals stay within the limits,
// under the row's lock, so two nodes racing for the last place cannot both
// win. Giving the lease back is the budget's refund. Nothing is scanned:
// a lease costs two statements, a refund two, and the clean-up below one.
//
// A STORE THAT CANNOT BE SHARED (memory, ldif) has one process — dispatch
// without coordination is refused at start — so the ledger is this process's
// memory, checked and written in one turn of the event loop. A shared store
// that cannot be asked refuses the upload, STS-RISK-0060: a quota this
// service cannot prove is within its limit is not one it may grant (the
// budget's fail-closed rule, `STS-CLUSTER-0162`).
//
// ---------------------------------------------------------------------------
// A PROCESS THAT DIES HOLDING A LEASE (#2373's review). Its refund never
// comes. Until then a row's expiry was moved forward by every renewal on it
// (`GREATEST`), so a realm's row, which every upload in the realm renews,
// never expired while the realm was busy, and a dead lease on it counted
// for ever. So each lease is counted in PERIODS, not by the row's expiry:
// time is cut into periods of `risk.importStallMinutes`, and a person's and
// a realm's place are two rows each, one per parity of the period
// (`<key>#0`, `<key>#1`). A lease is spent into the current period AND the
// next, at admission and at each renewal (`risk.upload-cleanup`, every
// `risk.uploadSweepS`, well under a period). The budget resets a row when a
// newer period is spent into it, so a lease no renewal carries forward
// leaves the count when the period after its last renewal ends — at most
// two periods after its process stopped, however busy the row — and a live
// lease is always in the current period's row. An admission is held to the
// limits in both periods it is spent into; a refusal of either gives the
// other back. A refund is made in every period the lease was spent into; a
// period its row has moved past is a refund of nothing. Before a lease is
// taken, rows whose last period has passed are deleted (`purgeBudgets()`).
// A live import that renews nothing for that long is refused as stalled
// anyway (`risk.stalled-imports`).
//
// A LIBRARY with no slot: `risk_upload.ts` builds one and hands it its
// dependencies; a test builds two over one budget store to be two processes.
// ===========================================================================

import bunyan = require('bunyan');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import counters = require('../cluster/cluster_counters');
import HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'sts-risk-upload-quota' });
config.registerLogger(log);

type Json = any;

/** The budget scope every upload lease is counted under. */
const SCOPE = 'risk.upload-in-progress';
// The realm-wide row's key. A person's key is `person:` and their name, so
// no person can be called this.
const REALM_KEY = 'realm';

// What `cluster_counters.js` answers, as this file reads it: a test hands
// in a double with the same five functions.
interface Budgets {
  sharesBudgets(): boolean;
  spendBudget(opts: Json): Promise<Json>;
  refundBudget(opts: Json): Promise<Json>;
  purgeBudgets(scope: string, realmId: string): Promise<number>;
}

interface QuotaDeps {
  log: { debug(m: string): void; info(m: string): void; warn(m: string): void;
         error(m: string): void };
  config: { value(key: string): any };
  budgets: Budgets;
  now(): number;
  realmId(): string;
}

/** One upload's place in the quota, given back when its file goes. */
interface Lease {
  realm: string;
  person: string;
  bytes: number;
  shared: boolean;
  released: boolean;
  // What this lease is spent into on a shared store: `<key>@<period>`.
  spent?: string[];
}

/** The limits a lease is held to, read once per lease. */
interface Limits {
  personCount: number;
  personBytes: number;
  realmCount: number;
  realmBytes: number;
}

/**
 * The uploads in progress per person and per realm, counted where every
 * process agrees on them, and refused past the four `risk.upload*InProgress*`
 * settings.
 */
class RiskUploadQuota {
  /** The budget scope every upload lease is counted under. */
  static readonly SCOPE = SCOPE;

  // realm \0 key -> { count, bytes }: the ledger when no store is shared.
  private readonly memory = new Map<string, { count: number;
                                              bytes: number }>();

  /**
   * Builds the quota over the given dependencies.
   *
   * @param deps - the logger, settings, the budgets, a clock and the realm
   */
  constructor(private readonly deps: QuotaDeps) {
    deps.log.debug("Entering RiskUploadQuota.constructor().");
    deps.log.debug("Leaving RiskUploadQuota.constructor().");
  }

  /**
   * Returns the dependencies a running service uses.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): QuotaDeps {
    log.debug("Entering RiskUploadQuota.defaultDeps().");
    log.debug("Leaving RiskUploadQuota.defaultDeps().");
    return {
      log: log,
      config: config,
      budgets: counters as unknown as Budgets,
      now: function (): number {
        return Date.now();
      },
      realmId: function (): string {
        return String(realms.currentId() || '');
      }
    };
  }

  // The four limits, as the ambient realm's settings say now.
  private limits(): Limits {
    const { log, config } = this.deps;
    log.debug("Entering RiskUploadQuota.limits().");
    const read = function (key: string): number {
      return Math.floor(Number(config.value(key)));
    };
    log.debug("Leaving RiskUploadQuota.limits().");
    return {
      personCount: read('risk.uploadsInProgressPerPerson'),
      personBytes: read('risk.uploadBytesInProgressPerPerson'),
      realmCount: read('risk.uploadsInProgressPerRealm'),
      realmBytes: read('risk.uploadBytesInProgressPerRealm')
    };
  }

  // How long a row lives without a renewal: risk.importStallMinutes.
  private leaseMs(): number {
    const { log, config } = this.deps;
    log.debug("Entering RiskUploadQuota.leaseMs().");
    const minutes = Number(config.value('risk.importStallMinutes'));
    log.debug("Leaving RiskUploadQuota.leaseMs().");
    return Math.max(2, Number.isFinite(minutes) ? minutes : 15) * 60000;
  }

  // The period an instant is in.
  private periodOf(atMs: number): number {
    const { log } = this.deps;
    log.debug("Entering RiskUploadQuota.periodOf().");
    log.debug("Leaving RiskUploadQuota.periodOf().");
    return Math.floor(atMs / this.leaseMs());
  }

  // A key's row for one period: one row per parity of the period, so the
  // current period and the next are two rows.
  private static periodKey(key: string, period: number): string {
    log.debug("Entering RiskUploadQuota.periodKey().");
    log.debug("Leaving RiskUploadQuota.periodKey().");
    return key + '#' + String(Math.abs(period) % 2);
  }

  private static personKey(person: string): string {
    log.debug("Entering RiskUploadQuota.personKey().");
    log.debug("Leaving RiskUploadQuota.personKey().");
    return 'person:' + person;
  }

  // The refusal past a limit: whose, and which.
  private static over(whose: string, limits: Limits, bytes: number): Json {
    log.debug("Entering RiskUploadQuota.over(). " + whose);
    const person = whose === 'person';
    const count = person ? limits.personCount : limits.realmCount;
    const most = person ? limits.personBytes : limits.realmBytes;
    const who = person ? 'You already have' : 'This realm already has';
    const keys = person
      ? 'risk.uploadsInProgressPerPerson and ' +
        'risk.uploadBytesInProgressPerPerson'
      : 'risk.uploadsInProgressPerRealm and ' +
        'risk.uploadBytesInProgressPerRealm';
    log.debug("Leaving RiskUploadQuota.over().");
    return { ok: false, status: HttpStatus.TOO_MANY_REQUESTS, code:
      'STS-RISK-0059',
             why: who + ' as many dataset uploads in progress as may be: ' +
                  'at most ' + count + ' at once and ' + most + ' bytes ' +
                  'between them (' + keys + '), and this one would count ' +
                  bytes + ' bytes. An upload stops counting when its ' +
                  'import ends; try again then. Nothing was stored.' };
  }

  // The refusal when the shared store could not be asked.
  private static unproven(why: string): Json {
    log.debug("Entering RiskUploadQuota.unproven().");
    log.error(errorCodes.tag('STS-RISK-0060') + 'risk: an upload was ' +
              'refused because the store every node shares could not ' +
              'count it against the upload quota: ' + why);
    log.debug("Leaving RiskUploadQuota.unproven().");
    return { ok: false, status: HttpStatus.SERVICE_UNAVAILABLE, code:
      'STS-RISK-0060',
             why: 'The uploads in progress could not be counted, so this ' +
                  'one cannot be admitted: the shared store did not ' +
                  'answer. Try again shortly. Nothing was stored.' };
  }

  // -------------------------------------------------------------------------
  // THE LEDGER IN THIS PROCESS, when no store is shared. Checked and written
  // with nothing in between that yields.
  // -------------------------------------------------------------------------
  private takeInMemory(realm: string, person: string, bytes: number,
                       limits: Limits): Json {
    const { log } = this.deps;
    log.debug("Entering RiskUploadQuota.takeInMemory().");
    const pKey = realm + '\u0000' + RiskUploadQuota.personKey(person);
    const rKey = realm + '\u0000' + REALM_KEY;
    const p = this.memory.get(pKey) || { count: 0, bytes: 0 };
    const r = this.memory.get(rKey) || { count: 0, bytes: 0 };
    if (p.count + 1 > limits.personCount ||
        p.bytes + bytes > limits.personBytes) {
      log.debug("Leaving RiskUploadQuota.takeInMemory(). Person over.");
      return RiskUploadQuota.over('person', limits, bytes);
    }
    if (r.count + 1 > limits.realmCount ||
        r.bytes + bytes > limits.realmBytes) {
      log.debug("Leaving RiskUploadQuota.takeInMemory(). Realm over.");
      return RiskUploadQuota.over('realm', limits, bytes);
    }
    this.memory.set(pKey, { count: p.count + 1, bytes: p.bytes + bytes });
    this.memory.set(rKey, { count: r.count + 1, bytes: r.bytes + bytes });
    log.debug("Leaving RiskUploadQuota.takeInMemory().");
    return { ok: true, lease: { realm: realm, person: person, bytes: bytes,
                                shared: false, released: false } };
  }

  private giveBackInMemory(lease: Lease): void {
    const { log } = this.deps;
    log.debug("Entering RiskUploadQuota.giveBackInMemory().");
    const memory = this.memory;
    [lease.realm + '\u0000' + RiskUploadQuota.personKey(lease.person),
     lease.realm + '\u0000' + REALM_KEY].forEach(function (key: string) {
      const held = memory.get(key);
      if (!held) {
        return;
      }
      const left = { count: Math.max(0, held.count - 1),
                     bytes: Math.max(0, held.bytes - lease.bytes) };
      if (!left.count && !left.bytes) {
        memory.delete(key);
      } else {
        memory.set(key, left);
      }
    });
    log.debug("Leaving RiskUploadQuota.giveBackInMemory().");
  }

  // -------------------------------------------------------------------------
  // THE LEASE ON A SHARED STORE: the realm's expired rows deleted, then the
  // person's row and the realm's spent against their limits, the person's
  // given back when the realm's is refused.
  // -------------------------------------------------------------------------
  private async takeShared(realm: string, person: string, bytes: number,
                           limits: Limits): Promise<Json> {
    const { log, budgets, now } = this.deps;
    const self = this;
    log.debug("Entering RiskUploadQuota.takeShared().");
    try {
      await budgets.purgeBudgets(SCOPE, realm);
    } catch (e) {
      log.debug("Caught in RiskUploadQuota.takeShared(): " +
                ((e && e.message) || e));
      // A leftover not deleted only refuses sooner than it should; the
      // spend below is what decides, and it says when the store is away.
    }
    const current = this.periodOf(now());
    const periods = [current, current + 1];
    const personKey = RiskUploadQuota.personKey(person);
    const spent: Array<{ key: string; period: number }> = [];
    const giveBack = async function (): Promise<void> {
      for (const one of spent) {
        await budgets.refundBudget({ scope: SCOPE, realm: realm,
          key: RiskUploadQuota.periodKey(one.key, one.period),
          period: one.period, amount: bytes, count: 1 });
      }
    };
    const order: Array<{ key: string; count: number; most: number;
                         whose: string }> = [
      { key: personKey, count: limits.personCount, most: limits.personBytes,
        whose: 'person' },
      { key: REALM_KEY, count: limits.realmCount, most: limits.realmBytes,
        whose: 'realm' }];
    for (const row of order) {
      for (const period of periods) {
        const answer = await budgets.spendBudget({ scope: SCOPE,
          key: RiskUploadQuota.periodKey(row.key, period), realm: realm,
          period: period, amount: bytes, count: 1, limitAmount: row.most,
          limitCount: row.count, expiresAtMs: self.periodEndMs(period) });
        if (!answer || !answer.ok) {
          await giveBack();
          log.debug("Leaving RiskUploadQuota.takeShared(). " + row.whose +
                    " refused.");
          return answer && answer.reason === 'over'
            ? RiskUploadQuota.over(row.whose, limits, bytes)
            : RiskUploadQuota.unproven(String((answer && answer.why) ||
                                              'no answer'));
        }
        spent.push({ key: row.key, period: period });
      }
    }
    log.debug("Leaving RiskUploadQuota.takeShared().");
    return { ok: true, lease: { realm: realm, person: person, bytes: bytes,
                                shared: true, released: false,
                                spent: spent.map(function (one): string {
                                  return one.key + '@' + one.period;
                                }) } };
  }

  // When a period's row may be deleted: the end of the period after it, so
  // a row is never purged while it is the current one.
  private periodEndMs(period: number): number {
    const { log } = this.deps;
    log.debug("Entering RiskUploadQuota.periodEndMs().");
    log.debug("Leaving RiskUploadQuota.periodEndMs().");
    return (period + 1) * this.leaseMs();
  }

  /**
   * Takes one upload's place in the quota, or refuses it.
   *
   * @param person - who is uploading (the door's actor)
   * @param bytes - what the upload counts: its declared length, or the
   *   most an upload may be
   * @returns `{ ok: true, lease }`, or `{ ok: false, status, code, why }`
   */
  async acquire(person: string, bytes: number): Promise<Json> {
    const { log, budgets, realmId } = this.deps;
    log.debug("Entering RiskUploadQuota.acquire().");
    const realm = realmId();
    const who = String(person || 'unknown');
    const size = Math.max(0, Math.floor(Number(bytes) || 0));
    const limits = this.limits();
    const out = budgets.sharesBudgets()
      ? await this.takeShared(realm, who, size, limits)
      : this.takeInMemory(realm, who, size, limits);
    if (!out.ok && out.code === 'STS-RISK-0059') {
      log.warn(errorCodes.tag('STS-RISK-0059') + 'risk: an upload of ' +
               size + ' bytes by ' + who + ' was refused: ' + out.why);
    }
    log.debug("Leaving RiskUploadQuota.acquire(). " + !!out.ok);
    return out;
  }

  /**
   * Gives a lease back. A lease given back twice is given back once.
   *
   * @param lease - what acquire() answered
   * @returns a promise that settles when the store has been told; it never
   *   rejects
   */
  release(lease: Lease | null | undefined): Promise<void> {
    const { log, budgets } = this.deps;
    log.debug("Entering RiskUploadQuota.release().");
    if (!lease || lease.released) {
      log.debug("Leaving RiskUploadQuota.release(). Nothing held.");
      return Promise.resolve();
    }
    lease.released = true;
    if (!lease.shared) {
      // SYNCHRONOUS: the place is free before this call returns.
      this.giveBackInMemory(lease);
      log.debug("Leaving RiskUploadQuota.release(). In memory.");
      return Promise.resolve();
    }
    const asks: Promise<Json>[] = [];
    (lease.spent || []).forEach(function (one: string): void {
      const at = one.lastIndexOf('@');
      const key = one.slice(0, at);
      const period = Number(one.slice(at + 1));
      // A period its row has moved past refunds nothing.
      asks.push(budgets.refundBudget({ scope: SCOPE,
        key: RiskUploadQuota.periodKey(key, period), realm: lease.realm,
        period: period, amount: lease.bytes, count: 1 }));
    });
    log.debug("Leaving RiskUploadQuota.release(). Asking the store.");
    return Promise.all(asks).then(function (): void {
      log.debug("Entering the upload lease's refund.");
      log.debug("Leaving the upload lease's refund.");
    }, function (e: Json): void {
      log.debug("Caught refunding an upload lease: " +
                ((e && e.message) || e));
      // `refundBudget()` answers rather than rejects; a rejection here is a
      // defect in a double. The row's expiry clears what was not refunded.
    });
  }

  /**
   * Keeps a lease counted while its upload is still in progress: spent into
   * the current period and the next where it is not yet, with no limit (it
   * was admitted already).
   *
   * @param lease - a lease this process holds
   * @returns a promise that settles when the store has been told
   */
  async renew(lease: Lease | null | undefined): Promise<void> {
    const { log, budgets, now } = this.deps;
    log.debug("Entering RiskUploadQuota.renew().");
    if (!lease || lease.released || !lease.shared) {
      log.debug("Leaving RiskUploadQuota.renew(). Nothing to renew.");
      return;
    }
    const current = this.periodOf(now());
    const held = (lease.spent || []).slice();
    for (const period of [current, current + 1]) {
      for (const key of [RiskUploadQuota.personKey(lease.person),
                         REALM_KEY]) {
        const mark = key + '@' + period;
        if (held.indexOf(mark) >= 0 || lease.released) {
          continue;
        }
        try {
          const answer = await budgets.spendBudget({ scope: SCOPE,
            key: RiskUploadQuota.periodKey(key, period), realm: lease.realm,
            period: period, amount: lease.bytes, count: 1, limitAmount: null,
            limitCount: null, expiresAtMs: this.periodEndMs(period) });
          if (answer && answer.ok) {
            held.push(mark);
          }
        } catch (e) {
          log.debug("Caught in RiskUploadQuota.renew(): " +
                    ((e && e.message) || e));
          // Carried forward at the next run of the clean-up job.
        }
      }
    }
    // A period long past is dropped from what a release refunds.
    lease.spent = held.filter(function (one: string): boolean {
      return Number(one.slice(one.lastIndexOf('@') + 1)) >= current - 1;
    });
    log.debug("Leaving RiskUploadQuota.renew().");
  }

  /**
   * What this process's own ledger holds now, for a test and the logs.
   *
   * @param realm - the realm
   * @param person - a person, or omitted for the realm's row
   * @returns `{ count, bytes }`
   */
  heldInMemory(realm: string, person?: string): { count: number;
                                                  bytes: number } {
    const { log } = this.deps;
    log.debug("Entering RiskUploadQuota.heldInMemory().");
    const key = String(realm) + '\u0000' + (person === undefined ? REALM_KEY
      : RiskUploadQuota.personKey(person));
    const held = this.memory.get(key);
    log.debug("Leaving RiskUploadQuota.heldInMemory().");
    return held ? { count: held.count, bytes: held.bytes }
                : { count: 0, bytes: 0 };
  }
}

export = RiskUploadQuota;
