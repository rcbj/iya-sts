// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: data_key_rotation.ts
//
// ===========================================================================
// DATA ENCRYPTION KEY ROTATION AND RE-ENCRYPTION, ON THE SCHEDULER (#391 P2).
//
// Every sealed value is sealed under a data encryption key (DEK) — one per
// realm and data class, wrapped by the key-encryption key — and the DEKs are
// `common/keystore.js`'s: it makes them, rotates them, re-seals a value under
// the current one and destroys one. This module decides WHEN, and does
// nothing to a key itself (`common/signing_rotation.ts`'s arrangement for the
// signing keys).
//
// rcbj's decision on #391: a yearly scheduled rotation of every DEK, a job
// that re-encrypts what the old DEK sealed, and a rotation by hand from the
// console and the API.
//
// THREE JOBS, ALL CLUSTER JOBS FOR THE WHOLE SERVICE (run once, on the
// leader; a DEK names its realm, so one run reaches every realm):
//
//   `keys.data-key-rotate`        daily. A slot whose current DEK has been
//                                 current for `keys.dataKeyRotationDays` (365;
//                                 0 is off) is given a new one, published
//                                 `keys.dataKeyActivationLeadSeconds` before
//                                 anything is sealed under it.
//   `keys.data-key-rotate-now`    manual only: the rotation an administrator
//                                 asks for, of every DEK or of one realm or
//                                 one class (`/admin/encryption`,
//                                 `POST /admin-api/encryption/rotate-data-keys`).
//   `keys.data-key-reencrypt`     hourly. Re-seals this process's own key and
//                                 certificate-authority rows, then every
//                                 value in the store still sealed under a
//                                 SUPERSEDED DEK, then DESTROYS each
//                                 superseded DEK nothing is sealed under any
//                                 longer and that has been superseded for
//                                 `keys.dataKeyRetireAfterDays`. A pass with
//                                 nothing to do — every superseded key last
//                                 counted at 0, none due — reads no sealed
//                                 table at all (#623).
//
// AND ONE FOR USAGE (ASVS 5.0.0 11.3.4, 2026-11-30):
//
//   `keys.data-key-usage-rotate`  hourly, and queued by the keystore the
//                                 moment a reservation takes a current
//                                 AES-GCM key past three quarters of
//                                 `keys.dataKeyMaxEncryptions`. Rotates every
//                                 such key with no successor, exactly as the
//                                 yearly rotation does (`keystore.js`,
//                                 *ENCRYPTIONS PER DATA KEY*). On wherever
//                                 data keys are stored, whatever
//                                 `keys.dataKeyRotationDays` says: a bound on
//                                 a key's use is not a schedule to turn off.
//
// AND TWO MORE SINCE P5:
//
//   `keys.data-key-count`         daily, and by hand. Counts the values
//                                 sealed under EVERY data key in one pass of
//                                 the store and keeps each count on its key's
//                                 record (`keystore.recordCounts()`), so the
//                                 console's figure is the same on every node.
//                                 Off where the store cannot count.
//   `keys.kek-rotate-now`         manual only: a new version of the
//                                 key-encryption key in its key management
//                                 service, and every data key re-wrapped under
//                                 it. Refused (STS-KEYS-0104) where the key is
//                                 read into the process: its successor is
//                                 bytes an operator has to supply.
//   `keys.kek-age`                daily (keys.kekMaxAgeDays, 365 by default; 0 is
//                                 off). Rotates a KMS key that exposes
//                                 rotate once this process has seen that
//                                 key for that many days — unless the KMS
//                                 says its current material is younger than
//                                 that (another node or cell, the KMS's own
//                                 schedule or an operator rotated it), when
//                                 the clock restarts from that date instead
//                                 (2026-11-30). A key read into the process,
//                                 and a PKCS#11 key, are left and the run
//                                 logs STS-KEYS-0219.
//
// WHERE NOTHING IS STORED THERE IS NOTHING TO DO. In development mode, and
// anywhere the key-encryption key does not outlive the process, a DEK is
// DERIVED from the key per run and never written, so the jobs are off and
// say why. Where the store cannot count what is sealed (the `ldif` and
// `memory` stores) the re-encryption job still re-seals this process's own
// rows and destroys NOTHING: a key is destroyed only on a count of zero, and
// a store that cannot count never says zero.
//
// A LIBRARY THAT REGISTERS JOBS AND NO ROUTE, built by
// `common/protocol_stack.ts` beside `common/signing_rotation` (23b-ii).
// ===========================================================================

import helpers = require('./helpers');
import config = require('./config');
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');
import crypto = require('./crypto');
import HttpStatus = require('./http_status');

type Json = any;

/**
 * The daily scheduled rotation job's id.
 */
const ROTATE_JOB = 'keys.data-key-rotate';
/**
 * The id of the manual rotation job the console and the API queue.
 */
const ROTATE_NOW_JOB = 'keys.data-key-rotate-now';
/**
 * The hourly re-encryption and destruction job's id.
 */
const REENCRYPT_JOB = 'keys.data-key-reencrypt';
// A key rotated before its encryptions reach their bound (ASVS 11.3.4).
const USAGE_ROTATE_JOB = 'keys.data-key-usage-rotate';
// What is sealed under each data key, counted once a day and by hand (#391 P5).
const COUNT_JOB = 'keys.data-key-count';
// The key-encryption key rotated in its key management service, by hand.
const KEK_ROTATE_JOB = 'keys.kek-rotate-now';
// The same key, rotated once it has been seen for keys.kekMaxAgeDays.
const KEK_AGE_JOB = 'keys.kek-age';
const KEK_AGE_KEY = 'current';
import CommonProperties = require('./properties');
const HOUR_MS = CommonProperties.HOUR_MS;
const DAY_MS = 86400000;
// THE AGE JOB'S DUE DATE IS SPREAD BY UP TO THREE DAYS PER CELL AND REALM
// (the review of #2347). Two cells that first saw one multi-region key on
// the same day would otherwise both find it due on the same day, and an AWS
// on-demand rotation is asynchronous: the second asks ListKeyRotations
// minutes after the first started and sees nothing finished. A fixed hash
// of the cell and realm, so a cell's due day never moves between runs.
const KEK_JITTER_MAX_MS = 72 * HOUR_MS;
// How many rows of each table one pass re-seals per DEK. A pass that leaves
// rows behind is followed by the next, an hour later; the bound keeps one
// pass from holding a database connection for minutes.
const RESEAL_BATCH = CommonProperties.RESEAL_BATCH;
// How long one pass of either job may spend bringing the directory's
// data-key index up to date for the entries written before it existed
// (#623, schema version 17): those are opened on this process's thread, a
// page at a time with a yield between pages, so the bound is what one pass
// may cost the front process. Once every entry is indexed — after a few
// passes, once — a pass spends nothing here but one indexed probe.
const INDEX_BUDGET_MS = CommonProperties.INDEX_BUDGET_MS;
// HOW SOON THE RE-ENCRYPTION JOB RUNS AGAIN WHILE THAT INDEX IS INCOMPLETE
// (#618, 2026-10-14). On 8081 one pass indexed about 46,500 entries in its
// ten seconds and the job ran hourly, so the 2.93M entries written before
// version 17 would have taken about 62 hours, and every count in between is
// refused (STS-STORE-0080) — and a store with no superseded key indexed
// nothing on that job at all, leaving the daily count's ten seconds. So the
// job indexes on every pass, and comes back every five minutes until the
// index is complete: ten seconds of the front process in every three
// hundred, about 3%, for some five hours at 2.9M, then hourly again.
const INDEX_CATCHUP_MS = CommonProperties.INDEX_CATCHUP_MS;

interface DataKeyRotationDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  // Lazily, each: the keystore is loaded long before this module and needs
  // nothing from it, the scheduler requires `helpers`, and the audit log is
  // a leaf this module reaches only when it writes a row.
  keystore: () => Json;
  scheduler: () => Json;
  audit: () => Json;
  realms: () => Json;
  now: () => number;
}

/**
 * Decides when the data encryption keys rotate, re-seals what a superseded
 * key sealed, and destroys a superseded key nothing is sealed under.
 *
 * It changes no key itself: every change goes through `common/keystore.js`.
 */
class DataKeyRotation {
  /**
   * The module's `ROTATE_JOB`.
   */
  static readonly ROTATE_JOB = ROTATE_JOB;
  /**
   * The module's `ROTATE_NOW_JOB`.
   */
  static readonly ROTATE_NOW_JOB = ROTATE_NOW_JOB;
  /**
   * The module's `REENCRYPT_JOB`.
   */
  static readonly REENCRYPT_JOB = REENCRYPT_JOB;
  /**
   * The module's `USAGE_ROTATE_JOB` (ASVS 5.0.0 11.3.4).
   */
  static readonly USAGE_ROTATE_JOB = USAGE_ROTATE_JOB;
  /**
   * The re-encryption job's interval while the directory's data-key index is
   * still being built (#618).
   */
  static readonly INDEX_CATCHUP_MS = INDEX_CATCHUP_MS;

  /**
   * Whether the last index pass left entries unindexed: the re-encryption
   * job then comes back in INDEX_CATCHUP_MS rather than an hour.
   */
  indexPending = false;

  /**
   * The shared sight of the current key-encryption key, declared once.
   */
  private kekAges: Json = null;

  /**
   * Builds the instance over its dependencies.
   *
   * @param deps - the modules it uses, most of them reached lazily, and a clock
   */
  constructor(private readonly deps: DataKeyRotationDeps) {
    deps.log.debug("Entering DataKeyRotation.constructor().");
    deps.log.debug("Leaving DataKeyRotation.constructor().");
  }

  /**
   * Returns the dependencies the composition root builds the instance with.
   *
   * @returns the real modules and `Date.now`
   */
  static defaultDeps(): DataKeyRotationDeps {
    helpers.log.debug("Entering DataKeyRotation.defaultDeps().");
    helpers.log.debug("Leaving DataKeyRotation.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      keystore: function (): Json {
        return require('./keystore');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      audit: function (): Json {
        return require('./audit');
      },
      realms: function (): Json {
        return require('./realms');
      },
      now: function (): number {
        return Date.now();
      }
    };
  }

  /**
   * Why the jobs are off now, or '' when they are on.
   *
   * @returns the reason, in a sentence's middle
   */
  offReason(): string {
    const { log, keystore } = this.deps;
    log.debug("Entering DataKeyRotation.offReason().");
    if (!keystore().deksStored()) {
      log.debug("Leaving DataKeyRotation.offReason(). Derived.");
      return 'data encryption keys are derived per run here and never ' +
             'stored, so there is nothing to rotate';
    }
    log.debug("Leaving DataKeyRotation.offReason(). On.");
    return '';
  }

  /**
   * Why the SCHEDULED rotation is off now, or '' when it is on.
   *
   * @returns the reason
   */
  scheduleOffReason(): string {
    const { log, config } = this.deps;
    log.debug("Entering DataKeyRotation.scheduleOffReason().");
    const off = this.offReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.scheduleOffReason(). Off.");
      return off;
    }
    if (!(Number(config.value('keys.dataKeyRotationDays')) > 0)) {
      log.debug("Leaving DataKeyRotation.scheduleOffReason(). Interval 0.");
      return 'keys.dataKeyRotationDays is 0';
    }
    log.debug("Leaving DataKeyRotation.scheduleOffReason(). On.");
    return '';
  }

  /**
   * Rotates the DEKs that are due: each slot whose current DEK has been
   * current for `keys.dataKeyRotationDays`.
   *
   * @param ctx - the scheduler's run context
   * @returns `{ rotated }`, the number of new DEKs
   */
  rotateDue(ctx: Json): Json {
    const { log, config, keystore } = this.deps;
    log.debug("Entering DataKeyRotation.rotateDue().");
    const due = keystore().rotationDue(
      Number(config.value('keys.dataKeyRotationDays')));
    let rotated: Json[] = [];
    for (const one of due) {
      const done = keystore().rotateDeks({ scope: one.scope, realm: one.realm,
                                           cls: one.cls,
                                           reason: 'scheduled' });
      if (done.ok) {
        rotated = rotated.concat(done.rotated);
      }
    }
    if (rotated.length) {
      this.recordRotation(rotated, 'scheduled', '', ctx);
    }
    log.debug("Leaving DataKeyRotation.rotateDue(). " + rotated.length + ".");
    return { rotated: rotated.length,
             summary: rotated.length + ' data encryption key(s) rotated' };
  }

  /**
   * Rotates the DEKs an administrator asked for: every one, or one realm's,
   * or one class's.
   *
   * @param params - `{ realm, cls }`, each optional
   * @param ctx - the scheduler's run context
   * @returns `{ rotated }`
   */
  rotateNow(params: Json, ctx: Json): Json {
    const { log, keystore, errorCodes } = this.deps;
    log.debug("Entering DataKeyRotation.rotateNow().");
    const p = params || {};
    const done = keystore().rotateDeks({
      realm: p.realm === undefined || p.realm === null ? undefined
        : String(p.realm),
      cls: p.cls ? String(p.cls) : undefined,
      reason: 'requested' });
    if (!done.ok) {
      log.debug("Leaving DataKeyRotation.rotateNow(). Refused.");
      throw errorCodes.mark(new Error(done.why), 'STS-KEYS-0100');
    }
    this.recordRotation(done.rotated, 'requested',
                        String((ctx && ctx.requestedBy) || ''), ctx);
    log.debug("Leaving DataKeyRotation.rotateNow(). " + done.rotated.length +
              ".");
    return { rotated: done.rotated.length,
             summary: done.rotated.length + ' data encryption key(s) ' +
                      'rotated by hand' };
  }

  /**
   * Rotates every current AES-GCM data key whose reserved encryptions have
   * passed three quarters of `keys.dataKeyMaxEncryptions` and that has no
   * successor (ASVS 5.0.0 11.3.4).
   *
   * @param ctx - the scheduler's run context
   * @returns `{ rotated }`, the number of new DEKs
   */
  rotateUsageDue(ctx: Json): Json {
    const { log, keystore } = this.deps;
    log.debug("Entering DataKeyRotation.rotateUsageDue().");
    const due: Json[] = keystore().usageDue();
    let rotated: Json[] = [];
    for (const one of due) {
      const done = keystore().rotateDeks({ scope: one.scope, realm: one.realm,
                                           cls: one.cls, reason: 'usage' });
      if (done.ok) {
        rotated = rotated.concat(done.rotated);
      }
    }
    if (rotated.length) {
      this.recordRotation(rotated, 'usage', '', ctx);
    }
    log.debug("Leaving DataKeyRotation.rotateUsageDue(). " + rotated.length +
              ".");
    return { rotated: rotated.length,
             summary: rotated.length + ' data encryption key(s) rotated ' +
                      'before their encryptions reached ' +
                      'keys.dataKeyMaxEncryptions' };
  }

  /**
   * Queues a run of `keys.data-key-usage-rotate` for a key the keystore saw
   * pass its high-water mark: one queued run, whatever asks (the
   * scheduler's "already queued" match), and the leader rotates.
   *
   * @param key - `{ id, scope, realm, cls, reserved, bound }`, for the log
   * @returns the scheduler's answer
   */
  requestUsageRotation(key: Json): Json {
    const { log, scheduler } = this.deps;
    log.debug("Entering DataKeyRotation.requestUsageRotation().");
    const off = this.offReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.requestUsageRotation(). Off.");
      return { ok: false, errorCode: 'STS-KEYS-0100', status:
        HttpStatus.BAD_REQUEST,
               why: 'Nothing to rotate: ' + off + '.' };
    }
    const answer = scheduler().requestRun(USAGE_ROTATE_JOB, {
      requestedBy: '', via: 'keys.dataKeyMaxEncryptions (' +
        String((key && key.id) || '') + ')', channel: 'scheduler',
      automatic: true });
    log.debug("Leaving DataKeyRotation.requestUsageRotation(). " +
              (answer.ok ? answer.runId : answer.why));
    return answer;
  }

  // One audit row per act, however many keys it moved; the ids and slots are
  // in the detail and never a key.
  private recordRotation(rotated: Json[], reason: string, by: string,
                         ctx: Json): void {
    const { log, audit } = this.deps;
    log.debug("Entering DataKeyRotation.recordRotation().");
    audit().record({
      action: 'keys.data-key-rotate', protocol: 'Keys',
      channel: 'scheduler', outcome: 'success', realm: '',
      actor: by,
      summary: rotated.length + ' data encryption key(s) rotated (' + reason +
               '); each is used once it has been published',
      detail: { reason: reason, trigger: String((ctx && ctx.trigger) || ''),
                rotated: rotated.map(function (r: Json): Json {
                  return { id: r.id, realm: r.realm, cls: r.cls,
                           scope: r.scope, activateAt: r.activateAt };
                }) }
    });
    log.debug("Leaving DataKeyRotation.recordRotation().");
  }

  /**
   * The re-encryption job's interval: an hour, and INDEX_CATCHUP_MS while
   * the directory's data-key index is incomplete (#618).
   *
   * @returns the interval in ms
   */
  reencryptIntervalMs(): number {
    const { log } = this.deps;
    log.debug("Entering DataKeyRotation.reencryptIntervalMs().");
    log.debug("Leaving DataKeyRotation.reencryptIntervalMs().");
    return this.indexPending ? INDEX_CATCHUP_MS : HOUR_MS;
  }

  /**
   * One pass of the re-encryption job: re-seals this process's own rows,
   * then what the store holds under a superseded DEK, then destroys each
   * superseded DEK nothing is sealed under any longer and that has been
   * superseded long enough.
   *
   * @param ctx - the scheduler's run context
   * @returns `{ superseded, ownRows, resealed, destroyed, remaining }`
   */
  async reencrypt(ctx: Json): Promise<Json> {
    const { log, config, keystore, errorCodes, now } = this.deps;
    log.debug("Entering DataKeyRotation.reencrypt().");
    const ks = keystore();
    // The DEKs a re-seal seals under must be in the store before a single
    // row names them: a process that read the row and not the key could not
    // open it.
    await ks.settleDeks();
    const ownRows = ks.resealOwnRows();
    await ks.settleAll();
    const store = ks.sealedStore();
    let indexing: Json = null;
    try {
      // THE DIRECTORY'S DATA-KEY INDEX FIRST (#623), for the entries written
      // before it existed; bounded, and nothing but a probe once complete.
      // On EVERY pass (#618), superseded keys or none: the count needs it
      // whole, and a store that never rotated would otherwise build it only
      // on the daily count's budget.
      if (store && typeof store.index === 'function') {
        indexing = await store.index({ budgetMs: INDEX_BUDGET_MS });
        this.indexPending = !!(indexing && indexing.remaining);
      }
    } catch (e) {
      const why = (e && (e as Error).message) || String(e);
      log.error(errorCodes.tag('STS-KEYS-0099') + 'data keys: the ' +
                're-encryption pass failed and nothing was destroyed: ' + why);
      log.debug("Leaving DataKeyRotation.reencrypt(). Index failed.");
      throw errorCodes.mark(new Error('the re-encryption pass failed: ' + why),
                            'STS-KEYS-0099');
    }
    const superseded: Json[] = ks.supersededDeks();
    // THE ENCRYPTIONS THE RE-SEAL MAKES, RESERVED FIRST (ASVS 5.0.0
    // 11.3.4) under the current key of every slot it re-seals into: a seal
    // past them is refused and its value waits for the next pass.
    if (superseded.length && typeof ks.reserveForSlots === 'function') {
      await ks.reserveForSlots(superseded);
    }
    if (!superseded.length) {
      log.debug("Leaving DataKeyRotation.reencrypt(). Nothing superseded.");
      return { superseded: 0, ownRows: ownRows, resealed: 0, destroyed: 0,
               remaining: 0,
               indexed: indexing ? Number(indexing.indexed) || 0 : 0,
               summary: 'no superseded data encryption key' +
               (ownRows ? '; ' + ownRows + ' own row(s) re-sealed' : '') +
               (this.indexPending ? '; the directory\'s data-key index is ' +
                'still being built' : '') };
    }
    if (!store) {
      log.debug("Leaving DataKeyRotation.reencrypt(). No counting store.");
      return { superseded: superseded.length, ownRows: ownRows, resealed: 0,
               destroyed: 0, remaining: null,
               summary: superseded.length + ' superseded data encryption ' +
                        'key(s) kept: this store cannot count what is sealed ' +
                        'under them, so none is destroyed' };
    }
    const ids = superseded.map(function (d: Json): string {
      return d.id;
    });
    const retireMs = Math.max(1, Number(config.value(
      'keys.dataKeyRetireAfterDays')) || 1) * DAY_MS;
    let tally: Json;
    let counts: Json = null;
    // -----------------------------------------------------------------------
    // NOTHING TO DO IS NOT A PASS (#623). The re-seal and the count read the
    // sealed tables — on 8081, at 1.5M entries, every directory row twice,
    // about 90 s of the front process each hour — and for the week after a
    // rotation, while the replaced keys wait out keys.dataKeyRetireAfterDays,
    // every hourly pass found nothing. So a pass is skipped when every
    // superseded key's last count says nothing is sealed under it, that
    // count was taken AFTER the key was superseded (before that, the key was
    // still sealing), and no key is due to be destroyed. A key that IS due
    // is counted again, in this pass, after its re-seal: a key is destroyed
    // only on a count of zero taken in the pass that destroys it (#391), so
    // a value written back under it after the zero was recorded — a stale
    // copy flushed by a process — is re-sealed then, and stops it.
    // -----------------------------------------------------------------------
    const startedAt = now();
    const due = superseded.filter(function (d: Json): boolean {
      return startedAt - d.supersededAt >= retireMs;
    });
    const quiet = superseded.every(function (d: Json): boolean {
      return d.values === 0 && Number(d.countedAt) >= Number(d.supersededAt);
    });
    if (quiet && !due.length) {
      log.info('data keys: ' + superseded.length + ' superseded, each last ' +
               'counted at 0 and none due to be destroyed; nothing re-sealed ' +
               'or counted this pass.');
      log.debug("Leaving DataKeyRotation.reencrypt(). Nothing to do.");
      return { superseded: superseded.length, ownRows: ownRows, resealed: 0,
               destroyed: 0, remaining: 0, skipped: true,
               summary: superseded.length + ' superseded data encryption ' +
                        'key(s), each counted at 0 and none due to be ' +
                        'destroyed: nothing to re-seal' +
                        (ownRows ? '; ' + ownRows + ' own row(s) re-sealed'
                          : '') };
    }
    // Entries not yet in the data-key index cannot be counted, so nothing
    // is counted or destroyed until the index is complete: the store
    // refuses such a count rather than answer it short.
    const indexed = !(indexing && indexing.remaining);
    try {
      tally = await store.reseal(ids, function (cipher: string): Json {
        return ks.reseal(cipher);
      }, { limit: RESEAL_BATCH });
      if (indexed) {
        counts = await store.count(ids);
        // The superseded keys' counts were taken anyway; the console shows
        // them until the daily count replaces them.
        ks.recordCounts(counts, { at: now() });
      }
    } catch (e) {
      const why = (e && (e as Error).message) || String(e);
      log.error(errorCodes.tag('STS-KEYS-0099') + 'data keys: the ' +
                're-encryption pass failed and nothing was destroyed: ' + why);
      log.debug("Leaving DataKeyRotation.reencrypt(). Failed.");
      throw errorCodes.mark(new Error('the re-encryption pass failed: ' + why),
                            'STS-KEYS-0099');
    }
    const resealed = (Number(tally.minted) || 0) +
                     (Number(tally.entries) || 0) +
                     (Number(tally.secrets) || 0);
    const at = now();
    const doomed = counts ? superseded.filter(function (d: Json): boolean {
      return Number(counts[d.id]) === 0 && at - d.supersededAt >= retireMs;
    }).map(function (d: Json): string {
      return d.id;
    }) : [];
    const remaining = counts ? ids.reduce(function (sum: number,
                                                    id: string): number {
      return sum + (Number(counts[id]) || 0);
    }, 0) : null;
    const destroyed = doomed.length ? ks.destroyDeks(doomed) : 0;
    if (destroyed) {
      await ks.settleDeks();
    }
    if (resealed) {
      this.deps.audit().record({
        action: 'keys.data-key-reencrypt', protocol: 'Keys',
        channel: 'scheduler', outcome: 'success', realm: '',
        summary: resealed + ' value(s) re-sealed under the current data ' +
                 'encryption keys; ' + remaining + ' still under a ' +
                 'superseded one',
        detail: { minted: tally.minted, entries: tally.entries,
                  secrets: tally.secrets, skipped: tally.skipped,
                  ownRows: ownRows, remaining: remaining,
                  trigger: String((ctx && ctx.trigger) || '') }
      });
    }
    if (destroyed) {
      this.deps.audit().record({
        action: 'keys.data-key-destroy', protocol: 'Keys',
        channel: 'scheduler', outcome: 'success', realm: '',
        summary: destroyed + ' superseded data encryption key(s) destroyed: ' +
                 'nothing in the store was sealed under them',
        detail: { destroyed: doomed }
      });
    }
    const notCounted = counts ? '' : '; nothing counted or destroyed: ' +
      'the directory\'s data-key index is still being built (' +
      (Number(indexing && indexing.indexed) || 0) + ' entries indexed this ' +
      'pass)';
    log.info('data keys: ' + superseded.length + ' superseded, ' + resealed +
             ' value(s) re-sealed, ' +
             (counts ? remaining + ' still under a superseded key, '
               : '') + destroyed + ' key(s) destroyed' + notCounted + '.');
    log.debug("Leaving DataKeyRotation.reencrypt().");
    return { superseded: superseded.length, ownRows: ownRows,
             resealed: resealed, destroyed: destroyed, remaining: remaining,
             summary: resealed + ' re-sealed, ' +
                      (counts ? remaining + ' remaining, ' : '') +
                      destroyed + ' destroyed' + notCounted };
  }

  /**
   * Queues a rotation by hand, for the console and the API.
   *
   * @param options - `{ realm, cls, requestedBy, via, channel }`
   * @returns `{ ok, runId, alreadyQueued }` or `{ ok: false, errorCode,
   * status, why }`
   */
  requestRotation(options: Json): Json {
    const { log, scheduler } = this.deps;
    const o = options || {};
    log.debug("Entering DataKeyRotation.requestRotation().");
    const off = this.offReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.requestRotation(). Off.");
      return { ok: false, errorCode: 'STS-KEYS-0100', status:
        HttpStatus.BAD_REQUEST,
               why: 'Nothing to rotate: ' + off + '.' };
    }
    const realm = o.realm === undefined || o.realm === null ? undefined
      : String(o.realm);
    const cls = o.cls ? String(o.cls) : undefined;
    const held: Json[] = this.deps.keystore().dataKeys();
    const matches = held.filter(function (d: Json): boolean {
      return !d.derived && d.status !== 'destroyed' &&
        (realm === undefined || d.realm === (realm || 'default')) &&
        (!cls || d.cls === cls.toLowerCase());
    });
    if (!matches.length) {
      log.debug("Leaving DataKeyRotation.requestRotation(). No match.");
      return { ok: false, errorCode: 'STS-KEYS-0100', status:
        HttpStatus.BAD_REQUEST,
               why: 'No stored data encryption key serves ' +
                    (realm !== undefined ? 'the realm "' + realm + '"' :
                     'this service') +
                    (cls ? ' for the class "' + cls + '"' : '') + '.' };
    }
    const answer = scheduler().requestRun(ROTATE_NOW_JOB, {
      params: { realm: realm, cls: cls },
      requestedBy: String(o.requestedBy || ''), via: String(o.via || ''),
      channel: String(o.channel || 'console') });
    log.debug("Leaving DataKeyRotation.requestRotation(). " +
              (answer.ok ? answer.runId : answer.why));
    return answer.ok
      ? { ok: true, runId: answer.runId, alreadyQueued: !!answer.alreadyQueued }
      : { ok: false, errorCode: answer.errorCode, status: answer.status ||
        HttpStatus.BAD_REQUEST,
          why: answer.why };
  }

  /**
   * Queues a pass of the re-encryption job by hand.
   *
   * @param options - `{ requestedBy, via, channel }`
   * @returns the scheduler's answer
   */
  requestReencryption(options: Json): Json {
    const { log, scheduler } = this.deps;
    const o = options || {};
    log.debug("Entering DataKeyRotation.requestReencryption().");
    const off = this.offReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.requestReencryption(). Off.");
      return { ok: false, errorCode: 'STS-KEYS-0100', status:
        HttpStatus.BAD_REQUEST,
               why: 'Nothing to re-encrypt: ' + off + '.' };
    }
    const answer = scheduler().requestRun(REENCRYPT_JOB, {
      requestedBy: String(o.requestedBy || ''), via: String(o.via || ''),
      channel: String(o.channel || 'console') });
    log.debug("Leaving DataKeyRotation.requestReencryption().");
    return answer.ok
      ? { ok: true, runId: answer.runId, alreadyQueued: !!answer.alreadyQueued }
      : { ok: false, errorCode: answer.errorCode, status: answer.status ||
        HttpStatus.BAD_REQUEST,
          why: answer.why };
  }

  /**
   * Why counting is off, or '' when the store can count.
   *
   * @returns the reason
   */
  countOffReason(): string {
    const { log, keystore } = this.deps;
    log.debug("Entering DataKeyRotation.countOffReason().");
    const off = this.offReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.countOffReason(). Off.");
      return off;
    }
    const store = keystore().sealedStore();
    if (!store || typeof store.countAll !== 'function') {
      log.debug("Leaving DataKeyRotation.countOffReason(). Cannot count.");
      return 'this store cannot count what is sealed under a key (only ' +
             'PostgreSQL can)';
    }
    log.debug("Leaving DataKeyRotation.countOffReason(). On.");
    return '';
  }

  /**
   * Why the key-encryption key cannot be rotated from here, or ''.
   *
   * @returns the reason
   */
  kekRotateOffReason(): string {
    const { log, keystore } = this.deps;
    log.debug("Entering DataKeyRotation.kekRotateOffReason().");
    const off = this.offReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.kekRotateOffReason(). Off.");
      return off;
    }
    const report = keystore().report();
    if (!report.kekInKms) {
      log.debug("Leaving DataKeyRotation.kekRotateOffReason(). Read in.");
      return 'the key-encryption key is read into this process, so its ' +
             'successor has to be configured: put the new key where ' +
             'keys.kek* reads, the old one in keys.previousKek*, and ' +
             'restart every node';
    }
    log.debug("Leaving DataKeyRotation.kekRotateOffReason(). On.");
    return '';
  }

  /**
   * The count job: every data key's values, in one pass of the store,
   * recorded on the keys.
   *
   * @param ctx - the scheduler's run context
   * @returns `{ keys, values, summary }`
   */
  async countAll(ctx: Json): Promise<Json> {
    const { log, keystore, errorCodes, now } = this.deps;
    log.debug("Entering DataKeyRotation.countAll().");
    const ks = keystore();
    const store = ks.sealedStore();
    if (!store || typeof store.countAll !== 'function') {
      log.debug("Leaving DataKeyRotation.countAll(). Cannot count.");
      return { keys: 0, values: null, summary: this.countOffReason() };
    }
    let counts: Json;
    try {
      // Everything queued first, so a value sealed a moment ago is counted.
      await ks.settleAll();
      // The directory's data-key index brought up to date first (#623): an
      // entry not yet in it cannot be counted, and the store refuses a
      // count it would answer short.
      if (typeof store.index === 'function') {
        const indexing = await store.index({ budgetMs: INDEX_BUDGET_MS });
        this.indexPending = !!(indexing && indexing.remaining);
        if (indexing && indexing.remaining) {
          log.info('data keys: not counted this pass — the directory\'s ' +
                   'data-key index is still being built (' +
                   (Number(indexing.indexed) || 0) + ' entries indexed).');
          log.debug("Leaving DataKeyRotation.countAll(). Indexing.");
          return { keys: 0, values: null,
                   trigger: String((ctx && ctx.trigger) || ''),
                   summary: 'not counted: the directory\'s data-key index ' +
                            'is still being built (' +
                            (Number(indexing.indexed) || 0) +
                            ' entries indexed this pass)' };
        }
      }
      counts = await store.countAll();
    } catch (e) {
      const why = (e && (e as Error).message) || String(e);
      log.error(errorCodes.tag('STS-KEYS-0106') + 'data keys: counting ' +
                'what is sealed under them failed: ' + why);
      log.debug("Leaving DataKeyRotation.countAll(). Failed.");
      throw errorCodes.mark(new Error('the count failed: ' + why),
                            'STS-KEYS-0106');
    }
    const keys = ks.recordCounts(counts, { at: now(), complete: true });
    // Whatever the answer: a count is not undone by a new key elsewhere that
    // could not be stored (#3344), and nothing is sealed here.
    await ks.awaitDekRows();
    const values = Object.keys(counts).reduce(function (sum: number,
                                                        id: string): number {
      return sum + (Number(counts[id]) || 0);
    }, 0);
    log.debug("Leaving DataKeyRotation.countAll(). " + keys + " key(s).");
    return { keys: keys, values: values,
             trigger: String((ctx && ctx.trigger) || ''),
             summary: values + ' value(s) under ' + keys + ' data ' +
                      'encryption key(s)' };
  }

  /**
   * The KEK rotation job: a new version in the key management service, and
   * the data keys re-wrapped under it.
   *
   * @param params - the run's parameters (`requestedBy`, `channel`)
   * @returns `{ version, rewrapped, summary }`
   */
  async rotateKek(params: Json): Promise<Json> {
    const { log, keystore, errorCodes } = this.deps;
    log.debug("Entering DataKeyRotation.rotateKek().");
    const p = params || {};
    let done: Json;
    try {
      done = await keystore().rotateKek();
    } catch (e) {
      const why = (e && (e as Error).message) || String(e);
      log.error(errorCodes.tag('STS-KEYS-0105') + 'keys: the key ' +
                'management service did not rotate the key-encryption key: ' +
                why);
      this.deps.audit().record({
        action: 'keys.kek-rotate', protocol: 'Keys',
        channel: String(p.channel || 'console'), outcome: 'failure',
        realm: '', username: String(p.requestedBy || ''),
        errorCode: 'STS-KEYS-0105',
        summary: 'The key-encryption key was not rotated: ' + why
      });
      log.debug("Leaving DataKeyRotation.rotateKek(). Failed.");
      throw errorCodes.mark(new Error('the key management service did not ' +
                                      'rotate the key: ' + why),
                            'STS-KEYS-0105');
    }
    if (!done.ok) {
      log.debug("Leaving DataKeyRotation.rotateKek(). Refused.");
      throw errorCodes.mark(new Error(done.why), 'STS-KEYS-0104');
    }
    // Whatever the answer: the rotation is made, and is recorded as made. A
    // row that could not be written is tried again, and nothing is sealed
    // here (#3344).
    await keystore().awaitDekRows();
    this.deps.audit().record({
      action: 'keys.kek-rotate', protocol: 'Keys',
      channel: String(p.channel || 'console'), outcome: 'success', realm: '',
      username: String(p.requestedBy || ''),
      summary: 'The key-encryption key (' + done.provider + ') was rotated' +
               (done.version ? ' to version ' + done.version : '') + '; ' +
               done.rewrapped + ' data encryption key(s) re-wrapped',
      detail: { provider: done.provider, version: done.version,
                rewrapped: done.rewrapped, via: String(p.via || '') }
    });
    log.debug("Leaving DataKeyRotation.rotateKek().");
    return { version: done.version, rewrapped: done.rewrapped,
             summary: 'rotated' + (done.version ? ' to ' + done.version : '') +
                      '; ' + done.rewrapped + ' data key(s) re-wrapped' +
                      (done.note ? '. ' + done.note : '') };
  }

  /**
   * Queues a count of every data key's values.
   *
   * @param options - `{ requestedBy, via, channel }`
   * @returns `{ ok, runId }`, or a refusal
   */
  requestCount(options: Json): Json {
    const { log, scheduler } = this.deps;
    const o = options || {};
    log.debug("Entering DataKeyRotation.requestCount().");
    const off = this.countOffReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.requestCount(). Off.");
      return { ok: false, errorCode: 'STS-KEYS-0100', status:
        HttpStatus.BAD_REQUEST,
               why: 'Nothing to count: ' + off + '.' };
    }
    const answer = scheduler().requestRun(COUNT_JOB, {
      requestedBy: String(o.requestedBy || ''), via: String(o.via || ''),
      channel: String(o.channel || 'console') });
    log.debug("Leaving DataKeyRotation.requestCount().");
    return answer.ok
      ? { ok: true, runId: answer.runId, alreadyQueued: !!answer.alreadyQueued }
      : { ok: false, errorCode: answer.errorCode, status: answer.status ||
        HttpStatus.BAD_REQUEST,
          why: answer.why };
  }

  /**
   * Queues a rotation of the key-encryption key in its key management
   * service.
   *
   * @param options - `{ requestedBy, via, channel }`
   * @returns `{ ok, runId }`, or a refusal (STS-KEYS-0104)
   */
  requestKekRotation(options: Json): Json {
    const { log, scheduler } = this.deps;
    const o = options || {};
    log.debug("Entering DataKeyRotation.requestKekRotation().");
    const off = this.kekRotateOffReason();
    if (off) {
      log.debug("Leaving DataKeyRotation.requestKekRotation(). Off.");
      return { ok: false, errorCode: 'STS-KEYS-0104', status:
        HttpStatus.BAD_REQUEST,
               why: 'The key-encryption key cannot be rotated from here: ' +
                    off + '.' };
    }
    const channel = String(o.channel || 'console');
    const answer = scheduler().requestRun(KEK_ROTATE_JOB, {
      params: { channel: channel },
      requestedBy: String(o.requestedBy || ''), via: String(o.via || ''),
      channel: channel });
    log.debug("Leaving DataKeyRotation.requestKekRotation().");
    return answer.ok
      ? { ok: true, runId: answer.runId, alreadyQueued: !!answer.alreadyQueued }
      : { ok: false, errorCode: answer.errorCode, status: answer.status ||
        HttpStatus.BAD_REQUEST,
          why: answer.why };
  }

  /**
   * Why the age job is off, or ''. Only the setting turns it off. A key
   * this process cannot rotate is still the job's to report.
   *
   * @returns the reason
   */
  kekAgeOffReason(): string {
    const { log, config } = this.deps;
    log.debug("Entering DataKeyRotation.kekAgeOffReason().");
    const days = Number(config.value('keys.kekMaxAgeDays'));
    if (!(days > 0)) {
      log.debug("Leaving DataKeyRotation.kekAgeOffReason(). Off.");
      return 'keys.kekMaxAgeDays is 0, so the key-encryption key is ' +
             'rotated only by hand';
    }
    log.debug("Leaving DataKeyRotation.kekAgeOffReason(). On.");
    return '';
  }

  /**
   * The shared sight of the current key-encryption key. Declared when the
   * jobs are registered, before persistence opens, so a restart restores
   * it. A second declaration of the same name is not persisted.
   *
   * @returns the map
   */
  ageStore(): Json {
    const { log, realms } = this.deps;
    log.debug("Entering DataKeyRotation.ageStore().");
    if (!this.kekAges) {
      this.kekAges = realms().sharedMap({
        persist: 'keys.kekAge', scope: 'shared'
      });
    }
    log.debug("Leaving DataKeyRotation.ageStore().");
    return this.kekAges;
  }

  /**
   * The age job. The first sight of a key starts the clock and does not
   * rotate. A different key starts it again. Once that sight is
   * keys.kekMaxAgeDays old, a key management key that exposes rotate is
   * rotated and the clock starts again. A key read into the process, and
   * a PKCS#11 key, are left and the run logs STS-KEYS-0219. The answer
   * never carries the fingerprint.
   *
   * @returns `{ rotated, refused, summary }`
   */
  async kekAge(): Promise<Json> {
    const { log, config, keystore, errorCodes, now } = this.deps;
    log.debug("Entering DataKeyRotation.kekAge().");
    const days = Number(config.value('keys.kekMaxAgeDays'));
    if (!(days > 0)) {
      log.debug("Leaving DataKeyRotation.kekAge(). Off.");
      return { rotated: false, refused: false,
               summary: this.kekAgeOffReason() };
    }
    const ks = keystore();
    const store = this.ageStore();
    const fingerprint = String(ks.kekFingerprint() || '');
    const at = Number(now());
    const record = store.get(KEK_AGE_KEY);
    const seen = record && typeof record === 'object' ? record : null;
    if (!seen || String(seen.fingerprint || '') !== fingerprint) {
      store.set(KEK_AGE_KEY, { fingerprint: fingerprint, seenAt: at });
      log.debug("Leaving DataKeyRotation.kekAge(). First sight.");
      return { rotated: false, refused: false,
               summary: 'the key-encryption key was seen for the first ' +
                        'time; the clock starts now' };
    }
    const age = at - Number(seen.seenAt);
    const jitter = this.kekDueJitterMs();
    if (!(age >= days * DAY_MS + jitter)) {
      log.debug("Leaving DataKeyRotation.kekAge(). Not due.");
      return { rotated: false, refused: false,
               summary: 'the key-encryption key has not reached ' +
                        'keys.kekMaxAgeDays' };
    }
    // ANY ROTATION RESTARTS THE CLOCK (2026-11-30). Before rotating, ask
    // the key management service what it knows: when the key's current
    // material was made (another cell's rotation — an AWS multi-region key
    // rotates through its primary and its id, so the fingerprint, never
    // changes — the KMS's own schedule, an operator's), whether a rotation
    // is still under way (AWS's on-demand rotation is asynchronous, and
    // ListKeyRotations lists only finished ones), and whether the KMS
    // rotates the key itself no less often than keys.kekMaxAgeDays. A
    // read that fails is logged and the rotation goes ahead as due.
    let facts: Json = { last: null, inProgressSince: null,
                        scheduleDays: null, scheduleError: '' };
    try {
      if (typeof ks.kekRotationFacts === 'function') {
        facts = (await ks.kekRotationFacts()) || facts;
      } else if (typeof ks.kekLastRotated === 'function') {
        facts = Object.assign({}, facts,
                              { last: await ks.kekLastRotated() });
      }
    } catch (e) {
      log.warn(errorCodes.tag('STS-KEYS-0221') + 'keys: the key ' +
               'management service did not say when the key-encryption ' +
               'key was last rotated (' +
               ((e && (e as Error).message) || String(e)) + '); it is ' +
               'treated as due.');
    }
    const instant = function (v: Json): number | null {
      return typeof v === 'number' && Number.isFinite(v) ? v : null;
    };
    const last = instant(facts.last);
    const started = instant(facts.inProgressSince);
    if (facts.scheduleError) {
      log.warn(errorCodes.tag('STS-KEYS-0222') + 'keys: the key ' +
               'management service did not say whether it rotates the ' +
               'key-encryption key on its own (' + facts.scheduleError +
               '); it is treated as not doing so.');
    }
    if (started !== null) {
      const since = Math.min(started, at);
      store.set(KEK_AGE_KEY, { fingerprint: fingerprint, seenAt: since });
      log.debug("Leaving DataKeyRotation.kekAge(). Rotation in progress.");
      return { rotated: false, refused: false, inProgress: true,
               summary: 'a rotation of the key-encryption key has been in ' +
                        'progress in its key management service since ' +
                        new Date(since).toISOString() + '; the clock ' +
                        'starts from then' };
    }
    if (last !== null && at - last < days * DAY_MS) {
      const since = Math.min(last, at);
      store.set(KEK_AGE_KEY, { fingerprint: fingerprint, seenAt: since });
      log.debug("Leaving DataKeyRotation.kekAge(). Rotated elsewhere.");
      return { rotated: false, refused: false,
               summary: 'the key-encryption key was rotated in its key ' +
                        'management service at ' +
                        new Date(since).toISOString() + '; the clock ' +
                        'starts from then' };
    }
    const scheduleDays = instant(facts.scheduleDays);
    if (scheduleDays !== null && scheduleDays > 0 && scheduleDays <= days) {
      // The KMS rotates the key itself, no less often than asked: leave it
      // to the KMS rather than racing its schedule (two rotations a few days
      // apart, and on AWS a capped on-demand rotation spent). The clock is
      // restarted from the last rotation, so the next run asks again.
      const since = last !== null ? Math.min(last, at) : at;
      store.set(KEK_AGE_KEY, { fingerprint: fingerprint, seenAt: since });
      log.debug("Leaving DataKeyRotation.kekAge(). Left to the KMS.");
      return { rotated: false, refused: false, leftToProvider: true,
               summary: 'the key management service rotates the ' +
                        'key-encryption key itself every ' +
                        Math.round(scheduleDays) + ' day(s), no longer ' +
                        'than keys.kekMaxAgeDays; rotation is left to it' +
                        (last !== null ? ' (last rotated ' +
                         new Date(last).toISOString() + ')' : '') };
    }
    const refused = {
      rotated: false, refused: true,
      summary: 'the key-encryption key is older than ' +
               'keys.kekMaxAgeDays and was not rotated'
    };
    if (!ks.kekCanRotate()) {
      log.error(errorCodes.tag('STS-KEYS-0219') + 'keys: the ' +
                'key-encryption key is older than keys.kekMaxAgeDays ' +
                'and this process cannot rotate it. The key is unchanged.');
      log.debug("Leaving DataKeyRotation.kekAge(). Cannot rotate.");
      return refused;
    }
    let done: Json = null;
    try {
      done = await ks.rotateKek();
    } catch (e) {
      const why = (e && (e as Error).message) || String(e);
      log.error(errorCodes.tag('STS-KEYS-0219') + 'keys: the ' +
                'key-encryption key was not rotated: ' + why);
      log.debug("Leaving DataKeyRotation.kekAge(). Failed.");
      return refused;
    }
    if (!done || !done.ok) {
      const why = (done && done.why) || 'the rotation was refused';
      log.error(errorCodes.tag('STS-KEYS-0219') + 'keys: the ' +
                'key-encryption key was not rotated: ' + why);
      log.debug("Leaving DataKeyRotation.kekAge(). Refused.");
      return refused;
    }
    let next = '';
    try {
      next = String(ks.kekFingerprint() || '');
    } catch (e) {
      // The rotation succeeded. Keeping the old sight would rotate again
      // the next day, so an unreadable fingerprint keeps the old name.
      log.debug("Caught in DataKeyRotation.kekAge(): " +
                ((e && (e as Error).message) || e));
      next = '';
    }
    if (!next) {
      next = String(seen.fingerprint || '');
    }
    store.set(KEK_AGE_KEY, { fingerprint: next, seenAt: at });
    if (done.inProgress) {
      // Another cell's or node's rotation is still running (AWS's
      // ConflictException): that is the rotation, so the clock restarts
      // and nothing is logged.
      log.debug("Leaving DataKeyRotation.kekAge(). Already rotating.");
      return { rotated: false, refused: false, inProgress: true,
               summary: 'the key-encryption key is already being rotated ' +
                        'in its key management service; the clock starts ' +
                        'now' };
    }
    log.debug("Leaving DataKeyRotation.kekAge(). Rotated.");
    return { rotated: true, refused: false,
             summary: 'the key-encryption key was rotated' +
                      (done.version ? ' to version ' + done.version : '') };
  }

  /**
   * How far past keys.kekMaxAgeDays this cell and realm's age job waits:
   * 0 to 72 hours, fixed by a SHA-256 of the cell's id (`cells.id`, empty
   * in a single-cell deployment) and the realm's, so cells sharing one key
   * are not all due on the same day (the review of #2347).
   *
   * @returns the delay in milliseconds
   */
  kekDueJitterMs(): number {
    const { log, config, realms } = this.deps;
    log.debug("Entering DataKeyRotation.kekDueJitterMs().");
    let cell = '';
    let realm = '';
    try {
      cell = String(config.value('cells.id') || '');
      const r = realms();
      realm = r && typeof r.currentId === 'function' ?
        String(r.currentId() || '') : '';
    } catch (e) {
      // A missing setting or realm table is "no cell, default realm".
      log.debug("Caught in DataKeyRotation.kekDueJitterMs(): " +
                ((e && (e as Error).message) || e));
    }
    const hex = String(crypto.digest('sha256',
      Buffer.from('sts kek-age jitter\n' + cell + '\n' + realm, 'utf8'),
      'hex'));
    const out = parseInt(hex.slice(0, 8), 16) % (KEK_JITTER_MAX_MS + 1);
    log.debug("Leaving DataKeyRotation.kekDueJitterMs().");
    return out;
  }

  /**
   * What `/admin/encryption` and `GET /admin-api/encryption` draw of the
   * lifecycle: whether the jobs run and on what settings.
   *
   * @returns the lifecycle view
   */
  lifecycleView(): Json {
    const { log, config } = this.deps;
    log.debug("Entering DataKeyRotation.lifecycleView().");
    const ks = this.deps.keystore();
    const limits: Json = typeof ks.encryptionLimits === 'function'
      ? ks.encryptionLimits() : {};
    const view = {
      on: this.offReason() === '',
      offReason: this.offReason(),
      scheduled: this.scheduleOffReason() === '',
      scheduleOffReason: this.scheduleOffReason(),
      rotationDays: Number(config.value('keys.dataKeyRotationDays')),
      activationLeadSeconds: Number(config.value(
        'keys.dataKeyActivationLeadSeconds')),
      retireAfterDays: Number(config.value('keys.dataKeyRetireAfterDays')),
      directoryCipher: String(config.value('keys.directoryCipher')),
      counting: this.countOffReason() === '',
      countOffReason: this.countOffReason(),
      kekRotation: this.kekRotateOffReason() === '',
      kekRotationOffReason: this.kekRotateOffReason(),
      // ASVS 5.0.0 11.3.4: how many encryptions one AES-GCM data key may
      // make, how many a process reserves at once, and where a rotation is
      // asked for.
      maxEncryptions: Number(limits.maxEncryptions) || 0,
      encryptionBlock: Number(limits.encryptionBlock) || 0,
      usageRotationAt: Number(limits.highWater) || 0,
      jobs: [ROTATE_JOB, ROTATE_NOW_JOB, USAGE_ROTATE_JOB, REENCRYPT_JOB,
             COUNT_JOB, KEK_ROTATE_JOB, KEK_AGE_JOB]
    };
    log.debug("Leaving DataKeyRotation.lifecycleView().");
    return view;
  }

  /**
   * Registers the jobs with the scheduler, once per process, and declares
   * the key-encryption key's age record so a restart can restore it.
   *
   * @returns true when registered, false when they already were
   */
  registerJobs(): boolean {
    const { log, scheduler } = this.deps;
    log.debug("Entering DataKeyRotation.registerJobs().");
    const s = scheduler();
    if (s.job(ROTATE_JOB)) {
      log.debug("Leaving DataKeyRotation.registerJobs(). Already there.");
      return false;
    }
    this.ageStore();
    const self = this;
    s.register({
      id: ROTATE_JOB,
      title: 'Data encryption key rotation',
      describe: 'Gives every data encryption key that has sealed new values ' +
                'for keys.dataKeyRotationDays a successor, published ' +
                'keys.dataKeyActivationLeadSeconds before anything is sealed ' +
                'under it; the re-encryption job then re-seals what the old ' +
                'key sealed.',
      owner: 'common/data_key_rotation.ts',
      kind: 'cluster', scope: 'service',
      everyMs: function (): number {
        return DAY_MS;
      },
      off: function (): string {
        return self.scheduleOffReason();
      },
      manual: true,
      run: function (ctx: Json): Json {
        return self.rotateDue(ctx);
      }
    });
    // A job of its own rather than a manual run of the one above, because
    // that one is OFF where the interval is 0 and a rotation by hand must
    // not be; `params` names a realm, a class, both or neither.
    s.register({
      id: ROTATE_NOW_JOB,
      title: 'Data encryption key rotation, by hand',
      describe: 'Rotates every stored data encryption key now — or one ' +
                'realm\'s, or one class\'s; the keys they replace go on ' +
                'opening what they sealed until it is re-sealed.',
      owner: 'common/data_key_rotation.ts',
      kind: 'cluster', scope: 'service', manualOnly: true, manual: true,
      off: function (): string {
        return self.offReason();
      },
      runParams: ['realm', 'cls'],
      run: function (ctx: Json): Json {
        return self.rotateNow(ctx.params || {}, ctx);
      }
    });
    s.register({
      id: USAGE_ROTATE_JOB,
      title: 'Data encryption key rotation by use',
      describe: 'Gives every AES-GCM data encryption key that has three ' +
                'quarters of keys.dataKeyMaxEncryptions reserved a ' +
                'successor, before its encryptions reach the bound NIST SP ' +
                '800-38D sets for random IVs; queued the moment a ' +
                'reservation passes that mark, and run hourly besides.',
      owner: 'common/data_key_rotation.ts',
      kind: 'cluster', scope: 'service',
      everyMs: function (): number {
        return HOUR_MS;
      },
      off: function (): string {
        return self.offReason();
      },
      manual: true,
      run: function (ctx: Json): Json {
        return self.rotateUsageDue(ctx);
      }
    });
    s.register({
      id: REENCRYPT_JOB,
      title: 'Data re-encryption and key destruction',
      describe: 'Re-seals every value still sealed under a superseded data ' +
                'encryption key under the current one, and destroys a ' +
                'superseded key once nothing is sealed under it and it has ' +
                'been superseded for keys.dataKeyRetireAfterDays.',
      owner: 'common/data_key_rotation.ts',
      kind: 'cluster', scope: 'service',
      // ON ANY PROCESS SINCE #704; IT WAS PINNED TO THE FRONT BY #408.
      // `keystore.resealOwnRows()` re-seals the key and certificate-authority
      // rows the RUNNING process holds sealed in memory and writes them, and
      // the pin was there so the front's own copies would not stay under the
      // key the pass later destroys. That reasoning was half the story: with
      // `cluster.mode=off` the processes that did NOT run the pass — every
      // request worker — kept their copies under the old key and lost their
      // signing keys at the destruction. Since #704 every process takes the
      // re-sealed row from the change log (`keystore.applyStoredChange()`,
      // `adoptResealedKeyRow()`; a certificate-authority row was already
      // adopted wherever it merges), days before any destruction
      // (`keys.dataKeyRetireAfterDays`), so whichever process runs the pass
      // the others follow it, and the body may run on a request worker.
      everyMs: function (): number {
        return self.reencryptIntervalMs();
      },
      off: function (): string {
        return self.offReason();
      },
      manual: true,
      timeoutS: 1800,
      run: function (ctx: Json): Promise<Json> {
        return self.reencrypt(ctx);
      }
    });
    s.register({
      id: COUNT_JOB,
      title: 'Data encryption key value counts',
      describe: 'Counts the values sealed under every data encryption key, ' +
                'in one pass of the store, and keeps each count on its key ' +
                'for /admin/encryption.',
      owner: 'common/data_key_rotation.ts',
      kind: 'cluster', scope: 'service',
      everyMs: function (): number {
        return DAY_MS;
      },
      off: function (): string {
        return self.countOffReason();
      },
      manual: true,
      timeoutS: 1800,
      run: function (ctx: Json): Promise<Json> {
        return self.countAll(ctx);
      }
    });
    s.register({
      id: KEK_ROTATE_JOB,
      title: 'Key-encryption key rotation, by hand',
      describe: 'Makes a new version of the key-encryption key in its key ' +
                'management service and re-wraps every data encryption key ' +
                'under it. Only for a key in a KMS.',
      owner: 'common/data_key_rotation.ts',
      kind: 'cluster', scope: 'service', manualOnly: true, manual: true,
      off: function (): string {
        return self.kekRotateOffReason();
      },
      run: function (ctx: Json): Promise<Json> {
        return self.rotateKek({
          requestedBy: ctx.requestedBy, via: ctx.requestedVia,
          channel: (ctx.params && ctx.params.channel) || '' });
      }
    });
    s.register({
      id: KEK_AGE_JOB,
      title: 'Key-encryption key age',
      describe: 'Rotates a key-management key-encryption key once this ' +
                'service has seen it for keys.kekMaxAgeDays. Zero leaves ' +
                'the rotation to an operator. A key read into the ' +
                'process, and a PKCS#11 key, are left and the run is ' +
                'logged.',
      owner: 'common/data_key_rotation.ts',
      kind: 'cluster', scope: 'service',
      everyMs: function (): number {
        return DAY_MS;
      },
      timeoutS: 300,
      manual: true,
      off: function (): string {
        return self.kekAgeOffReason();
      },
      run: function (): Promise<Json> {
        return self.kekAge();
      }
    });
    log.debug("Leaving DataKeyRotation.registerJobs().");
    return true;
  }
}

const slot = new InstanceSlot<DataKeyRotation>(
  'common/data_key_rotation',
  () => new DataKeyRotation(DataKeyRotation.defaultDeps()),
  function (instance: DataKeyRotation): void {
    instance.registerJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Data encryption key rotation, re-encryption and destruction on the
 * scheduler (#391 P2).
 *
 * A library that registers jobs and no route. The method names below forward
 * to the instance the composition root installs.
 * @namespace
 */
export = {
  DataKeyRotation: DataKeyRotation,
  /**
   * Installs the instance the composition root built.
   */
  installInstance: (instance: DataKeyRotation): void => slot.install(instance),
  /**
   * Names where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  ROTATE_JOB: ROTATE_JOB,
  ROTATE_NOW_JOB: ROTATE_NOW_JOB,
  REENCRYPT_JOB: REENCRYPT_JOB,
  USAGE_ROTATE_JOB: USAGE_ROTATE_JOB,
  KEK_AGE_JOB: KEK_AGE_JOB,
  offReason: slot.forward('offReason'),
  scheduleOffReason: slot.forward('scheduleOffReason'),
  rotateDue: slot.forward('rotateDue'),
  rotateNow: slot.forward('rotateNow'),
  rotateUsageDue: slot.forward('rotateUsageDue'),
  requestUsageRotation: slot.forward('requestUsageRotation'),
  reencrypt: slot.forward('reencrypt'),
  requestRotation: slot.forward('requestRotation'),
  requestReencryption: slot.forward('requestReencryption'),
  lifecycleView: slot.forward('lifecycleView'),
  requestCount: slot.forward('requestCount'),
  requestKekRotation: slot.forward('requestKekRotation'),
  countAll: slot.forward('countAll'),
  rotateKek: slot.forward('rotateKek')
};
