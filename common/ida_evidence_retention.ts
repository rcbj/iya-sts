// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ida_evidence_retention.ts
//
// ===========================================================================
// IDENTITY-VERIFICATION EVIDENCE EXPIRES (ASVS 5.0.0 14.2.7; rcbj,
// 2026-11-30: "Evidence expires, accounts flagged").
//
// A person's identity verifications (`stsIdaVerification`,
// `common/identity_assurance.ts`) carry EVIDENCE: document numbers, an
// issuer and a serial, the details of a record or a voucher. Until 1.2.0 it
// was kept for as long as the record was. Now a realm keeps it for
// `oauth2.idaEvidenceRetentionDays` (730 by default; 0 keeps it) after the
// verification's `time`, and a CLUSTER SCHEDULER JOB per realm,
// `identity-assurance.evidence-retention` (daily), takes it off. What is
// taken off and what stays, and why, is argued above
// `IdentityAssurance.expireEvidence()`: the evidence goes, the
// verification's framework, level, time, process and the verified claims
// stay, so no assurance claim moves, and the record says when the evidence
// went (`evidenceRemoved`).
//
// FINDING THE DUE ENTRIES IS AN INDEX, NEVER A WALK (rcbj's "no full scans;
// async only"). A per-realm store, `identity_assurance.evidenceDue`, holds
// one row per person whose verifications still carry evidence: the subject,
// the username, and when the OLDEST such verification was made. It is filed
// under that DAY and one of SHARDS shards chosen by the subject
// (`v:<day>:<ss>`), so one equality lookup reads a thirty-second of a day,
// and two kinds of hint row say which months (`$dm$<month>`, filed `h:m`)
// and which days of a month (`$dd$<day>`, filed `hd:<month>`) hold any, so
// a run asks only those days; a hint is never removed, and an emptied day
// costs SHARDS lookups when it is reached;
// never a month or a year of rows sorted in memory (the merger's review of
// #2375: the month and year keys bounded the work and not the reads). The
// job keeps a CURSOR (`$cursor$`, the first day it has not finished) and
// asks each day from it to the cutoff, a shard at a time, at most
// LOOKUPS_PER_RUN lookups and PEOPLE_PER_RUN people a run; the next run
// starts again at the day it stopped in, whose rows already handled have
// been filed again under a later day or removed. A day before FLOOR_DAY (a
// verification an administrator dated in the past) is filed under
// FLOOR_DAY.
//
// A ROW IS NEVER FILED BEHIND THE CURSOR, or no run would read it: the
// writer files at the latest of the verification's day, FLOOR_DAY, the
// cursor's day and — while the realm keeps evidence for a number of days —
// the day that many days ago, which is never before any cursor a run can
// write (a run's cursor is at most its cutoff, and it reads the cursor's
// day again). So a row written while a run is reading its day is read by
// the next run, at most a day late. A changed setting needs no re-filing:
// a shorter retention reaches more days at the next run; a longer one
// moves the cutoff back, and the run starts from the earlier of the cursor
// and the cutoff.
//
// THE INDEX IS KEPT RIGHT BY THE WRITES. `IdentityAssurance.store()` is the
// one write of the record (an administrator's record or removal, a sign-in's
// automatic record, this job's own removal) and tells `noteRecords()`;
// it goes through a credential hook that does not reach the entry
// observer, so it tells this module itself. Every other door — an LDAP
// modify, a person deleted, a rename — reaches `common/entry_observer.ts`'s
// WATCHER (`watch()`), and the row is filed again from what the person's
// entry holds now.
//
// BACKWARDS COMPATIBILITY (from 1.0.0 on): a record written before 1.2.0 has
// no row. The job's runs BACKFILL, a slice at a time, over the holders of
// `stsIdaVerification` only (`passkeyScanAsync()` with that attribute — a
// holder query, never every person), BACKFILL_PER_RUN a run, the cursor and
// the done mark on a row of the store (`$backfill$`). With the default of
// 730 days, nothing recorded on a 1.0.0 or 1.1.0 service is old enough to
// be removed on upgrade.
//
// A LIBRARY (rule 3): it registers no route, and its job and its watcher
// when it is built. The directory and the identity assurance register are
// reached LAZILY, at the moment of use — `ldap/ldap_server.js` is a
// JavaScript route module (root CLAUDE.md, rule 1) and must not be dragged
// forward from here, and `identity_assurance.ts` tells this module through
// `require.cache`.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import realms = require('./realms');
import config = require('./config');
import errorCodes = require('./error_codes');
import entryObserver = require('./entry_observer');
import DomainMap = require('./domain_map');
import stsCrypto = require('./crypto');

type Json = any;

const { log } = helpers;

const DAY_MS = 24 * 60 * 60 * 1000;

/** The scheduler job. */
const JOB = 'identity-assurance.evidence-retention';
/** How often it runs, in every realm. */
const EVERY_MS = DAY_MS;
/** The setting: how many days evidence is kept; 0 keeps it. */
const SETTING = 'oauth2.idaEvidenceRetentionDays';
/** The earliest day any row is filed under (header). */
const FLOOR_DAY = '2026-01-01';
/** The most people one run takes evidence from; the rest at the next. */
import CommonProperties = require('./properties');
const PEOPLE_PER_RUN = CommonProperties.PEOPLE_PER_RUN;
/** The most holders one run's backfill reads. */
const BACKFILL_PER_RUN = 2000;
/** The rows a process holds of the store. */
const HELD = CommonProperties.HELD;
/** The store row holding the backfill's cursor and done mark. */
const BACKFILL_KEY = '$backfill$';
/** The store row holding the job's cursor (header). */
const CURSOR_KEY = '$cursor$';
/** How many shards a day's rows are split into (header). */
const SHARDS = CommonProperties.SHARDS;
/** The most index lookups one run asks (header). */
const LOOKUPS_PER_RUN = CommonProperties.LOOKUPS_PER_RUN;
/** The most hint keys a process remembers having written. */
const HINTS_HELD = CommonProperties.HINTS_HELD;
/** The attributes the watcher reads. */
const ATTRIBUTES = ['stsIdaVerification', 'uid'];

/** One row of the index. */
interface DueRow {
  subject: string;
  username: string;
  verified: number;
  day: string;
  shard: number;
}

// A two-digit shard.
function shardText(n: number): string {
  return (n < 10 ? '0' : '') + String(n);
}

// ---------------------------------------------------------------------------
// THE STORE, per realm at its declaration. `indexBy` runs on every row a
// flush writes, so it has no Entering/Leaving pair (a hot path).
// ---------------------------------------------------------------------------
const due = realms.map({
  persist: 'identity_assurance.evidenceDue',
  onDemand: { maxEntries: HELD },
  indexBy: function (row: Json, key: Json): string[] {
    const k = String(key || '');
    if (k.indexOf('$dm$') === 0) {
      return ['h:m'];
    }
    if (k.indexOf('$dd$') === 0) {
      return ['hd:' + k.slice(4, 11)];
    }
    const day = row && typeof row.day === 'string' ? row.day : '';
    if (k.charAt(0) === '$' ||
        !/^\d{4}-\d{2}-\d{2}$/.test(day)) {
      return [];
    }
    const shard = Math.max(0, Math.min(SHARDS - 1, Number(row.shard) || 0));
    return ['v:' + day + ':' + shardText(shard)];
  }
});

interface RetentionDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  errorCodes: typeof errorCodes;
  realms: typeof realms;
  store: Json;
  now: () => number;
  assurance: () => Json;
  directory: () => Json;
  audit: () => Json;
  scheduler: () => Json;
  subjectFor: (username: string) => string;
}

/**
 * Identity-verification evidence retention (ASVS 5.0.0 14.2.7): the index
 * of when each person's oldest evidence was verified, and the job that
 * takes evidence off once it is older than the realm keeps it.
 */
class IdaEvidenceRetention {
  static readonly JOB = JOB;
  static readonly SETTING = SETTING;
  static readonly FLOOR_DAY = FLOOR_DAY;
  static readonly ATTRIBUTES = ATTRIBUTES;

  // The hint rows this process has seen written (header).
  private readonly hinted = new Set<string>();

  /**
   * Builds the retention over its dependencies.
   *
   * @param deps - the logger, the settings, the error codes, the realms,
   *   the index store, the clock, the identity assurance register, the
   *   directory, the audit log, the scheduler and the subject resolver
   */
  constructor(private readonly deps: RetentionDeps) {
    deps.log.debug("Entering IdaEvidenceRetention.constructor().");
    deps.log.debug("Leaving IdaEvidenceRetention.constructor().");
  }

  /**
   * The dependencies the service uses.
   *
   * @returns the dependencies
   */
  static defaultDeps(): RetentionDeps {
    log.debug("Entering IdaEvidenceRetention.defaultDeps().");
    log.debug("Leaving IdaEvidenceRetention.defaultDeps().");
    return {
      log: log, config: config, errorCodes: errorCodes, realms: realms,
      store: due,
      now: function (): number {
        return Date.now();
      },
      assurance: function (): Json {
        return require('./identity_assurance');
      },
      directory: function (): Json {
        return require('../ldap/ldap_server');
      },
      audit: function (): Json {
        return require('./audit');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      subjectFor: function (username: string): string {
        return String(helpers.subjectForName(username) || '');
      }
    };
  }

  /**
   * A day, `YYYY-MM-DD` in UTC.
   *
   * @param ms - the instant
   * @returns the day
   */
  static dayOf(ms: number): string {
    log.debug("Entering IdaEvidenceRetention.dayOf().");
    log.debug("Leaving IdaEvidenceRetention.dayOf().");
    return new Date(ms).toISOString().slice(0, 10);
  }

  /**
   * The day a row is filed under: its verification's day, never before
   * FLOOR_DAY (header).
   *
   * @param verifiedMs - when the oldest evidence was verified
   * @returns `YYYY-MM-DD`
   */
  static filedDay(verifiedMs: number): string {
    log.debug("Entering IdaEvidenceRetention.filedDay().");
    const day = IdaEvidenceRetention.dayOf(Math.max(0, verifiedMs));
    log.debug("Leaving IdaEvidenceRetention.filedDay().");
    return day < FLOOR_DAY ? FLOOR_DAY : day;
  }

  /**
   * The shard a subject is filed in (header), 0 to SHARDS - 1.
   *
   * @param subject - the subject
   * @returns the shard
   */
  static shardOf(subject: string): number {
    log.debug("Entering IdaEvidenceRetention.shardOf().");
    const hex = String(stsCrypto.sha256Hex(Buffer.from(String(subject),
                                                       'utf8')));
    log.debug("Leaving IdaEvidenceRetention.shardOf().");
    return parseInt(hex.slice(0, 4), 16) % SHARDS;
  }

  /**
   * The day after `day`.
   *
   * @param day - `YYYY-MM-DD`
   * @returns the next day
   */
  static nextDay(day: string): string {
    log.debug("Entering IdaEvidenceRetention.nextDay().");
    log.debug("Leaving IdaEvidenceRetention.nextDay().");
    return IdaEvidenceRetention.dayOf(Date.parse(day + 'T00:00:00Z') +
                                      DAY_MS);
  }

  /**
   * Notes the month and day hints (header) for a row filed under `day`,
   * once per process for each.
   *
   * @param day - `YYYY-MM-DD`
   * @returns a promise settled when noted
   */
  async hint(day: string): Promise<void> {
    const { log, store, realms } = this.deps;
    log.debug("Entering IdaEvidenceRetention.hint().");
    const realm = String(realms.currentId() || '');
    for (const key of ['$dm$' + day.slice(0, 7), '$dd$' + day]) {
      if (this.hinted.has(realm + '|' + key)) {
        continue;
      }
      if (typeof store.warm === 'function') {
        await store.warm([key]);
      }
      if (!store.has(key)) {
        store.set(key, key.charAt(2) === 'm' ? { month: day.slice(0, 7) }
          : { day: day });
      }
      if (this.hinted.size >= HINTS_HELD) {
        this.hinted.clear();
      }
      this.hinted.add(realm + '|' + key);
    }
    log.debug("Leaving IdaEvidenceRetention.hint().");
  }

  /**
   * The day no row may be filed before now (header): the cursor's, and
   * while evidence is kept for a number of days, the day that many days
   * ago.
   *
   * @returns a promise of `YYYY-MM-DD`
   */
  async writeFloor(): Promise<string> {
    const { log, store, now } = this.deps;
    log.debug("Entering IdaEvidenceRetention.writeFloor().");
    if (typeof store.warm === 'function') {
      await store.warm([CURSOR_KEY]);
    }
    const mark = store.get(CURSOR_KEY) || {};
    let floor = /^\d{4}-\d{2}-\d{2}$/.test(String(mark.day || ''))
      ? String(mark.day) : FLOOR_DAY;
    const days = this.retentionDays();
    if (days) {
      const cutoffDay = IdaEvidenceRetention.dayOf(now() - days * DAY_MS);
      if (cutoffDay > floor) {
        floor = cutoffDay;
      }
    }
    log.debug("Leaving IdaEvidenceRetention.writeFloor(). " + floor);
    return floor < FLOOR_DAY ? FLOOR_DAY : floor;
  }

  /**
   * The ambient realm's retention in days; 0 keeps evidence.
   *
   * @returns the days
   */
  retentionDays(): number {
    const { log, config } = this.deps;
    log.debug("Entering IdaEvidenceRetention.retentionDays().");
    const n = Math.floor(Number(config.value(SETTING)));
    log.debug("Leaving IdaEvidenceRetention.retentionDays(). " + n);
    return n > 0 ? n : 0;
  }

  /**
   * When the oldest record still holding evidence was verified, or 0 when
   * none holds any.
   *
   * @param records - the person's records, as `list()` answers them
   * @returns milliseconds since the epoch, or 0
   */
  oldestEvidence(records: Json[]): number {
    const { log } = this.deps;
    log.debug("Entering IdaEvidenceRetention.oldestEvidence().");
    const assurance = this.deps.assurance();
    let oldest = 0;
    (Array.isArray(records) ? records : []).forEach(function (one: Json):
        void {
      if (!assurance.holdsEvidence(one)) {
        return;
      }
      // A record whose time does not read is due at once: FLOOR_DAY.
      const at = Math.max(1, Number(assurance.verifiedAt(one)) || 1);
      if (!oldest || at < oldest) {
        oldest = at;
      }
    });
    log.debug("Leaving IdaEvidenceRetention.oldestEvidence(). " + oldest);
    return oldest;
  }

  /**
   * Files one person's row from their records, in the ambient realm: a row
   * under the day their oldest evidence was verified, or none when no
   * record holds evidence.
   *
   * @param who - `{ subject, username }`
   * @param records - the person's records
   * @returns a promise of 'filed', 'removed' or 'unchanged'
   */
  async file(who: Json, records: Json[]): Promise<string> {
    const { log, store } = this.deps;
    log.debug("Entering IdaEvidenceRetention.file().");
    const subject = String((who && who.subject) || '');
    const username = String((who && who.username) || '');
    if (!subject) {
      log.debug("Leaving IdaEvidenceRetention.file(). Nobody.");
      return 'unchanged';
    }
    if (typeof store.warm === 'function') {
      await store.warm([subject]);
    }
    const oldest = this.oldestEvidence(records);
    if (!oldest) {
      const had = store.has(subject);
      if (had) {
        store.delete(subject);
      }
      log.debug("Leaving IdaEvidenceRetention.file(). " +
                (had ? 'Removed.' : 'Nothing held.'));
      return had ? 'removed' : 'unchanged';
    }
    const verifiedDay = IdaEvidenceRetention.filedDay(oldest);
    const floor = await this.writeFloor();
    const row: DueRow = { subject: subject, username: username,
                          verified: oldest,
                          day: verifiedDay < floor ? floor : verifiedDay,
                          shard: IdaEvidenceRetention.shardOf(subject) };
    const held = store.get(subject);
    if (held && held.verified === row.verified &&
        held.username === row.username && held.shard === row.shard &&
        typeof held.day === 'string' && held.day >= floor &&
        held.day >= verifiedDay) {
      // Filed already where a run will read it.
      log.debug("Leaving IdaEvidenceRetention.file(). Unchanged.");
      return 'unchanged';
    }
    if (held && JSON.stringify(held) === JSON.stringify(row)) {
      log.debug("Leaving IdaEvidenceRetention.file(). Unchanged.");
      return 'unchanged';
    }
    store.set(subject, row);
    await this.hint(row.day);
    log.debug("Leaving IdaEvidenceRetention.file(). Filed " + row.day + ".");
    return 'filed';
  }

  /**
   * `IdentityAssurance.store()` wrote a person's records (header): their row
   * filed again, in a promise job after the write, in the ambient realm.
   * Never throws.
   *
   * @param username - the person
   * @param records - what was written
   * @returns a promise of what `file()` answered, or null
   */
  noteRecords(username: string, records: Json[]): Promise<string | null> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering IdaEvidenceRetention.noteRecords().");
    const self = this;
    const name = String(username || '');
    log.debug("Leaving IdaEvidenceRetention.noteRecords().");
    return Promise.resolve().then(function (): Promise<string> {
      return self.file({ subject: self.deps.subjectFor(name),
                         username: name }, records);
    }).catch(function (e: Json): null {
      log.error(errorCodes.tag('STS-RETAIN-0001') + 'evidence retention: ' +
                'the index of ' + name + ' was not kept in step with a ' +
                'write of their verifications: ' + ((e && e.message) || e));
      return null;
    });
  }

  /**
   * The entry observer's watcher (header): one person's entry was written
   * and `stsIdaVerification` or `uid` moved. Their row is filed again from
   * what the entry holds now, or removed with the person. In a promise job
   * after the write. Never throws.
   *
   * @param change - the observer's change: `subject`, `username`, `deleted`
   * @returns a promise of what `file()` answered, or null
   */
  entryChanged(change: Json): Promise<string | null> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering IdaEvidenceRetention.entryChanged().");
    const c = change || {};
    const self = this;
    // A write of somebody who held no verification before or after (every
    // person created, every rename of one) has nothing to file, and asks
    // the store nothing.
    if (!entryObserver.valuesIn(c.before || {}, 'stsIdaVerification')
          .length &&
        !entryObserver.valuesIn(c.after || {}, 'stsIdaVerification')
          .length) {
      log.debug("Leaving IdaEvidenceRetention.entryChanged(). Not a " +
                "holder.");
      return Promise.resolve('unchanged');
    }
    log.debug("Leaving IdaEvidenceRetention.entryChanged().");
    return Promise.resolve().then(function (): Promise<string> {
      const username = String(c.username || '');
      const records = c.deleted ? []
        : self.deps.assurance().list(username);
      return self.file({ subject: String(c.subject || ''),
                         username: username }, records);
    }).catch(function (e: Json): null {
      log.error(errorCodes.tag('STS-RETAIN-0001') + 'evidence retention: ' +
                'the index of ' + String(c.dn || c.username || '') +
                ' was not kept in step with its entry: ' +
                ((e && e.message) || e));
      return null;
    });
  }

  /**
   * Why the job does nothing in a realm, or '' when it runs.
   *
   * @param realmId - the realm
   * @returns the reason, or ''
   */
  offIn(realmId: string): string {
    const { log, realms } = this.deps;
    log.debug("Entering IdaEvidenceRetention.offIn().");
    const self = this;
    const why = realms.run(String(realmId || ''), function (): string {
      return self.retentionDays() ? ''
        : SETTING + ' is 0 in this realm, so evidence is kept.';
    });
    log.debug("Leaving IdaEvidenceRetention.offIn(). " + (why || 'on'));
    return why;
  }

  /**
   * One slice of the backfill (header), in the ambient realm: the holders
   * of `stsIdaVerification` after the cursor, each one's row filed.
   *
   * @returns a promise of `{ read, done }`
   */
  async backfill(): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering IdaEvidenceRetention.backfill().");
    if (typeof store.warm === 'function') {
      await store.warm([BACKFILL_KEY]);
    }
    const mark = store.get(BACKFILL_KEY) || {};
    if (mark.done) {
      log.debug("Leaving IdaEvidenceRetention.backfill(). Done before.");
      return { read: 0, done: true };
    }
    const directory = this.deps.directory();
    if (!directory || typeof directory.passkeyScanAsync !== 'function') {
      log.debug("Leaving IdaEvidenceRetention.backfill(). No directory.");
      return { read: 0, done: false };
    }
    const holders: Json[] = [];
    const answer = await directory.passkeyScanAsync({
      attribute: 'stsIdaVerification', after: String(mark.cursor || ''),
      readLimit: BACKFILL_PER_RUN, wanted: Number.MAX_SAFE_INTEGER,
      rowOf: function (stored: Json): Json {
        const attributes = (stored && stored.attributes) || {};
        const uuid = String(DomainMap.fieldOf('DirectoryEntry', 'entryUuid',
                                              attributes) || '');
        return { id: String(directory.usernameOfEntry(stored) || ''),
                 subject: uuid ? 'urn:uuid:' +
                   uuid.replace(/^urn:uuid:/i, '') : '' };
      },
      accept: function (row: Json): boolean {
        if (row.subject) {
          holders.push(row);
        }
        return true;
      }
    });
    const assurance = this.deps.assurance();
    for (const one of holders) {
      await this.file({ subject: one.subject, username: one.id },
                      assurance.list(one.id));
    }
    const done = answer.done === true || answer.next === mark.cursor;
    store.set(BACKFILL_KEY, { cursor: String(answer.next || ''),
                              done: done });
    log.debug("Leaving IdaEvidenceRetention.backfill(). " + answer.read +
              " read" + (done ? ', done.' : '.'));
    return { read: Number(answer.read) || 0, done: done };
  }

  /**
   * The rows due in the ambient realm (header): from the cursor's day (or
   * the cutoff, when that is earlier) to `cutoffDay`, a shard at a time,
   * oldest first, stopping at LOOKUPS_PER_RUN lookups or `wanted` rows.
   *
   * @param cutoffDay - the last day that is due
   * @param wanted - the most rows wanted
   * @returns a promise of `{ rows, lookups, read, stoppedAt, complete }`:
   *   `stoppedAt` the first day not finished, the cursor to keep
   */
  async dueRows(cutoffDay: string, wanted?: number): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering IdaEvidenceRetention.dueRows().");
    const most = Number(wanted) > 0 ? Number(wanted) : PEOPLE_PER_RUN;
    if (typeof store.warm === 'function') {
      await store.warm([CURSOR_KEY]);
    }
    const mark = store.get(CURSOR_KEY) || {};
    let day = /^\d{4}-\d{2}-\d{2}$/.test(String(mark.day || ''))
      ? String(mark.day) : FLOOR_DAY;
    if (day > cutoffDay) {
      day = cutoffDay < FLOOR_DAY ? FLOOR_DAY : cutoffDay;
    }
    const out: Json[] = [];
    let lookups = 0;
    let read = 0;
    let stoppedAt = day;
    let complete = true;
    const fromDay = day;
    lookups += 1;
    const months = ((await store.lookupEntriesAsync('h:m')) || [])
      .map(function (e: Json): string {
        return String((e.value && e.value.month) || '');
      }).filter(function (m: string, i: number, all: string[]): boolean {
        return /^\d{4}-\d{2}$/.test(m) && all.indexOf(m) === i &&
          m >= fromDay.slice(0, 7) && m <= cutoffDay.slice(0, 7);
      }).sort();
    outer:
    for (const month of months) {
      if (lookups >= LOOKUPS_PER_RUN) {
        complete = false;
        stoppedAt = month + '-01' < fromDay ? fromDay : month + '-01';
        break;
      }
      lookups += 1;
      const days = ((await store.lookupEntriesAsync('hd:' + month)) || [])
        .map(function (e: Json): string {
          return String((e.value && e.value.day) || '');
        }).filter(function (d: string, i: number, all: string[]): boolean {
          return /^\d{4}-\d{2}-\d{2}$/.test(d) && all.indexOf(d) === i &&
            d >= fromDay && d <= cutoffDay;
        }).sort();
      for (const one of days) {
        stoppedAt = one;
        for (let shard = 0; shard < SHARDS; shard += 1) {
          if (lookups >= LOOKUPS_PER_RUN || out.length >= most) {
            complete = false;
            break outer;
          }
          lookups += 1;
          const rows = (await store.lookupEntriesAsync('v:' + one + ':' +
                                                       shardText(shard))) ||
            [];
          read += rows.length;
          for (const e of rows) {
            const v = e.value;
            // The index answered by the row as it is now.
            if (!v || String(e.key).charAt(0) === '$' || v.day !== one ||
                Number(v.shard) !== shard) {
              continue;
            }
            if (out.length >= most) {
              // Capped inside the shard too: the rest of it is read again
              // by the next run, which starts in this day.
              complete = false;
              break outer;
            }
            out.push({ key: String(e.key), value: v });
          }
        }
      }
    }
    if (complete) {
      // Every day to the cutoff read: the next run starts at the cutoff,
      // whose day is read again (header).
      stoppedAt = cutoffDay < FLOOR_DAY ? FLOOR_DAY : cutoffDay;
    }
    log.debug("Leaving IdaEvidenceRetention.dueRows(). " + out.length +
              " in " + lookups + " lookups, " + read + " read.");
    return { rows: out, lookups: lookups, read: read, stoppedAt: stoppedAt,
             complete: complete };
  }

  /**
   * The scheduled run for one realm (header).
   *
   * @param ctx - the scheduler's context (`realm`)
   * @returns a promise of the run's summary
   */
  runAsync(ctx: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering IdaEvidenceRetention.runAsync().");
    const realmId = String((ctx && ctx.realm) || '');
    const self = this;
    log.debug("Leaving IdaEvidenceRetention.runAsync().");
    return realms.run(realmId, function (): Promise<Json> {
      return self.expireAsync().catch(function (e: Json): Json {
        log.error(self.deps.errorCodes.tag('STS-RETAIN-0002') + 'evidence ' +
                  'retention: the run in the "' + realmId + '" realm ' +
                  'failed: ' + ((e && e.message) || e));
        return { ok: false, error: String((e && e.message) || e) };
      });
    });
  }

  /**
   * One run in the ambient realm (`runAsync()`): a slice of the backfill,
   * then the evidence of every due person taken off, each audited, and one
   * row for the run.
   *
   * @returns a promise of `{ ok, days, backfilled, due, people, removed,
   *   failed, held }`
   */
  async expireAsync(): Promise<Json> {
    const { log, now, errorCodes, store } = this.deps;
    log.debug("Entering IdaEvidenceRetention.expireAsync().");
    const days = this.retentionDays();
    const filled = await this.backfill();
    if (!days) {
      log.debug("Leaving IdaEvidenceRetention.expireAsync(). Kept.");
      return { ok: true, skipped: 'kept', backfilled: filled.read,
               removed: 0 };
    }
    const nowMs = now();
    const cutoffMs = nowMs - days * DAY_MS;
    const cutoffDay = IdaEvidenceRetention.dayOf(cutoffMs);
    const found = await this.dueRows(cutoffDay, PEOPLE_PER_RUN);
    const assurance = this.deps.assurance();
    const audit = this.deps.audit();
    let people = 0;
    let removed = 0;
    let failed = 0;
    // Left for the next run, which starts in the day this one stopped in.
    const held = found.complete ? 0 : 1;
    for (let at = 0; at < found.rows.length; at += 1) {
      const row: DueRow = found.rows[at].value;
      const username = String(row.username || '');
      let answer: Json = null;
      try {
        answer = assurance.expireEvidence(username, cutoffMs) || {};
      } catch (e) {
        log.debug("Caught in IdaEvidenceRetention.expireAsync(): " +
                  ((e && e.message) || e));
        answer = { ok: false, error: String((e && e.message) || e) };
      }
      if (!answer.ok) {
        failed += 1;
        log.error(errorCodes.tag('STS-RETAIN-0003') + 'evidence retention: ' +
                  'the evidence of ' + username + ' could not be removed: ' +
                  String(answer.error || 'unknown'));
        audit.record({ category: 'directory',
          action: 'identity-assurance.evidence-expired',
          actor: 'scheduler: ' + JOB, target: username, outcome: 'failure',
          errorCode: 'STS-RETAIN-0003', channel: 'internal',
          summary: 'the identity-verification evidence of ' + username +
                   ' older than ' + days + ' days could not be removed',
          detail: { username: username, retentionDays: days } });
        // Filed again at the cutoff, so the next run asks again: behind
        // the cursor it would never be read (header).
        if (row.day < cutoffDay) {
          store.set(found.rows[at].key,
                    Object.assign({}, row, { day: cutoffDay }));
          await this.hint(cutoffDay);
        }
        continue;
      }
      // Filed again from what is left, whether or not `store()` told the
      // index itself (a process that never loaded this module's facade).
      await this.file({ subject: row.subject, username: username },
                      answer.records || []);
      if (!(answer.removed || []).length) {
        continue;
      }
      people += 1;
      removed += answer.removed.length;
      // NO EVIDENCE VALUE IN THE ROW: which records, how many, the rule.
      audit.record({ category: 'directory',
        action: 'identity-assurance.evidence-expired',
        actor: 'scheduler: ' + JOB, target: username, outcome: 'success',
        channel: 'internal',
        summary: 'the identity-verification evidence of ' + username +
                 ' was removed from ' + answer.removed.length +
                 ' record(s) verified more than ' + days + ' days ago',
        detail: { username: username, records: answer.removed,
                  count: answer.removed.length, retentionDays: days } });
    }
    // THE CURSOR (header): the first day this run did not finish, never
    // past its cutoff, whose day the next run reads again.
    store.set(CURSOR_KEY, { day: found.stoppedAt });
    const out = { ok: true, days: days, cutoff: new Date(cutoffMs)
                    .toISOString(), backfilled: filled.read,
                  backfillDone: filled.done, lookups: found.lookups,
                  due: found.rows.length, people: people, removed: removed,
                  failed: failed, held: held, read: found.read,
                  cursor: found.stoppedAt };
    audit.record({ category: 'directory',
      action: 'identity-assurance.evidence-retention',
      actor: 'scheduler: ' + JOB, target: this.deps.realms.currentId() ||
        'default', outcome: failed ? 'failure' : 'success',
      errorCode: failed ? 'STS-RETAIN-0003' : '', channel: 'internal',
      summary: 'identity-verification evidence older than ' + days +
               ' days removed from ' + removed + ' record(s) of ' + people +
               ' person(s)' + (failed ? ', ' + failed + ' failed' : '') +
               (held ? ', ' + held + ' left for the next run' : ''),
      detail: { retentionDays: days, people: people, records: removed,
                failed: failed, held: held, due: found.rows.length } });
    log.debug("Leaving IdaEvidenceRetention.expireAsync(). " + removed +
              " removed.");
    return out;
  }

  /**
   * Registers the job with the scheduler, once per process.
   *
   * @returns true when registered, false when it already was
   */
  registerJobs(): boolean {
    const { log } = this.deps;
    log.debug("Entering IdaEvidenceRetention.registerJobs().");
    let s: Json = null;
    try {
      s = this.deps.scheduler();
    } catch (e) {
      // A process with no scheduler runs no job; the index is still kept.
      log.debug("Caught in IdaEvidenceRetention.registerJobs(): " +
                ((e && e.message) || e));
      s = null;
    }
    if (!s || typeof s.register !== 'function' || s.job(JOB)) {
      log.debug("Leaving IdaEvidenceRetention.registerJobs(). Not " +
                "registered.");
      return false;
    }
    const self = this;
    s.register({
      id: JOB,
      title: 'Identity-verification evidence retention',
      describe: 'Removes the evidence (document numbers, issuers, serials, ' +
                'the details of a record or a voucher) from each identity ' +
                'verification older than oauth2.idaEvidenceRetentionDays, ' +
                'keeping its trust framework, assurance level, time, ' +
                'process and the verified claims, and audits each person. ' +
                'Reads only the evidence index\'s rows due, never the ' +
                'directory, except for a slice of the verifications\' ' +
                'holders a run until those recorded before the index ' +
                'existed have been filed.',
      owner: 'common/ida_evidence_retention.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return EVERY_MS;
      },
      off: function (realmId: string): string {
        return self.offIn(realmId);
      },
      manual: true,
      timeoutS: 900,
      run: function (ctx: Json): Promise<Json> {
        return self.runAsync(ctx);
      }
    });
    log.debug("Leaving IdaEvidenceRetention.registerJobs().");
    return true;
  }

  /**
   * Registers the entry observer's watcher, once per process.
   *
   * @returns true when registered
   */
  watch(): boolean {
    const { log } = this.deps;
    log.debug("Entering IdaEvidenceRetention.watch().");
    const self = this;
    const ok = entryObserver.watch('common/ida_evidence_retention',
      ATTRIBUTES, {
        changed: function (change: Json): void {
          self.entryChanged(change);
        }
      });
    log.debug("Leaving IdaEvidenceRetention.watch(). " + ok);
    return ok;
  }
}

const slot = new InstanceSlot<IdaEvidenceRetention>(
  'common/ida_evidence_retention',
  () => new IdaEvidenceRetention(IdaEvidenceRetention.defaultDeps()),
  function (instance: IdaEvidenceRetention): void {
    instance.watch();
    instance.registerJobs();
  },
  log);

slot.buildNowUnlessDeferred();

/**
 * Identity-verification evidence retention (ASVS 5.0.0 14.2.7). The
 * exports forward to the instance the composition root installs.
 *
 * @namespace
 */
export = {
  IdaEvidenceRetention: IdaEvidenceRetention,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: IdaEvidenceRetention): void =>
    slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  JOB: JOB,
  SETTING: SETTING,
  FLOOR_DAY: FLOOR_DAY,
  ATTRIBUTES: ATTRIBUTES,
  store: due,
  SHARDS: SHARDS,
  shardOf: IdaEvidenceRetention.shardOf,
  noteRecords: slot.forward('noteRecords'),
  entryChanged: slot.forward('entryChanged'),
  file: slot.forward('file'),
  backfill: slot.forward('backfill'),
  dueRows: slot.forward('dueRows'),
  runAsync: slot.forward('runAsync'),
  expireAsync: slot.forward('expireAsync'),
  offIn: slot.forward('offIn'),
  registerJobs: slot.forward('registerJobs')
};
