// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: account_review.ts
//
// ===========================================================================
// DORMANT AND DISABLED ACCOUNTS ARE FLAGGED, NOT DELETED (ASVS 5.0.0 14.2.7;
// rcbj, 2026-11-30: "Evidence expires, accounts flagged").
//
// Directory → Account review and `GET /admin-api/account-review` list, a
// page at a time, the people of the realm who have not signed in for
// `account.dormantAfterDays` (365 by default) and the accounts disabled for
// more than `account.disabledReviewAfterDays` (90). An administrator decides
// what happens to each. An OPTIONAL cluster scheduler job,
// `account.delete-dormant` (daily), OFF unless
// `account.deleteDormantAfterDays` is set above 0, deletes a listed account
// once it has stayed listed for that many days more — through the
// administrator's own delete (`admin_actions.ts`'s `usersAction()` with
// `delete`, so #1613's clean-up applies, the bootstrap administrator and the
// last holder of a console role are refused as they are for a person, and
// a person made again under the name inherits nothing) — and never a
// service account. NOTHING ABOUT PEOPLE IS DELETED BY AN UPGRADE WITH THE
// DEFAULTS.
//
// THE LAST SIGN-IN IS KEPT HERE, BECAUSE NOTHING ELSE KEEPS IT FOR
// EVERYBODY. `admin_stats.js`'s identity register holds `lastAt` for at most
// `MAX_USERS` people a realm where it is held whole, and is keyed by name;
// the entry holds `mfaLastAuthTime` only for multi-factor sign-ins. So a
// per-realm store, `account_review.activity`, holds one row per person,
// keyed by their subject (a rename keeps it): when they last signed in
// (`last`, with `basis` saying what that time is), when this service began
// tracking them (`tracked`), when their account was disabled (`disabledAt`)
// and whether it is a service account. `admin_stats.recordAuthentication()`
// — the one funnel every family's accepted credential passes — tells
// `noteSignIn()`, which writes the row at most once a day per person.
//
// FINDING THEM IS AN INDEX, NEVER A WALK. A row is filed under the DAY of
// its last sign-in (`a:`), or, while disabled, the day it was disabled
// (`x:`) — never both, since a disabled account is reviewed as disabled —
// and under a MONTH HINT row per month that holds any (`$am$…`, `$xm$…`,
// filed `h:a` / `h:x`, never removed: a month emptied later costs one
// lookup). A page asks the hints once, then the days of the hinted months
// in order from the cursor, at most LOOKUPS_PER_PAGE equality lookups, and
// answers the rows in (day, subject) order with a cursor `day|subject`; a
// page the lookups ran out on says `complete: false` and hands its cursor
// on. A day earlier than FLOOR_DAY is filed under FLOOR_DAY.
//
// THE INDEX IS KEPT RIGHT BY THE WRITES: the sign-in funnel above, and
// `common/entry_observer.ts`'s WATCHER on `uid`, `pwdAccountLockedTime` and
// `stsServiceAccount` — a person created (filed `created` at their
// `createTimestamp`), renamed, disabled or enabled (by every door: the
// console, `/admin-api`, SCIM's `active`, an LDAP modify), made a service
// account, or deleted (their row goes).
//
// BACKWARDS COMPATIBILITY (from 1.0.0 on): a person who existed before
// 1.2.0 has no row, and no sign-in was ever recorded for them. A second
// cluster job, `account.review-backfill` (hourly, a store read once done),
// BACKFILLS, a slice of the realm's people a run
// in key order after a cursor (`passkeyScanAsync()`, the one walk a
// one-time backfill is allowed, as `credential_expiry.ts`'s), each filed at
// their `mfaLastAuthTime` or `createTimestamp` with that `basis`, `tracked`
// the instant the backfill began, and a disabled account `disabledAt` that
// same instant (the lock is `000001010000Z`: nothing said when). The
// listing shows each row's basis. THE DELETE JOB COUNTS FROM THE LATER OF
// `last` AND `tracked` FOR ANY ROW WHOSE BASIS IS NOT AN OBSERVED SIGN-IN,
// so an upgrade cannot make anybody due for deletion before a whole period
// has passed under observation.
//
// A LIBRARY (rule 3): it registers no route, and its job and its watcher
// when it is built. The directory, the console's actions and the audit log
// are reached LAZILY, at the moment of use — `ldap/ldap_server.js` is a
// JavaScript route module (root CLAUDE.md, rule 1), and
// `admin-core/admin_actions.ts` may be required only at 18 or later
// (`admin-core/CLAUDE.md`), which a request or a job always is.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import realms = require('./realms');
import config = require('./config');
import errorCodes = require('./error_codes');
import entryObserver = require('./entry_observer');
import DomainMap = require('./domain_map');

type Json = any;

const { log } = helpers;

const DAY_MS = 24 * 60 * 60 * 1000;

/** The optional delete job, off by default. */
const JOB = 'account.delete-dormant';
/** How often it runs, in every realm. */
const EVERY_MS = DAY_MS;
/** The backfill job (header), until it is done in a realm. */
const BACKFILL_JOB = 'account.review-backfill';
/** How often the backfill runs. */
const BACKFILL_EVERY_MS = 60 * 60 * 1000;
/** The settings. */
const DORMANT = 'account.dormantAfterDays';
const DISABLED = 'account.disabledReviewAfterDays';
const DELETE_AFTER = 'account.deleteDormantAfterDays';
/** The earliest day any row is filed under (header). */
const FLOOR_DAY = '2026-01-01';
/** The most index lookups one page asks. */
const LOOKUPS_PER_PAGE = 400;
/** A page's size, by default and at most. */
const PER_DEFAULT = 50;
const PER_MAX = 500;
/** The most accounts one run deletes; the rest at the next. */
const DELETES_PER_RUN = 200;
/** The most people one run's backfill reads. */
const BACKFILL_PER_RUN = 5000;
/** The rows a process holds of the store. */
const HELD = 5000;
/** The store row holding the backfill's cursor, start and done mark. */
const BACKFILL_KEY = '$backfill$';
/** The two lists. */
const LISTS = ['dormant', 'disabled'];
/** The attributes the watcher reads. */
const ATTRIBUTES = ['uid', 'pwdAccountLockedTime', 'stsServiceAccount'];
/** What a row's `last` is. */
const BASES = ['sign-in', 'mfa', 'created', 'backfill'];

/** One row of the index. */
interface ActivityRow {
  subject: string;
  username: string;
  last: number;
  basis: string;
  tracked: number;
  disabledAt: number;
  service: boolean;
}

// The day a row is filed under, for the list it is on.
function filedOn(row: Json): string {
  const at = row && row.disabledAt > 0 ? Number(row.disabledAt)
    : Number(row && row.last);
  if (!(at > 0)) {
    return '';
  }
  const day = new Date(at).toISOString().slice(0, 10);
  return day < FLOOR_DAY ? FLOOR_DAY : day;
}

// ---------------------------------------------------------------------------
// THE STORE, per realm at its declaration. `indexBy` runs on every row a
// flush writes, so it has no Entering/Leaving pair (a hot path).
// ---------------------------------------------------------------------------
const activity = realms.map({
  persist: 'account_review.activity',
  onDemand: { maxEntries: HELD },
  indexBy: function (row: Json, key: Json): string[] {
    const k = String(key || '');
    if (k.indexOf('$am$') === 0) {
      return ['h:a'];
    }
    if (k.indexOf('$xm$') === 0) {
      return ['h:x'];
    }
    if (k.charAt(0) === '$' || !row || !row.subject) {
      return [];
    }
    const day = filedOn(row);
    if (!day) {
      return [];
    }
    return [(row.disabledAt > 0 ? 'x:' : 'a:') + day];
  }
});

interface ReviewDeps {
  log: typeof helpers.log;
  config: { value(key: string): any };
  errorCodes: typeof errorCodes;
  realms: typeof realms;
  store: Json;
  now: () => number;
  directory: () => Json;
  actions: () => Json;
  audit: () => Json;
  scheduler: () => Json;
  subjectFor: (username: string) => string;
}

/**
 * Account review (ASVS 5.0.0 14.2.7): the index of each person's last
 * sign-in and of when an account was disabled, the paged lists of dormant
 * and disabled accounts, and the optional job that deletes them.
 */
class AccountReview {
  static readonly JOB = JOB;
  static readonly BACKFILL_JOB = BACKFILL_JOB;
  static readonly LISTS = LISTS;
  static readonly BASES = BASES;
  static readonly ATTRIBUTES = ATTRIBUTES;
  static readonly FLOOR_DAY = FLOOR_DAY;

  /**
   * Builds the review over its dependencies.
   *
   * @param deps - the logger, the settings, the error codes, the realms,
   *   the index store, the clock, the directory, the console's actions,
   *   the audit log, the scheduler and the subject resolver
   */
  constructor(private readonly deps: ReviewDeps) {
    deps.log.debug("Entering AccountReview.constructor().");
    deps.log.debug("Leaving AccountReview.constructor().");
  }

  /**
   * The dependencies the service uses.
   *
   * @returns the dependencies
   */
  static defaultDeps(): ReviewDeps {
    log.debug("Entering AccountReview.defaultDeps().");
    log.debug("Leaving AccountReview.defaultDeps().");
    return {
      log: log, config: config, errorCodes: errorCodes, realms: realms,
      store: activity,
      now: function (): number {
        return Date.now();
      },
      directory: function (): Json {
        return require('../ldap/ldap_server');
      },
      actions: function (): Json {
        return require('../admin-core/admin_actions');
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
    log.debug("Entering AccountReview.dayOf().");
    log.debug("Leaving AccountReview.dayOf().");
    return new Date(ms).toISOString().slice(0, 10);
  }

  /**
   * An LDAP GeneralizedTime (`YYYYMMDDHHMMSS[.f]Z`) as milliseconds, or 0.
   *
   * @param value - the value
   * @returns milliseconds since the epoch, or 0
   */
  static fromGeneralizedTime(value: unknown): number {
    log.debug("Entering AccountReview.fromGeneralizedTime().");
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:[.,]\d+)?Z$/
      .exec(String(value || '').trim());
    log.debug("Leaving AccountReview.fromGeneralizedTime().");
    if (!m) {
      return 0;
    }
    const at = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]),
                        Number(m[4]), Number(m[5]), Number(m[6] || 0));
    return at > 0 ? at : 0;
  }

  /**
   * The day a row is filed under (header), or '' for a row filed nowhere.
   *
   * @param row - the row
   * @returns `YYYY-MM-DD`, or ''
   */
  static filedDay(row: Json): string {
    log.debug("Entering AccountReview.filedDay().");
    log.debug("Leaving AccountReview.filedDay().");
    return filedOn(row);
  }

  /**
   * The time the delete job counts a row's inactivity from (header): its
   * `last` for an observed sign-in, otherwise the later of `last` and when
   * tracking began.
   *
   * @param row - the row
   * @returns milliseconds since the epoch
   */
  static countedFrom(row: Json): number {
    log.debug("Entering AccountReview.countedFrom().");
    const last = Number(row && row.last) || 0;
    const tracked = Number(row && row.tracked) || 0;
    log.debug("Leaving AccountReview.countedFrom().");
    return row && row.basis === 'sign-in' ? last : Math.max(last, tracked);
  }

  /**
   * A whole number of days from a setting, never below 0.
   *
   * @param key - the setting
   * @returns the days
   */
  daysOf(key: string): number {
    const { log, config } = this.deps;
    log.debug("Entering AccountReview.daysOf(). " + key);
    const n = Math.floor(Number(config.value(key)));
    log.debug("Leaving AccountReview.daysOf(). " + n);
    return n > 0 ? n : 0;
  }

  /**
   * Notes a month hint (header) for a row filed under `day` on `list`.
   *
   * @param list - 'a' or 'x'
   * @param day - `YYYY-MM-DD`
   * @returns a promise settled when noted
   */
  async hint(list: string, day: string): Promise<void> {
    const { log, store } = this.deps;
    log.debug("Entering AccountReview.hint().");
    if (!day) {
      log.debug("Leaving AccountReview.hint(). No day.");
      return;
    }
    const key = '$' + list + 'm$' + day.slice(0, 7);
    if (typeof store.warm === 'function') {
      await store.warm([key]);
    }
    if (!store.has(key)) {
      store.set(key, { month: day.slice(0, 7) });
    }
    log.debug("Leaving AccountReview.hint().");
  }

  /**
   * Writes one person's row, in the ambient realm, from what changed:
   * `change` holds any of `username`, `last` with `basis`, `tracked`,
   * `disabledAt` (0 clears it), `service`. A later `last` wins over an
   * earlier one whatever its basis; an earlier one is kept only when the
   * row has none.
   *
   * @param subject - the person's subject
   * @param change - what changed
   * @returns a promise of 'filed' or 'unchanged'
   */
  async file(subject: string, change: Json): Promise<string> {
    const { log, store, now } = this.deps;
    log.debug("Entering AccountReview.file().");
    const key = String(subject || '');
    if (!key || key.charAt(0) === '$') {
      log.debug("Leaving AccountReview.file(). Nobody.");
      return 'unchanged';
    }
    if (typeof store.warm === 'function') {
      await store.warm([key]);
    }
    const c = change || {};
    const held: ActivityRow | undefined = store.get(key);
    const nowMs = now();
    const row: ActivityRow = held ? Object.assign({}, held) : {
      subject: key, username: '', last: 0, basis: 'created',
      tracked: nowMs, disabledAt: 0, service: false };
    if (typeof c.username === 'string' && c.username) {
      row.username = c.username;
    }
    if (Number(c.last) > 0 && Number(c.last) > Number(row.last || 0)) {
      row.last = Number(c.last);
      row.basis = BASES.indexOf(c.basis) >= 0 ? c.basis : 'sign-in';
    }
    if (Number(c.tracked) > 0 && !held) {
      row.tracked = Number(c.tracked);
    }
    if (c.disabledAt !== undefined) {
      const at = Number(c.disabledAt) || 0;
      // A lock already recorded keeps the instant it was first seen.
      row.disabledAt = at > 0 ? (row.disabledAt > 0 ? row.disabledAt : at)
        : 0;
    }
    if (typeof c.service === 'boolean') {
      row.service = c.service;
    }
    if (held && JSON.stringify(held) === JSON.stringify(row)) {
      log.debug("Leaving AccountReview.file(). Unchanged.");
      return 'unchanged';
    }
    store.set(key, row);
    await this.hint(row.disabledAt > 0 ? 'x' : 'a', filedOn(row));
    log.debug("Leaving AccountReview.file(). Filed.");
    return 'filed';
  }

  /**
   * Removes one person's row, in the ambient realm.
   *
   * @param subject - the person's subject
   * @returns a promise of true when one was removed
   */
  async forget(subject: string): Promise<boolean> {
    const { log, store } = this.deps;
    log.debug("Entering AccountReview.forget().");
    const key = String(subject || '');
    if (!key || key.charAt(0) === '$') {
      log.debug("Leaving AccountReview.forget(). Nobody.");
      return false;
    }
    if (typeof store.warm === 'function') {
      await store.warm([key]);
    }
    const had = store.has(key);
    if (had) {
      store.delete(key);
    }
    log.debug("Leaving AccountReview.forget(). " + had);
    return had;
  }

  /**
   * A credential of a person was accepted (header): their last sign-in
   * moved, at most one write a day. In a promise job, in the ambient
   * realm. Never throws.
   *
   * @param username - the person, as the funnel normalised them
   * @param known - their subject, where the funnel has resolved it
   * @returns a promise of what `file()` answered, or null
   */
  noteSignIn(username: string, known?: string): Promise<string | null> {
    const { log, errorCodes, store, now } = this.deps;
    log.debug("Entering AccountReview.noteSignIn().");
    const self = this;
    const name = String(username || '');
    log.debug("Leaving AccountReview.noteSignIn().");
    return Promise.resolve().then(async function (): Promise<string> {
      const subject = /^urn:uuid:/i.test(String(known || ''))
        ? String(known) : self.deps.subjectFor(name);
      if (!subject) {
        // Not a person of this realm's directory: an application, a
        // workload, a name nobody holds.
        return 'unchanged';
      }
      if (typeof store.warm === 'function') {
        await store.warm([subject]);
      }
      const held = store.get(subject);
      const nowMs = now();
      if (held && held.basis === 'sign-in' &&
          AccountReview.dayOf(Number(held.last) || 0) ===
            AccountReview.dayOf(nowMs) && held.username === name) {
        return 'unchanged';
      }
      return self.file(subject, { username: name, last: nowMs,
                                  basis: 'sign-in', tracked: nowMs });
    }).catch(function (e: Json): null {
      log.error(errorCodes.tag('STS-RETAIN-0004') + 'account review: the ' +
                'sign-in of ' + name + ' was not recorded: ' +
                ((e && e.message) || e));
      return null;
    });
  }

  /**
   * The entry observer's watcher (header). In a promise job after the
   * write. Never throws.
   *
   * @param change - the observer's change: `kind`, `subject`, `username`,
   *   `deleted`, `before` and `after`
   * @returns a promise of what `file()` answered, or null
   */
  entryChanged(change: Json): Promise<string | boolean | null> {
    const { log, errorCodes, now } = this.deps;
    log.debug("Entering AccountReview.entryChanged().");
    const c = change || {};
    const self = this;
    const subject = String(c.subject || '');
    const before = c.before || {};
    const after = c.after || {};
    const locked = function (snapshot: Json): boolean {
      return entryObserver.valuesIn(snapshot, 'pwdAccountLockedTime')
        .length > 0;
    };
    const service = function (snapshot: Json): boolean {
      return entryObserver.valuesIn(snapshot, 'stsServiceAccount')
        .some(function (v: string): boolean {
          return /^true$/i.test(String(v).trim());
        });
    };
    log.debug("Leaving AccountReview.entryChanged().");
    return Promise.resolve().then(function (): Promise<string | boolean> {
      if (c.deleted) {
        return self.forget(subject);
      }
      const nowMs = now();
      const update: Json = { username: String(c.username || '') };
      if (String(c.kind) === 'created') {
        update.last = AccountReview.fromGeneralizedTime(
          entryObserver.valuesIn(after, 'createTimestamp')[0]) || nowMs;
        update.basis = 'created';
        update.tracked = nowMs;
      }
      if (locked(before) !== locked(after) || String(c.kind) === 'created') {
        update.disabledAt = locked(after) ? nowMs : 0;
      }
      if (service(before) !== service(after) ||
          String(c.kind) === 'created') {
        update.service = service(after);
      }
      return self.file(subject, update);
    }).catch(function (e: Json): null {
      log.error(errorCodes.tag('STS-RETAIN-0004') + 'account review: the ' +
                'index of ' + String(c.dn || c.username || '') + ' was not ' +
                'kept in step with its entry: ' + ((e && e.message) || e));
      return null;
    });
  }

  /**
   * One slice of the backfill (header), in the ambient realm: the people
   * after the cursor, each without a row filed.
   *
   * @returns a promise of `{ read, filed, done }`
   */
  async backfill(): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering AccountReview.backfill().");
    if (typeof store.warm === 'function') {
      await store.warm([BACKFILL_KEY]);
    }
    const mark = store.get(BACKFILL_KEY) || {};
    if (mark.done) {
      log.debug("Leaving AccountReview.backfill(). Done before.");
      return { read: 0, filed: 0, done: true };
    }
    const directory = this.deps.directory();
    if (!directory || typeof directory.passkeyScanAsync !== 'function') {
      log.debug("Leaving AccountReview.backfill(). No directory.");
      return { read: 0, filed: 0, done: false };
    }
    const started = Number(mark.started) > 0 ? Number(mark.started) : now();
    const people: Json[] = [];
    const answer = await directory.passkeyScanAsync({
      attribute: '', after: String(mark.cursor || ''),
      readLimit: BACKFILL_PER_RUN, wanted: Number.MAX_SAFE_INTEGER,
      rowOf: function (stored: Json): Json {
        const a = (stored && stored.attributes) || {};
        const uuid = String(DomainMap.fieldOf('DirectoryEntry', 'entryUuid',
                                              a) || '');
        const one = function (name: string): string {
          return String(entryObserver.valuesIn(a, name)[0] || '');
        };
        return { id: String(directory.usernameOfEntry(stored) || ''),
                 subject: uuid ? 'urn:uuid:' +
                   uuid.replace(/^urn:uuid:/i, '') : '',
                 created: AccountReview.fromGeneralizedTime(
                   one('createTimestamp')),
                 mfa: AccountReview.fromGeneralizedTime(
                   one('mfaLastAuthTime')),
                 locked: !!one('pwdAccountLockedTime'),
                 service: /^true$/i.test(one('stsServiceAccount')) };
      },
      accept: function (row: Json): boolean {
        if (row.subject) {
          people.push(row);
        }
        return true;
      }
    });
    let filed = 0;
    for (const p of people) {
      if (typeof store.warm === 'function') {
        await store.warm([p.subject]);
      }
      if (store.has(p.subject)) {
        // Observed already: a sign-in or a write since 1.2.0 started.
        continue;
      }
      const mfaLater = p.mfa > p.created;
      await this.file(p.subject, {
        username: p.id, last: (mfaLater ? p.mfa : p.created) || started,
        basis: mfaLater ? 'mfa' : (p.created ? 'created' : 'backfill'),
        tracked: started, disabledAt: p.locked ? started : 0,
        service: p.service });
      filed += 1;
    }
    const done = answer.done === true || answer.next === mark.cursor;
    store.set(BACKFILL_KEY, { cursor: String(answer.next || ''),
                              started: started, done: done });
    log.debug("Leaving AccountReview.backfill(). " + answer.read +
              " read, " + filed + " filed" + (done ? ', done.' : '.'));
    return { read: Number(answer.read) || 0, filed: filed, done: done };
  }

  /**
   * One page of a list (header), in the ambient realm.
   *
   * @param ask - `list` ('dormant' or 'disabled'), `per`, `after` (a
   *   cursor a page handed back), and `olderThanDays` in place of the
   *   setting (the delete job's)
   * @returns a promise of `{ ok, list, days, cutoff, rows, next, complete,
   *   lookups }`, or `{ ok: false, error, code }`
   */
  async page(ask: Json): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering AccountReview.page().");
    const a = ask || {};
    const list = String(a.list || 'dormant');
    if (LISTS.indexOf(list) < 0) {
      log.debug("Leaving AccountReview.page(). No such list.");
      return { ok: false, code: 'STS-RETAIN-0008',
               error: '`list` is dormant or disabled.' };
    }
    const after = String(a.after || '');
    const cursor = /^(\d{4}-\d{2}-\d{2})\|(.*)$/.exec(after);
    if (after && !cursor) {
      log.debug("Leaving AccountReview.page(). Bad cursor.");
      return { ok: false, code: 'STS-RETAIN-0008',
               error: '`after` is a cursor a page handed back.' };
    }
    const per = Math.min(PER_MAX, Math.max(1, Math.floor(Number(a.per)) ||
                                              PER_DEFAULT));
    const days = Number(a.olderThanDays) > 0
      ? Math.floor(Number(a.olderThanDays))
      : this.daysOf(list === 'dormant' ? DORMANT : DISABLED);
    const nowMs = now();
    const cutoffMs = nowMs - days * DAY_MS;
    const cutoffDay = AccountReview.dayOf(cutoffMs);
    const tag = list === 'dormant' ? 'a' : 'x';
    const months = ((await store.lookupEntriesAsync('h:' + tag)) || [])
      .map(function (e: Json): string {
        return String((e.value && e.value.month) || '');
      }).filter(function (m: string, i: number, all: string[]): boolean {
        return /^\d{4}-\d{2}$/.test(m) && all.indexOf(m) === i;
      }).sort();
    const fromDay = cursor ? cursor[1] : FLOOR_DAY;
    const fromKey = cursor ? cursor[2] : '';
    const rows: Json[] = [];
    let lookups = 1;
    let next = '';
    let complete = true;
    outer:
    for (const month of months) {
      if (month < fromDay.slice(0, 7) || month > cutoffDay.slice(0, 7)) {
        continue;
      }
      const first = Date.parse(month + '-01T00:00:00Z');
      for (let at = first; AccountReview.dayOf(at).slice(0, 7) === month;
           at += DAY_MS) {
        const day = AccountReview.dayOf(at);
        if (day < fromDay) {
          continue;
        }
        if (day > cutoffDay) {
          break outer;
        }
        if (lookups >= LOOKUPS_PER_PAGE) {
          // Out of lookups: the next page starts with this day.
          complete = false;
          next = day + '|';
          break outer;
        }
        lookups += 1;
        const found = ((await store.lookupEntriesAsync(tag + ':' + day)) ||
                       []).filter(function (e: Json): boolean {
          const v = e.value;
          // The index answered by the row as it is now.
          return !!v && String(e.key).charAt(0) !== '$' &&
            filedOn(v) === day && (list === 'disabled'
              ? v.disabledAt > 0 && v.disabledAt <= cutoffMs
              : !(v.disabledAt > 0) && v.last <= cutoffMs) &&
            (day !== fromDay || String(e.key) > fromKey);
        }).sort(function (x: Json, y: Json): number {
          return String(x.key) < String(y.key) ? -1 : 1;
        });
        for (const e of found) {
          if (rows.length >= per) {
            complete = false;
            const last = rows[rows.length - 1];
            next = last.day + '|' + last.subject;
            break outer;
          }
          rows.push(AccountReview.rowOut(e.value, day, nowMs));
        }
      }
    }
    const out = { ok: true, list: list, days: days,
                  cutoff: new Date(cutoffMs).toISOString(), per: per,
                  rows: rows, next: next, complete: complete,
                  lookups: lookups };
    log.debug("Leaving AccountReview.page(). " + rows.length + " row(s), " +
              lookups + " lookup(s).");
    return out;
  }

  /**
   * One listed row as an answer gives it.
   *
   * @param v - the stored row
   * @param day - the day it was filed under
   * @param nowMs - now
   * @returns `{ username, subject, day, lastSignIn, basis, tracked,
   *   disabledAt, idleDays, service }`
   */
  static rowOut(v: ActivityRow, day: string, nowMs: number): Json {
    log.debug("Entering AccountReview.rowOut().");
    const since = v.disabledAt > 0 ? v.disabledAt : v.last;
    log.debug("Leaving AccountReview.rowOut().");
    return {
      username: String(v.username || ''), subject: String(v.subject),
      day: day,
      lastSignIn: v.last > 0 ? new Date(v.last).toISOString() : null,
      basis: BASES.indexOf(v.basis) >= 0 ? v.basis : 'created',
      tracked: v.tracked > 0 ? new Date(v.tracked).toISOString() : null,
      disabledAt: v.disabledAt > 0 ? new Date(v.disabledAt).toISOString()
        : null,
      idleDays: Math.max(0, Math.floor((nowMs - since) / DAY_MS)),
      service: !!v.service };
  }

  /**
   * What the console page and `GET /admin-api/account-review` answer: one
   * page of a list, with the settings in force and the delete job's state.
   *
   * @param ask - as `page()`
   * @returns a promise of the view, or `{ ok: false, error, code }`
   */
  async view(ask: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AccountReview.view().");
    const answer = await this.page(ask);
    if (!answer.ok) {
      log.debug("Leaving AccountReview.view(). Refused.");
      return answer;
    }
    const deleteAfter = this.daysOf(DELETE_AFTER);
    const out = Object.assign(answer, {
      dormantAfterDays: this.daysOf(DORMANT),
      disabledReviewAfterDays: this.daysOf(DISABLED),
      deleteDormantAfterDays: deleteAfter,
      deleting: deleteAfter > 0 });
    log.debug("Leaving AccountReview.view().");
    return out;
  }

  /**
   * Why the job does nothing in a realm beyond its backfill, or '' when it
   * deletes.
   *
   * @param realmId - the realm
   * @returns the reason, or ''
   */
  offIn(realmId: string): string {
    const { log, realms } = this.deps;
    log.debug("Entering AccountReview.offIn().");
    const self = this;
    const why = realms.run(String(realmId || ''), function (): string {
      return self.daysOf(DELETE_AFTER) ? ''
        : DELETE_AFTER + ' is 0 in this realm, so nobody is deleted.';
    });
    log.debug("Leaving AccountReview.offIn(). " + (why || 'on'));
    return why;
  }

  /**
   * The scheduled run for one realm (header).
   *
   * @param ctx - the scheduler's context (`realm`)
   * @returns a promise of the run's summary
   */
  runAsync(ctx: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering AccountReview.runAsync().");
    const realmId = String((ctx && ctx.realm) || '');
    const self = this;
    log.debug("Leaving AccountReview.runAsync().");
    return realms.run(realmId, function (): Promise<Json> {
      return self.deleteAsync().catch(function (e: Json): Json {
        log.error(self.deps.errorCodes.tag('STS-RETAIN-0005') + 'account ' +
                  'review: the run in the "' + realmId + '" realm failed: ' +
                  ((e && e.message) || e));
        return { ok: false, error: String((e && e.message) || e) };
      });
    });
  }

  /**
   * The backfill job's run for one realm (header).
   *
   * @param ctx - the scheduler's context (`realm`)
   * @returns a promise of `{ ok, read, filed, done }`
   */
  backfillRunAsync(ctx: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering AccountReview.backfillRunAsync().");
    const realmId = String((ctx && ctx.realm) || '');
    const self = this;
    log.debug("Leaving AccountReview.backfillRunAsync().");
    return realms.run(realmId, function (): Promise<Json> {
      return self.backfill().then(function (answer: Json): Json {
        return Object.assign({ ok: true }, answer);
      }).catch(function (e: Json): Json {
        log.error(self.deps.errorCodes.tag('STS-RETAIN-0005') + 'account ' +
                  'review: the backfill in the "' + realmId + '" realm ' +
                  'failed: ' + ((e && e.message) || e));
        return { ok: false, error: String((e && e.message) || e) };
      });
    });
  }

  /**
   * One run in the ambient realm (`runAsync()`): only while
   * `account.deleteDormantAfterDays` is above 0, the deletion of each
   * listed account that has stayed listed that much longer, a service
   * account never, each through the administrator's
   * delete, and one audit row for the run.
   *
   * @returns a promise of `{ ok, candidates, deleted, refused, skipped }`
   */
  async deleteAsync(): Promise<Json> {
    const { log, store, now, errorCodes } = this.deps;
    log.debug("Entering AccountReview.deleteAsync().");
    const further = this.daysOf(DELETE_AFTER);
    if (!further) {
      log.debug("Leaving AccountReview.deleteAsync(). Off.");
      return { ok: true, skipped: 'off', deleted: 0 };
    }
    const nowMs = now();
    const candidates: Json[] = [];
    for (const list of LISTS) {
      const older = this.daysOf(list === 'dormant' ? DORMANT : DISABLED) +
        further;
      let after = '';
      do {
        const page = await this.page({ list: list, per: PER_MAX,
                                       after: after, olderThanDays: older });
        if (!page.ok) {
          break;
        }
        page.rows.forEach(function (r: Json): void {
          candidates.push({ list: list, older: older, row: r });
        });
        after = page.complete ? '' : page.next;
      } while (after && candidates.length < DELETES_PER_RUN * 2);
    }
    const actions = this.deps.actions();
    const audit = this.deps.audit();
    let deleted = 0;
    let refused = 0;
    let skipped = 0;
    for (const c of candidates) {
      if (deleted + refused >= DELETES_PER_RUN) {
        break;
      }
      const r = c.row;
      if (typeof store.warm === 'function') {
        await store.warm([r.subject]);
      }
      const v = store.get(r.subject);
      // Asked again of the row as it is now, and from the later of the
      // last sign-in and when tracking began (header).
      const since = v && v.disabledAt > 0 ? Number(v.disabledAt)
        : AccountReview.countedFrom(v);
      if (!v || v.service || !(since > 0) ||
          since > nowMs - c.older * DAY_MS ||
          (c.list === 'dormant') !== !(v.disabledAt > 0)) {
        skipped += 1;
        continue;
      }
      let answer: Json = null;
      try {
        answer = actions.usersAction({ action: 'delete',
                                       user: String(v.username) },
          { via: 'job', actor: 'scheduler: ' + JOB }) || {};
      } catch (e) {
        log.debug("Caught in AccountReview.deleteAsync(): " +
                  ((e && e.message) || e));
        answer = { ok: false, errors: [String((e && e.message) || e)] };
      }
      if (answer.ok) {
        deleted += 1;
        await this.forget(r.subject);
      } else {
        refused += 1;
        log.warn(errorCodes.tag('STS-RETAIN-0006') + 'account review: the ' +
                 c.list + ' account ' + String(v.username) + ' was not ' +
                 'deleted: ' + (answer.errors || []).join(' '));
      }
    }
    audit.record({ category: 'directory', action: 'account.dormant-delete',
      actor: 'scheduler: ' + JOB,
      target: this.deps.realms.currentId() || 'default',
      outcome: refused ? 'failure' : 'success',
      errorCode: refused ? 'STS-RETAIN-0006' : '', channel: 'internal',
      summary: deleted + ' dormant or disabled account(s) deleted after ' +
               further + ' further day(s)' +
               (refused ? ', ' + refused + ' refused' : ''),
      detail: { deleted: deleted, refused: refused, skipped: skipped,
                deleteDormantAfterDays: further,
                dormantAfterDays: this.daysOf(DORMANT),
                disabledReviewAfterDays: this.daysOf(DISABLED) } });
    const out = { ok: true, candidates: candidates.length,
                  deleted: deleted, refused: refused, skipped: skipped };
    log.debug("Leaving AccountReview.deleteAsync(). " + deleted +
              " deleted.");
    return out;
  }

  /**
   * Registers the two jobs with the scheduler, once per process: the
   * backfill, in every realm until it is done there, and the delete, off
   * unless `account.deleteDormantAfterDays` is above 0.
   *
   * @returns true when registered, false when it already was
   */
  registerJobs(): boolean {
    const { log } = this.deps;
    log.debug("Entering AccountReview.registerJobs().");
    let s: Json = null;
    try {
      s = this.deps.scheduler();
    } catch (e) {
      // A process with no scheduler runs no job; the index is still kept.
      log.debug("Caught in AccountReview.registerJobs(): " +
                ((e && e.message) || e));
      s = null;
    }
    if (!s || typeof s.register !== 'function' || s.job(JOB)) {
      log.debug("Leaving AccountReview.registerJobs(). Not registered.");
      return false;
    }
    const self = this;
    s.register({
      id: BACKFILL_JOB,
      title: 'Account review: people before 1.2.0',
      describe: 'Files the people who existed before the account review ' +
                'index did, a slice a run in key order, at their last ' +
                'multi-factor sign-in or their creation, so the dormant ' +
                'and disabled lists can name them. Does nothing once every ' +
                'person has been read.',
      owner: 'common/account_review.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return BACKFILL_EVERY_MS;
      },
      manual: true,
      timeoutS: 900,
      run: function (ctx: Json): Promise<Json> {
        return self.backfillRunAsync(ctx);
      }
    });
    s.register({
      id: JOB,
      title: 'Dormant and disabled accounts deleted',
      describe: 'Off unless account.deleteDormantAfterDays is above 0 (it ' +
                'is 0 by default). Deletes each account listed as dormant ' +
                'or disabled that has stayed listed that many days more, ' +
                'through the administrator\'s own delete, never a service ' +
                'account, and audits the run. Reads only the review ' +
                'index\'s rows, never the directory.',
      owner: 'common/account_review.ts',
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
    log.debug("Leaving AccountReview.registerJobs().");
    return true;
  }

  /**
   * Registers the entry observer's watcher, once per process.
   *
   * @returns true when registered
   */
  watch(): boolean {
    const { log } = this.deps;
    log.debug("Entering AccountReview.watch().");
    const self = this;
    const ok = entryObserver.watch('common/account_review', ATTRIBUTES, {
      changed: function (change: Json): void {
        self.entryChanged(change);
      }
    });
    log.debug("Leaving AccountReview.watch(). " + ok);
    return ok;
  }
}

const slot = new InstanceSlot<AccountReview>(
  'common/account_review',
  () => new AccountReview(AccountReview.defaultDeps()),
  function (instance: AccountReview): void {
    instance.watch();
    instance.registerJobs();
  },
  log);

slot.buildNowUnlessDeferred();

/**
 * Account review (ASVS 5.0.0 14.2.7). The exports forward to the instance
 * the composition root installs.
 *
 * @namespace
 */
export = {
  AccountReview: AccountReview,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: AccountReview): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  JOB: JOB,
  BACKFILL_JOB: BACKFILL_JOB,
  LISTS: LISTS,
  ATTRIBUTES: ATTRIBUTES,
  PAGE: '/admin/account-review',
  store: activity,
  noteSignIn: slot.forward('noteSignIn'),
  entryChanged: slot.forward('entryChanged'),
  file: slot.forward('file'),
  forget: slot.forward('forget'),
  backfill: slot.forward('backfill'),
  page: slot.forward('page'),
  view: slot.forward('view'),
  runAsync: slot.forward('runAsync'),
  backfillRunAsync: slot.forward('backfillRunAsync'),
  deleteAsync: slot.forward('deleteAsync'),
  offIn: slot.forward('offIn'),
  registerJobs: slot.forward('registerJobs')
};
