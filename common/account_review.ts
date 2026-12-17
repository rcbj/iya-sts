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
// page at a time, the people of the realm who have not been active for
// `account.dormantAfterDays` (365 by default) and the accounts disabled for
// more than `account.disabledReviewAfterDays` (90). An administrator decides
// what happens to each. An OPTIONAL cluster scheduler job,
// `account.delete-dormant` (daily), OFF unless
// `account.deleteDormantAfterDays` is set above 0, deletes a listed account
// once it has stayed listed for that many days more — through the
// administrator's own delete (`admin_actions.ts`'s `usersAction()` with
// `delete`, so #1613's clean-up applies, the bootstrap administrator and the
// last holder of a console role are refused as they are for a person, and
// a person made again under the name inherits nothing). NOTHING ABOUT PEOPLE
// IS DELETED BY AN UPGRADE WITH THE DEFAULTS.
//
// WHAT THE DELETE NEVER TOUCHES, whatever the settings say:
//   * the wrong person. It names its subject (`expectSubject`), so a name
//     that changed hands since the index was written — a rename, a delete
//     and a new person under the old name — is refused (STS-RETAIN-0009),
//     and the name it passes is the entry the store finds for the subject
//     at that moment, never read from the row; a lookup that fails is a
//     skip and the row is kept (only a definite "nobody" forgets it);
//   * somebody whose entry could not be read, since the checks below
//     read it;
//   * somebody still active: holding a live sign-on session or any live
//     token, a refresh grant among them (`logout.heldIdsFor()`), whatever
//     the index says;
//   * a service account;
// and, unless `account.deleteIncludes` names them, console administrators
// (members of a console role's group), people SCIM provisioned (their
// entry's origin) and people a federation partner provisioned
// (`stsProvisionedBy`). They are listed like anybody; only the delete skips.
//
// ACTIVITY IS KEPT HERE, BECAUSE NOTHING ELSE KEEPS IT FOR EVERYBODY.
// `admin_stats.js`'s identity register holds `lastAt` for at most
// `MAX_USERS` people a realm where it is held whole, and is keyed by name;
// the entry holds `mfaLastAuthTime` only for multi-factor sign-ins. So a
// per-realm store, `account_review.activity`, holds one row per person,
// keyed by their subject (a rename keeps it): when they were last active
// (`last`, with `basis` saying what that time is), when this service began
// tracking them (`tracked`), when their account was disabled (`disabledAt`)
// and whether it is a service account. ACTIVE MEANS: a credential accepted
// (`admin_stats.recordAuthentication()`, the funnel every family passes), a
// refresh grant redeemed (`oauth2.ts`) and a sign-on session honoured again
// (`authn.ts`'s `honouredSession()`) — an offline_access client signs in
// once and refreshes for months, and is not dormant — and a GNAP
// continuation answered for a person and a Kerberos renewal. All reach
// `noteActivity()`, which writes at most once a person a day: a memo of
// who it was told about today (bounded, per process) answers the repeats
// without asking the store.
//
// FINDING THEM IS AN INDEX, NEVER A WALK, AND A READ IS BOUNDED BY A SHARD.
// A row is filed under the DAY it is listed from — its last activity, or
// while disabled the day it was disabled — and one of SHARDS shards chosen
// by its subject (`a:<day>:<ss>` or `x:<day>:<ss>`), so a single busy day is
// read a thirty-second at a time. Two kinds of hint row say which months
// (`$am$…`, `$xm$…`, filed `h:a` / `h:x`) and which days of a month
// (`$ad$…`, `$xd$…`, filed `hd:a:<month>`) hold anything, so a page asks
// only the days that do. A page answers rows in (day, shard, subject)
// order with a cursor `day|shard|subject`, at most LOOKUPS_PER_PAGE
// equality lookups, and says `complete: false` when it stopped before the
// list's end. Hints are never removed: an emptied day costs SHARDS lookups.
//
// THE INDEX IS KEPT RIGHT BY THE WRITES: the activity above, and
// `common/entry_observer.ts`'s WATCHER on `uid`, `pwdAccountLockedTime` and
// `stsServiceAccount` — a person created (filed at their `createTimestamp`),
// renamed, disabled or enabled (by every door: the console, `/admin-api`,
// SCIM's `active`, an LDAP modify), made a service account, or deleted
// (their row goes). A person the watcher meets for the first time without a
// create (somebody from before 1.2.0) is filed at their `createTimestamp`
// too, so nobody is left on neither list. A write that FAILS is kept on a
// bounded per-process repair list and tried again at the next backfill
// run, and the delete resolves names from subjects, so a missed rename or
// delete cannot point the delete at somebody else.
//
// BACKWARDS COMPATIBILITY (from 1.0.0 on): a person who existed before
// 1.2.0 has no row, and no sign-in was ever recorded for them. A second
// cluster job, `account.review-backfill` (hourly, a store read once done),
// files them a slice a run in key order after a cursor
// (`passkeyScanAsync()`, the one walk a one-time backfill is allowed, as
// `credential_expiry.ts`'s), at their `mfaLastAuthTime` or
// `createTimestamp` with that `basis`, and completes a row the watcher made
// before it got there. A time nothing on the entry states — a disabled
// account (the lock is `000001010000Z`), an entry with no
// `createTimestamp` — is the moment the backfill began plus up to
// SPREAD_DAYS by subject, so one day does not hold every such person and the
// list is never earlier than the truth. THE DELETE COUNTS FROM THE LATER OF
// `last` AND `tracked` FOR ANY ROW WHOSE BASIS IS NOT AN OBSERVED SIGN-IN,
// so an upgrade cannot make anybody due before a whole period has passed
// under observation.
//
// A LIBRARY (rule 3): it registers no route, and its jobs and its watcher
// when it is built. The directory, the console's actions and roster, the
// sign-out inventory and the audit log are reached LAZILY, at the moment of
// use — `ldap/ldap_server.js` is a JavaScript route module (root CLAUDE.md,
// rule 1), and `admin-core/admin_actions.ts` may be required only at 18 or
// later (`admin-core/CLAUDE.md`), which a request or a job always is.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import realms = require('./realms');
import config = require('./config');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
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
import CommonProperties = require('./properties');
const BACKFILL_EVERY_MS = CommonProperties.BACKFILL_EVERY_MS;
/** The settings. */
const DORMANT = 'account.dormantAfterDays';
const DISABLED = 'account.disabledReviewAfterDays';
const DELETE_AFTER = 'account.deleteDormantAfterDays';
const DELETE_INCLUDES = 'account.deleteIncludes';
/** The earliest day any row is filed under (header). */
const FLOOR_DAY = '2026-01-01';
/** How many shards a day's rows are split into (header). */
const SHARDS = CommonProperties.SHARDS;
/** How many days an unstated backfill time is spread over (header). */
const SPREAD_DAYS = CommonProperties.SPREAD_DAYS;
/** The most index lookups one page asks. */
const LOOKUPS_PER_PAGE = CommonProperties.LOOKUPS_PER_PAGE;
/** A page's size, by default and at most. */
const PER_DEFAULT = 50;
const PER_MAX = 500;
/** The most accounts one run deletes; the rest at the next. */
const DELETES_PER_RUN = CommonProperties.DELETES_PER_RUN;
/** The most people one run's backfill reads. */
const BACKFILL_PER_RUN = 5000;
/** The rows a process holds of the store. */
const HELD = CommonProperties.HELD;
/** The store row holding the backfill's cursor, start and done mark. */
const BACKFILL_KEY = '$backfill$';
/** The two lists. */
const LISTS = ['dormant', 'disabled'];
/** What `account.deleteIncludes` may name. */
const INCLUDES = ['administrators', 'scim', 'federated'];
/** The attributes the watcher reads. */
const ATTRIBUTES = ['uid', 'pwdAccountLockedTime', 'stsServiceAccount'];
/** What a row's `last` is. */
const BASES = ['sign-in', 'mfa', 'created', 'backfill'];
/** The most failed index writes kept for repair, per process. */
const REPAIR_MAX = CommonProperties.REPAIR_MAX;
/** The most people the activity memo holds, per process. */
const MEMO_MAX = CommonProperties.MEMO_MAX;

/** One row of the index. */
interface ActivityRow {
  subject: string;
  username: string;
  last: number;
  basis: string;
  tracked: number;
  disabledAt: number;
  service: boolean;
  shard: number;
  // When `username`, `disabledAt` and `service` last changed (#1590).
  at?: { [field: string]: number };
}

// The fields an act SETS, ordered by when it set them (#1590).
const STAMPED = ['username', 'disabledAt', 'service'];

// ---------------------------------------------------------------------------
// TWO NODES' COPIES OF ONE PERSON'S ROW, MERGED (#1590). A row was written
// whole by each act that filed it, after an await, so the entry watcher
// filing a lock at one node with a copy from before a sign-in at another
// wrote the old `last` back: the person read as dormant early, and with
// `account.deleteDormantAfterDays` an active person with no live session
// or token could be deleted. The other order lost the lock, which kept a
// disabled account off the review list. Now `last` is the later of the two
// (with its basis), `tracked` the earlier, and each stamped field the one
// counted more (a generation per field, never a clock; a tie by its
// text, and for a lock the unlocked side), so the result is the same in any
// order or grouping. The list's hint rows and the backfill's cursor have no subject
// and are taken as they arrive, as before.
// A HOT PATH (every row applied): no Entering/Leaving pair.
// ---------------------------------------------------------------------------
function mergeActivity(mine: Json, theirs: Json): Json {
  if (!mine || !theirs || !mine.subject || !theirs.subject) {
    return theirs;
  }
  const text = function (v: unknown): string {
    return JSON.stringify(v === undefined ? null : v);
  };
  const out: Json = Object.assign({}, mine, theirs);
  const mineLast = Number(mine.last) || 0;
  const theirLast = Number(theirs.last) || 0;
  const lastFrom = mineLast > theirLast ||
    (mineLast === theirLast && text(mine.basis) > text(theirs.basis))
    ? mine : theirs;
  out.last = lastFrom.last;
  out.basis = lastFrom.basis;
  const tracked = [Number(mine.tracked) || 0, Number(theirs.tracked) || 0]
    .filter(function (n: number): boolean {
      return n > 0;
    });
  out.tracked = tracked.length ? Math.min.apply(null, tracked) : 0;
  const mineAt: Json = mine.at || {};
  const theirAt: Json = theirs.at || {};
  const at: Json = {};
  STAMPED.forEach(function (field: string): void {
    const a = Number(mineAt[field]) || 0;
    const b = Number(theirAt[field]) || 0;
    // A tie is two nodes each counting from the same copy. For a lock, the
    // unlocked side stands: the delete job asks the entry before deleting
    // a disabled account, and the watcher files the entry's state again
    // when the other node's change reaches it. Otherwise by the text.
    const tieMine = field === 'disabledAt'
      ? (Number(mine[field]) || 0) < (Number(theirs[field]) || 0)
      : text(mine[field]) > text(theirs[field]);
    const from = a > b || (a === b && tieMine) ? mine : theirs;
    out[field] = from[field];
    if (a || b) {
      at[field] = Math.max(a, b);
    }
  });
  out.at = at;
  return out;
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

// A two-digit shard.
function shardText(n: number): string {
  return (n < 10 ? '0' : '') + String(n);
}

// ---------------------------------------------------------------------------
// THE STORE, per realm at its declaration. `indexBy` runs on every row a
// flush writes, so it has no Entering/Leaving pair (a hot path).
// ---------------------------------------------------------------------------
const activity = realms.map({
  persist: 'account_review.activity',
  mergeRow: mergeActivity,
  mergeOnApply: true,
  onDemand: { maxEntries: HELD },
  indexBy: function (row: Json, key: Json): string[] {
    const k = String(key || '');
    if (k.indexOf('$am$') === 0) {
      return ['h:a'];
    }
    if (k.indexOf('$xm$') === 0) {
      return ['h:x'];
    }
    if (k.indexOf('$ad$') === 0) {
      return ['hd:a:' + k.slice(4, 11)];
    }
    if (k.indexOf('$xd$') === 0) {
      return ['hd:x:' + k.slice(4, 11)];
    }
    if (k.charAt(0) === '$' || !row || !row.subject) {
      return [];
    }
    const day = filedOn(row);
    if (!day) {
      return [];
    }
    const shard = Math.max(0, Math.min(SHARDS - 1, Number(row.shard) || 0));
    return [(row.disabledAt > 0 ? 'x:' : 'a:') + day + ':' +
            shardText(shard)];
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
  roster: () => Json;
  logout: () => Json;
  audit: () => Json;
  scheduler: () => Json;
  subjectFor: (username: string) => string;
  keyOf: (username: string) => string;
}

/**
 * Account review (ASVS 5.0.0 14.2.7): the index of each person's last
 * activity and of when an account was disabled, the paged lists of dormant
 * and disabled accounts, and the optional job that deletes them.
 */
class AccountReview {
  static readonly JOB = JOB;
  static readonly BACKFILL_JOB = BACKFILL_JOB;
  static readonly LISTS = LISTS;
  static readonly BASES = BASES;
  static readonly mergeActivity = mergeActivity;
  static readonly INCLUDES = INCLUDES;
  static readonly ATTRIBUTES = ATTRIBUTES;
  static readonly FLOOR_DAY = FLOOR_DAY;
  static readonly SHARDS = SHARDS;

  // Index writes that failed, to be tried again (header).
  private readonly repairs: Json[] = [];
  // Who was told active on which day, by realm and subject (header).
  private readonly memo = new Map<string, string>();
  // The hint rows this process has seen written.
  private readonly hinted = new Set<string>();

  /**
   * Builds the review over its dependencies.
   *
   * @param deps - the logger, the settings, the error codes, the realms,
   *   the index store, the clock, the directory, the console's actions and
   *   roster, the sign-out inventory, the audit log, the scheduler and the
   *   subject resolver both ways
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
      roster: function (): Json {
        return require('../admin-ui/admin_rbac');
      },
      logout: function (): Json {
        const loaded = require.cache[require.resolve('../logout/logout')];
        return loaded ? loaded.exports : null;
      },
      audit: function (): Json {
        return require('./audit');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      subjectFor: function (username: string): string {
        return String(helpers.subjectForName(username) || '');
      },
      // The identity key the sign-out inventory files a person under
      // (`account_state.ts`'s `keyOf()`): a name it was not filed under
      // would read as holding nothing.
      keyOf: function (username: string): string {
        const stats = require('./admin_stats');
        return String(stats.identityKeyOf(username) || username);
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
   * The shard a subject is filed in (header), 0 to SHARDS - 1.
   *
   * @param subject - the subject
   * @returns the shard
   */
  static shardOf(subject: string): number {
    log.debug("Entering AccountReview.shardOf().");
    const hex = String(stsCrypto.sha256Hex(Buffer.from(String(subject),
                                                       'utf8')));
    log.debug("Leaving AccountReview.shardOf().");
    return parseInt(hex.slice(0, 4), 16) % SHARDS;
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
   * What `account.deleteIncludes` names, of INCLUDES.
   *
   * @returns the kinds the delete may include
   */
  includes(): string[] {
    const { log, config } = this.deps;
    log.debug("Entering AccountReview.includes().");
    const held = config.value(DELETE_INCLUDES);
    const list = Array.isArray(held) ? held : String(held || '').split(',');
    const out = list.map(function (one: unknown): string {
      return String(one).trim();
    }).filter(function (k: string): boolean {
      return INCLUDES.indexOf(k) >= 0;
    });
    log.debug("Leaving AccountReview.includes(). " + out.join(','));
    return out;
  }

  /**
   * Notes the month and day hints (header) for a row filed under `day` on
   * `list`, once per process for each.
   *
   * @param list - 'a' or 'x'
   * @param day - `YYYY-MM-DD`
   * @returns a promise settled when noted
   */
  async hint(list: string, day: string): Promise<void> {
    const { log, store, realms } = this.deps;
    log.debug("Entering AccountReview.hint().");
    if (!day) {
      log.debug("Leaving AccountReview.hint(). No day.");
      return;
    }
    const keys = ['$' + list + 'm$' + day.slice(0, 7),
                  '$' + list + 'd$' + day];
    const realm = String(realms.currentId() || '');
    for (const key of keys) {
      const seen = realm + '|' + key;
      if (this.hinted.has(seen)) {
        continue;
      }
      if (typeof store.warm === 'function') {
        await store.warm([key]);
      }
      if (!store.has(key)) {
        store.set(key, key.charAt(2) === 'm' ? { month: day.slice(0, 7) }
          : { day: day });
      }
      if (this.hinted.size >= MEMO_MAX) {
        this.hinted.clear();
      }
      this.hinted.add(seen);
    }
    log.debug("Leaving AccountReview.hint().");
  }

  /**
   * Writes one person's row, in the ambient realm, from what changed:
   * `change` holds any of `username`, `last` with `basis`, `tracked`,
   * `disabledAt` (0 clears it), `service`, and `fallbackLast` with
   * `fallbackBasis` — a time used only for a row that has none yet. A later
   * `last` wins over an earlier one whatever its basis.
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
      tracked: nowMs, disabledAt: 0, service: false, shard: 0 };
    row.shard = AccountReview.shardOf(key);
    if (typeof c.username === 'string' && c.username) {
      row.username = c.username;
    }
    if (Number(c.last) > 0 && Number(c.last) > Number(row.last || 0)) {
      row.last = Number(c.last);
      row.basis = BASES.indexOf(c.basis) >= 0 ? c.basis : 'sign-in';
    }
    if (!(row.last > 0) && Number(c.fallbackLast) > 0) {
      row.last = Number(c.fallbackLast);
      row.basis = BASES.indexOf(c.fallbackBasis) >= 0 ? c.fallbackBasis
        : 'created';
    }
    if (Number(c.tracked) > 0 && (!held || !(held.tracked > 0))) {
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
    // EACH FIELD THIS FILING CARRIES, COUNTED (#1590): a generation per
    // field, one past what this copy held, never a clock. A field the
    // filing does not carry keeps its count, so a new row's defaults are
    // counted by nobody and lose to any field somebody set. A field carried
    // with the value held is counted too: the watcher reports what the
    // entry says now, and a lift must stand against a lock this copy has
    // not heard of.
    const carried: Json = {
      username: typeof c.username === 'string' && !!c.username,
      disabledAt: c.disabledAt !== undefined,
      service: typeof c.service === 'boolean'
    };
    const stamps: Json = Object.assign({}, row.at || {});
    STAMPED.forEach(function (field: string): void {
      if (carried[field]) {
        stamps[field] = (Number(stamps[field]) || 0) + 1;
      }
    });
    row.at = stamps;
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

  // A failed index write kept for the next backfill run (header).
  private keepForRepair(kind: string, payload: Json): void {
    const { log, realms } = this.deps;
    log.debug("Entering AccountReview.keepForRepair(). " + kind);
    if (this.repairs.length >= REPAIR_MAX) {
      this.repairs.shift();
    }
    this.repairs.push({ kind: kind, realm: String(realms.currentId() || ''),
                        payload: payload });
    log.debug("Leaving AccountReview.keepForRepair().");
  }

  /**
   * The failed index writes this process holds for the realm, tried again
   * (header). Never throws; one that fails again is kept.
   *
   * @returns a promise of how many were repaired
   */
  async repair(): Promise<number> {
    const { log, realms } = this.deps;
    log.debug("Entering AccountReview.repair().");
    const realm = String(realms.currentId() || '');
    const mine = this.repairs.filter(function (r: Json): boolean {
      return r.realm === realm;
    });
    const others = this.repairs.filter(function (r: Json): boolean {
      return r.realm !== realm;
    });
    this.repairs.length = 0;
    others.forEach((r: Json): void => {
      this.repairs.push(r);
    });
    let done = 0;
    for (const r of mine) {
      try {
        if (r.kind === 'forget') {
          await this.forget(r.payload.subject);
        } else {
          await this.file(r.payload.subject, r.payload.change);
        }
        done += 1;
      } catch (e) {
        log.debug("Caught in AccountReview.repair(): " +
                  ((e && e.message) || e));
        this.repairs.push(r);
      }
    }
    log.debug("Leaving AccountReview.repair(). " + done);
    return done;
  }

  /**
   * A person was active (header): their last activity moved, at most one
   * store write a day, and none at all once this process has been told
   * about them today. In a promise job, in the ambient realm. Never throws.
   *
   * @param username - the person, as the caller named them
   * @param known - their subject, where the caller has resolved it
   * @returns a promise of what `file()` answered, or null
   */
  noteActivity(username: string, known?: string): Promise<string | null> {
    const { log, now, realms } = this.deps;
    const name = String(username || '');
    const nowMs = now();
    const today = AccountReview.dayOf(nowMs);
    const sub = /^urn:uuid:/i.test(String(known || '')) ? String(known) : '';
    // A HOT PATH: asked on every honoured session, so the memo answers the
    // repeats before anything is logged or resolved.
    const memoKey = String(realms.currentId() || '') + '|' + (sub || name);
    if (this.memo.get(memoKey) === today) {
      return Promise.resolve('unchanged');
    }
    log.debug("Entering AccountReview.noteActivity().");
    if (this.memo.size >= MEMO_MAX) {
      this.memo.clear();
    }
    this.memo.set(memoKey, today);
    const self = this;
    log.debug("Leaving AccountReview.noteActivity().");
    return Promise.resolve().then(async function (): Promise<string> {
      const subject = sub || self.deps.subjectFor(name);
      if (!subject) {
        // Not a person of this realm's directory: an application, a
        // workload, a name nobody holds.
        return 'unchanged';
      }
      const change = { username: name, last: nowMs, basis: 'sign-in',
                       tracked: nowMs };
      try {
        const held = await self.heldRow(subject);
        if (held && held.basis === 'sign-in' && held.username === name &&
            AccountReview.dayOf(Number(held.last) || 0) === today) {
          return 'unchanged';
        }
        return await self.file(subject, change);
      } catch (e) {
        self.memo.delete(memoKey);
        self.keepForRepair('file', { subject: subject, change: change });
        throw e;
      }
    }).catch(function (e: Json): null {
      log.error(self.deps.errorCodes.tag('STS-RETAIN-0004') + 'account ' +
                'review: the activity of ' + name + ' was not recorded; it ' +
                'is tried again at the next backfill run: ' +
                ((e && e.message) || e));
      return null;
    });
  }

  /**
   * A credential of a person was accepted: `noteActivity()`, the name the
   * sign-in funnel calls.
   *
   * @param username - the person
   * @param known - their subject, where known
   * @returns a promise of what `file()` answered, or null
   */
  noteSignIn(username: string, known?: string): Promise<string | null> {
    const { log } = this.deps;
    log.debug("Entering AccountReview.noteSignIn().");
    log.debug("Leaving AccountReview.noteSignIn().");
    return this.noteActivity(username, known);
  }

  // One row, read through the store's warm.
  private async heldRow(subject: string): Promise<ActivityRow | undefined> {
    const { log, store } = this.deps;
    log.debug("Entering AccountReview.heldRow().");
    if (typeof store.warm === 'function') {
      await store.warm([subject]);
    }
    log.debug("Leaving AccountReview.heldRow().");
    return store.get(subject);
  }

  /**
   * The entry observer's watcher (header). In a promise job after the
   * write. Never throws; a write that fails is kept for repair.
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
    let kind = 'file';
    let update: Json = null;
    if (c.deleted) {
      kind = 'forget';
    } else {
      const nowMs = now();
      const created = AccountReview.fromGeneralizedTime(
        entryObserver.valuesIn(after, 'createTimestamp')[0]);
      update = { username: String(c.username || ''),
                 // A person met for the first time without a create (from
                 // before 1.2.0) is filed at their creation (header).
                 fallbackLast: created || nowMs,
                 fallbackBasis: created ? 'created' : 'backfill',
                 tracked: nowMs };
      if (String(c.kind) === 'created') {
        update.last = created || nowMs;
        update.basis = 'created';
      }
      if (locked(before) !== locked(after) || String(c.kind) === 'created' ||
          locked(after)) {
        update.disabledAt = locked(after) ? nowMs : 0;
      }
      update.service = service(after);
    }
    log.debug("Leaving AccountReview.entryChanged().");
    return Promise.resolve().then(function (): Promise<string | boolean> {
      return kind === 'forget' ? self.forget(subject)
        : self.file(subject, update);
    }).catch(function (e: Json): null {
      self.keepForRepair(kind, { subject: subject, change: update });
      log.error(errorCodes.tag('STS-RETAIN-0004') + 'account review: the ' +
                'index of ' + String(c.dn || c.username || '') + ' was not ' +
                'kept in step with its entry; it is tried again at the next ' +
                'backfill run: ' + ((e && e.message) || e));
      return null;
    });
  }

  /**
   * One slice of the backfill (header), in the ambient realm: the people
   * after the cursor, each without a complete row filed.
   *
   * @returns a promise of `{ read, filed, done, repaired }`
   */
  async backfill(): Promise<Json> {
    const { log, store, now } = this.deps;
    log.debug("Entering AccountReview.backfill().");
    const repaired = await this.repair();
    if (typeof store.warm === 'function') {
      await store.warm([BACKFILL_KEY]);
    }
    const mark = store.get(BACKFILL_KEY) || {};
    if (mark.done) {
      log.debug("Leaving AccountReview.backfill(). Done before.");
      return { read: 0, filed: 0, done: true, repaired: repaired };
    }
    const directory = this.deps.directory();
    if (!directory || typeof directory.passkeyScanAsync !== 'function') {
      log.debug("Leaving AccountReview.backfill(). No directory.");
      return { read: 0, filed: 0, done: false, repaired: repaired };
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
        // Each fact through the concept that declares it (#1579,
        // tests/model_entry_reads.js), never the attribute by name.
        return { id: String(directory.usernameOfEntry(stored) || ''),
                 subject: uuid ? 'urn:uuid:' +
                   uuid.replace(/^urn:uuid:/i, '') : '',
                 created: AccountReview.fromGeneralizedTime(
                   String(DomainMap.fieldOf('DirectoryEntry',
                                            'createTimestamp', a) || '')),
                 mfa: AccountReview.fromGeneralizedTime(
                   String(DomainMap.fieldOf('PersonRecord',
                                            'mfaLastAuthTime', a) || '')),
                 locked: !!DomainMap.fieldOf('Credential', 'lockedSince', a),
                 service: DomainMap.fieldOf('ServiceAccount',
                                            'serviceAccount', a) === true };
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
      const held = await this.heldRow(p.subject);
      if (held && held.last > 0 &&
          (!p.locked || held.disabledAt > 0)) {
        // Observed already, completely: a sign-in or a write since 1.2.0.
        continue;
      }
      // A time nothing states is spread forward (header).
      const spread = started +
        (AccountReview.shardOf(p.subject) % SPREAD_DAYS) * DAY_MS;
      const mfaLater = p.mfa > p.created;
      await this.file(p.subject, {
        username: p.id, last: mfaLater ? p.mfa : p.created,
        basis: mfaLater ? 'mfa' : 'created',
        fallbackLast: spread, fallbackBasis: 'backfill',
        tracked: started,
        disabledAt: p.locked ? spread : undefined,
        service: p.service });
      filed += 1;
    }
    const done = answer.done === true || answer.next === mark.cursor;
    store.set(BACKFILL_KEY, { cursor: String(answer.next || ''),
                              started: started, done: done });
    log.debug("Leaving AccountReview.backfill(). " + answer.read +
              " read, " + filed + " filed" + (done ? ', done.' : '.'));
    return { read: Number(answer.read) || 0, filed: filed, done: done,
             repaired: repaired };
  }

  /**
   * One page of a list (header), in the ambient realm.
   *
   * @param ask - `list` ('dormant' or 'disabled'), `per`, `after` (a
   *   cursor a page handed back), and `olderThanDays` in place of the
   *   setting (the delete job's)
   * @returns a promise of `{ ok, list, days, cutoff, rows, next, complete,
   *   lookups, read }`, or `{ ok: false, error, code }`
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
    const cursor = /^(\d{4}-\d{2}-\d{2})\|(\d{2})\|(.*)$/.exec(after);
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
    const fromDay = cursor ? cursor[1] : FLOOR_DAY;
    const fromShard = cursor ? Number(cursor[2]) : 0;
    const fromKey = cursor ? cursor[3] : '';
    const rows: Json[] = [];
    let lookups = 1;
    let read = 0;
    let next = '';
    let complete = true;
    const months = ((await store.lookupEntriesAsync('h:' + tag)) || [])
      .map(function (e: Json): string {
        return String((e.value && e.value.month) || '');
      }).filter(function (m: string, i: number, all: string[]): boolean {
        return /^\d{4}-\d{2}$/.test(m) && all.indexOf(m) === i &&
          m >= fromDay.slice(0, 7) && m <= cutoffDay.slice(0, 7);
      }).sort();
    outer:
    for (const month of months) {
      if (lookups >= LOOKUPS_PER_PAGE) {
        complete = false;
        next = month + '-01|00|';
        break;
      }
      lookups += 1;
      const dayList = ((await store.lookupEntriesAsync('hd:' + tag + ':' +
                                                       month)) || [])
        .map(function (e: Json): string {
          return String((e.value && e.value.day) || '');
        }).filter(function (d: string, i: number, all: string[]): boolean {
          return /^\d{4}-\d{2}-\d{2}$/.test(d) && all.indexOf(d) === i &&
            d >= fromDay && d <= cutoffDay;
        }).sort();
      for (const day of dayList) {
        for (let shard = day === fromDay ? fromShard : 0; shard < SHARDS;
             shard += 1) {
          if (lookups >= LOOKUPS_PER_PAGE) {
            // Out of lookups: the next page starts with this shard.
            complete = false;
            next = day + '|' + shardText(shard) + '|';
            break outer;
          }
          lookups += 1;
          const found = (await store.lookupEntriesAsync(
            tag + ':' + day + ':' + shardText(shard))) || [];
          read += found.length;
          const keep = found.filter(function (e: Json): boolean {
            const v = e.value;
            // The index answered by the row as it is now.
            return !!v && String(e.key).charAt(0) !== '$' &&
              filedOn(v) === day && Number(v.shard) === shard &&
              (list === 'disabled'
                ? v.disabledAt > 0 && v.disabledAt <= cutoffMs
                : !(v.disabledAt > 0) && v.last <= cutoffMs) &&
              (day !== fromDay || shard !== fromShard ||
               String(e.key) > fromKey);
          }).sort(function (x: Json, y: Json): number {
            return String(x.key) < String(y.key) ? -1 : 1;
          });
          for (const e of keep) {
            if (rows.length >= per) {
              complete = false;
              const last = rows[rows.length - 1];
              next = last.day + '|' + shardText(last.shard) + '|' +
                last.subject;
              break outer;
            }
            rows.push(AccountReview.rowOut(e.value, day, nowMs));
          }
        }
      }
    }
    const out = { ok: true, list: list, days: days,
                  cutoff: new Date(cutoffMs).toISOString(), per: per,
                  rows: rows.map(function (r: Json): Json {
                    const copy = Object.assign({}, r);
                    delete copy.shard;
                    // The merge's stamps (#1590) are bookkeeping, no fact.
                    delete copy.at;
                    return copy;
                  }),
                  next: next, complete: complete, lookups: lookups,
                  read: read };
    log.debug("Leaving AccountReview.page(). " + rows.length + " row(s), " +
              lookups + " lookup(s), " + read + " read.");
    return out;
  }

  /**
   * One listed row as an answer gives it (with `shard`, which `page()`
   * takes off).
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
      day: day, shard: Number(v.shard) || 0,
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
      deleteIncludes: this.includes(),
      deleting: deleteAfter > 0 });
    delete out.read;
    log.debug("Leaving AccountReview.view().");
    return out;
  }

  /**
   * Why the job does nothing in a realm, or '' when it deletes.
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
   * The delete job's run for one realm (header).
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
   * @returns a promise of `{ ok, read, filed, done, repaired }`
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
   * Why a candidate is not deleted though listed (header), or '' when it
   * may be: a service account, a console administrator, a person SCIM or
   * a federation partner provisioned (each unless included), or somebody
   * still holding a session or a token.
   *
   * @param name - the person's current name
   * @param row - their index row
   * @param includes - what `account.deleteIncludes` names
   * @param held - the ids of what they hold (`logout.heldIdsFor()`)
   * @param stored - their entry, as the run found it by subject; without
   *   one nothing about them is known, and they are not deleted
   * @returns the reason, or ''
   */
  skipReason(name: string, row: Json, includes: string[],
             held: string[], stored?: Json): string {
    const { log } = this.deps;
    log.debug("Entering AccountReview.skipReason().");
    let why = '';
    if (row && row.service) {
      why = 'service account';
    } else if (held && held.length) {
      why = 'active';
    } else if (!stored) {
      // NOT FOUND IS NOT "NOT SCIM" (the merger's re-review of #2375): the
      // checks below read the entry, so without it the row is kept and
      // asked again next run.
      why = 'unresolved';
    } else {
      const attrs = stored.attributes || {};
      if (/^true$/i.test(String(entryObserver.valuesIn(attrs,
                                  'stsServiceAccount')[0] || ''))) {
        why = 'service account';
      } else if (row && row.disabledAt > 0 &&
                 !DomainMap.fieldOf('Credential', 'lockedSince', attrs)) {
        // THE ENTRY SAYS, NOT THE ROW (#1590): a row filed at two nodes
        // can still read locked for a person since unlocked, and a person
        // is deleted as disabled only when the entry is locked now.
        why = 'not locked';
      } else if (includes.indexOf('scim') < 0 &&
                 String(stored.origin || '') === 'scim') {
        why = 'scim';
      } else if (includes.indexOf('federated') < 0 &&
                 entryObserver.valuesIn(attrs, 'stsProvisionedBy').length) {
        why = 'federated';
      } else if (includes.indexOf('administrators') < 0) {
        let roles: Json = null;
        try {
          roles = this.deps.roster().rolesOf(name);
        } catch (e) {
          // A roster that cannot be asked counts as an administrator:
          // nobody is deleted on a question that could not be answered.
          log.debug("Caught in AccountReview.skipReason(): " +
                    ((e && e.message) || e));
          roles = { groups: ['unknown'] };
        }
        if (roles && Array.isArray(roles.groups) && roles.groups.length) {
          why = 'administrator';
        }
      }
    }
    log.debug("Leaving AccountReview.skipReason(). " + (why || 'none'));
    return why;
  }

  /**
   * One run in the ambient realm (`runAsync()`): only while
   * `account.deleteDormantAfterDays` is above 0, the deletion of each
   * listed account that has stayed listed that much longer and that no
   * rule spares (`skipReason()`), each through the administrator's delete
   * naming the subject it expects, and one audit row for the run.
   *
   * @returns a promise of `{ ok, candidates, deleted, refused, skipped,
   *   spared }`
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
    const includes = this.includes();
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
    // THE CURRENT ENTRY AND NAME OF EACH, FROM THE SUBJECT, AND WHAT THEY
    // HOLD (header): read once for the run. The entry is asked of the
    // store asynchronously (`locateStoredAsync()`), so an answer of nobody
    // is the store's and not a spent request budget or a resolver that
    // threw (the merger's re-review of #2375): only that answer forgets the
    // row; a lookup that fails keeps it, to be asked again next run.
    const directory = this.deps.directory();
    if (!directory || typeof directory.locateStoredAsync !== 'function') {
      log.debug("Leaving AccountReview.deleteAsync(). No directory.");
      return { ok: true, skipped: 'no-directory', deleted: 0 };
    }
    const named: Json[] = [];
    let gone = 0;
    let unresolved = 0;
    for (const c of candidates) {
      let stored: Json = null;
      try {
        stored = await directory.locateStoredAsync(String(c.row.subject));
      } catch (e) {
        log.debug("Caught in AccountReview.deleteAsync(): " +
                  ((e && e.message) || e));
        unresolved += 1;
        continue;
      }
      if (!stored) {
        // Nobody holds this subject now: the person was deleted and the
        // watcher's removal was missed. The row goes.
        await this.forget(c.row.subject);
        gone += 1;
        continue;
      }
      const name = String(directory.usernameOfEntry(stored) || '');
      if (!name) {
        unresolved += 1;
        continue;
      }
      named.push(Object.assign({ name: name, stored: stored }, c));
    }
    let heldBy: Map<string, string[]> = new Map();
    const logout = this.deps.logout();
    if (named.length && logout && typeof logout.heldIdsFor === 'function') {
      try {
        named.forEach((c: Json): void => {
          c.key = this.deps.keyOf(c.name);
        });
        heldBy = logout.heldIdsFor(named.map(function (c: Json): string {
          return c.key;
        })) || new Map();
      } catch (e) {
        log.debug("Caught in AccountReview.deleteAsync(): " +
                  ((e && e.message) || e));
        // What people hold could not be read: nobody is deleted this run.
        log.debug("Leaving AccountReview.deleteAsync(). Inventory unread.");
        return { ok: false, error: 'the sign-out inventory could not be ' +
                                   'read', deleted: 0 };
      }
    } else if (named.length) {
      log.debug("Leaving AccountReview.deleteAsync(). No inventory.");
      return { ok: true, skipped: 'no-inventory', deleted: 0 };
    }
    const actions = this.deps.actions();
    const audit = this.deps.audit();
    let deleted = 0;
    let refused = 0;
    let skipped = 0;
    const spared: Record<string, number> = {};
    for (const c of named) {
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
      if (!v || !(since > 0) || since > nowMs - c.older * DAY_MS ||
          (c.list === 'dormant') !== !(v.disabledAt > 0)) {
        skipped += 1;
        continue;
      }
      const why = this.skipReason(c.name, v, includes,
                                  heldBy.get(c.key) || [], c.stored);
      if (why) {
        spared[why] = (spared[why] || 0) + 1;
        continue;
      }
      let answer: Json = null;
      try {
        answer = actions.usersAction({ action: 'delete', user: c.name },
          { via: 'job', actor: 'scheduler: ' + JOB,
            expectSubject: String(r.subject) }) || {};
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
                 c.list + ' account ' + c.name + ' was not deleted: ' +
                 (answer.errors || []).join(' '));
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
                gone: gone, unresolved: unresolved, spared: spared,
                deleteIncludes: includes,
                deleteDormantAfterDays: further,
                dormantAfterDays: this.daysOf(DORMANT),
                disabledReviewAfterDays: this.daysOf(DISABLED) } });
    const out = { ok: true, candidates: candidates.length,
                  deleted: deleted, refused: refused, skipped: skipped,
                  gone: gone, unresolved: unresolved, spared: spared };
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
                'and disabled lists can name them, and tries again any ' +
                'index write that failed. Does nothing more once every ' +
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
                'through the administrator\'s own delete naming the ' +
                'subject it expects, never a service account or anybody ' +
                'holding a session or a token, nor an administrator, a ' +
                'SCIM-provisioned or a federated person unless ' +
                'account.deleteIncludes names them, and audits the run. ' +
                'Reads only the review index\'s rows, never the directory.',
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
  INCLUDES: INCLUDES,
  ATTRIBUTES: ATTRIBUTES,
  SHARDS: SHARDS,
  PAGE: '/admin/account-review',
  store: activity,
  noteActivity: slot.forward('noteActivity'),
  noteSignIn: slot.forward('noteSignIn'),
  entryChanged: slot.forward('entryChanged'),
  file: slot.forward('file'),
  forget: slot.forward('forget'),
  repair: slot.forward('repair'),
  backfill: slot.forward('backfill'),
  page: slot.forward('page'),
  view: slot.forward('view'),
  runAsync: slot.forward('runAsync'),
  backfillRunAsync: slot.forward('backfillRunAsync'),
  deleteAsync: slot.forward('deleteAsync'),
  offIn: slot.forward('offIn'),
  registerJobs: slot.forward('registerJobs')
};
