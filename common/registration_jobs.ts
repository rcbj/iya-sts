// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_jobs.ts
//
// ===========================================================================
// INCOMPLETE REGISTRATIONS EXPIRE, AND A REQUESTED DELETION WAITS (#1395).
//
// Two cluster jobs, one realm each, and one entry-observer watcher. No
// route, and no timer of this module's own: the scheduler is the only
// clock. The directory and the console's delete are required when a run
// asks for them. ldap/ldap_server.js registers routes when it is required
// (root CLAUDE.md, rule 1), so a require at load would move those routes.
//
// THE WATCHER is id 'registration' on stsMailVerified, through
// EntryObserver.watch, never register. register accepts only the credential
// attributes. A newly verified address advances a registration that is
// still waiting on mail:
//
//   * pending, and stsRegistrationApprovedAt already set -> active
//     (an administrator approved while the address was still unverified;
//     approval does not skip that address, and the proof completes it);
//   * pending, and no approval yet -> pending-approval;
//   * pending-verification -> active.
//
// pending-approval, inactive, active, rejected and an absent status are
// left alone. A second observation of the same address does nothing. The
// watcher does not start a session and does not ask RegistrationGate.
// setRegistrationFacts is called with the status only, so the write does
// not look like a new proof and the watcher does not re-enter.
//
// registration.expire pages holders of stsRegistrationStatus. It deletes
// unverified pending and unverified pending-verification people older than
// selfService.registrationExpiration minutes, including a person an
// administrator already approved who never proved the address (that person
// is pending-verification with stsRegistrationApprovedAt set). It does not
// delete pending-approval, inactive, active or rejected. A setting of 0
// deletes nobody, on a scheduled run and on a manual one. The age is
// createTimestamp. A timestamp that cannot be parsed is not deleted.
//
// registration.deletion runs daily. It deletes a person whose
// stsDeletionRequestedAt is older than selfService.deletionRetentionDays.
// 0 means this run deletes, still not inside the HTTP request. An
// unparseable timestamp is not deleted.
//
// Both deletes are AdminActions.usersAction({ action: 'delete' }) with
// via: 'job'. Neither calls ldap.deletePerson. A service account (the
// attribute, or the account-review row) is skipped before that act and
// audited with no invented code. A refusal keeps the code that act already
// returns (STS-ADMIN-0944, STS-LDAP-0077, STS-LDAP-0013, STS-LDAP-0014).
// A successful expiry also records STS-SREG-0021. A successful retention
// delete records registration.delete with no failure code.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import entryObserver = require('./entry_observer');
import DomainMap = require('./domain_map');
import audit = require('./audit');
import RegistrationPolicy = require('./registration_policy');

type Json = any;

const { log } = helpers;

/** Holders asked of the directory in one page. */
const PAGE = 200;
/** Deletes one run performs. The next run continues from the start. */
const DELETES_PER_RUN = 500;
/** One minute, the unit registrationExpiration is stored in. */
const MINUTE_MS = 60 * 1000;
/** One day, the deletion job's interval and the retention unit. */
const DAY_MS = 24 * 60 * 60 * 1000;

/** Incomplete registrations whose mail was never verified. */
const EXPIRE_JOB = 'registration.expire';
/** People who asked for deletion, after the retention. */
const DELETE_JOB = 'registration.deletion';

interface JobDeps {
  log: Json;
  errorCodes: Json;
  realms: Json;
  audit: Json;
  now: () => number;
  directory: () => Json;
  actions: () => Json;
  scheduler: () => Json;
}

/**
 * The self-registration jobs and the mail-verification watcher (#1395).
 */
class RegistrationJobs {
  static readonly EXPIRE_JOB = EXPIRE_JOB;
  static readonly DELETE_JOB = DELETE_JOB;

  /**
   * Builds the jobs over their dependencies.
   *
   * @param deps - the logger, the error codes, the realms, the audit log,
   *   the clock, and the directory, the console's actions and the
   *   scheduler, each reached when a run asks
   */
  constructor(private readonly deps: JobDeps) {
    deps.log.debug("Entering RegistrationJobs.constructor().");
    deps.log.debug("Leaving RegistrationJobs.constructor().");
  }

  /**
   * The dependencies the service uses.
   *
   * @returns the dependencies
   */
  static defaultDeps(): JobDeps {
    log.debug("Entering RegistrationJobs.defaultDeps().");
    log.debug("Leaving RegistrationJobs.defaultDeps().");
    return {
      log: log, errorCodes: errorCodes, realms: realms, audit: audit,
      now: function (): number {
        return Date.now();
      },
      directory: function (): Json {
        return require('../ldap/ldap_server');
      },
      actions: function (): Json {
        return require('../admin-core/admin_actions');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      }
    };
  }

  /**
   * An LDAP GeneralizedTime (`YYYYMMDDHHMMSS[.f]Z`) as milliseconds, or 0
   * when it cannot be parsed. 0 is not an age, and the jobs do not delete
   * on it.
   *
   * @param value - the value
   * @returns milliseconds since the epoch, or 0
   */
  static fromGeneralizedTime(value: unknown): number {
    log.debug("Entering RegistrationJobs.fromGeneralizedTime().");
    const text = String(value == null ? '' : value).trim();
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:[.,]\d+)?Z$/
      .exec(text);
    if (!m) {
      log.debug("Leaving RegistrationJobs.fromGeneralizedTime()." +
                " Unparsed.");
      return 0;
    }
    const at = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]),
                         Number(m[4]), Number(m[5]), Number(m[6] || 0));
    if (!(at > 0)) {
      log.debug("Leaving RegistrationJobs.fromGeneralizedTime(). " +
                "Not positive.");
      return 0;
    }
    log.debug("Leaving RegistrationJobs.fromGeneralizedTime().");
    return at;
  }

  /**
   * The audit action a job's delete writes. The retention job's id and its
   * action differ: the action is registration.delete.
   *
   * @param jobId - registration.expire or registration.deletion
   * @returns the action
   */
  static auditAction(jobId: string): string {
    log.debug("Entering RegistrationJobs.auditAction().");
    const action = jobId === DELETE_JOB ? 'registration.delete'
      : 'registration.expire';
    log.debug("Leaving RegistrationJobs.auditAction().");
    return action;
  }

  /**
   * The person's subject, urn:uuid: plus the entry's UUID.
   *
   * @param attrs - the entry's attributes
   * @returns the subject, or '' when the entry has no UUID
   */
  static subjectOf(attrs: Json): string {
    log.debug("Entering RegistrationJobs.subjectOf().");
    const uuid = String(DomainMap.fieldOf('DirectoryEntry', 'entryUuid',
                                           attrs || {}) || '');
    if (!uuid) {
      log.debug("Leaving RegistrationJobs.subjectOf(). None.");
      return '';
    }
    const bare = uuid.replace(/^urn:uuid:/i, '');
    log.debug("Leaving RegistrationJobs.subjectOf().");
    return 'urn:uuid:' + bare;
  }

  /**
   * One holder, in the shape the two jobs filter on. Anonymous callers of
   * passkeyScanAsync use this so the page callback stays unnamed.
   *
   * @param directory - the directory module
   * @param stored - the entry
   * @returns `{ id, status, mail, created, requested }`
   */
  static holderRow(directory: Json, stored: Json): Json {
    log.debug("Entering RegistrationJobs.holderRow().");
    const attrs = (stored && stored.attributes) || {};
    let name = '';
    try {
      name = String(directory.usernameOfEntry(stored) || '');
    } catch (e) {
      // A row the directory cannot name is not a person this job deletes.
      log.debug("Caught in RegistrationJobs.holderRow(): " +
                ((e && e.message) || e));
      name = '';
    }
    const mail = entryObserver.valuesIn(attrs, 'stsMailVerified');
    const status = entryObserver.valuesIn(attrs,
                                           'stsRegistrationStatus');
    const asked = entryObserver.valuesIn(attrs, 'stsDeletionRequestedAt');
    const created = RegistrationJobs.fromGeneralizedTime(
      DomainMap.fieldOf('DirectoryEntry', 'createTimestamp', attrs));
    const requested = RegistrationJobs.fromGeneralizedTime(asked[0]);
    log.debug("Leaving RegistrationJobs.holderRow().");
    return {
      id: name,
      status: String(status[0] || ''),
      mail: String(mail[0] || ''),
      created: created,
      requested: requested
    };
  }

  /**
   * Whether an expiry candidate is unverified and old enough. pending and
   * pending-verification only. An approved person who never proved the
   * address is pending-verification and is included. A timestamp of 0 is
   * not old enough.
   *
   * @param row - a holder row
   * @param minutes - the realm's registrationExpiration; 0 deletes nobody
   * @param nowMs - now
   * @returns true when this run may delete the person
   */
  static unverifiedExpired(row: Json, minutes: number,
                           nowMs: number): boolean {
    log.debug("Entering RegistrationJobs.unverifiedExpired().");
    const status = String((row && row.status) || '');
    const open = status === 'pending' ||
      status === 'pending-verification';
    const mail = String((row && row.mail) || '').trim();
    const created = Number(row && row.created) || 0;
    const old = created > 0 &&
      (nowMs - created) >= minutes * MINUTE_MS;
    const yes = open && mail === '' && old;
    log.debug("Leaving RegistrationJobs.unverifiedExpired(). " + yes);
    return yes;
  }

  /**
   * Whether a deletion candidate has waited long enough. days of 0 deletes
   * a person whose timestamp parses. A timestamp of 0 does not.
   *
   * @param row - a holder row
   * @param days - the realm's deletionRetentionDays
   * @param nowMs - now
   * @returns true when this run may delete the person
   */
  static deletionDue(row: Json, days: number, nowMs: number): boolean {
    log.debug("Entering RegistrationJobs.deletionDue().");
    const asked = Number(row && row.requested) || 0;
    const yes = asked > 0 && (nowMs - asked) >= days * DAY_MS;
    log.debug("Leaving RegistrationJobs.deletionDue(). " + yes);
    return yes;
  }

  /**
   * The directory, or null when it cannot be loaded.
   *
   * @returns the directory module, or null
   */
  directoryOf(): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.directoryOf().");
    let directory: Json = null;
    try {
      directory = this.deps.directory();
    } catch (e) {
      // A run with no directory deletes nobody. It is not a new failure
      // code: the directory's own start already recorded why.
      log.debug("Caught in RegistrationJobs.directoryOf(): " +
                ((e && e.message) || e));
      directory = null;
    }
    log.debug("Leaving RegistrationJobs.directoryOf().");
    return directory;
  }

  /**
   * The console's actions, or null when they cannot be loaded.
   *
   * @returns the actions module, or null
   */
  actionsOf(): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.actionsOf().");
    let actions: Json = null;
    try {
      actions = this.deps.actions();
    } catch (e) {
      // Same as a missing directory: the run deletes nobody and invents
      // no code for a module that did not load.
      log.debug("Caught in RegistrationJobs.actionsOf(): " +
                ((e && e.message) || e));
      actions = null;
    }
    log.debug("Leaving RegistrationJobs.actionsOf().");
    return actions;
  }

  /**
   * The account-review row for a subject, or null. Required at call time:
   * account_review is built after this module, and a require here at load
   * would build its instance before the composition root does.
   *
   * @param subject - urn:uuid: of the person
   * @returns the row, or null
   */
  reviewRow(subject: string): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.reviewRow().");
    if (!subject) {
      log.debug("Leaving RegistrationJobs.reviewRow(). No subject.");
      return null;
    }
    let review: Json = null;
    try {
      review = require('./account_review');
    } catch (e) {
      // The attribute check still runs. A missing index is not evidence
      // that the person is a service account.
      log.debug("Caught in RegistrationJobs.reviewRow(): " +
                ((e && e.message) || e));
      review = null;
    }
    const store = review && review.store;
    let row: Json = null;
    if (store && typeof store.get === 'function') {
      try {
        row = store.get(subject) || null;
      } catch (e) {
        log.debug("Caught in RegistrationJobs.reviewRow(): " +
                  ((e && e.message) || e));
        row = null;
      }
    }
    log.debug("Leaving RegistrationJobs.reviewRow().");
    return row;
  }

  /**
   * Whether the entry is a service account, by its attribute or by the
   * account-review row. The dormant-delete job uses the same two tests.
   *
   * @param stored - the entry
   * @param subject - the person's subject
   * @returns true when the jobs must not delete this person
   */
  serviceAccount(stored: Json, subject: string): boolean {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.serviceAccount().");
    const attrs = (stored && stored.attributes) || {};
    const flag = entryObserver.valuesIn(attrs, 'stsServiceAccount');
    if (/^true$/i.test(String(flag[0] || ''))) {
      log.debug("Leaving RegistrationJobs.serviceAccount(). Attribute.");
      return true;
    }
    const row = this.reviewRow(subject);
    const yes = !!(row && row.service);
    log.debug("Leaving RegistrationJobs.serviceAccount(). " + yes);
    return yes;
  }

  /**
   * One audit row for a job delete. Never throws into the run.
   *
   * @param action - registration.expire or registration.delete
   * @param name - the person
   * @param code - a failure code, or ''
   * @param outcome - success or refused
   * @param summary - the sentence
   * @param detail - the detail object
   */
  note(action: string, name: string, code: string, outcome: string,
       summary: string, detail: Json): void {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.note().");
    const actor = action === 'registration.verify' ? name
      : ('scheduler: ' + String((detail && detail.job) || ''));
    try {
      this.deps.audit.audit({
        action: action, actor: actor,
        errorCode: code || '', outcome: outcome,
        protocol: 'Registration', channel: 'internal', target: name,
        summary: summary, detail: detail || {}
      });
    } catch (e) {
      // audit.audit already swallows its own failures. This catch is the
      // belt: a throw here must not turn a finished delete into a failed
      // scheduler run.
      log.debug("Caught in RegistrationJobs.note(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving RegistrationJobs.note().");
  }

  /**
   * Deletes one registered person through the administrator's delete.
   *
   * A service account is skipped before that act. A refusal is returned
   * with the code the act already recorded. Nothing here calls
   * ldap.deletePerson.
   *
   * @param name - the person's username
   * @param jobId - registration.expire or registration.deletion
   * @returns `{ ok: true }`, or `{ ok: false, code, skipped }`
   */
  deleteRegistered(name: string, jobId: string): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering RegistrationJobs.deleteRegistered(). " + jobId);
    const who = String(name || '').trim();
    const action = RegistrationJobs.auditAction(jobId);
    if (!who) {
      log.debug("Leaving RegistrationJobs.deleteRegistered(). No name.");
      return { ok: false };
    }
    const directory = this.directoryOf();
    if (!directory || typeof directory.locateEntry !== 'function') {
      log.debug("Leaving RegistrationJobs.deleteRegistered(). " +
                "No directory.");
      return { ok: false };
    }
    let located: Json = null;
    try {
      located = directory.locateEntry(who);
    } catch (e) {
      log.debug("Caught in RegistrationJobs.deleteRegistered(): " +
                ((e && e.message) || e));
      log.debug("Leaving RegistrationJobs.deleteRegistered(). " +
                "Lookup failed.");
      return { ok: false };
    }
    // locateEntry answers { dn, stored }. A stub that returns the entry
    // itself still has attributes on that object.
    const stored = located && located.attributes ? located
      : (located ? located.stored : null);
    const subject = RegistrationJobs.subjectOf(
      stored && stored.attributes);
    if (stored && this.serviceAccount(stored, subject)) {
      this.note(action, who, '', 'success',
                who + ' was not deleted by ' + jobId +
                ': the account is a service account',
                { job: jobId, skipped: 'service account' });
      log.debug("Leaving RegistrationJobs.deleteRegistered(). " +
                "Service account.");
      return { ok: false, skipped: 'service account' };
    }
    const actions = this.actionsOf();
    if (!actions || typeof actions.usersAction !== 'function') {
      log.debug("Leaving RegistrationJobs.deleteRegistered(). " +
                "No actions.");
      return { ok: false };
    }
    let answer: Json = null;
    try {
      answer = actions.usersAction(
        { action: 'delete', user: who },
        { via: 'job', actor: 'scheduler: ' + jobId,
          expectSubject: subject }) || {};
    } catch (e) {
      // The act threw rather than refusing. No new STS-SREG code: the
      // throw is not one of the directory's recorded refusals.
      log.debug("Caught in RegistrationJobs.deleteRegistered(): " +
                ((e && e.message) || e));
      log.debug("Leaving RegistrationJobs.deleteRegistered(). Threw.");
      return { ok: false };
    }
    const code = String(errorCodes.codeOf(answer) || '');
    if (answer.ok) {
      const successCode = jobId === EXPIRE_JOB ? 'STS-SREG-0021' : '';
      this.note(action, who, successCode, 'success',
                who + ' was deleted by ' + jobId,
                { job: jobId });
      log.debug("Leaving RegistrationJobs.deleteRegistered(). Deleted.");
      return { ok: true };
    }
    this.note(action, who, code, 'refused',
              who + ' was not deleted by ' + jobId,
              { job: jobId, code: code });
    log.debug("Leaving RegistrationJobs.deleteRegistered(). Refused.");
    return { ok: false, code: code };
  }

  /**
   * Pages holders of one attribute and hands each named person to take().
   * take() returns false to stop. The pages are not accumulated.
   *
   * @param attribute - the operational attribute
   * @param take - called with one holder row; false stops the scan
   * @returns how many holder rows were handed over
   */
  async scanHolders(attribute: string,
                    take: (row: Json) => boolean): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.scanHolders(). " + attribute);
    const directory = this.directoryOf();
    if (!directory ||
        typeof directory.passkeyScanAsync !== 'function') {
      log.debug("Leaving RegistrationJobs.scanHolders(). No directory.");
      return 0;
    }
    let after = '';
    let seen = 0;
    let done = false;
    while (!done) {
      const batch: Json[] = [];
      let page: Json = {};
      try {
        page = await directory.passkeyScanAsync({
          attribute: attribute, after: after, readLimit: PAGE,
          wanted: Number.MAX_SAFE_INTEGER,
          rowOf: function (stored: Json): Json {
            return RegistrationJobs.holderRow(directory, stored);
          },
          accept: function (row: Json): boolean {
            if (row && row.id) {
              batch.push(row);
            }
            return true;
          }
        }) || {};
      } catch (e) {
        // A page that throws fails the run. The scheduler records that.
        // Leaving before the throw, as a named function must.
        log.debug("Caught in RegistrationJobs.scanHolders(): " +
                  ((e && e.message) || e));
        log.debug("Leaving RegistrationJobs.scanHolders(). Page failed.");
        throw e;
      }
      let halt = false;
      for (let i = 0; i < batch.length; i += 1) {
        seen += 1;
        if (take(batch[i]) === false) {
          halt = true;
          break;
        }
      }
      const read = Number(page.read) || 0;
      const next = String(page.next || '');
      if (halt || page.done === true || read === 0 || next === after) {
        done = true;
      } else {
        after = next;
      }
    }
    log.debug("Leaving RegistrationJobs.scanHolders(). " + seen);
    return seen;
  }

  /**
   * The expiry run in the ambient realm.
   *
   * @returns a promise of `{ ok, seen, acted }`
   */
  async expireAsync(): Promise<Json> {
    const { log, now } = this.deps;
    log.debug("Entering RegistrationJobs.expireAsync().");
    const minutes = RegistrationPolicy.integer(
      'selfService.registrationExpiration');
    if (!(minutes > 0)) {
      log.debug("Leaving RegistrationJobs.expireAsync(). Interval 0.");
      return { ok: true, seen: 0, acted: 0, skipped: 'off' };
    }
    const nowMs = now();
    const self = this;
    let acted = 0;
    const seen = await this.scanHolders('stsregistrationstatus',
      function (row: Json): boolean {
        if (acted >= DELETES_PER_RUN) {
          return false;
        }
        if (!RegistrationJobs.unverifiedExpired(row, minutes, nowMs)) {
          return true;
        }
        self.deleteRegistered(String(row.id || ''), EXPIRE_JOB);
        acted += 1;
        return acted < DELETES_PER_RUN;
      });
    log.debug("Leaving RegistrationJobs.expireAsync(). " + acted);
    return { ok: true, seen: seen, acted: acted };
  }

  /**
   * The retention run in the ambient realm. A retention of 0 still deletes:
   * the timestamp has already waited until this run.
   *
   * @returns a promise of `{ ok, seen, acted }`
   */
  async deletionAsync(): Promise<Json> {
    const { log, now } = this.deps;
    log.debug("Entering RegistrationJobs.deletionAsync().");
    const days = RegistrationPolicy.integer(
      'selfService.deletionRetentionDays');
    const nowMs = now();
    const self = this;
    let acted = 0;
    const seen = await this.scanHolders('stsdeletionrequestedat',
      function (row: Json): boolean {
        if (acted >= DELETES_PER_RUN) {
          return false;
        }
        if (!RegistrationJobs.deletionDue(row, days, nowMs)) {
          return true;
        }
        self.deleteRegistered(String(row.id || ''), DELETE_JOB);
        acted += 1;
        return acted < DELETES_PER_RUN;
      });
    log.debug("Leaving RegistrationJobs.deletionAsync(). " + acted);
    return { ok: true, seen: seen, acted: acted };
  }

  /**
   * The scheduler's expiry run: one realm, then the page.
   *
   * @param ctx - the scheduler's context (`realm`)
   * @returns a promise of the run's summary
   */
  runExpire(ctx: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering RegistrationJobs.runExpire().");
    const realmId = String((ctx && ctx.realm) || '');
    const self = this;
    log.debug("Leaving RegistrationJobs.runExpire().");
    return realms.run(realmId, function (): Promise<Json> {
      return self.expireAsync();
    });
  }

  /**
   * The scheduler's retention run: one realm, then the page.
   *
   * @param ctx - the scheduler's context (`realm`)
   * @returns a promise of the run's summary
   */
  runDeletion(ctx: Json): Promise<Json> {
    const { log, realms } = this.deps;
    log.debug("Entering RegistrationJobs.runDeletion().");
    const realmId = String((ctx && ctx.realm) || '');
    const self = this;
    log.debug("Leaving RegistrationJobs.runDeletion().");
    return realms.run(realmId, function (): Promise<Json> {
      return self.deletionAsync();
    });
  }

  /**
   * Advances a registration whose mail was just verified. No session.
   *
   * @param username - the person
   * @param next - the status to store
   * @param from - the status it had
   */
  writeAdvance(username: string, next: string, from: string): void {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.writeAdvance().");
    const directory = this.directoryOf();
    if (!directory ||
        typeof directory.setRegistrationFacts !== 'function') {
      log.debug("Leaving RegistrationJobs.writeAdvance(). " +
                "No directory.");
      return;
    }
    let written: Json = null;
    try {
      written = directory.setRegistrationFacts(username,
                                                { status: next });
    } catch (e) {
      // The proof is already stored. A status write that throws leaves
      // the person pending; the next observation tries again.
      log.debug("Caught in RegistrationJobs.writeAdvance(): " +
                ((e && e.message) || e));
      log.debug("Leaving RegistrationJobs.writeAdvance(). Threw.");
      return;
    }
    if (!written || !written.ok) {
      log.debug("Leaving RegistrationJobs.writeAdvance(). Not written.");
      return;
    }
    this.note('registration.verify', username, '', 'success',
              'mail verification advanced ' + username + ' from ' + from +
              ' to ' + next,
              { job: 'registration', from: from, to: next });
    log.debug("Leaving RegistrationJobs.writeAdvance().");
  }

  /**
   * The watcher. A new stsMailVerified value advances pending and
   * pending-verification. Anything else is a no-op, including a second
   * observation of the same address.
   *
   * @param change - the observer's change, with the whole entry before
   *   and after
   */
  mailChanged(change: Json): void {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.mailChanged().");
    try {
      this.advanceMail(change || {});
    } catch (e) {
      // The directory write has already returned. The watcher must not
      // fail it, and must not start a session.
      log.debug("Caught in RegistrationJobs.mailChanged(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving RegistrationJobs.mailChanged().");
  }

  /**
   * The watcher's decision, split out so mailChanged can catch it whole.
   *
   * @param change - the observer's change
   */
  advanceMail(change: Json): void {
    const { log, realms } = this.deps;
    log.debug("Entering RegistrationJobs.advanceMail().");
    const before = entryObserver.valuesIn(change.before || {},
                                           'stsMailVerified');
    const after = entryObserver.valuesIn(change.after || {},
                                          'stsMailVerified');
    const afterAddr = String(after[0] || '').trim();
    const beforeAddr = String(before[0] || '').trim();
    if (!afterAddr ||
        afterAddr.toLowerCase() === beforeAddr.toLowerCase()) {
      log.debug("Leaving RegistrationJobs.advanceMail(). " +
                "No new address.");
      return;
    }
    const held = entryObserver.valuesIn(change.after || {},
                                         'stsRegistrationStatus');
    const status = String(held[0] || '').trim();
    let next = '';
    if (status === 'pending') {
      const approved = entryObserver.valuesIn(change.after || {},
        'stsRegistrationApprovedAt');
      next = String(approved[0] || '').trim() ? 'active'
        : 'pending-approval';
    } else if (status === 'pending-verification') {
      next = 'active';
    } else {
      log.debug("Leaving RegistrationJobs.advanceMail(). " +
                "Status does not advance.");
      return;
    }
    const username = String(change.username || '').trim();
    if (!username) {
      log.debug("Leaving RegistrationJobs.advanceMail(). No username.");
      return;
    }
    const self = this;
    realms.run(String(change.realm || ''), function (): void {
      self.writeAdvance(username, next, status);
    });
    log.debug("Leaving RegistrationJobs.advanceMail().");
  }

  /**
   * Registers the watcher, once per process.
   *
   * @returns true when registered
   */
  watch(): boolean {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.watch().");
    const self = this;
    const ok = entryObserver.watch('registration', ['stsMailVerified'], {
      changed: function (change: Json): void {
        self.mailChanged(change);
      }
    });
    log.debug("Leaving RegistrationJobs.watch(). " + ok);
    return ok;
  }

  /**
   * Registers the two jobs, once per process. An id the scheduler already
   * holds is left as it is.
   *
   * @returns true when at least one job was registered
   */
  registerJobs(): boolean {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.registerJobs().");
    let s: Json = null;
    try {
      s = this.deps.scheduler();
    } catch (e) {
      // A process with no scheduler runs no job. The watcher still advances
      // a proof written in this process.
      log.debug("Caught in RegistrationJobs.registerJobs(): " +
                ((e && e.message) || e));
      s = null;
    }
    if (!s || typeof s.register !== 'function') {
      log.debug("Leaving RegistrationJobs.registerJobs(). " +
                "Not registered.");
      return false;
    }
    const self = this;
    let registered = false;
    if (typeof s.job !== 'function' || !s.job(EXPIRE_JOB)) {
      s.register({
        id: EXPIRE_JOB,
        title: 'Incomplete registrations expire',
        describe: 'Deletes unverified pending and pending-verification ' +
                  'people older than selfService.registrationExpiration ' +
                  'minutes, through the administrator delete. A setting ' +
                  'of 0 deletes nobody. Does not delete pending-approval, ' +
                  'inactive, active or rejected people, nor a service ' +
                  'account. Pages holders of stsRegistrationStatus.',
        owner: 'common/registration_jobs.ts',
        kind: 'cluster', scope: 'realm',
        everyMs: function (): number {
          const minutes = RegistrationPolicy.integer(
            'selfService.registrationExpiration');
          return minutes * MINUTE_MS;
        },
        manual: true,
        timeoutS: 900,
        run: function (ctx: Json): Promise<Json> {
          return self.runExpire(ctx);
        }
      });
      registered = true;
    }
    if (typeof s.job !== 'function' || !s.job(DELETE_JOB)) {
      s.register({
        id: DELETE_JOB,
        title: 'Requested account deletions',
        describe: 'Deletes a person whose stsDeletionRequestedAt is older ' +
                  'than selfService.deletionRetentionDays, through the ' +
                  'administrator delete. A setting of 0 deletes on this ' +
                  'run and still not inside the request that asked. Skips ' +
                  'a service account. Pages holders of ' +
                  'stsDeletionRequestedAt.',
        owner: 'common/registration_jobs.ts',
        kind: 'cluster', scope: 'realm',
        everyMs: function (): number {
          return DAY_MS;
        },
        manual: true,
        timeoutS: 900,
        run: function (ctx: Json): Promise<Json> {
          return self.runDeletion(ctx);
        }
      });
      registered = true;
    }
    log.debug("Leaving RegistrationJobs.registerJobs(). " + registered);
    return registered;
  }
}

const slot = new InstanceSlot<RegistrationJobs>(
  'common/registration_jobs',
  () => new RegistrationJobs(RegistrationJobs.defaultDeps()),
  function (instance: RegistrationJobs): void {
    instance.watch();
    instance.registerJobs();
  },
  log);

slot.buildNowUnlessDeferred();

/**
 * Self-registration's jobs and mail watcher (#1395). The exports forward
 * to the instance the composition root installs.
 *
 * @namespace
 */
export = {
  RegistrationJobs: RegistrationJobs,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: RegistrationJobs): void =>
    slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  EXPIRE_JOB: EXPIRE_JOB,
  DELETE_JOB: DELETE_JOB,
  deleteRegistered: slot.forward('deleteRegistered'),
  watch: slot.forward('watch'),
  registerJobs: slot.forward('registerJobs'),
  scanHolders: slot.forward('scanHolders')
};
