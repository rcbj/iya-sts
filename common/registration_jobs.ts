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
// registration.expire runs every five minutes, a FIXED interval, and reads
// each realm's own selfService.registrationExpiration inside the run
// (#1395's review, blocker 8). Its interval used to be the setting read in
// the default realm, so 0 there stopped the job in every realm, and a
// realm asking for ten minutes was swept as often as the default realm's
// day.
//
// registration.deletion runs daily. It deletes a person whose
// stsDeletionRequestedAt is older than selfService.deletionRetentionDays
// and whose account is STILL DISABLED. 0 means this run deletes, still not
// inside the HTTP request. An unparseable timestamp is not deleted. An
// account somebody enabled again keeps its entry, and the run clears the
// stale request it finds on it (blocker 7).
//
// EVERY DELETE IS CHECKED AGAIN UNDER common/registration_lock.ts's claim
// (blocker 6). The scan reads rows that may be stale by the time it acts:
// the person may have verified the address, an administrator approved, or
// the account been enabled on another node. So for each candidate the run
// takes the person's lock, catches up with the store, reads the entry
// again, and deletes only if the same test still holds. An administrator's
// approve and reject take the same lock.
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
import RegistrationLock = require('./registration_lock');
import CommonProperties = require('./properties');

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
/** The expiry job's interval, the same in every realm. */
const EXPIRE_EVERY_MS = CommonProperties.REGISTRATION_EXPIRE_EVERY_MS;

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
  accountState: () => Json;
  lock: () => Json;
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
      },
      accountState: function (): Json {
        return require('./account_state');
      },
      lock: function (): Json {
        return RegistrationLock;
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
   * The person's entry as the directory holds it now, or null.
   *
   * @param directory - the directory module
   * @param who - the username
   * @returns the stored entry, or null
   */
  storedNow(directory: Json, who: string): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.storedNow().");
    let located: Json = null;
    try {
      located = directory.locateEntry(who);
    } catch (e) {
      // A lookup that throws is not a person this run may delete.
      log.debug("Caught in RegistrationJobs.storedNow(): " +
                ((e && e.message) || e));
      located = null;
    }
    // locateEntry answers { dn, stored }. A stub that returns the entry
    // itself still has attributes on that object.
    const stored = located && located.attributes ? located
      : (located ? located.stored : null);
    log.debug("Leaving RegistrationJobs.storedNow().");
    return stored || null;
  }

  /**
   * Whether the entry, as read UNDER THE LOCK, is still one this job
   * deletes. The scan's row was read earlier and may be stale.
   *
   * @param directory - the directory module
   * @param stored - the entry read now
   * @param jobId - registration.expire or registration.deletion
   * @returns `{ yes }`, and `reenabled` when a deletion request sits on an
   *   account that is no longer disabled
   */
  stillDue(directory: Json, stored: Json, jobId: string): Json {
    const { log, now } = this.deps;
    log.debug("Entering RegistrationJobs.stillDue(). " + jobId);
    const row = RegistrationJobs.holderRow(directory, stored);
    const nowMs = now();
    if (jobId === EXPIRE_JOB) {
      const minutes = RegistrationPolicy.integer(
        'selfService.registrationExpiration');
      const yes = minutes > 0 &&
        RegistrationJobs.unverifiedExpired(row, minutes, nowMs);
      log.debug("Leaving RegistrationJobs.stillDue(). " + yes);
      return { yes: yes };
    }
    const days = RegistrationPolicy.integer(
      'selfService.deletionRetentionDays');
    if (!RegistrationJobs.deletionDue(row, days, nowMs)) {
      log.debug("Leaving RegistrationJobs.stillDue(). Not due.");
      return { yes: false };
    }
    // ITS OWN READ, NOT isDisabled() (#1395's review, round three):
    // isDisabled() answers true when the directory cannot be read, which
    // is right for a door and made this job delete an account it could not
    // read. Here "could not tell" keeps the account.
    let state = 'unknown';
    try {
      const accounts = this.deps.accountState();
      state = typeof accounts.disabledState === 'function' ?
        accounts.disabledState(row.id) : 'unknown';
    } catch (e) {
      log.debug("Caught in RegistrationJobs.stillDue(): " +
                ((e && e.message) || e));
      state = 'unknown';
    }
    if (state !== 'disabled' && state !== 'enabled') {
      log.warn(errorCodes.tag('STS-SREG-0031') + 'registration.deletion: ' +
               'could not tell whether ' + row.id + ' is still disabled; ' +
               'kept. The next run asks again.');
      log.debug("Leaving RegistrationJobs.stillDue(). Unreadable.");
      return { yes: false };
    }
    const disabled = state === 'disabled';
    // ENABLED SINCE THE REQUEST IS NOT DUE, whichever door enabled it
    // (#1395's review, D5): setDisabled() and a directory write through
    // AccountState.directoryChanged() (SCIM, ldapmodify) both clear the
    // request on an enable, so a request still present on a disabled
    // account is one the account stayed disabled under. The lock's value
    // is the draft's constant and carries no time to compare instead.
    log.debug("Leaving RegistrationJobs.stillDue(). " + disabled);
    return { yes: disabled, reenabled: !disabled };
  }

  /**
   * Deletes one registered person through the administrator's delete,
   * under the person's lock, after reading them again.
   *
   * A service account is skipped before that act. A person who no longer
   * meets the job's test is skipped, and a deletion request on an account
   * enabled again is cleared. A refusal is returned with the code the act
   * already recorded. Nothing here calls ldap.deletePerson.
   *
   * @param name - the person's username
   * @param jobId - registration.expire or registration.deletion
   * @returns a promise of `{ ok: true }`, or `{ ok: false, code, skipped }`
   */
  async deleteRegistered(name: string, jobId: string): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering RegistrationJobs.deleteRegistered(). " + jobId);
    const who = String(name || '').trim();
    if (!who) {
      log.debug("Leaving RegistrationJobs.deleteRegistered(). No name.");
      return { ok: false };
    }
    const self = this;
    const answer = await this.deps.lock().withLock(who, function (): Json {
      return self.deleteLocked(who, jobId);
    });
    if (answer && answer.locked) {
      // Another act holds this person, or the claim store cannot be
      // asked. Nobody is deleted now; the next run reads them again.
      log.info(errorCodes.tag('STS-SREG-0015') + 'registration: ' + jobId +
               ' did not act on ' + who + ': the person\'s registration ' +
               'lock was ' + (answer.locked === 'busy' ? 'held by another ' +
               'act' : 'not available') + '.');
      log.debug("Leaving RegistrationJobs.deleteRegistered(). Locked.");
      return { ok: false, skipped: 'locked' };
    }
    log.debug("Leaving RegistrationJobs.deleteRegistered().");
    return answer || { ok: false };
  }

  /**
   * The delete itself, the lock held.
   *
   * @param who - the person's username
   * @param jobId - registration.expire or registration.deletion
   * @returns `{ ok: true }`, or `{ ok: false, code, skipped }`
   */
  deleteLocked(who: string, jobId: string): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering RegistrationJobs.deleteLocked(). " + jobId);
    const action = RegistrationJobs.auditAction(jobId);
    const directory = this.directoryOf();
    if (!directory || typeof directory.locateEntry !== 'function') {
      log.debug("Leaving RegistrationJobs.deleteLocked(). No directory.");
      return { ok: false };
    }
    const stored = this.storedNow(directory, who);
    if (!stored) {
      log.debug("Leaving RegistrationJobs.deleteLocked(). Gone.");
      return { ok: false, skipped: 'gone' };
    }
    const due = this.stillDue(directory, stored, jobId);
    if (!due.yes) {
      if (due.reenabled && typeof directory.setRegistrationFacts ===
          'function') {
        try {
          directory.setRegistrationFacts(who,
            { clearDeletionRequested: true });
        } catch (e) {
          // The account stays either way: it is enabled. The next run
          // finds the stale request and asks again.
          log.debug("Caught in RegistrationJobs.deleteLocked(): " +
                    ((e && e.message) || e));
        }
        this.note(action, who, '', 'success',
                  who + ' was not deleted by ' + jobId + ': the account ' +
                  'was enabled again, and its deletion request was cleared',
                  { job: jobId, skipped: 'enabled again' });
      }
      log.debug("Leaving RegistrationJobs.deleteLocked(). No longer due.");
      return { ok: false, skipped: 'changed' };
    }
    const subject = RegistrationJobs.subjectOf(stored.attributes);
    if (this.serviceAccount(stored, subject)) {
      this.note(action, who, '', 'success',
                who + ' was not deleted by ' + jobId +
                ': the account is a service account',
                { job: jobId, skipped: 'service account' });
      log.debug("Leaving RegistrationJobs.deleteLocked(). " +
                "Service account.");
      return { ok: false, skipped: 'service account' };
    }
    const actions = this.actionsOf();
    if (!actions || typeof actions.usersAction !== 'function') {
      log.debug("Leaving RegistrationJobs.deleteLocked(). No actions.");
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
      log.debug("Caught in RegistrationJobs.deleteLocked(): " +
                ((e && e.message) || e));
      log.debug("Leaving RegistrationJobs.deleteLocked(). Threw.");
      return { ok: false };
    }
    const code = String(errorCodes.codeOf(answer) || '');
    if (answer.ok) {
      const successCode = jobId === EXPIRE_JOB ? 'STS-SREG-0021' : '';
      this.note(action, who, successCode, 'success',
                who + ' was deleted by ' + jobId,
                { job: jobId });
      log.debug("Leaving RegistrationJobs.deleteLocked(). Deleted.");
      return { ok: true };
    }
    this.note(action, who, code, 'refused',
              who + ' was not deleted by ' + jobId,
              { job: jobId, code: code });
    log.debug("Leaving RegistrationJobs.deleteLocked(). Refused.");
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
    const candidates: string[] = [];
    const seen = await this.scanHolders('stsregistrationstatus',
      function (row: Json): boolean {
        if (candidates.length >= DELETES_PER_RUN) {
          return false;
        }
        if (RegistrationJobs.unverifiedExpired(row, minutes, nowMs)) {
          candidates.push(String(row.id || ''));
        }
        return candidates.length < DELETES_PER_RUN;
      });
    const acted = await this.deleteEach(candidates, EXPIRE_JOB);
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
    const candidates: string[] = [];
    const seen = await this.scanHolders('stsdeletionrequestedat',
      function (row: Json): boolean {
        if (candidates.length >= DELETES_PER_RUN) {
          return false;
        }
        if (RegistrationJobs.deletionDue(row, days, nowMs)) {
          candidates.push(String(row.id || ''));
        }
        return candidates.length < DELETES_PER_RUN;
      });
    const acted = await this.deleteEach(candidates, DELETE_JOB);
    log.debug("Leaving RegistrationJobs.deletionAsync(). " + acted);
    return { ok: true, seen: seen, acted: acted };
  }

  /**
   * Hands each candidate the scan found to deleteRegistered(), one at a
   * time, each under its own lock and read again there.
   *
   * @param names - the candidates, in scan order
   * @param jobId - registration.expire or registration.deletion
   * @returns a promise of how many were deleted
   */
  async deleteEach(names: string[], jobId: string): Promise<number> {
    const { log } = this.deps;
    log.debug("Entering RegistrationJobs.deleteEach(). " + names.length);
    let deleted = 0;
    for (let i = 0; i < names.length; i += 1) {
      const answer = await this.deleteRegistered(names[i], jobId);
      if (answer && answer.ok === true) {
        deleted += 1;
      }
    }
    log.debug("Leaving RegistrationJobs.deleteEach(). " + deleted);
    return deleted;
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
      // Compare and set: an administrator's reject, or another node's
      // advance, may have changed the status since the observer fired.
      written = directory.setRegistrationFacts(username,
                                                { status: next,
                                                  expectStatus: from });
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
        // FIXED (blocker 8): the setting is read per realm inside the
        // run, never here, where the ambient realm is the default one.
        everyMs: function (): number {
          return EXPIRE_EVERY_MS;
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
