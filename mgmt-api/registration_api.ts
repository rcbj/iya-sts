// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/registration` (#1395): Directory → Registration, for a machine.
// The console is a static application over these operations. An administrator
// can list and act after the master switch is off, so a person already
// pending is not stuck. The handler asks admin:write when a caller is
// present. Development, which has no caller, is allowed. Realm confinement
// stays the management API's own gate.
//
// Approval follows the status diagram. Approving pending whose mail is still
// unverified writes pending-verification and the approval time. It does not
// skip the address. Approving pending-approval, or activating inactive, sets
// active. Rejecting the four non-terminal statuses sets rejected and does
// not write pwdAccountLockedTime. A person who is not awaiting that act is
// STS-SREG-0028. A missing person is STS-LDAP-0013.
//
// This module does not call ModelZod. The generated document is produced
// during the image build, and loading it here would throw on a checkout.
// Bodies are parsed in the handler. It registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
import DomainMap = require('../common/domain_map');
// One registration act on one person at a time (#1395's review). A library:
// it requires the claim registry and the store when an act asks.
import RegistrationLock = require('../common/registration_lock');
// Types a row of actions by its operations (#1579); changes nothing at run
// time.
import ApiRows = require('../common/api_rows');

type Json = any;

interface RegistrationApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  now(): number;
  loadJobs(): Json;
  loadLdap(): Json;
  loadLinks(): Json;
  loadFederation(): Json;
  loadAdmin(): Json;
  lock(): Json;
}

const BASE = '/admin-api/registration';
const PAGE = '/admin/registration';
const DISPLAY_CAP = 200;
const NOT_WAITING = 'That registration is not awaiting this act.';
const NO_PERSON = 'That person is not in the directory.';
const NAME_THEM = 'Name the person.';
const NOT_STORED = 'The directory did not store that change.';
const BUSY = 'Another change to this registration is in progress. Try ' +
  'again.';

const LISTED: { [name: string]: boolean } = {
  pending: true,
  'pending-verification': true,
  'pending-approval': true,
  inactive: true
};

/**
 * The registration operations of `/admin-api` (#1395).
 */
class RegistrationApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, the body parser and the loaders
   */
  constructor(private readonly deps: RegistrationApiDeps) {
    deps.log.debug("Entering RegistrationApi.constructor().");
    deps.log.debug("Leaving RegistrationApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): RegistrationApiDeps {
    helpers.log.debug("Entering RegistrationApi.defaultDeps().");
    helpers.log.debug("Leaving RegistrationApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      audit: audit,
      now: function (): number {
        return Date.now();
      },
      loadJobs: function (): Json {
        return require('../common/registration_jobs');
      },
      loadLdap: function (): Json {
        return require('../ldap/ldap_server');
      },
      loadLinks: function (): Json {
        return require('../federation/federation_links');
      },
      loadFederation: function (): Json {
        return require('../federation/federation');
      },
      loadAdmin: function (): Json {
        return require('../admin-ui/admin');
      },
      lock: function (): Json {
        return RegistrationLock;
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   * @returns nothing
   */
  static wire(instance: RegistrationApi): void {
    helpers.log.debug("Entering RegistrationApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving RegistrationApi.wire().");
  }

  /**
   * A generalized time, UTC, second resolution.
   *
   * @param ms - milliseconds since the epoch
   * @returns the stamp
   */
  static generalized(ms: number): string {
    helpers.log.debug("Entering RegistrationApi.generalized().");
    const date = new Date(ms);
    const pad = function (value: number, width: number): string {
      return String(value).padStart(width, '0');
    };
    const stamp = pad(date.getUTCFullYear(), 4) +
      pad(date.getUTCMonth() + 1, 2) + pad(date.getUTCDate(), 2) +
      pad(date.getUTCHours(), 2) + pad(date.getUTCMinutes(), 2) +
      pad(date.getUTCSeconds(), 2) + 'Z';
    helpers.log.debug("Leaving RegistrationApi.generalized().");
    return stamp;
  }

  /**
   * How the person was created, from the stamp and the entry origin.
   *
   * @param entry - the directory entry, or null
   * @returns the origin sentence
   */
  static classify(entry: Json): string {
    helpers.log.debug("Entering RegistrationApi.classify().");
    const attrs = (entry && entry.attributes) || {};
    const stamp = String(DomainMap.fieldOf('PersonRecord',
      'provisionedBy', attrs) || '');
    let kind = 'other';
    if (stamp.indexOf('self-registration') === 0) {
      kind = 'self-registration';
    } else if (stamp.indexOf('federation:') === 0) {
      kind = 'federation provisioning';
    } else if (!stamp) {
      const origin = String((entry && entry.origin) || '');
      if (origin === 'console' || origin === 'api') {
        kind = 'administrative provisioning';
      } else if (origin === 'scim' || origin === 'authentication') {
        kind = 'other automated provisioning';
      }
    }
    helpers.log.debug("Leaving RegistrationApi.classify().");
    return kind;
  }

  /**
   * Sends a JSON body with `Cache-Control: no-store`.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body
   * @returns nothing
   */
  sendJson<R, S extends number>(res: R, status: S,
           body: IyaApi.AnswerOf<R, S>): void;
  sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.sendJson(). status=" + status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving RegistrationApi.sendJson().");
  }

  /**
   * One audit row. A throw here does not change the HTTP answer.
   *
   * @param action - the registration action
   * @param code - the error code, or empty on success
   * @param outcome - success or refused
   * @param username - the person
   * @param summary - the sentence
   * @param detail - the detail object
   * @returns nothing
   */
  private note(action: string, code: string, outcome: string,
               username: string, summary: string, detail: Json): void {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.note().");
    try {
      this.deps.audit.audit({
        action: action,
        actor: username || '',
        errorCode: code || '',
        outcome: outcome,
        protocol: 'Registration',
        channel: 'https',
        target: username || '',
        summary: summary,
        detail: detail || {}
      });
    } catch (e) {
      // The act already finished or already refused. Losing the row is
      // recorded here and does not become a second failure.
      log.debug("Caught in RegistrationApi.note(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving RegistrationApi.note().");
  }

  /**
   * Whether this caller may read. No caller is development, and is
   * allowed. A caller without admin:read is refused.
   *
   * @param res - the response
   * @returns whether the handler may continue
   */
  private reader(res: Json): boolean {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering RegistrationApi.reader().");
    const caller = res.locals && res.locals.apiCaller;
    if (!caller) {
      log.debug("Leaving RegistrationApi.reader(). Development.");
      return true;
    }
    const scopes = caller.scopes || [];
    if (scopes.indexOf('admin:read') >= 0) {
      log.debug("Leaving RegistrationApi.reader(). Allowed.");
      return true;
    }
    codes.mark(res, 'STS-API-0005');
    this.sendJson(res, HttpStatus.FORBIDDEN, {
      ok: false, error: 'forbidden',
      errors: ['This operation needs admin:read.']
    });
    log.debug("Leaving RegistrationApi.reader(). Refused.");
    return false;
  }

  /**
   * Whether this caller may write. No caller is development, and is
   * allowed. A caller without admin:write is refused.
   *
   * @param res - the response
   * @returns whether the handler may continue
   */
  private writer(res: Json): boolean {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering RegistrationApi.writer().");
    const caller = res.locals && res.locals.apiCaller;
    if (!caller) {
      log.debug("Leaving RegistrationApi.writer(). Development.");
      return true;
    }
    const scopes = caller.scopes || [];
    if (scopes.indexOf('admin:write') >= 0) {
      log.debug("Leaving RegistrationApi.writer(). Allowed.");
      return true;
    }
    codes.mark(res, 'STS-API-0005');
    this.sendJson(res, HttpStatus.FORBIDDEN, {
      ok: false, error: 'forbidden',
      errors: ['This operation needs admin:write.']
    });
    log.debug("Leaving RegistrationApi.writer(). Refused.");
    return false;
  }

  /**
   * A refusal. The code is marked and audited, and is not in the JSON.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param code - the error code
   * @param sentence - the sentence
   * @param action - the audit action
   * @param username - the person
   * @param detail - the detail
   * @returns nothing
   */
  private refused(res: Json, status: number, code: string,
                  sentence: string, action: string, username: string,
                  detail: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering RegistrationApi.refused(). " + code);
    this.note(action, code, 'refused', username, sentence, detail);
    codes.mark(res, code);
    this.sendJson(res, status, { ok: false, errors: [sentence] });
    log.debug("Leaving RegistrationApi.refused().");
  }

  /**
   * The page's settings block, or null when it cannot be loaded.
   *
   * @returns the block, or null
   */
  private settings(): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.settings().");
    let block: Json = null;
    try {
      block = this.deps.loadAdmin().configSettingsJson(PAGE);
    } catch (e) {
      // The list is still useful without the settings form. Omitting
      // the member is what the model allows; null is not.
      log.debug("Caught in RegistrationApi.settings(): " +
        ((e && e.message) || e));
      block = null;
    }
    if (!block || !block.groups) {
      log.debug("Leaving RegistrationApi.settings(). None.");
      return null;
    }
    log.debug("Leaving RegistrationApi.settings().");
    return block;
  }

  /**
   * The directory entry, or null when it cannot be read.
   *
   * @param username - the person
   * @returns the entry, or null
   */
  private personOf(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.personOf().");
    let entry: Json = null;
    try {
      entry = this.deps.loadLdap().existingUserEntry(username);
    } catch (e) {
      log.debug("Caught in RegistrationApi.personOf(): " +
        ((e && e.message) || e));
      entry = null;
    }
    log.debug("Leaving RegistrationApi.personOf().");
    return entry;
  }

  /**
   * People waiting, capped for display, with a count of every match.
   *
   * @returns the answer
   */
  async pending(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.pending().");
    const counts: Json = {
      pending: 0,
      'pending-verification': 0,
      'pending-approval': 0,
      inactive: 0
    };
    const people: Json[] = [];
    const jobs = this.deps.loadJobs();
    await jobs.scanHolders('stsregistrationstatus',
      (row: Json): boolean => {
        const status = String(row && row.status || '');
        if (LISTED[status] !== true) {
          return true;
        }
        counts[status] += 1;
        if (people.length >= DISPLAY_CAP) {
          return true;
        }
        const id = String(row.id || '');
        const entry = this.personOf(id);
        const attrs = (entry && entry.attributes) || {};
        let mail = String(DomainMap.fieldOf('User', 'email', attrs) ||
          '');
        if (!mail) {
          mail = String(row.mail || '');
        }
        people.push({
          username: id,
          status: status,
          mail: mail,
          origin: RegistrationApi.classify(entry)
        });
        return true;
      });
    const answer: Json = { ok: true, people: people, counts: counts };
    const settings = this.settings();
    if (settings) {
      answer.settings = settings;
    }
    log.debug("Leaving RegistrationApi.pending().");
    return answer;
  }

  /**
   * Federation links, capped. The scan's accept is the side effect.
   *
   * @returns `{ ok, rows }`
   */
  async links(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.links().");
    const rows: Json[] = [];
    let ldap: Json = null;
    let linkLib: Json = null;
    try {
      ldap = this.deps.loadLdap();
      linkLib = this.deps.loadLinks();
    } catch (e) {
      log.debug("Caught in RegistrationApi.links(): " +
        ((e && e.message) || e));
      log.debug("Leaving RegistrationApi.links(). No directory.");
      return { ok: true, rows: rows };
    }
    if (!ldap || typeof ldap.passkeyScanAsync !== 'function') {
      log.debug("Leaving RegistrationApi.links(). No scan.");
      return { ok: true, rows: rows };
    }
    let after = '';
    let done = false;
    while (!done && rows.length < DISPLAY_CAP) {
      const batch: Json[] = [];
      let page: Json = {};
      page = await ldap.passkeyScanAsync({
        attribute: 'federationlink', after: after, readLimit: 50,
        wanted: 50,
        rowOf: function (stored: Json): Json {
          const attrs = (stored && stored.attributes) || {};
          return {
            id: String(ldap.usernameOfEntry(stored) || ''),
            values: (DomainMap.fieldOf('PersonRecord', 'federationLink',
              attrs) || []).slice()
          };
        },
        accept: function (one: Json): boolean {
          if (one && one.id) {
            batch.push(one);
          }
          return true;
        }
      }) || {};
      for (let i = 0; i < batch.length; i += 1) {
        const values = batch[i].values || [];
        for (let j = 0; j < values.length; j += 1) {
          if (rows.length >= DISPLAY_CAP) {
            break;
          }
          const parsed = linkLib.parse(values[j]) || {};
          rows.push({
            username: String(batch[i].id || ''),
            relationship: String(parsed.relationship || ''),
            subject: String(parsed.subject || ''),
            value: String(values[j] || '')
          });
        }
      }
      const read = Number(page.read) || 0;
      const next = String(page.next || '');
      if (page.done === true || read === 0 || next === after) {
        done = true;
      } else {
        after = next;
      }
    }
    log.debug("Leaving RegistrationApi.links(). " + rows.length);
    return { ok: true, rows: rows };
  }

  /**
   * Approves or activates one person, or refuses the act. The decision is
   * made under the person's registration lock, on the entry read again
   * there, and written compare-and-set (#1395's review, blocker 6): the
   * expiry job, a mail proof or a second administrator may have changed
   * the person since the page was drawn.
   *
   * @param res - the response
   * @param body - the parsed body
   * @returns a promise settled once the answer is sent
   */
  async approve(res: Json, body: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.approve().");
    const username = String(body && body.username || '').trim();
    if (!username) {
      this.refused(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
        NAME_THEM, 'registration.approve', '', {});
      log.debug("Leaving RegistrationApi.approve(). No name.");
      return;
    }
    const self = this;
    const verdict = await this.deps.lock().withLock(username,
      function (): Json {
        return self.decide(username, 'approve');
      });
    this.answer(res, verdict, username, 'registration.approve',
      'The registration was approved.');
    log.debug("Leaving RegistrationApi.approve().");
  }

  /**
   * Rejects a non-terminal registration, under the same lock and with the
   * same compare-and-set as approve().
   *
   * @param res - the response
   * @param body - the parsed body
   * @returns a promise settled once the answer is sent
   */
  async reject(res: Json, body: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.reject().");
    const username = String(body && body.username || '').trim();
    if (!username) {
      this.refused(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
        NAME_THEM, 'registration.reject', '', {});
      log.debug("Leaving RegistrationApi.reject(). No name.");
      return;
    }
    const self = this;
    const verdict = await this.deps.lock().withLock(username,
      function (): Json {
        return self.decide(username, 'reject');
      });
    this.answer(res, verdict, username, 'registration.reject',
      'The registration was rejected.');
    log.debug("Leaving RegistrationApi.reject().");
  }

  /**
   * The act, the lock held: read the person again, decide, write
   * compare-and-set. Sends nothing.
   *
   * @param username - the person
   * @param act - approve or reject
   * @returns `{ ok: true, status }`, or `{ ok: false, http, code,
   *   sentence, detail }`
   */
  decide(username: string, act: string): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.decide(). " + act);
    const entry = this.personOf(username);
    if (!entry) {
      log.debug("Leaving RegistrationApi.decide(). Missing.");
      return { ok: false, http: HttpStatus.NOT_FOUND, code: 'STS-LDAP-0013',
               sentence: NO_PERSON, detail: {} };
    }
    const attrs = entry.attributes || {};
    const status = String(DomainMap.fieldOf('PersonRecord',
      'registrationStatus', attrs) || '');
    let next = '';
    if (act === 'approve') {
      const mail = String(DomainMap.fieldOf('PersonRecord', 'mailVerified',
        attrs) || '').trim();
      if (status === 'pending') {
        next = mail ? 'active' : 'pending-verification';
      } else if (status === 'pending-approval' || status === 'inactive') {
        next = 'active';
      }
    } else if (LISTED[status] === true) {
      next = 'rejected';
    }
    if (!next) {
      log.debug("Leaving RegistrationApi.decide(). Not waiting.");
      return { ok: false, http: HttpStatus.CONFLICT, code: 'STS-SREG-0028',
               sentence: NOT_WAITING, detail: { status: status } };
    }
    const written = this.writeStatus(username, next, act === 'approve',
      status);
    if (!written || written.ok === false) {
      const changed = !!(written && written.changed);
      log.debug("Leaving RegistrationApi.decide(). " +
        (changed ? 'Changed meanwhile.' : 'Not stored.'));
      return changed
        ? { ok: false, http: HttpStatus.CONFLICT, code: 'STS-SREG-0028',
            sentence: NOT_WAITING, detail: { status: written.status } }
        : { ok: false, http: HttpStatus.CONFLICT, code: 'STS-SREG-0015',
            sentence: NOT_STORED, detail: { status: next } };
    }
    log.debug("Leaving RegistrationApi.decide().");
    return { ok: true, status: next };
  }

  /**
   * Sends what decide() answered, or the lock's refusal.
   *
   * @param res - the response
   * @param verdict - decide()'s answer, or withLock()'s `{ locked }`
   * @param username - the person
   * @param action - the audit action
   * @param done - the success sentence
   * @returns nothing
   */
  private answer(res: Json, verdict: Json, username: string,
                 action: string, done: string): void {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.answer().");
    const v = verdict || {};
    if (v.locked) {
      // Another act holds this person, or the claim store cannot be
      // asked. Nothing was written.
      this.refused(res, HttpStatus.CONFLICT, 'STS-SREG-0015', BUSY,
        action, username, { lock: String(v.locked) });
      log.debug("Leaving RegistrationApi.answer(). Locked.");
      return;
    }
    if (v.ok !== true) {
      // error-code: none — refused() marks the code decide() chose
      this.refused(res, v.http || HttpStatus.CONFLICT,
        v.code || 'STS-SREG-0015', v.sentence || NOT_STORED, action,
        username, v.detail || {});
      log.debug("Leaving RegistrationApi.answer(). Refused.");
      return;
    }
    this.note(action, '', 'success', username, done, { status: v.status });
    this.sendJson(res, HttpStatus.OK, { ok: true, message: done });
    log.debug("Leaving RegistrationApi.answer().");
  }

  /**
   * Writes a status the enum allows. Approval also stamps the time.
   *
   * @param username - the person
   * @param status - the next status
   * @param approve - whether to stamp the approval time
   * @param read - the status decide() read, compared before the write
   * @returns the directory's result, or null
   */
  private writeStatus(username: string, status: string,
                      approve: boolean, read: string): Json {
    const { log } = this.deps;
    log.debug("Entering RegistrationApi.writeStatus().");
    const facts: Json = { status: status, expectStatus: read };
    if (approve) {
      facts.approvedAt = RegistrationApi.generalized(this.deps.now());
    }
    let written: Json = null;
    try {
      written = this.deps.loadLdap().setRegistrationFacts(username, facts);
    } catch (e) {
      log.debug("Caught in RegistrationApi.writeStatus(): " +
        ((e && e.message) || e));
      written = null;
    }
    log.debug("Leaving RegistrationApi.writeStatus().");
    return written;
  }

  /**
   * Revokes one link through the federation writer, so the change notes
   * stay. A missing person and a missing link keep the directory's codes.
   *
   * @param res - the response
   * @param body - the parsed body
   * @returns nothing
   */
  revoke(res: Json, body: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering RegistrationApi.revoke().");
    const username = String(body && body.username || '').trim();
    const value = String(body && body.value || '').trim();
    if (!username || !value) {
      this.refused(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
        'Name the person and the link.', 'registration.unlink',
        username, { via: 'admin' });
      log.debug("Leaving RegistrationApi.revoke(). Incomplete.");
      return;
    }
    let written: Json = null;
    try {
      written = this.deps.loadFederation().writeFederationLink(username,
        value, false, { via: 'admin' });
    } catch (e) {
      log.debug("Caught in RegistrationApi.revoke(): " +
        ((e && e.message) || e));
      written = null;
    }
    const code = codes.codeOf(written);
    if (code === 'STS-FED-0104') {
      this.refused(res, HttpStatus.NOT_FOUND, 'STS-FED-0104',
        NO_PERSON, 'registration.unlink', username, { via: 'admin' });
      log.debug("Leaving RegistrationApi.revoke(). No person.");
      return;
    }
    if (code === 'STS-FED-0108') {
      this.refused(res, HttpStatus.CONFLICT, 'STS-FED-0108',
        'That link is not on this person.', 'registration.unlink',
        username, { via: 'admin' });
      log.debug("Leaving RegistrationApi.revoke(). Not carried.");
      return;
    }
    if (!written || written.ok === false) {
      const marked = code || 'STS-SREG-0015';
      this.refused(res, HttpStatus.CONFLICT, marked, NOT_STORED,
        'registration.unlink', username, { via: 'admin' });
      log.debug("Leaving RegistrationApi.revoke(). Not stored.");
      return;
    }
    this.note('registration.unlink', '', 'success', username,
      'An administrator revoked a link.', { via: 'admin' });
    this.sendJson(res, HttpStatus.OK, { ok: true,
      message: 'That link was revoked.' });
    log.debug("Leaving RegistrationApi.revoke().");
  }

  /**
   * Refuses an action this resource does not have, naming the ones it does
   * (#3064): the sentence every `/:action` row writes, which the parity
   * checks read.
   *
   * @param res - the response
   * @param asked - the action asked for
   * @param known - the sentence naming the known actions
   * @returns nothing
   */
  unknownAction(res: Json, asked: string, known: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering RegistrationApi.unknownAction().");
    codes.mark(res, 'STS-SREG-0049');
    this.sendJson(res, HttpStatus.BAD_REQUEST, { ok: false,
      errors: ['Unknown action "' + asked + '". ' + known] });
    log.debug("Leaving RegistrationApi.unknownAction().");
  }

  /**
   * The five operations.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering RegistrationApi.buildRoutes().");
    const failed = function (res: Json, e: Json): void {
      log.debug("Entering failed().");
      // The scan threw. The page is told the directory could not be
      // read. The code is on the response, not in the JSON.
      log.debug("Caught in failed(): " + ((e && e.message) || e));
      codes.mark(res, 'STS-SREG-0015');
      self.sendJson(res, HttpStatus.INTERNAL_SERVER_ERROR, {
        ok: false, errors: ['The directory could not be read.']
      });
      log.debug("Leaving failed().");
    };
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE + '/pending',
        tag: 'Directory', operationId: 'getRegistrationPending',
        mirrors: 'GET /admin/registration',
        handler: function (req, res): void {
          void req;
          if (!self.reader(res)) {
            return;
          }
          self.pending().then(function (view: Json): void {
            self.sendJson(res, HttpStatus.OK, view);
          }, function (e: Json): void {
            failed(res, e);
          });
        } },
      // TWO ACTIONS ON ONE ROW (#3064): `/:action`, as every other family's
      // actions are, so an unknown action is refused 400 with the sentence
      // naming the two (`tests/protocol/sts_admin_api_operations.js` reads
      // it) rather than falling through to Express's 404.
      ApiRows.actions({ method: 'POST', route: BASE + '/:action',
        tag: 'Directory', mirrors: 'POST /admin/registration',
        handler: function (req, res): void {
          const asked = String((req.params && req.params.action) || '');
          if (asked !== 'approve' && asked !== 'reject') {
            self.unknownAction(res, asked, 'There are two: approve, reject.');
            return;
          }
          if (!self.writer(res)) {
            return;
          }
          const body = parseBody(req) || {};
          const act = asked === 'approve' ? self.approve(res, body)
            : self.reject(res, body);
          act.then(function (): void {
            return;
          }, function (e: Json): void {
            failed(res, e);
          });
        },
        actions: [
          { action: 'approve', operationId: 'postRegistrationApprove' },
          { action: 'reject', operationId: 'postRegistrationReject' }
        ] }),
      { method: 'GET', path: BASE + '/links',
        tag: 'Directory', operationId: 'getRegistrationLinks',
        mirrors: 'GET /admin/registration',
        handler: function (req, res): void {
          void req;
          if (!self.reader(res)) {
            return;
          }
          self.links().then(function (view: Json): void {
            self.sendJson(res, HttpStatus.OK, view);
          }, function (e: Json): void {
            failed(res, e);
          });
        } },
      // One action, on a row of its own for `/:action`'s reason above.
      ApiRows.actions({ method: 'POST', route: BASE + '/links/:action',
        tag: 'Directory', mirrors: 'POST /admin/registration',
        handler: function (req, res): void {
          const asked = String((req.params && req.params.action) || '');
          if (asked !== 'revoke') {
            self.unknownAction(res, asked, 'The one is: revoke.');
            return;
          }
          if (!self.writer(res)) {
            return;
          }
          self.revoke(res, parseBody(req) || {});
        },
        actions: [
          { action: 'revoke', operationId: 'postRegistrationLinksRevoke' }
        ] })
    ];
    log.debug("Leaving RegistrationApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<RegistrationApi>(
  'mgmt-api/registration_api',
  () => new RegistrationApi(RegistrationApi.defaultDeps()),
  RegistrationApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Directory → Registration's management API (#1395). It registers no
 * route: the management API spreads `ROUTES` into its table.
 *
 * @namespace
 */
export = {
  RegistrationApi: RegistrationApi,
  installInstance: (instance: RegistrationApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
