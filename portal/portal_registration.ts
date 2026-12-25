// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: portal_registration.ts
//
// ===========================================================================
// SELF-SERVICE FOR A PERSON WHO ALREADY HAS AN ACCOUNT (#1395).
//
// One provider, inserted in account-api's PROVIDERS immediately before
// account_transactions. The person is the account:manage token's subject.
// No operation reads a username from the body. Existing portal pages are
// not in this file and are not gated by these switches.
//
// A switch that is off is HTTP 403 "Registration is not available." The
// sentence does not say which child is off. Anonymous registration is
// authn/registration.ts. This file does not create a person and does not
// start a session.
//
// Unlink requires identityLinking and authenticationManagement. Removing
// a password or a passkey requires authenticationManagement only, and is
// refused when it would be the last way in (STS-SREG-0018), the same rule
// as the portal's disconnect. Totp is not a way in.
//
// Deletion writes stsDeletionRequestedAt and disables the account. The
// HTTP request does not delete. The retention job does, later.
//
// Profile names have to be in RegistrationPolicy.creatableNames(). A name
// outside that list is STS-SREG-0010. A store refusal of an allowed name
// is STS-SREG-0015. Marketing withdrawal appends one line and does not
// delete the earlier acceptance.
//
// THE HOSTED PAGE (#1395 phase 3): `GET /account-api/self-service` is the
// view `/portal/self-service` is drawn from (`selfServiceView()`), a 200
// that offers nothing while the master switch is off, and `POST
// .../export` answers the export as a file the portal saves. Every form
// on the page posts to one of the operations below; `portal/CLAUDE.md`,
// *`/portal/self-service`*, argues the rest.
//
// IN THE PERSON'S LANGUAGE (#1395, rcbj 2026-12-19): every answer's
// sentence is `portalSelfService.say.*` through the portal's translator,
// as the other portal operations answer (`say()`); an audit row's note
// stays English. An attribute value's refusal too (rcbj, 2026-12-19): the
// editor library names the rule it applied, and the sentence is
// `say.editor.<rule>`.
//
// MARKETING BOTH WAYS (rcbj, 2026-12-19): an opt-in beside the withdrawal
// (`acceptMarketing()`), each a versioned line appended under the person's
// registration lock, a change to what is already their choice writing
// nothing (`marketingChange()`).
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import ModelZod = require('../common/model_zod');
import RegistrationPolicy = require('../common/registration_policy');
import DomainMap = require('../common/domain_map');
import RedirectNotice = require('../common/redirect_notice');
import HttpStatus = require('../common/http_status');
import RegistrationLock = require('../common/registration_lock');
import SecurityRoster = require('../common/security_roster');
import ProtectedFields = require('../common/protected_fields');
import DirectorySecrets = require('../ldap/directory_secrets');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const UNAVAILABLE = 'Registration is not available.';
const NOT_STORED = 'The directory did not store that change.';
const ROSTER_CLAIMED = 'Another change to who holds the Security ' +
  'Administrator role was being made; nothing was changed.';
const LAST_SECURITY_ADMINISTRATOR = 'The last Security Administrator of ' +
  'the realm who can sign in may not close their own account.';
const FIELD = 'That field cannot be set.';
const NOT_YOURS = 'That session is not one of yours.';
const DELETED = 'Deletion was requested. This account is disabled, and ' +
  'removal waits for the retention period.';
const EXPORT_FILE = 'account-export.json';

const PROFILE_BODY = ModelZod.body('account', 'postSelfServiceProfile');
const REMOVE_BODY = ModelZod.body('account',
  'postSelfServiceMechanismsRemove');
const UNLINK_BODY = ModelZod.body('account', 'postSelfServiceLinksUnlink');
const LINK_BODY = ModelZod.body('account', 'postSelfServiceLinksStart');
const DELETE_BODY = ModelZod.body('account', 'postSelfServiceDeletion');
const MARKET_BODY = ModelZod.body('account',
  'postSelfServiceMarketingWithdraw');
const MARKET_ACCEPT_BODY = ModelZod.body('account',
  'postSelfServiceMarketingAccept');
const SESSION_BODY = ModelZod.body('account', 'postSelfServiceSessionsEnd');

// Names an export must not carry BESIDE the directory's own list of secret
// attributes (`ldap/directory_secrets.ts`), which is asked first: a new
// credential attribute is listed there and nowhere here. Compared in lower
// case.
const SECRET: { [name: string]: boolean } = {
  userpassword: true,
  pwdhistory: true,
  stsbackupcodes: true,
  stsoathtoken: true,
  stsyubiotptoken: true,
  stswebauthncredential: true,
  krbprincipalkey: true,
  krb5key: true,
  userpkcs12: true,
  stsmailverifytoken: true,
  federationlink: true
};

interface PortalRegistrationDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  policy: typeof RegistrationPolicy;
  now(): number;
  directory(): Json;
  credentials(): Json;
  editor(): Json;
  federation(): Json;
  federationSp(): Json;
  connected(): Json;
  accountState(): Json;
  authn(): Json;
  links(): Json;
}

/**
 * The self-service account operations (#1395).
 */
class PortalRegistration {
  /**
   * Builds the module over its dependencies.
   *
   * @param deps - the modules the operations read and write through
   */
  constructor(private readonly deps: PortalRegistrationDeps) {
    deps.log.debug("Entering PortalRegistration.constructor().");
    deps.log.debug("Leaving PortalRegistration.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): PortalRegistrationDeps {
    helpers.log.debug("Entering PortalRegistration.defaultDeps().");
    helpers.log.debug("Leaving PortalRegistration.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      audit: audit,
      policy: RegistrationPolicy,
      now: function (): number {
        return Date.now();
      },
      directory: function (): Json {
        helpers.log.debug("Entering directory().");
        helpers.log.debug("Leaving directory().");
        return require('../ldap/ldap_server');
      },
      credentials: function (): Json {
        helpers.log.debug("Entering credentials().");
        helpers.log.debug("Leaving credentials().");
        return require('../common/credentials');
      },
      editor: function (): Json {
        helpers.log.debug("Entering editor().");
        helpers.log.debug("Leaving editor().");
        return require('../ldap/person_editor');
      },
      federation: function (): Json {
        helpers.log.debug("Entering federation().");
        helpers.log.debug("Leaving federation().");
        return require('../federation/federation');
      },
      federationSp: function (): Json {
        helpers.log.debug("Entering federationSp().");
        helpers.log.debug("Leaving federationSp().");
        return require('../federation/federation_sp');
      },
      connected: function (): Json {
        helpers.log.debug("Entering connected().");
        helpers.log.debug("Leaving connected().");
        return require('./portal_connected_accounts');
      },
      accountState: function (): Json {
        helpers.log.debug("Entering accountState().");
        helpers.log.debug("Leaving accountState().");
        return require('../common/account_state');
      },
      authn: function (): Json {
        helpers.log.debug("Entering authn().");
        helpers.log.debug("Leaving authn().");
        return require('../authn/authn');
      },
      links: function (): Json {
        helpers.log.debug("Entering links().");
        helpers.log.debug("Leaving links().");
        return require('../federation/federation_links');
      }
    };
  }

  /**
   * UTC generalized time, YYYYMMDDHHMMSSZ.
   *
   * @param ms - milliseconds since the epoch
   * @returns the stamp
   */
  static generalized(ms: number): string {
    helpers.log.debug("Entering PortalRegistration.generalized().");
    const date = new Date(ms);
    const pad = function (value: number, width: number): string {
      return String(value).padStart(width, '0');
    };
    const stamp = pad(date.getUTCFullYear(), 4) +
      pad(date.getUTCMonth() + 1, 2) + pad(date.getUTCDate(), 2) +
      pad(date.getUTCHours(), 2) + pad(date.getUTCMinutes(), 2) +
      pad(date.getUTCSeconds(), 2) + 'Z';
    helpers.log.debug("Leaving PortalRegistration.generalized().");
    return stamp;
  }

  /**
   * Whether a stored attribute name is a secret or a sealed credential.
   *
   * @param name - the attribute
   * @returns true when an export must omit it
   */
  static secretName(name: string): boolean {
    helpers.log.debug("Entering PortalRegistration.secretName().");
    const key = String(name || '').toLowerCase();
    const secret = DirectorySecrets.isSecret(key) || SECRET[key] === true ||
      key.indexOf('password') >= 0 || key.indexOf('secret') >= 0 ||
      key.indexOf('privatekey') >= 0 || key.indexOf('verifytoken') >= 0 ||
      key.indexOf('backupcode') >= 0;
    helpers.log.debug("Leaving PortalRegistration.secretName(). " + secret);
    return secret;
  }

  /**
   * One audit row. A throw here does not change the HTTP answer.
   *
   * @param action - the registration action
   * @param code - the error code, or empty on success
   * @param outcome - success or refused
   * @param username - the actor
   * @param summary - the sentence
   * @param detail - the detail object
   * @returns nothing
   */
  private note(action: string, code: string, outcome: string,
               username: string, summary: string, detail: Json): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.note().");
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
      log.debug("Caught in PortalRegistration.note(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving PortalRegistration.note().");
  }

  /**
   * Whether the switch product allows the operation.
   *
   * @param operation - the policy operation
   * @returns whether it does
   */
  private allowed(operation: string): boolean {
    const { log, policy } = this.deps;
    log.debug("Entering PortalRegistration.allowed().");
    const on = policy.allowed(policy.switches(), operation) === true;
    log.debug("Leaving PortalRegistration.allowed(). " + on);
    return on;
  }

  /**
   * Refuses when the product is off. The sentence does not name the child.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param operation - the policy operation
   * @returns whether the handler may continue
   */
  private open(ctx: AccountContext, res: Json, caller: AccountCaller,
               operation: string): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.open(). " + operation);
    if (this.allowed(operation)) {
      log.debug("Leaving PortalRegistration.open(). Allowed.");
      return true;
    }
    this.note('registration.refuse', 'STS-SREG-0001', 'refused',
      caller.username, UNAVAILABLE, { operation: operation });
    ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0001',
      this.say(ctx, caller, 'unavailable'));
    log.debug("Leaving PortalRegistration.open(). Off.");
    return false;
  }

  /**
   * The person's mechanisms, or null when they cannot be read.
   *
   * @param username - the person
   * @returns the mechanisms, or null
   */
  private mechanisms(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.mechanisms().");
    let held: Json = null;
    try {
      held = this.deps.credentials().mechanismsFor(username);
    } catch (e) {
      // Fail closed. A removal that cannot see the other ways in does
      // not remove anything.
      log.debug("Caught in PortalRegistration.mechanisms(): " +
        ((e && e.message) || e));
      held = null;
    }
    log.debug("Leaving PortalRegistration.mechanisms().");
    return held;
  }

  /**
   * Whether any enabled signing relationship is still linked.
   *
   * @param username - the person
   * @returns whether one is
   */
  private signingLink(username: string): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.signingLink().");
    let links: Json[] = [];
    try {
      links = this.deps.connected().linksOf(username) || [];
    } catch (e) {
      log.debug("Caught in PortalRegistration.signingLink(): " +
        ((e && e.message) || e));
      log.debug("Leaving PortalRegistration.signingLink(). Unread.");
      return false;
    }
    const federation = this.deps.federation();
    const found = links.some(function (one: Json): boolean {
      const record = federation.get(one.relationship);
      return !!record && record.fedRole === 'service-provider' &&
        federation.signsIn(record) && federation.isEnabled(record);
    });
    log.debug("Leaving PortalRegistration.signingLink(). " + found);
    return found;
  }

  /**
   * Whether a password or a passkey removal would leave a way in.
   *
   * @param username - the person
   * @param kind - password or passkey
   * @param id - the passkey id, when kind is passkey
   * @returns whether another way remains
   */
  private keepsWay(username: string, kind: string, id: string): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.keepsWay().");
    const held = this.mechanisms(username);
    if (!held) {
      log.debug("Leaving PortalRegistration.keepsWay(). Unread.");
      return false;
    }
    let password = !!held.password;
    let keys = Number(held.primaryKeys) || 0;
    if (kind === 'password') {
      password = false;
    }
    if (kind === 'passkey') {
      const match = (held.keys || []).filter(function (one: Json): boolean {
        return String(one && one.credentialId || '') === id;
      })[0];
      if (match && !match.possiblyReplacedBy && keys > 0) {
        keys -= 1;
      }
    }
    const kept = password || keys > 0 || this.signingLink(username);
    log.debug("Leaving PortalRegistration.keepsWay(). " + kept);
    return kept;
  }

  /**
   * The last-mechanism refusal, in the portal's own sentence.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @returns nothing
   */
  private lastWay(ctx: AccountContext, res: Json,
                  caller: AccountCaller): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.lastWay().");
    const sentence = ctx.translatorFor(caller.username)
      .text('portalConnectedAccounts.onlyWayIn');
    this.note('registration.unlink', 'STS-SREG-0018', 'refused',
      caller.username, sentence, {});
    ctx.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0018', sentence);
    log.debug("Leaving PortalRegistration.lastWay().");
  }

  /**
   * A store refusal of a change the policy allowed.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param action - the audit action
   * @returns nothing
   */
  private notStored(ctx: AccountContext, res: Json, caller: AccountCaller,
                    action: string): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.notStored().");
    this.note(action, 'STS-SREG-0015', 'refused', caller.username,
      NOT_STORED, {});
    ctx.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015',
      this.say(ctx, caller, 'notStored'));
    log.debug("Leaving PortalRegistration.notStored().");
  }

  /**
   * Writes the profile attributes the person may edit, all or none.
   *
   * The list is RegistrationPolicy.selfEditableNames(): what a person
   * asserts about themselves. employeeType, employeeNumber, title,
   * departmentNumber and the rest are claim sources a relying party
   * authorizes on, so they are refused here (#1395's review). Every value
   * is checked by the editor's rules BEFORE the first write, and a write
   * that fails puts back what the earlier ones replaced, so a refusal
   * leaves the profile as it was.
   *
   * @param ctx - the account API helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  async updateProfile(ctx: AccountContext, req: Json, res: Json,
                      caller: AccountCaller, body: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.updateProfile().");
    void req;
    if (!this.open(ctx, res, caller, 'updateRegistrationProfile')) {
      log.debug("Leaving PortalRegistration.updateProfile(). Off.");
      return;
    }
    const who = caller.username;
    const allow = this.deps.policy.selfEditableNames();
    const bag = body && body.attributes;
    if (!allow || !bag || typeof bag !== 'object' || Array.isArray(bag)) {
      this.note('registration.refuse', 'STS-SREG-0010', 'refused', who,
        FIELD, {});
      ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0010',
        this.say(ctx, caller, 'field'));
      log.debug("Leaving PortalRegistration.updateProfile(). No allowlist.");
      return;
    }
    const names = Object.keys(bag);
    if (!names.length) {
      ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
        this.say(ctx, caller, 'nameAttribute'));
      log.debug("Leaving PortalRegistration.updateProfile(). Empty.");
      return;
    }
    const editor = this.deps.editor();
    const wanted: { name: string; values: string[] }[] = [];
    const seenNames: { [lower: string]: boolean } = {};
    for (let i = 0; i < names.length; i += 1) {
      const name = String(names[i] || '').trim().toLowerCase();
      if (!name || allow.indexOf(name) < 0) {
        this.note('registration.refuse', 'STS-SREG-0010', 'refused', who,
          FIELD, { attribute: name });
        ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0010',
          this.say(ctx, caller, 'field'));
        log.debug("Leaving PortalRegistration.updateProfile(). Forbidden.");
        return;
      }
      if (seenNames[name]) {
        ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
          this.say(ctx, caller, 'namedTwice', { name: name }));
        log.debug("Leaving PortalRegistration.updateProfile(). Twice.");
        return;
      }
      seenNames[name] = true;
      const raw = bag[names[i]];
      const list = Array.isArray(raw) ? raw : [raw];
      const values: string[] = [];
      for (let j = 0; j < list.length; j += 1) {
        if (typeof list[j] !== 'string') {
          ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
            this.say(ctx, caller, 'notText', { name: name }));
          log.debug("Leaving PortalRegistration.updateProfile(). Shape.");
          return;
        }
        if (String(list[j]).trim() !== '') {
          values.push(String(list[j]));
        }
      }
      // EVERY VALUE IS CHECKED BEFORE ANY IS WRITTEN: a refusal of the
      // third attribute must not leave the first two changed.
      let checked: Json = null;
      try {
        checked = editor.checkCreateValues(name, values);
      } catch (e) {
        // A check that throws refuses the whole change, as a bad value.
        log.debug("Caught in PortalRegistration.updateProfile(): " +
          ((e && e.message) || e));
        checked = { error: 'The field "' + name + '" could not be checked.',
                    reason: { key: 'unchecked', params: { name: name } } };
      }
      if (!checked || checked.error !== undefined) {
        // THE EDITOR'S REFUSAL IN THE PERSON'S LANGUAGE (rcbj, 2026-12-19):
        // the library names the rule it applied (`reason`), and the
        // sentence is `portalSelfService.say.editor.<key>`. Its English
        // stays on the audit row, as every note here is English; a refusal
        // with no reason is ours, `say.field`.
        const reason = checked && checked.reason;
        const sentence = reason &&
            PortalRegistration.EDITOR_REASONS.indexOf(reason.key) >= 0
          ? this.say(ctx, caller, 'editor.' + reason.key, reason.params)
          : this.say(ctx, caller, 'field');
        this.note('registration.refuse', 'STS-SREG-0005', 'refused', who,
          checked && checked.error ? String(checked.error) : sentence,
          { attribute: name });
        ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', sentence);
        log.debug("Leaving PortalRegistration.updateProfile(). Value.");
        return;
      }
      wanted.push({ name: String(checked.name || name),
                    values: (checked.values || []).map(String) });
    }
    // A PROTECTED FIELD (#2971): a person's uid, cn and sn are updated only
    // by a principal holding ADMIN_WRITE, which a person editing their own
    // profile holds only as an administrator. Refused before any write, in
    // so many words, rather than as the directory's refusal of the first.
    // A form that sends a protected field back unchanged changes nothing,
    // and is not refused for it.
    const protectedNames = ProtectedFields.namesOfObject('person');
    const held = this.profileValues(who, wanted.map(function (one) {
      return one.name;
    }));
    const unchanged = function (one: { name: string; values: string[] }):
        boolean {
      const norm = function (list: string[]): string {
        return JSON.stringify(list.map(function (v) {
          return String(v).toLowerCase();
        }).sort());
      };
      return norm(held[one.name] || []) === norm(one.values);
    };
    const touched = wanted.filter(function (one) {
      return protectedNames.indexOf(one.name.toLowerCase()) >= 0 &&
        !unchanged(one);
    }).map(function (one) {
      return one.name.toLowerCase();
    });
    const principal = ProtectedFields.principal();
    if (touched.length &&
        !(principal && ProtectedFields.holds(principal))) {
      const sentence = 'Your ' + touched.join(', ') + ' cannot be changed ' +
        'here: ' + (touched.length > 1 ? 'they are protected fields' :
                                         'it is a protected field') +
        ', which only an administrator may change. Ask one.';
      this.note('registration.refuse', 'STS-SREG-0048', 'refused', who,
        sentence, { attribute: touched.join(',') });
      ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0048', sentence);
      log.debug("Leaving PortalRegistration.updateProfile(). Protected.");
      return;
    }
    // UNDER THE PERSON'S REGISTRATION LOCK (#1395's review, round two):
    // the values read for a put-back and the writes are one act, so a
    // put-back cannot restore over another self-service edit, an approve
    // or a job that ran between them. The lock is given back after the
    // directory commit.
    const self = this;
    const stored = await RegistrationLock.withLock(who,
      async function (): Promise<Json> {
        const before = self.profileValues(who, wanted.map(function (one) {
          return one.name;
        }));
        const done: { name: string; values: string[] }[] = [];
        for (let k = 0; k < wanted.length; k += 1) {
          let written: Json = null;
          try {
            written = await editor.replaceValues(who, wanted[k].name,
              wanted[k].values, null,
              { actor: who, via: 'the user portal' });
          } catch (e) {
            log.debug("Caught in PortalRegistration.updateProfile(): " +
              ((e && e.message) || e));
            written = null;
          }
          if (!written || written.ok === false) {
            await self.putBack(who, done, before);
            return { ok: false };
          }
          done.push(wanted[k]);
        }
        return { ok: true };
      });
    if (!stored || stored.ok !== true) {
      this.notStored(ctx, res, caller, 'registration.refuse');
      log.debug("Leaving PortalRegistration.updateProfile(). Not stored.");
      return;
    }
    ctx.json(res, HttpStatus.OK, { ok: true,
      message: this.say(ctx, caller, 'profileUpdated') });
    log.debug("Leaving PortalRegistration.updateProfile().");
  }

  /**
   * The values the named attributes hold now, by their editor spelling.
   *
   * @param who - the person
   * @param names - the attributes
   * @returns name → values; an attribute not held maps to []
   */
  private profileValues(who: string, names: string[]):
      { [name: string]: string[] } {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.profileValues().");
    const out: { [name: string]: string[] } = {};
    let attrs: Json = {};
    try {
      const located = this.deps.directory().locateEntry(who);
      attrs = (located && located.stored && located.stored.attributes) || {};
    } catch (e) {
      // Nothing read means nothing to put back but emptiness. The write
      // itself still checks the entry.
      log.debug("Caught in PortalRegistration.profileValues(): " +
        ((e && e.message) || e));
      attrs = {};
    }
    names.forEach(function (name) {
      const held = attrs[name.toLowerCase()];
      out[name] = Array.isArray(held) ? held.map(String) : [];
    });
    log.debug("Leaving PortalRegistration.profileValues().");
    return out;
  }

  /**
   * Puts back what an incomplete profile write replaced. Best effort: a
   * put-back that fails is logged, and the person is told nothing was
   * stored either way.
   *
   * @param who - the person
   * @param done - the attributes already written
   * @param before - their values before the write
   * @returns a promise settled once every put-back has been tried
   */
  private async putBack(who: string, done: { name: string }[],
                        before: { [name: string]: string[] }): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.putBack(). " + done.length);
    const editor = this.deps.editor();
    for (let i = done.length - 1; i >= 0; i -= 1) {
      const name = done[i].name;
      try {
        await editor.replaceValues(who, name, before[name] || [], null,
          { actor: who, via: 'the user portal' });
      } catch (e) {
        // The earlier value could not be restored. Recorded; the answer is
        // the refusal already chosen.
        log.debug("Caught in PortalRegistration.putBack(): " +
          ((e && e.message) || e));
      }
    }
    log.debug("Leaving PortalRegistration.putBack().");
  }

  /**
   * Lists mechanisms without secrets.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @returns nothing
   */
  listMechanisms(ctx: AccountContext, res: Json,
                 caller: AccountCaller): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.listMechanisms().");
    if (!this.open(ctx, res, caller, 'listMechanisms')) {
      log.debug("Leaving PortalRegistration.listMechanisms(). Off.");
      return;
    }
    const held = this.mechanisms(caller.username);
    if (!held) {
      this.notStored(ctx, res, caller, 'registration.refuse');
      log.debug("Leaving PortalRegistration.listMechanisms(). Unread.");
      return;
    }
    const keys = (held.keys || []).map(function (one: Json): Json {
      return { id: String(one && one.credentialId || ''),
               name: String(one && (one.name || one.nickname) || '') };
    });
    const parser = this.deps.links();
    let linked: Json[] = [];
    try {
      linked = this.deps.connected().linksOf(caller.username) || [];
    } catch (e) {
      log.debug("Caught in PortalRegistration.listMechanisms(): " +
        ((e && e.message) || e));
      linked = [];
    }
    const links = linked.map(function (one: Json): Json {
      const parsed = parser.parse(one.value) || {};
      return { relationship: String(one.relationship || ''),
               subject: String(parsed.subject || '') };
    });
    ctx.json(res, HttpStatus.OK, { ok: true, password: !!held.password,
      keys: keys, totp: !!held.totp, links: links });
    log.debug("Leaving PortalRegistration.listMechanisms().");
  }

  /**
   * Removes a password, a passkey or an authenticator app.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  removeMechanism(ctx: AccountContext, res: Json, caller: AccountCaller,
                  body: Json): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.removeMechanism().");
    if (!this.open(ctx, res, caller, 'removeMechanism')) {
      log.debug("Leaving PortalRegistration.removeMechanism(). Off.");
      return;
    }
    const kind = String(body.kind || '');
    const id = String(body.id || '');
    const who = caller.username;
    const credentials = this.deps.credentials();
    if (kind === 'password' || kind === 'passkey') {
      if ((kind === 'passkey' && !id) ||
          !this.keepsWay(who, kind, id)) {
        this.lastWay(ctx, res, caller);
        log.debug("Leaving PortalRegistration.removeMechanism(). Last.");
        return;
      }
    }
    let written: Json = null;
    try {
      if (kind === 'password') {
        written = credentials.removePassword(who);
      } else if (kind === 'passkey') {
        written = credentials.removeKey(who, id);
      } else if (kind === 'totp') {
        written = credentials.removeTotp(who);
      } else {
        ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
          this.say(ctx, caller, 'nameMechanism'));
        log.debug("Leaving PortalRegistration.removeMechanism(). Kind.");
        return;
      }
    } catch (e) {
      log.debug("Caught in PortalRegistration.removeMechanism(): " +
        ((e && e.message) || e));
      written = null;
    }
    const code = this.deps.errorCodes.codeOf(written);
    if (code === 'STS-AUTHN-0070') {
      this.lastWay(ctx, res, caller);
      log.debug("Leaving PortalRegistration.removeMechanism(). Last way.");
      return;
    }
    if (!written || written.ok === false) {
      this.notStored(ctx, res, caller, 'registration.unlink');
      log.debug("Leaving PortalRegistration.removeMechanism(). Not stored.");
      return;
    }
    this.note('registration.unlink', '', 'success', who,
      'A mechanism was removed.', { kind: kind });
    ctx.json(res, HttpStatus.OK, { ok: true,
      message: this.say(ctx, caller, 'mechanismRemoved') });
    log.debug("Leaving PortalRegistration.removeMechanism().");
  }

  /**
   * Removes one federation link when another way in remains.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  unlink(ctx: AccountContext, res: Json, caller: AccountCaller,
         body: Json): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.unlink().");
    if (!this.open(ctx, res, caller, 'unlink') ||
        !this.open(ctx, res, caller, 'removeFederationMechanism')) {
      log.debug("Leaving PortalRegistration.unlink(). Off.");
      return;
    }
    const who = caller.username;
    const relationship = String(body.relationship || '').trim();
    const subject = String(body.subject || '').trim();
    if (!relationship) {
      ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
        this.say(ctx, caller, 'nameDisconnect'));
      log.debug("Leaving PortalRegistration.unlink(). No relationship.");
      return;
    }
    let other = false;
    try {
      other = this.deps.connected().otherWayIn(who, relationship) === true;
    } catch (e) {
      log.debug("Caught in PortalRegistration.unlink(): " +
        ((e && e.message) || e));
      other = false;
    }
    if (!other) {
      this.lastWay(ctx, res, caller);
      log.debug("Leaving PortalRegistration.unlink(). Last.");
      return;
    }
    const parser = this.deps.links();
    const mine = (this.deps.connected().linksOf(who) || [])
      .filter(function (one: Json): boolean {
        if (one.relationship !== relationship) {
          return false;
        }
        if (!subject) {
          return true;
        }
        const parsed = parser.parse(one.value) || {};
        return String(parsed.subject || '') === subject;
      });
    if (!mine.length) {
      this.notStored(ctx, res, caller, 'registration.unlink');
      log.debug("Leaving PortalRegistration.unlink(). None.");
      return;
    }
    const federation = this.deps.federation();
    for (let i = 0; i < mine.length; i += 1) {
      const written = federation.writeFederationLink(who, mine[i].value,
        false, {});
      const missed = this.deps.errorCodes.codeOf(written);
      if (missed === 'STS-FED-0108') {
        this.note('registration.unlink', 'STS-FED-0108', 'refused', who,
          'That provider is not connected.',
          { relationship: relationship });
        ctx.refuse(res, HttpStatus.CONFLICT, 'STS-FED-0108',
          this.say(ctx, caller, 'notConnected'));
        log.debug("Leaving PortalRegistration.unlink(). Not carried.");
        return;
      }
      if (!written || written.ok === false) {
        this.notStored(ctx, res, caller, 'registration.unlink');
        log.debug("Leaving PortalRegistration.unlink(). Not written.");
        return;
      }
    }
    this.note('registration.unlink', '', 'success', who,
      'A provider was disconnected.', { relationship: relationship });
    ctx.json(res, HttpStatus.OK, { ok: true,
      message: this.say(ctx, caller, 'disconnected') });
    log.debug("Leaving PortalRegistration.unlink().");
  }

  /**
   * Starts an authenticated link. The subject is not known yet, so the
   * per-provider limit is finishConnect's, not this call's.
   *
   * @param ctx - the account API helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  linkStart(ctx: AccountContext, req: Json, res: Json,
            caller: AccountCaller, body: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.linkStart().");
    if (!this.open(ctx, res, caller, 'linkStart')) {
      log.debug("Leaving PortalRegistration.linkStart(). Off.");
      return undefined;
    }
    const who = caller.username;
    const relationship = String(body.relationship || '').trim();
    if (!relationship) {
      ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
        this.say(ctx, caller, 'nameConnect'));
      log.debug("Leaving PortalRegistration.linkStart(). No provider.");
      return undefined;
    }
    // THE SAME THREE REFUSALS AS /portal/connected-accounts' connect
    // (#1395's review): linking an outside identity is the takeover path,
    // so it needs a sign-on session, a session risk scoring does not
    // doubt, and a sign-in recent enough for federation.connectRecent-
    // AuthMinutes. A stale one is a step-up, as connectAccount answers it.
    const signOn = caller.signOn;
    if (!caller.sessionId || !signOn) {
      ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-PORTAL-0610',
        this.say(ctx, caller, 'signInAgainName'));
      log.debug("Leaving PortalRegistration.linkStart(). No session.");
      return undefined;
    }
    const level = String((signOn.risk && signOn.risk.level) ||
      (caller.session && caller.session.risk &&
       caller.session.risk.level) || '');
    if (level === 'MEDIUM' || level === 'HIGH') {
      this.note('registration.refuse', 'STS-PORTAL-0611', 'refused', who,
        'A provider connection was refused for the session\'s risk.',
        { relationship: relationship, risk: level });
      ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-PORTAL-0611',
        this.say(ctx, caller, 'signInAgainConnect'));
      log.debug("Leaving PortalRegistration.linkStart(). Risk " + level);
      return undefined;
    }
    let recent = false;
    try {
      recent = this.deps.connected().recentEnough(signOn) === true;
    } catch (e) {
      // Not known to be recent is not recent: the person signs in again.
      log.debug("Caught in PortalRegistration.linkStart(): " +
        ((e && e.message) || e));
      recent = false;
    }
    if (!recent) {
      ctx.json(res, HttpStatus.OK, { ok: false, stepUp: {
        prompt: 'login',
        maxAge: this.deps.policy.integer(
          'federation.connectRecentAuthMinutes') * 60 } });
      log.debug("Leaving PortalRegistration.linkStart(). Sign in again.");
      return undefined;
    }
    const asked = String(body.back || '').trim();
    let back = ctx.baseUrlOf(req) + '/portal/connected-accounts';
    if (asked) {
      const bad = asked.charAt(0) !== '/' || asked.charAt(1) === '/' ||
        asked.indexOf('://') >= 0 || asked.indexOf('\\') >= 0;
      if (bad) {
        ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
          this.say(ctx, caller, 'returnAddress'));
        log.debug("Leaving PortalRegistration.linkStart(). Back.");
        return undefined;
      }
      back = ctx.baseUrlOf(req) + asked;
    }
    const self = this;
    log.debug("Leaving PortalRegistration.linkStart(). Starting.");
    return this.deps.federationSp().beginConnectAsync(req, {
      username: who, relationship: relationship,
      sessionId: caller.sessionId, back: back,
      purpose: 'self-service-link'
    }).then(function (started: Json): unknown {
      if (!started || started.ok === false) {
        self.note('registration.refuse', 'STS-SREG-0016', 'refused', who,
          UNAVAILABLE, { relationship: relationship });
        return ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0016',
          self.say(ctx, caller, 'unavailable'));
      }
      if (started.cookie) {
        res.append('Set-Cookie', started.cookie);
      }
      const leaving = RedirectNotice.enabled() &&
        RedirectNotice.leaves(req, started.location);
      const answer: Json = { ok: true, location: started.location };
      if (leaving) {
        answer.leaving = true;
      }
      return ctx.json(res, HttpStatus.OK, answer);
    });
  }

  /**
   * Records a deletion request and disables the account. It does not
   * delete the entry. The realm's last Security Administrator who can sign
   * in is refused, and nothing is changed (#3345).
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing, or a promise of nothing where the roster's claim is
   *   waited for
   */
  requestDeletion(ctx: AccountContext, res: Json, caller: AccountCaller,
                  body: Json): void | Promise<void> {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.requestDeletion().");
    if (!this.open(ctx, res, caller, 'requestDeletion')) {
      log.debug("Leaving PortalRegistration.requestDeletion(). Off.");
      return;
    }
    const who = caller.username;
    if (!body || body.confirm !== true) {
      ctx.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005',
        this.say(ctx, caller, 'confirmDeletion'));
      log.debug("Leaving PortalRegistration.requestDeletion(). Confirm.");
      return;
    }
    // THE LAST SECURITY ADMINISTRATOR DOES NOT CLOSE THEIR OWN ACCOUNT
    // (#3345): asked by the lock's own turn, and asked again inside the
    // roster's claim when somebody else would be left, so the last two
    // cannot both go. Only a holder of the role ever waits for the claim.
    const lock = (): Json => {
      log.debug("Entering PortalRegistration.requestDeletion() lock.");
      let answer: Json = null;
      try {
        answer = this.deps.directory().securityRosterClosingRefusal(who) ||
          this.deps.accountState().setDisabled(who, true, {
            actor: who, via: 'api',
            door: '/account-api/self-service/deletion',
            reason: 'self-service deletion'
          });
      } catch (e) {
        // A roster that cannot be read is no answer, and the account is not
        // closed on it, in either mode.
        log.debug("Caught in PortalRegistration.requestDeletion(): " +
          ((e && e.message) || e));
        answer = null;
      }
      log.debug("Leaving PortalRegistration.requestDeletion() lock.");
      return answer;
    };
    const first = lock();
    if (!first || first.reason !== 'security-roster-claim') {
      this.deletionLocked(ctx, res, caller, first);
      log.debug("Leaving PortalRegistration.requestDeletion().");
      return;
    }
    log.debug("Leaving PortalRegistration.requestDeletion(). The claim.");
    return SecurityRoster.writeWithClaim(lock, () => {
      return { ok: false, reason: 'security-roster-claim' };
    }).then((locked: Json) => {
      this.deletionLocked(ctx, res, caller, locked);
    }, (e: any) => {
      log.debug("Caught in PortalRegistration.requestDeletion(): " +
        ((e && e.message) || e));
      this.notStored(ctx, res, caller, 'registration.delete-request');
    });
  }

  /**
   * The rest of a deletion request, once its lock was written or refused.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param disabled - what the lock answered
   * @returns nothing
   */
  private deletionLocked(ctx: AccountContext, res: Json,
                         caller: AccountCaller, disabled: Json): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.deletionLocked().");
    const who = caller.username;
    if (disabled && disabled.reason === 'last-security-administrator') {
      this.note('registration.delete-request', 'STS-ADMIN-1135', 'refused',
        who, LAST_SECURITY_ADMINISTRATOR, {});
      ctx.refuse(res, HttpStatus.CONFLICT, 'STS-ADMIN-1135',
        this.say(ctx, caller, 'lastSecurityAdministrator'));
      log.debug("Leaving PortalRegistration.deletionLocked(). The last " +
        "Security Administrator.");
      return;
    }
    if (disabled && disabled.reason === 'security-roster-claim') {
      this.note('registration.delete-request', 'STS-ADMIN-1136', 'refused',
        who, ROSTER_CLAIMED, {});
      ctx.refuse(res, HttpStatus.CONFLICT, 'STS-ADMIN-1136',
        this.say(ctx, caller, 'busy'));
      log.debug("Leaving PortalRegistration.deletionLocked(). The claim.");
      return;
    }
    if (!disabled || disabled.ok === false) {
      this.notStored(ctx, res, caller, 'registration.delete-request');
      log.debug("Leaving PortalRegistration.deletionLocked(). Not " +
        "disabled.");
      return;
    }
    const stamp = PortalRegistration.generalized(this.deps.now());
    let facts: Json = null;
    try {
      facts = this.deps.directory().setRegistrationFacts(who, {
        deletionRequestedAt: stamp
      });
    } catch (e) {
      log.debug("Caught in PortalRegistration.deletionLocked(): " +
        ((e && e.message) || e));
      facts = null;
    }
    if (!facts || facts.ok === false) {
      this.notStored(ctx, res, caller, 'registration.delete-request');
      log.debug("Leaving PortalRegistration.deletionLocked(). Not stamped.");
      return;
    }
    this.note('registration.delete-request', 'STS-SREG-0020', 'success',
      who, DELETED, {});
    // `signedOut`: the account is disabled now, so the hosted page signs
    // the browser out rather than asking for a page it will be refused.
    ctx.json(res, HttpStatus.OK, { ok: true,
                                   message: this.say(ctx, caller, 'deleted'),
                                   signedOut: true });
    log.debug("Leaving PortalRegistration.deletionLocked().");
  }

  /**
   * A person's own sentence on this page (#1395): the answers of these
   * operations are worded in the person's language, as every other portal
   * operation's are (`portalSelfService.say.*`). Audit rows stay English.
   *
   * @param ctx - the account API helpers
   * @param caller - the signed-in person
   * @param key - the sentence's key under `portalSelfService.say`
   * @param params - its parameters
   * @returns the sentence
   */
  // The rules the editor library names (`ldap/person_editor.ts`'s
  // `checkCreateValues()`), each a `say.editor.<rule>` sentence in every
  // base catalog; another is answered `say.field`.
  static readonly EDITOR_REASONS: string[] = ['several', 'tooLong',
    'control', 'unchecked', 'policy', 'format.country', 'format.date',
    'format.language', 'format.uri', 'format.dn', 'format.integer',
    'format.boolean', 'format.email'];

  private say(ctx: AccountContext, caller: AccountCaller, key: string,
              params?: Json): string {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.say(). " + key);
    const out = ctx.translatorFor(caller.username)
      .text('portalSelfService.say.' + key, params || {});
    log.debug("Leaving PortalRegistration.say().");
    return out;
  }

  /**
   * Appends a marketing-withdrawn consent line.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns a promise of nothing
   */
  withdrawMarketing(ctx: AccountContext, res: Json, caller: AccountCaller,
                    body: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.withdrawMarketing().");
    log.debug("Leaving PortalRegistration.withdrawMarketing().");
    return this.marketingChange(ctx, res, caller, body, false);
  }

  /**
   * Appends a marketing consent line: the opt-in a person who did not
   * accept at registration, or withdrew since, gives on the self-service
   * page (#1395, rcbj 2026-12-19). Offered while `selfService.marketingConsent`
   * is on.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns a promise of nothing
   */
  acceptMarketing(ctx: AccountContext, res: Json, caller: AccountCaller,
                  body: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.acceptMarketing().");
    log.debug("Leaving PortalRegistration.acceptMarketing().");
    return this.marketingChange(ctx, res, caller, body, true);
  }

  // ONE MARKETING CHOICE, EITHER WAY (#1395). A VERSIONED LINE — `<stamp>
  // marketing <version>` for an opt-in, `<stamp> marketing-withdrawn
  // <version>` for a withdrawal, the version the page or the caller names,
  // `1` and `withdrawn` where none is — appended, never replacing an
  // earlier one, so the record says what was agreed when.
  //
  // TWO TABS AT ONCE (rcbj's concurrency rule): the read of the person's
  // latest line and the append are one act under the person's
  // registration lock, on every node. A change to what is already the
  // person's choice appends nothing and answers the same success, so two
  // tabs opting in at once write one line, and an opt-in racing a
  // withdrawal ends as whichever took the lock last — each line in the
  // order its act held it. A lock that cannot be taken is STS-SREG-0047.
  private async marketingChange(ctx: AccountContext, res: Json,
                                caller: AccountCaller, body: Json,
                                accept: boolean): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.marketingChange(). " + accept);
    if (!this.open(ctx, res, caller,
                   accept ? 'acceptMarketing' : 'withdrawMarketing')) {
      log.debug("Leaving PortalRegistration.marketingChange(). Off.");
      return;
    }
    const who = caller.username;
    let version = String(body && body.version || '').trim();
    if (!version) {
      version = accept ? '1' : 'withdrawn';
    }
    version = version.replace(/[\r\n]/g, '').slice(0, 128);
    const line = PortalRegistration.generalized(this.deps.now()) +
      (accept ? ' marketing ' : ' marketing-withdrawn ') + version;
    const self = this;
    const done = await RegistrationLock.withLock(who,
      async function (): Promise<Json> {
        log.debug("Entering PortalRegistration.marketingChange().locked().");
        const lines = self.consentLinesOf(who);
        if (lines === null) {
          log.debug("Leaving PortalRegistration.marketingChange()." +
            "locked(). Unread.");
          return { ok: false };
        }
        if (PortalRegistration.marketingAccepted(lines) === accept &&
            (accept || PortalRegistration.marketingAnswered(lines))) {
          log.debug("Leaving PortalRegistration.marketingChange()." +
            "locked(). Already so.");
          return { ok: true, wrote: false };
        }
        let facts: Json = null;
        try {
          facts = self.deps.directory().setRegistrationFacts(who, {
            consent: [line]
          });
        } catch (e) {
          log.debug("Caught in PortalRegistration.marketingChange(): " +
            ((e && e.message) || e));
          facts = null;
        }
        log.debug("Leaving PortalRegistration.marketingChange().locked().");
        return facts && facts.ok !== false ? { ok: true, wrote: true }
                                          : { ok: false };
      });
    if (done && done.locked) {
      this.note('registration.refuse', 'STS-SREG-0047', 'refused', who,
        'A marketing-consent change could not take the person\'s lock.',
        { kind: accept ? 'marketing' : 'marketing-withdrawn',
          locked: String(done.locked) });
      ctx.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0047',
        this.say(ctx, caller, 'busy'));
      log.debug("Leaving PortalRegistration.marketingChange(). Busy.");
      return;
    }
    if (!done || done.ok !== true) {
      this.notStored(ctx, res, caller, 'registration.consent');
      log.debug("Leaving PortalRegistration.marketingChange(). Not " +
        "stored.");
      return;
    }
    if (done.wrote) {
      this.note('registration.consent', '', 'success', who,
        accept ? 'Marketing consent was given.'
               : 'Marketing consent was withdrawn.',
        { kind: accept ? 'marketing' : 'marketing-withdrawn',
          version: version });
    }
    ctx.json(res, HttpStatus.OK, { ok: true,
      message: this.say(ctx, caller,
                        accept ? 'marketingAccepted' : 'marketingWithdrawn') });
    log.debug("Leaving PortalRegistration.marketingChange().");
  }

  /**
   * The person's consent lines.
   *
   * @param who - the person
   * @returns the lines, or null when the entry cannot be read
   */
  private consentLinesOf(who: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.consentLinesOf().");
    let lines: string[] | null = null;
    try {
      const entry = this.deps.directory().existingUserEntry(who);
      if (entry) {
        const held = DomainMap.fieldOf('PersonRecord', 'registrationConsent',
          entry.attributes || {}) as Json;
        lines = (Array.isArray(held) ? held : []).map(String);
      }
    } catch (e) {
      log.debug("Caught in PortalRegistration.consentLinesOf(): " +
        ((e && e.message) || e));
      lines = null;
    }
    log.debug("Leaving PortalRegistration.consentLinesOf().");
    return lines;
  }

  /**
   * The record an export carries: the person's non-secret attributes,
   * status, provenance, consent lines and links. Null when the entry
   * cannot be read.
   *
   * @param who - the person
   * @returns the record, or null
   */
  private exportRecord(who: string): Json {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.exportRecord().");
    let entry: Json = null;
    try {
      entry = this.deps.directory().existingUserEntry(who);
    } catch (e) {
      log.debug("Caught in PortalRegistration.exportRecord(): " +
        ((e && e.message) || e));
      entry = null;
    }
    if (!entry) {
      log.debug("Leaving PortalRegistration.exportRecord(). No entry.");
      return null;
    }
    const attrs = entry.attributes || {};
    const attributes: Json = {};
    Object.keys(attrs).forEach(function (name: string): void {
      if (PortalRegistration.secretName(name)) {
        return;
      }
      const values = attrs[name];
      attributes[name] = Array.isArray(values) ? values.map(String) :
        [String(values)];
    });
    const parser = this.deps.links();
    const list = DomainMap.fieldOf('PersonRecord', 'federationLink',
      attrs) || [];
    const links = list.map(function (value: Json): Json {
      return parser.parse(value);
    }).filter(function (one: Json): boolean {
      return !!one;
    }).map(function (one: Json): Json {
      return { relationship: String(one.relationship || ''),
               subject: String(one.subject || '') };
    });
    const status = DomainMap.fieldOf('PersonRecord', 'registrationStatus',
      attrs) || '';
    const stamp = DomainMap.fieldOf('PersonRecord', 'provisionedBy',
      attrs) || '';
    const consent = DomainMap.fieldOf('PersonRecord', 'registrationConsent',
      attrs) || [];
    log.debug("Leaving PortalRegistration.exportRecord().");
    return { attributes: attributes, status: String(status),
      provenance: { provisionedBy: String(stamp),
                    origin: String(entry.origin || '') },
      consent: consent, links: links };
  }

  /**
   * The person's non-secret attributes, status, provenance, consent and
   * links.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @returns nothing
   */
  exportAccount(ctx: AccountContext, res: Json,
                caller: AccountCaller): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.exportAccount().");
    if (!this.open(ctx, res, caller, 'export')) {
      log.debug("Leaving PortalRegistration.exportAccount(). Off.");
      return;
    }
    const who = caller.username;
    const record = this.exportRecord(who);
    if (!record) {
      this.notStored(ctx, res, caller, 'registration.export');
      log.debug("Leaving PortalRegistration.exportAccount(). No entry.");
      return;
    }
    this.note('registration.export', '', 'success', who,
      'The account was exported.', {});
    ctx.json(res, HttpStatus.OK, Object.assign({ ok: true }, record));
    log.debug("Leaving PortalRegistration.exportAccount().");
  }

  /**
   * The same record as a file the portal saves (#1395, the hosted page).
   * A POST because the runtime saves an act's `files`, and a GET answer
   * is a page's view; it changes nothing and records the same audit row
   * as the GET.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @returns nothing
   */
  exportDownload(ctx: AccountContext, res: Json,
                 caller: AccountCaller): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.exportDownload().");
    if (!this.open(ctx, res, caller, 'export')) {
      log.debug("Leaving PortalRegistration.exportDownload(). Off.");
      return;
    }
    const who = caller.username;
    const record = this.exportRecord(who);
    if (!record) {
      this.notStored(ctx, res, caller, 'registration.export');
      log.debug("Leaving PortalRegistration.exportDownload(). No entry.");
      return;
    }
    this.note('registration.export', '', 'success', who,
      'The account was exported.', {});
    const text = JSON.stringify(Object.assign({ username: who }, record),
      null, 2) + '\n';
    ctx.json(res, HttpStatus.OK, { ok: true,
      message: this.say(ctx, caller, 'exported'),
      files: [{ name: EXPORT_FILE, mime: 'application/json',
                base64: Buffer.from(text, 'utf8').toString('base64') }] });
    log.debug("Leaving PortalRegistration.exportDownload().");
  }

  /**
   * Which marketing line is the person's latest: true when it is an
   * acceptance (`<stamp> marketing <version>`: registration's `1`, or the
   * version an opt-in on the self-service page named), false when it is a
   * withdrawal, `marketing 0`, or there is none.
   *
   * @param lines - the registration consent lines
   * @returns whether marketing is accepted now
   */
  static marketingAccepted(lines: Json): boolean {
    helpers.log.debug("Entering PortalRegistration.marketingAccepted().");
    let accepted = false;
    (Array.isArray(lines) ? lines : []).forEach(function (line: Json): void {
      const parts = String(line || '').trim().split(/\s+/);
      if (parts[1] === 'marketing') {
        accepted = !!parts[2] && parts[2] !== '0';
      } else if (parts[1] === 'marketing-withdrawn') {
        accepted = false;
      }
    });
    helpers.log.debug("Leaving PortalRegistration.marketingAccepted(). " +
      accepted);
    return accepted;
  }

  /**
   * Whether the person has any marketing line at all: an answer, either
   * way, to tell an explicit "no" from never having been asked.
   *
   * @param lines - the registration consent lines
   * @returns whether a marketing or marketing-withdrawn line is held
   */
  static marketingAnswered(lines: Json): boolean {
    helpers.log.debug("Entering PortalRegistration.marketingAnswered().");
    const answered = (Array.isArray(lines) ? lines : [])
      .some(function (line: Json): boolean {
        const kind = String(line || '').trim().split(/\s+/)[1];
        return kind === 'marketing' || kind === 'marketing-withdrawn';
      });
    helpers.log.debug("Leaving PortalRegistration.marketingAnswered(). " +
      answered);
    return answered;
  }

  /**
   * The hosted self-service page's view (#1395): which sections the
   * realm's switches offer this person, and what each section draws. A
   * section that is off is drawn as off, and nothing it would read is
   * read. The master switch off is a 200 that says so, not a refusal,
   * because the page is the person's own and the column hides it then.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @returns nothing
   */
  selfServiceView(ctx: AccountContext, res: Json,
                  caller: AccountCaller): void {
    const { log, policy } = this.deps;
    log.debug("Entering PortalRegistration.selfServiceView().");
    const switches = policy.switches();
    const may = function (operation: string): boolean {
      log.debug("Entering may(). " + operation);
      const on = policy.allowed(switches, operation) === true;
      log.debug("Leaving may(). " + on);
      return on;
    };
    const who = caller.username;
    const view: Json = {
      ok: true,
      enabled: switches.enabled === true,
      profile: { offered: false, names: [], values: {} },
      mechanisms: { offered: false, readable: true, password: false,
                    keys: [], totp: false },
      links: { offered: false, unlink: false, linked: [], providers: [] },
      sessions: { offered: false, readable: true, rows: [] },
      deletion: { offered: false },
      exportOffered: false,
      marketing: { offered: false, accepted: false, canAccept: false }
    };
    if (!view.enabled) {
      ctx.json(res, HttpStatus.OK, view);
      log.debug("Leaving PortalRegistration.selfServiceView(). Off.");
      return;
    }
    if (may('updateRegistrationProfile')) {
      const names = (policy.selfEditableNames() || [])
        .map(function (name: string): string {
          return policy.canonicalName(name) || name;
        });
      view.profile = { offered: true, names: names,
                       values: this.profileValues(who, names) };
    }
    if (may('listMechanisms')) {
      const held = this.mechanisms(who);
      view.mechanisms = held
        ? { offered: true, readable: true, password: !!held.password,
            keys: (held.keys || []).map(function (one: Json): Json {
              return { id: String(one && one.credentialId || ''),
                       name: String(one && (one.name || one.nickname) ||
                                    '') };
            }), totp: !!held.totp }
        : { offered: true, readable: false, password: false, keys: [],
            totp: false };
    }
    if (may('linkStart')) {
      view.links = this.linksSection(who,
        may('removeFederationMechanism'));
    }
    if (may('listSessions')) {
      const rows = this.sessionRows(ctx, res, caller);
      view.sessions = rows
        ? { offered: true, readable: true, rows: rows }
        : { offered: true, readable: false, rows: [] };
    }
    view.deletion = { offered: may('requestDeletion') };
    view.exportOffered = may('export');
    if (may('withdrawMarketing')) {
      // Not read is not accepted: neither form is drawn, and the
      // operations themselves still answer a person who asks them.
      const lines = this.consentLinesOf(who) || [];
      const accepted = PortalRegistration.marketingAccepted(lines);
      // THE OPT-IN (#1395, rcbj 2026-12-19) beside the withdrawal: offered
      // to a person who has not accepted, while the realm offers marketing
      // consent at all.
      const canAccept = !accepted && may('acceptMarketing');
      view.marketing = { offered: accepted || canAccept, accepted: accepted,
                         canAccept: canAccept };
    }
    ctx.json(res, HttpStatus.OK, view);
    log.debug("Leaving PortalRegistration.selfServiceView().");
  }

  /**
   * The linked identities and the providers that can be connected, for
   * the hosted page. The providers are the ones `/portal/connected-
   * accounts` offers; the start is still `linkStart()`, which applies
   * the per-provider limit and the three sign-in refusals.
   *
   * @param who - the person
   * @param unlink - whether disconnecting is offered
   * @returns the section
   */
  private linksSection(who: string, unlink: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.linksSection().");
    const parser = this.deps.links();
    let linked: Json[] = [];
    let providers: Json[] = [];
    try {
      linked = (this.deps.connected().linksOf(who) || [])
        .map(function (one: Json): Json {
          const parsed = parser.parse(one.value) || {};
          return { relationship: String(one.relationship || ''),
                   subject: String(parsed.subject || '') };
        });
    } catch (e) {
      log.debug("Caught in PortalRegistration.linksSection(): " +
        ((e && e.message) || e));
      linked = [];
    }
    try {
      providers = ((this.deps.connected().view(who) || {}).providers || [])
        .map(function (one: Json): Json {
          return { id: String(one && one.id || ''),
                   name: String(one && (one.name || one.id) || '') };
        }).filter(function (one: Json): boolean {
          return !!one.id;
        });
    } catch (e) {
      log.debug("Caught in PortalRegistration.linksSection(): " +
        ((e && e.message) || e));
      providers = [];
    }
    log.debug("Leaving PortalRegistration.linksSection().");
    return { offered: true, unlink: unlink, linked: linked,
             providers: providers };
  }

  /**
   * The caller's own sign-on sessions.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @returns the rows, or null when the index could not be read
   */
  private sessionRows(ctx: AccountContext, res: Json,
                      caller: AccountCaller): Json[] | null {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.sessionRows().");
    void ctx;
    void res;
    let rows: Json = null;
    try {
      rows = this.deps.authn().sessionsOf(caller.username);
    } catch (e) {
      log.debug("Caught in PortalRegistration.sessionRows(): " +
        ((e && e.message) || e));
      rows = null;
    }
    if (!Array.isArray(rows)) {
      log.debug("Leaving PortalRegistration.sessionRows(). Unread.");
      return null;
    }
    const current = String(caller.sessionId || '');
    const out = rows.map(function (session: Json): Json {
      return {
        id: String(session && session.id || ''),
        started: Number(session && (session.startedAt || session.authTime) ||
          0),
        lastSeen: Number(session && session.lastSeenAt || 0),
        current: String(session && session.id || '') === current
      };
    });
    log.debug("Leaving PortalRegistration.sessionRows().");
    return out;
  }

  /**
   * Lists the caller's sessions.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @returns nothing
   */
  listSessions(ctx: AccountContext, res: Json, caller: AccountCaller): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.listSessions().");
    if (!this.open(ctx, res, caller, 'listSessions')) {
      log.debug("Leaving PortalRegistration.listSessions(). Off.");
      return;
    }
    const rows = this.sessionRows(ctx, res, caller);
    if (!rows) {
      this.notStored(ctx, res, caller, 'registration.refuse');
      log.debug("Leaving PortalRegistration.listSessions(). Unread.");
      return;
    }
    ctx.json(res, HttpStatus.OK, { ok: true, sessions: rows });
    log.debug("Leaving PortalRegistration.listSessions().");
  }

  /**
   * Ends one session from that list. Ending the current one is allowed.
   *
   * @param ctx - the account API helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body
   * @returns nothing
   */
  endSession(ctx: AccountContext, res: Json, caller: AccountCaller,
             body: Json): void {
    const { log } = this.deps;
    log.debug("Entering PortalRegistration.endSession().");
    if (!this.open(ctx, res, caller, 'endSession')) {
      log.debug("Leaving PortalRegistration.endSession(). Off.");
      return;
    }
    const id = String(body && body.id || '').trim();
    const rows = this.sessionRows(ctx, res, caller);
    if (!rows) {
      this.notStored(ctx, res, caller, 'registration.refuse');
      log.debug("Leaving PortalRegistration.endSession(). Unread.");
      return;
    }
    const mine = rows.some(function (one: Json): boolean {
      return one.id === id;
    });
    if (!id || !mine) {
      this.note('registration.refuse', 'STS-SREG-0023', 'refused',
        caller.username, NOT_YOURS, {});
      ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0023',
        this.say(ctx, caller, 'notYours'));
      log.debug("Leaving PortalRegistration.endSession(). Not theirs.");
      return;
    }
    let ended: Json = null;
    try {
      ended = this.deps.authn().endSessionById(id, 'self-service');
    } catch (e) {
      log.debug("Caught in PortalRegistration.endSession(): " +
        ((e && e.message) || e));
      ended = null;
    }
    if (!ended) {
      this.note('registration.refuse', 'STS-SREG-0023', 'refused',
        caller.username, NOT_YOURS, {});
      ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0023',
        this.say(ctx, caller, 'notYours'));
      log.debug("Leaving PortalRegistration.endSession(). Gone.");
      return;
    }
    ctx.json(res, HttpStatus.OK, { ok: true,
      message: this.say(ctx, caller, 'sessionEnded') });
    log.debug("Leaving PortalRegistration.endSession().");
  }

  /**
   * The operations, for account-api.
   *
   * @param ctx - the account API helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalRegistration.accountOperations().");
    const base = ctx.BASE + '/self-service';
    // EVERY OPERATION ASKS FOR A RECENT SIGN-IN (#1395's review), as the
    // portal operations they mirror do: a profile, a mechanism, a link, a
    // deletion, the export of everything held and the list of sessions are
    // each what a token lifted from a browser would be used for.
    const rows: any[] = [
      // THE HOSTED PAGE'S VIEW (#1395): `/portal/self-service` is drawn
      // from it. It asks for a recent sign-in like the operations it draws,
      // because it shows the mechanisms and the sessions they list.
      { method: 'GET', path: base,
        operationId: 'getSelfService', access: 'person',
        recentAuth: true,
        handler: function (req, res, caller: AccountCaller): unknown {
          void req;
          self.selfServiceView(ctx, res, caller);
          return undefined;
        } },
      { method: 'POST', path: base + '/profile',
        operationId: 'postSelfServiceProfile', access: 'person',
        recentAuth: true,
        body: PROFILE_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.updateProfile(ctx, req, res, caller, input.body);
        } },
      { method: 'GET', path: base + '/mechanisms',
        operationId: 'getSelfServiceMechanisms', access: 'person',
        recentAuth: true,
        handler: function (req, res, caller: AccountCaller): unknown {
          void req;
          self.listMechanisms(ctx, res, caller);
          return undefined;
        } },
      { method: 'POST', path: base + '/mechanisms/remove',
        operationId: 'postSelfServiceMechanismsRemove', access: 'person',
        recentAuth: true,
        body: REMOVE_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          void req;
          self.removeMechanism(ctx, res, caller, input.body);
          return undefined;
        } },
      { method: 'POST', path: base + '/links/unlink',
        operationId: 'postSelfServiceLinksUnlink', access: 'person',
        recentAuth: true,
        body: UNLINK_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          void req;
          self.unlink(ctx, res, caller, input.body);
          return undefined;
        } },
      { method: 'POST', path: base + '/links/start',
        operationId: 'postSelfServiceLinksStart', access: 'person',
        recentAuth: true,
        body: LINK_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.linkStart(ctx, req, res, caller, input.body);
        } },
      { method: 'POST', path: base + '/deletion',
        operationId: 'postSelfServiceDeletion', access: 'person',
        recentAuth: true,
        body: DELETE_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          void req;
          return self.requestDeletion(ctx, res, caller, input.body);
        } },
      { method: 'POST', path: base + '/marketing/withdraw',
        operationId: 'postSelfServiceMarketingWithdraw', access: 'person',
        recentAuth: true,
        body: MARKET_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          void req;
          return self.withdrawMarketing(ctx, res, caller, input.body);
        } },
      // THE OPT-IN (#1395, rcbj 2026-12-19), the withdrawal's twin.
      { method: 'POST', path: base + '/marketing/accept',
        operationId: 'postSelfServiceMarketingAccept', access: 'person',
        recentAuth: true,
        body: MARKET_ACCEPT_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          void req;
          return self.acceptMarketing(ctx, res, caller, input.body);
        } },
      { method: 'GET', path: base + '/export',
        operationId: 'getSelfServiceExport', access: 'person',
        recentAuth: true,
        handler: function (req, res, caller: AccountCaller): unknown {
          void req;
          self.exportAccount(ctx, res, caller);
          return undefined;
        } },
      { method: 'POST', path: base + '/export',
        operationId: 'postSelfServiceExport', access: 'person',
        recentAuth: true,
        handler: function (req, res, caller: AccountCaller): unknown {
          void req;
          self.exportDownload(ctx, res, caller);
          return undefined;
        } },
      { method: 'GET', path: base + '/sessions',
        operationId: 'getSelfServiceSessions', access: 'person',
        recentAuth: true,
        handler: function (req, res, caller: AccountCaller): unknown {
          void req;
          self.listSessions(ctx, res, caller);
          return undefined;
        } },
      { method: 'POST', path: base + '/sessions/end',
        operationId: 'postSelfServiceSessionsEnd', access: 'person',
        recentAuth: true,
        body: SESSION_BODY,
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          void req;
          self.endSession(ctx, res, caller, input.body);
          return undefined;
        } }
    ];
    log.debug("Leaving PortalRegistration.accountOperations().");
    return rows as AccountOperation[];
  }
}

const slot = new InstanceSlot<PortalRegistration>(
  'portal/portal_registration',
  () => new PortalRegistration(PortalRegistration.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Self-service account operations (#1395).
 * @namespace
 */
export = {
  PortalRegistration: PortalRegistration,
  installInstance: (instance: PortalRegistration): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
