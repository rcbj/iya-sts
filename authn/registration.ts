// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: registration.ts
//
// ===========================================================================
// REALM SELF-REGISTRATION, THE ANONYMOUS DOORS (#1395).
//
// A person who is not signed in creates an account only when this realm's
// switches say so. The arrival cookie is the browser. It stays an arrival
// session: nothing here calls startSession().
//
// NATIVE REGISTRATION IS EMAIL FIRST (rcbj's decision on PR #2754's sixth
// round), in two steps:
//
//   STEP 1, POST /authn-api/register/start, names an address and nothing
//   else. The answer is ALWAYS the same 202 "check your mail", whether the
//   address is free, held, disabled or pending, and nothing is written to
//   the directory and no name is reserved. A free address is mailed a
//   single-use link (authn/registration_signups.ts keeps its digest, the
//   address and an expiry); a held one's holders are mailed the
//   registration-attempted notice instead. Both paths queue one message.
//   The per-client and per-address limits stop mail-bombing.
//
//   STEP 2, POST /authn-api/register/native, carries the link's token and
//   the username, password and profile. The link is held against every
//   other submit across the cluster for its length, and spent only when
//   the account is made; a submit that fails gives it back, and it can be
//   tried again until it expires. The name checks — taken, reserved, a
//   lookalike, a fold — happen HERE, and say which, because the caller has
//   proved the address. The account is created with its address verified.
//
// A REALM WITH NO MAIL PROVIDER HAS NO NATIVE REGISTRATION: it cannot be
// turned on there (RegistrationPolicy.nativeMailRule(), STS-SREG-0033), and
// both steps are refused while mail is missing (STS-SREG-0034). Social
// registration does not ask.
//
// THE POST, IN THIS ORDER, and not a shorter one. Step 4 applies decide()'s
// allowed flag and the bot arm and does not call admit. admit runs once,
// after registrationRisk when the risk arm is required, and is not called
// before assess. The risk engine is not asked when that arm is off.
//
//   1. startArrivalSession when the cookie is missing, then AuthnApi.bound.
//   2. Transactions.enforce, caller AuthnTransactions.callerOf, document
//      'authn', the operation id. transactions.enforce is the registry's.
//   3. websecurity.attemptShared('registration'), then the per-address cap
//      when selfService.attemptsPerAddress is not 0.
//   4. decide. Switch off is STS-SREG-0001. A required bot with the empty
//      verifier is STS-SREG-0006. Neither calls admit. Native: no mail is
//      STS-SREG-0034.
//   5. Shape, in both modes, before any existence lookup. sn, and cn or
//      givenName. STS-LDAP-0162 later maps to STS-SREG-0005, not 0015.
//   6. admit once.
//   7. The body cannot set an administrative attribute, a role, a group
//      or a roster. STS-SREG-0010. No person is created.
//   8. The password policy's own check, before createUser.
//  8a. Native: the password is SCREENED against Pwned Passwords (#3035,
//      ASVS 5.0.0 6.2.12), as every other door that sets one is: awaited
//      here, before the link is opened (step 10) and before any claim
//      (step 11), so neither is held across the range request. The
//      verdict is read by setPassword at step 14, which refuses a
//      breached password (STS-AUTHN-0222, the same sentence every door
//      answers) and the entry is compensated as on any refusal there.
//      Before #3035 nothing screened here and setPassword logged
//      STS-AUTHN-0223 and set it.
//   9. A stored default role or group that is administrative refuses the
//      whole registration (STS-SREG-0011). Nobody is created.
//  10. Native: the sign-up link opened and held (STS-SREG-0035, 0037).
//  11. claim scope registration.create and the directory's own create
//      claim (the one an administrator's create takes), released after
//      commitThrough, including when that commit fails.
//  12. Existence lookups, all of them, even after the first hit.
//  13. createUser({ invent: false }) with provisionedBy self-registration.
//  14. setPassword. An unexpected failure deletePerson's the entry this
//      request just created and has not handed to anyone.
//  15. setRegistrationFacts for status, consent and, native, the address
//      verified.
//  16. registration.create. 201. No sign-on session. The link is spent.
//
// The anonymous JSON is ok, errors and error. It never carries an STS-*
// code. The code is marked on the response and written on the audit row.
//
// ldap/ldap_server.js registers routes when it is required (rule 1), so
// this module requires it when a request asks, never at load. The same
// for the federation register, the role register and the risk engine.
// ===========================================================================

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import realms = require('../common/realms');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
import Sentence = require('../common/sentence');
import RegistrationPolicy = require('../common/registration_policy');
import DomainMap = require('../common/domain_map');
import authn = require('./authn');
import authnApi = require('./authn_api');
import authnTransactions = require('./authn_transactions');
import transactions = require('../common/transactions');
import websecurity = require('../common/websecurity');
import registrationSignups = require('./registration_signups');
import RegistrationLock = require('../common/registration_lock');
import asyncHooks = require('async_hooks');
import writeScope = require('../persistence/write_scope');

const { log } = helpers;

const UNAVAILABLE = 'Registration is not available.';
const GENERIC = 'Registration could not be completed.';
const USERNAME_SHAPE = 'A username is 2 to 64 letters (a to z), digits, ' +
  'dots, hyphens or underscores, and starts with a letter or a digit.';
const FAILED = 'registration_failed';
const OFF = 'registration_unavailable';
const CLAIM_SCOPE = 'registration.create';
const CLAIM_TTL_MS = 30000;
const PROVISIONAL = 'urn:iya:sts:registration:';

const OP_START = 'postAuthnRegisterStart';
const OP_NATIVE = 'postAuthnRegisterNative';
const OP_SOCIAL_START = 'postAuthnRegisterSocialStart';
const OP_VERIFY = 'postAuthnRegisterVerify';
const OP_RESEND = 'postAuthnRegisterResend';
const RESENT = 'If a registration waiting for verification holds that ' +
  'address, a new link was sent to it.';
const CHECK_MAIL = 'Check your mail. A message about registering was sent ' +
  'to that address, if it can receive one.';
const LINK_INVALID = 'This link is not valid: it has expired, was used, ' +
  'or was replaced by a newer one. Start the registration again.';
const LINK_BUSY = 'This link is being used by another request. Try again ' +
  'in a moment.';
// The async context the work after an answer runs from: made at load, so
// it carries none of a request's stores (its realm, its unit of work, the
// barrier's held response). See `afterAnswer()`.
const AFTER_ANSWER_ROOT = new asyncHooks.AsyncResource(
  'sts.registration.afterAnswer');
const INDEXING = 'The directory is being indexed. Try again in a few ' +
  'minutes.';
const TOO_MANY_SIGNUPS = 'Too many registrations are waiting to be ' +
  'finished. Try again later.';
// What step 2 may say about a name or an address (the caller proved the
// address, so the answer is told), by the collision's code.
const TAKEN: { [code: string]: string } = {
  'STS-SREG-0002': 'That username is taken, or is too like one that is.',
  'STS-SREG-0003': 'That email address already has an account here. ' +
    'Sign in, or reset its password.',
  'STS-SREG-0029': 'That username cannot be used.'
};

// Controls that are not directory attributes. `email` is the form's name
// for `mail`. A creatable attribute may also be sent at the top level.
const CEREMONY: { [name: string]: boolean } = {
  username: true,
  password: true,
  termsversion: true,
  privacyversion: true,
  marketing: true,
  attributes: true,
  email: true,
  provider: true,
  binding: true,
  token: true,
  user: true,
  subject: true,
  issuer: true,
  id: true,
  purpose: true,
  relationship: true,
  emailverified: true,
  email_verified: true
};

// The policy's hard set, duplicated so a shape error can tell "unknown"
// (STS-SREG-0005) from "cannot be set" (STS-SREG-0010) before admit.
const HARD: { [name: string]: boolean } = {
  roles: true,
  groups: true,
  admin: true,
  roster: true,
  memberof: true,
  userpassword: true,
  objectclass: true,
  entryuuid: true,
  federationlink: true,
  pwdaccountlockedtime: true
};

type Json = any;

interface Ready {
  body: Json;
  switches: Json;
  decision: Json;
  sid: string;
  session: Json;
}

/**
 * Anonymous registration: discovery, the native create, verification and
 * the status of the ceremony this arrival session just ran.
 *
 * Social start and finish share the same prelude. The provider redirect
 * is FederationSp.beginRegistration, which commit 4 of #1395 adds; until
 * that method exists a start that the switches allowed is refused
 * STS-SREG-0016 and nobody is created.
 */
class Registration {
  // THE WORK DONE AFTER A UNIFORM ANSWER (round seven): step 1's lookup
  // and mail, and the resend's. Held so a test can wait for it; nothing
  // in the service waits.
  private readonly background: Set<Promise<void>> = new Set();

  /**
   * Dependencies the composition root passes. I/O modules that register
   * routes are not among them; those are required when a request runs.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): Json {
    log.debug("Entering Registration.defaultDeps().");
    log.debug("Leaving Registration.defaultDeps().");
    return {
      log: log,
      realms: realms,
      errorCodes: errorCodes,
      audit: audit,
      authn: authn,
      authnApi: authnApi,
      transactions: transactions,
      websecurity: websecurity,
      helpers: helpers
    };
  }

  /**
   * @param deps - log, audit, the sign-in session and the transaction
   *   registry
   */
  constructor(private readonly deps: Json) {
    log.debug("Entering Registration.constructor().");
    log.debug("Leaving Registration.constructor().");
  }

  /**
   * ANSWER FIRST, THEN WORK (#1395, rounds seven and eight). A door whose
   * answer must not say which branch it took — step 1, the resend — sends
   * that answer and runs the branch only once the response has FINISHED,
   * so the time to the answer is the same whichever it is.
   *
   * ROUND SEVEN RAN THE WORK ON setImmediate, INSIDE THE REQUEST'S ASYNC
   * CONTEXT, and the answer measured at the client still took 80 ms for a
   * pending registration against 1.5 ms for an unknown address: the work
   * ran in the request's unit of work and under the barrier's held
   * response, so on a store that answers after its commit the answer
   * waited for the work's writes. The work now starts on `finish` (or
   * `close`, for a client that left), from AFTER_ANSWER_ROOT — a context
   * made at load, carrying no request's stores — with the realm entered
   * explicitly and as writer 0 (`writeScope.independent()`), so nothing it
   * writes is the request's. A failure is logged under STS-SREG-0040,
   * never answered.
   *
   * @param res - the response the work must not delay
   * @param what - what the work is, for the log
   * @param work - the work
   * @returns nothing
   */
  private afterAnswer(res: Json, what: string,
                      work: () => Promise<void> | void): void {
    log.debug("Entering Registration.afterAnswer(). " + what);
    const self = this;
    const realmId = String(this.deps.realms.currentId() || '');
    let release: (() => void) | null = null;
    const running: Promise<void> = new Promise<void>(function (go): void {
      release = go;
    }).then(function (): Promise<void> {
      return AFTER_ANSWER_ROOT.runInAsyncScope(function (): Promise<void> {
        return realms.run(realmId, function (): Promise<void> {
          return writeScope.independent(function (): Promise<void> {
            return Promise.resolve().then(work);
          });
        });
      });
    }).then(
      function (): void {
        self.background.delete(running);
      },
      function (e: Json): void {
        self.background.delete(running);
        log.warn(errorCodes.tag('STS-SREG-0040') + 'registration: the ' +
                 'work after the answer (' + what + ') failed: ' +
                 ((e && e.message) || e) + '.');
      });
    this.background.add(running);
    const start = function (): void {
      if (release) {
        const go = release;
        release = null;
        go();
      }
    };
    if (res.writableFinished || res.destroyed) {
      start();
    } else {
      res.once('finish', start);
      res.once('close', start);
    }
    log.debug("Leaving Registration.afterAnswer().");
  }

  /**
   * Resolves once the work started after an answer has finished. For the
   * tests: the service never waits on it.
   *
   * @returns a promise of nothing
   */
  async whenIdle(): Promise<void> {
    log.debug("Entering Registration.whenIdle().");
    while (this.background.size > 0) {
      await Promise.all(Array.from(this.background));
    }
    log.debug("Leaving Registration.whenIdle().");
  }

  /**
   * The anonymous routes. Nothing is registered at load; the composition
   * root calls this.
   *
   * @param app - the shared express app
   * @returns nothing
   */
  registerRoutes(app: Json): void {
    const self = this;
    log.debug("Entering Registration.registerRoutes().");
    app.get('/authn/register', function (req: Json, res: Json): void {
      self.page(req, res);
    });
    app.get('/authn-api/register/discovery',
      function (req: Json, res: Json): void {
        self.discovery(req, res);
      });
    app.get('/authn-api/register/status',
      function (req: Json, res: Json): void {
        self.status(req, res);
      });
    app.post('/authn-api/register/start',
      function (req: Json, res: Json): void {
        self.settle(self.postStart(req, res), res);
      });
    app.post('/authn-api/register/native',
      function (req: Json, res: Json): void {
        self.settle(self.postNative(req, res), res);
      });
    app.post('/authn-api/register/social/start',
      function (req: Json, res: Json): void {
        self.settle(self.postSocialStart(req, res), res);
      });
    // THERE IS NO JSON SOCIAL FINISH (#1395's review, blocker 1). It took
    // the provider, the subject and the issuer from an anonymous body, so
    // anybody could register an account linked to somebody else's
    // provider identity. A social registration finishes only at the
    // federation callback, from the result the provider's own response
    // proved, bound to this browser by the connect cookie
    // (finishFromProvider, below).
    app.post('/authn/register/verify',
      function (req: Json, res: Json): void {
        self.settle(self.postVerify(req, res), res);
      });
    app.post('/authn-api/register/resend',
      function (req: Json, res: Json): void {
        self.settle(self.postResend(req, res), res);
      });
    log.debug("Leaving Registration.registerRoutes().");
  }

  /**
   * The sign-in shell. The script that draws the form is the sign-in
   * surface's one script; this door only answers that document and, via
   * ARRIVAL_PATHS, the arrival cookie.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  page(req: Json, res: Json): void {
    const { authn: door } = this.deps;
    log.debug("Entering Registration.page().");
    door.signInShell(req, res, '', '');
    log.debug("Leaving Registration.page().");
  }

  /**
   * What a browser may offer. Anonymous, not transaction-protected, and
   * it does not mint an arrival session. A child stored on is advertised
   * off while the master is off.
   *
   * @param req - the request, unread
   * @param res - the response
   * @returns nothing
   */
  discovery(req: Json, res: Json): void {
    log.debug("Entering Registration.discovery().");
    // A NAME OR A HEADER NOBODY DECLARES IS REFUSED (#3024), as at every
    // other `/authn-api` operation (#1483): the model's declaration.
    if (this.deps.authnApi.shapeRefusedFor(req, res, 'GET',
        '/authn-api/register/discovery', 'getAuthnRegisterDiscovery')) {
      log.debug("Leaving Registration.discovery(). Shape.");
      return;
    }
    res.status(HttpStatus.OK).json(this.discoveryDocument());
    log.debug("Leaving Registration.discovery().");
  }

  /**
   * The status of the person this arrival session just created. No
   * username query: polling it cannot ask whether some other name exists.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  status(req: Json, res: Json): void {
    log.debug("Entering Registration.status().");
    if (this.deps.authnApi.shapeRefusedFor(req, res, 'GET',
        '/authn-api/register/status', 'getAuthnRegisterStatus')) {
      log.debug("Leaving Registration.status(). Shape.");
      return;
    }
    const found = this.arrival(req);
    const name = found && found.session ?
      String(found.session.registrationUsername || '') : '';
    const value = name ? this.storedStatus(name) : '';
    // The hosted page's POSTs are bound to this arrival session. The
    // token is not a failure and is not an STS-* code. A throw leaves
    // it empty; the POST is then refused by the binding, not by this GET.
    let csrf = '';
    try {
      csrf = String(this.deps.authn.sessionCsrf(req) || '');
    } catch (e) {
      log.debug("Caught in Registration.status(): " +
        ((e && e.message) || e));
      csrf = '';
    }
    res.status(HttpStatus.OK).json({ ok: true, status: value, csrf: csrf });
    log.debug("Leaving Registration.status().");
  }

  /**
   * STEP 1 OF A NATIVE REGISTRATION: an address, and the same 202 for
   * every address (the header). Nothing is written to the directory and no
   * name is reserved. A refusal here is about the request or the realm —
   * its shape, its domain, the limits, the switches, mail, the sign-up cap
   * — and is decided before the address is looked up.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async postStart(req: Json, res: Json): Promise<void> {
    log.debug("Entering Registration.postStart().");
    const ready = await this.prepare(req, res, OP_START, 'registerNative');
    if (!ready) {
      log.debug("Leaving Registration.postStart(). Prelude.");
      return;
    }
    if (!this.mailReady(res)) {
      log.debug("Leaving Registration.postStart(). No mail.");
      return;
    }
    const read = this.fieldsOf(ready.body, ['mail']);
    if (read.problem || !read.mail || read.forbidden.length > 0) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        ['Name one email address.'], 'registerNative');
      log.debug("Leaving Registration.postStart(). Shape.");
      return;
    }
    const address = String(read.mail);
    const shape = this.mailShape(address);
    if (!shape.ok) {
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, shape.status, shape.code, FAILED, shape.errors,
        'registerNative');
      log.debug("Leaving Registration.postStart(). Address.");
      return;
    }
    const admitted = await this.admitAfter(req, res, ready,
      'registerNative', '', address);
    if (!admitted) {
      log.debug("Leaving Registration.postStart(). Not admitted.");
      return;
    }
    const signups = registrationSignups.shared();
    const client = this.clientOf(req);
    // THE ONE-HOUR ROLLING WINDOW (rcbj on PR #2754, 2026-12-17): the
    // realm's and the client's limits count step-1 attempts in the last
    // sixty minutes, each a permit claimed for an hour, so two nodes at
    // the edge cannot both pass (registration_signups.ts, THE LIMITS).
    const windowed = await signups.admit(client);
    if (!windowed.ok) {
      const byClient = windowed.code === 'STS-SREG-0039';
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, byClient ? HttpStatus.TOO_MANY_REQUESTS
        : HttpStatus.SERVICE_UNAVAILABLE, windowed.code, FAILED,
        [TOO_MANY_SIGNUPS], 'registerNative');
      log.debug("Leaving Registration.postStart(). Over the limit.");
      return;
    }
    // EVERY STEP 1 TAKES ITS PERMITS AND A SLOT, HELD ADDRESS OR FREE
    // (round eight): a permit or a slot only a free address took let a
    // client tell the two apart by where its 429 began. Both are taken
    // here, before the answer, whatever the address; a free address's
    // slot becomes its link after the answer.
    const slot = signups.mint('', client);
    if (!slot.ok) {
      this.refuse(res, HttpStatus.SERVICE_UNAVAILABLE, 'STS-SREG-0036',
        FAILED, [TOO_MANY_SIGNUPS], 'registerNative');
      log.debug("Leaving Registration.postStart(). Full.");
      return;
    }
    // THE ANSWER GOES FIRST (round seven): what is done for the address —
    // the lookup, a free address's link, a held one's notice — runs after
    // it, so the answer takes the same time whichever it is. Its code is
    // on the audit row the branch writes.
    res.status(HttpStatus.ACCEPTED).set('Cache-Control', 'no-store')
      .json({ ok: true, message: CHECK_MAIL });
    const self = this;
    this.afterAnswer(res, 'step 1', function (): void {
      self.startFor(address, slot);
    });
    log.debug("Leaving Registration.postStart().");
  }

  /**
   * Step 1's work for one address, after the answer: the holders told, or
   * the slot given the address and its link mailed.
   *
   * @param address - the address
   * @param slot - the slot the request took (`mint('')`)
   * @returns nothing
   */
  private startFor(address: string, slot: Json): void {
    log.debug("Entering Registration.startFor().");
    const dir = this.directory();
    const held = dir ? this.mailTaken(dir, address) :
      { taken: false, holders: [], failed: true };
    if (held.failed) {
      // Nothing is mailed to an address whose holders could not be asked
      // about.
      this.note('registration.refuse', 'STS-SREG-0015', 'refused', '',
        'The address could not be looked up; nothing was mailed.',
        { operation: 'registerNative', step: 1 });
    } else if (held.taken) {
      this.tellHolders(address, held.holders || []);
    } else {
      this.mailSignup(address, slot);
    }
    log.debug("Leaving Registration.startFor().");
  }

  /**
   * The client's address a request came from, as the limiter reads it.
   *
   * @param req - the request
   * @returns the address, or empty
   */
  private clientOf(req: Json): string {
    log.debug("Entering Registration.clientOf().");
    let client = '';
    try {
      client = String(require('../common/client_address')
        .clientAddressOf(req) || '');
    } catch (e) {
      log.debug("Caught in Registration.clientOf(): " +
        ((e && e.message) || e));
      client = '';
    }
    log.debug("Leaving Registration.clientOf().");
    return client;
  }

  /**
   * A held address at step 1: each holder is sent the
   * registration-attempted notice. It runs after the uniform answer, so
   * its cost is not in the answer's time. STS-SREG-0003 is recorded, never
   * sent.
   *
   * @param address - the address
   * @param holders - the usernames holding it
   * @returns the code recorded
   */
  private tellHolders(address: string, holders: string[]): string {
    log.debug("Entering Registration.tellHolders().");
    const mail = this.mailUses();
    for (let i = 0; i < holders.length && mail; i++) {
      try {
        mail.notice('registration-attempted', holders[i], {
          dedupKey: 'registration-attempted:' + holders[i],
          via: 'self-registration'
        });
      } catch (e) {
        // notice() does not throw. The answer stays the uniform one.
        log.debug("Caught in Registration.tellHolders(): " +
          ((e && e.message) || e));
      }
    }
    this.note('registration.collision', 'STS-SREG-0003', 'refused', '',
      'A sign-up named an address an account holds; its holders were told.',
      { code: 'STS-SREG-0003', step: 1, holdersTold: holders.length,
        address: address.length });
    log.debug("Leaving Registration.tellHolders().");
    return 'STS-SREG-0003';
  }

  /**
   * A free address at step 1: the request's slot becomes the address's
   * link, and the link is mailed. The oldest link past the limit is
   * dropped only once the mail is queued; a mail that could not be queued
   * (a ceiling, a transport down) turns THIS record back into a slot and
   * leaves every link already mailed working (round seven).
   *
   * @param address - the address
   * @param minted - the slot the request took
   * @returns the code recorded, or empty
   */
  private mailSignup(address: string, minted: Json): string {
    log.debug("Entering Registration.mailSignup().");
    const signups = registrationSignups.shared();
    if (!signups.assign(String(minted.digest), address)) {
      // The slot expired, or another node's purge took it, before the
      // work after the answer ran.
      this.note('registration.refuse', 'STS-SREG-0036', 'refused', '',
        'The sign-up slot was gone; nothing was mailed.',
        { operation: 'registerNative', step: 1 });
      log.debug("Leaving Registration.mailSignup(). Slot gone.");
      return 'STS-SREG-0036';
    }
    let sent: Json = null;
    try {
      sent = this.mailModule().sendToSignupAddress({
        template: 'registration-signup',
        address: address,
        values: { address: address,
                  expiresMinutes: String(minted.expiresMinutes) },
        links: { link: '/authn/register#token=' +
                       encodeURIComponent(String(minted.token)) },
        via: 'self-registration',
        actor: ''
      });
    } catch (e) {
      log.debug("Caught in Registration.mailSignup(): " +
        ((e && e.message) || e));
      sent = null;
    }
    const queued = sent && Array.isArray(sent.queued) ? sent.queued[0] :
      null;
    if (!sent || sent.ok !== true || !queued) {
      // Not queued — refused, or a duplicate of one already waiting — so
      // nothing carries THIS link: it is a slot again, and the older ones
      // stay.
      signups.unsent(String(minted.digest));
      const code = (sent && sent.refused && sent.refused[0] &&
        sent.refused[0].code) || 'STS-MAIL-0001';
      log.warn(errorCodes.tag(code) + 'registration: a sign-up link was ' +
               'not queued: ' + String((sent && sent.error) || 'refused') +
               '.');
      this.note('registration.verify', code, 'refused', '',
        'The sign-up link was not sent.', { step: 1 });
      log.debug("Leaving Registration.mailSignup(). Not queued.");
      return code;
    }
    signups.queued(String(minted.digest), String(queued.id || ''));
    this.note('registration.verify', '', 'success', '',
      'A sign-up link was sent.', { step: 1 });
    log.debug("Leaving Registration.mailSignup().");
    return '';
  }

  /**
   * Whether native registration can mail in this realm now. A realm that
   * lost its transport, or its public base URL, after native registration
   * was turned on refuses both steps (STS-SREG-0034), with the sentence a
   * switched-off door gives.
   *
   * @param res - the response
   * @returns whether the step may go on
   */
  private mailReady(res: Json): boolean {
    log.debug("Entering Registration.mailReady().");
    const blocked = RegistrationPolicy.nativeMailBlocked();
    if (blocked) {
      log.warn(errorCodes.tag('STS-SREG-0034') + 'registration: native ' +
               'self-registration was refused: ' + blocked.problem + ' (' +
               blocked.code + ').');
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0034', OFF,
        [UNAVAILABLE], 'registerNative');
      log.debug("Leaving Registration.mailReady(). Blocked.");
      return false;
    }
    log.debug("Leaving Registration.mailReady().");
    return true;
  }

  /**
   * STEP 2 OF A NATIVE REGISTRATION: the link's token, and the username,
   * password and profile. The shape, the admission, the body's privileges,
   * the password and the stored defaults are checked first; then the link
   * is opened and held (registration_signups.ts), the account made with
   * the link's address verified, and the link spent — or, when anything
   * refused, given back to be tried again.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async postNative(req: Json, res: Json): Promise<void> {
    log.debug("Entering Registration.postNative().");
    const ready = await this.prepare(req, res, OP_NATIVE, 'registerNative');
    if (!ready) {
      log.debug("Leaving Registration.postNative(). Prelude.");
      return;
    }
    if (!this.mailReady(res)) {
      log.debug("Leaving Registration.postNative(). No mail.");
      return;
    }
    const token = this.textOf(ready.body, 'token');
    if (!token) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        ['The field "token" is missing.'], 'registerNative');
      log.debug("Leaving Registration.postNative(). No token.");
      return;
    }
    // THE LINK IS SPENT WHERE IT WAS MINTED (#98 D10): its token carries
    // that cell's stamp, and a step 2 that reached another cell is sent
    // there whole.
    if (this.relayElsewhere(req, res, token)) {
      log.debug("Leaving Registration.postNative(). Relayed.");
      return;
    }
    const shaped = this.shapeNative(ready, true);
    if (!shaped.ok) {
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, shaped.status, shaped.code, shaped.error,
        shaped.errors, 'registerNative');
      log.debug("Leaving Registration.postNative(). Shape.");
      return;
    }
    const admitted = await this.admitAfter(req, res, ready,
      'registerNative', shaped.username, shaped.mail);
    if (!admitted) {
      log.debug("Leaving Registration.postNative(). Not admitted.");
      return;
    }
    if (!this.bodyPrivileges(res, ready.body, shaped.attributes)) {
      log.debug("Leaving Registration.postNative(). Body.");
      return;
    }
    if (!this.passwordShape(res, shaped.username, shaped.password)) {
      log.debug("Leaving Registration.postNative(). Password.");
      return;
    }
    // Step 8a: screened against Pwned Passwords (#3035).
    await this.screenPassword(shaped.password);
    const defaults = this.storedDefaults(res);
    if (!defaults) {
      log.debug("Leaving Registration.postNative(). Defaults.");
      return;
    }
    const signups = registrationSignups.shared();
    const opened = await signups.open(token);
    if (!opened.ok) {
      const busy = opened.reason === 'busy';
      const status = busy ? HttpStatus.CONFLICT :
        opened.reason === 'store' ? HttpStatus.SERVICE_UNAVAILABLE :
        HttpStatus.BAD_REQUEST;
      this.refuse(res, status, String(opened.code || 'STS-SREG-0035'),
        FAILED, [busy ? LINK_BUSY : opened.reason === 'store' ? GENERIC :
          LINK_INVALID], 'registerNative');
      log.debug("Leaving Registration.postNative(). Link.");
      return;
    }
    let made = false;
    try {
      const address = String((opened.row && opened.row.mail) || '');
      if (shaped.mail && shaped.mail.toLowerCase() !== address.toLowerCase()) {
        this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
          ['The address is the one the link was sent to; leave it out.'],
          'registerNative');
        log.debug("Leaving Registration.postNative(). Another address.");
        return;
      }
      const mailOk = this.mailShape(address);
      if (!address || !mailOk.ok) {
        // error-code: none — refuse() marks the code it is handed
        this.refuse(res, mailOk.status || HttpStatus.BAD_REQUEST,
          mailOk.code || 'STS-SREG-0005', FAILED,
          mailOk.errors || [GENERIC], 'registerNative');
        log.debug("Leaving Registration.postNative(). Address.");
        return;
      }
      shaped.mail = address;
      const attributes = shaped.attributes;
      attributes.mail = [address];
      made = await this.createNative(req, res, shaped, defaults, ready);
    } finally {
      if (made) {
        await signups.spend(opened);
      } else if (errorCodes.codeOf(res) === 'STS-SREG-0041') {
        // NOT THE PERSON'S FAILURE (round eight): the directory was still
        // being indexed. Five of these would have spent the link.
        await signups.notCounted(opened);
      } else {
        await signups.failed(opened);
      }
    }
    log.debug("Leaving Registration.postNative(). " + made);
  }

  /**
   * Relays a step 2 whose link another cell minted. Single-cell mode, and
   * a request already relayed, pass.
   *
   * @param req - the request
   * @param res - the response
   * @param token - the link's token
   * @returns whether the request was relayed (the handler stops)
   */
  private relayElsewhere(req: Json, res: Json, token: string): boolean {
    log.debug("Entering Registration.relayElsewhere().");
    let relayed = false;
    try {
      relayed = require('../common/cell_placement').relayIfElsewhere(req,
        res, token, 'registration:sign-up');
    } catch (e) {
      // A placement that cannot be asked serves here: the link is then
      // not found unless this cell minted it, which refuses, never grants.
      log.debug("Caught in Registration.relayElsewhere(): " +
        ((e && e.message) || e));
      relayed = false;
    }
    log.debug("Leaving Registration.relayElsewhere(). " + relayed);
    return relayed;
  }

  /**
   * Starts a social registration after the same prelude as the native
   * door. The redirect itself is FederationSp.beginRegistration.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async postSocialStart(req: Json, res: Json): Promise<void> {
    log.debug("Entering Registration.postSocialStart().");
    const ready = await this.prepare(req, res, OP_SOCIAL_START,
      'registerSocialStart');
    if (!ready) {
      log.debug("Leaving Registration.postSocialStart(). Prelude.");
      return;
    }
    const provider = this.textOf(ready.body, 'provider') ||
      this.textOf(ready.body, 'id');
    if (!provider) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        ['The field "provider" is missing.'], 'registerSocialStart');
      log.debug("Leaving Registration.postSocialStart(). No provider.");
      return;
    }
    const shaped = this.shapeNative(ready, true);
    if (!shaped.ok) {
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, shaped.status, shaped.code, shaped.error,
        shaped.errors, 'registerSocialStart');
      log.debug("Leaving Registration.postSocialStart(). Shape.");
      return;
    }
    const admitted = await this.admitAfter(req, res, ready,
      'registerSocialStart', shaped.username, shaped.mail);
    if (!admitted) {
      log.debug("Leaving Registration.postSocialStart(). Not admitted.");
      return;
    }
    if (!this.bodyPrivileges(res, ready.body, shaped.attributes,
        'registerSocialStart')) {
      log.debug("Leaving Registration.postSocialStart(). Body.");
      return;
    }
    const fed = this.federationSp();
    if (!fed || typeof fed.beginRegistration !== 'function') {
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0016', OFF,
        [UNAVAILABLE], 'registerSocialStart');
      log.debug("Leaving Registration.postSocialStart(). No door.");
      return;
    }
    let started: Json = null;
    try {
      started = await Promise.resolve(fed.beginRegistration(req, {
        provider: provider,
        username: shaped.username,
        mail: shaped.mail,
        consent: shaped.consent,
        attributes: shaped.attributes
      }));
    } catch (e) {
      // The provider door threw. Nobody has been created. The public
      // sentence does not say which relationship failed.
      log.debug("Caught in Registration.postSocialStart(): " +
        ((e && e.message) || e));
      started = null;
    }
    if (!started || started.ok !== true) {
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0016', OFF,
        [UNAVAILABLE], 'registerSocialStart');
      log.debug("Leaving Registration.postSocialStart(). Refused.");
      return;
    }
    if (started.cookie) {
      res.append('Set-Cookie', String(started.cookie));
    }
    res.status(HttpStatus.OK).json({
      ok: true,
      location: String(started.location || ''),
      binding: String(started.binding || '')
    });
    log.debug("Leaving Registration.postSocialStart().");
  }

  /**
   * Spends a verification token the native door mailed. The same check
   * the portal uses. It does not start a session. Allowed whenever the
   * master is on, including when email verification is no longer required,
   * so a token already sent can still be spent.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async postVerify(req: Json, res: Json): Promise<void> {
    log.debug("Entering Registration.postVerify().");
    const ready = await this.prepare(req, res, OP_VERIFY,
      'completeEmailVerification');
    if (!ready) {
      log.debug("Leaving Registration.postVerify(). Prelude.");
      return;
    }
    const username = this.textOf(ready.body, 'username') ||
      this.textOf(ready.body, 'user');
    const token = this.textOf(ready.body, 'token');
    if (!username || !token) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        ['The field "' + (username ? 'token' : 'username') +
         '" is missing.'], 'completeEmailVerification');
      log.debug("Leaving Registration.postVerify(). Shape.");
      return;
    }
    const mail = this.mailUses();
    if (!mail) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
        [GENERIC], 'completeEmailVerification');
      log.debug("Leaving Registration.postVerify(). No mail.");
      return;
    }
    // THE PERSON'S REGISTRATION LOCK IS TAKEN INSIDE completeVerification()
    // (#1395's review, D6 and the third round), so this door and the
    // mailed link's door are covered alike. A lock that was held answers
    // 409 here, the token unspent.
    let done: Json = null;
    try {
      done = await mail.completeVerification(username, token);
    } catch (e) {
      // The token was not spent by a throw. The person is unchanged.
      log.debug("Caught in Registration.postVerify(): " +
        ((e && e.message) || e));
      done = null;
    }
    if (done && done.locked === true) {
      this.refuse(res, HttpStatus.CONFLICT,
        errorCodes.codeOf(done) || 'STS-MAIL-0251', FAILED,
        ['Another change to this registration is in progress. Try ' +
         'again.'], 'completeEmailVerification');
      log.debug("Leaving Registration.postVerify(). Locked.");
      return;
    }
    if (!done || done.ok !== true) {
      const code = errorCodes.codeOf(done) || 'STS-MAIL-0024';
      const sentence = done && done.errors && done.errors[0] ?
        String(done.errors[0]) :
        'This verification link is not valid.';
      this.refuse(res, HttpStatus.BAD_REQUEST, code, FAILED, [sentence],
        'completeEmailVerification');
      log.debug("Leaving Registration.postVerify(). Refused.");
      return;
    }
    res.status(HttpStatus.OK).json({
      ok: true, status: this.storedStatus(username)
    });
    log.debug("Leaving Registration.postVerify().");
  }

  /**
   * A NEW VERIFICATION LINK, ASKED BY ADDRESS (#1395's review, round
   * three). A registration whose link could not be queued answers 201 like
   * any other (D4), so its person needs a way to ask again. Anonymous, and
   * it answers the same 202 whether the address is unknown, held by an
   * active person, or held by a registration waiting for verification: only
   * in the last case is a link mailed, to that address. The per-client and
   * per-address limits are the registration door's own (prepare()); a body
   * that is not one address is the only refusal, STS-SREG-0030.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async postResend(req: Json, res: Json): Promise<void> {
    log.debug("Entering Registration.postResend().");
    const ready = await this.prepare(req, res, OP_RESEND,
      'completeEmailVerification');
    if (!ready) {
      log.debug("Leaving Registration.postResend(). Prelude.");
      return;
    }
    const read = this.fieldsOf(ready.body, ['mail']);
    if (read.problem || !read.mail || read.forbidden.length > 0) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0030', FAILED,
        ['Name one email address.'], 'completeEmailVerification');
      log.debug("Leaving Registration.postResend(). Shape.");
      return;
    }
    // THE ANSWER GOES FIRST (round seven): the lock and the new link of a
    // pending registration took ~70 ms that a free or held address did
    // not, which told the two apart. The outcome is on the audit row.
    res.status(HttpStatus.ACCEPTED).set('Cache-Control', 'no-store')
      .json({ ok: true, message: RESENT });
    const self = this;
    const address = String(read.mail);
    this.afterAnswer(res, 'resend', async function (): Promise<void> {
      const sent = await self.resendTo(address);
      self.note('registration.verify', sent ? '' : 'STS-SREG-0030',
        sent ? 'success' : 'refused', '',
        sent ? 'A new verification link was sent.' :
          'No verification link was sent.',
        { resend: true, sent: sent });
    });
    log.debug("Leaving Registration.postResend().");
  }

  /**
   * Mails a new link to each registration waiting for verification that
   * holds the address, each under the person's registration lock (the
   * expiry job's), and no one else.
   *
   * @param address - the address
   * @returns how many links were queued
   */
  private async resendTo(address: string): Promise<number> {
    log.debug("Entering Registration.resendTo().");
    const dir = this.directory();
    const mail = this.mailUses();
    if (!dir || !mail || typeof dir.peopleByMail !== 'function') {
      log.debug("Leaving Registration.resendTo(). Nothing to ask.");
      return 0;
    }
    let holders: Json[] = [];
    try {
      holders = dir.peopleByMail(address.toLowerCase()) || [];
    } catch (e) {
      log.debug("Caught in Registration.resendTo(): " +
        ((e && e.message) || e));
      holders = [];
    }
    let sent = 0;
    for (let i = 0; i < holders.length; i += 1) {
      const who = String((holders[i] && holders[i].username) || '');
      const self = this;
      const one = await RegistrationLock.withLock(who,
        async function (): Promise<Json> {
          const status = self.storedStatus(who);
          if (status !== 'pending' && status !== 'pending-verification') {
            return { ok: false };
          }
          try {
            // OFF THIS THREAD (round eight): the token's scrypt hash took
            // ~70 ms of the event loop here, which a request answered
            // meanwhile could time.
            return await mail.startVerificationAsync(who, 'registration',
              who);
          } catch (e) {
            log.debug("Caught in Registration.resendTo(): " +
              ((e && e.message) || e));
            return { ok: false };
          }
        });
      if (one && one.ok === true && one.verified !== true) {
        sent += 1;
      }
    }
    log.debug("Leaving Registration.resendTo(). " + sent);
    return sent;
  }

  /**
   * The ACS finish. The binding cookie was already checked. decide and
   * the bot arm run here because this callback is not a JSON POST, so
   * prepare did not. admit runs once after that. No session is started.
   *
   * @param req - the request
   * @param res - the response, always a redirect
   * @param record - the relationship
   * @param result - the verified provider result, connect on it
   * @returns nothing
   */
  async finishFromProvider(req: Json, res: Json, record: Json,
                           result: Json): Promise<void> {
    log.debug("Entering Registration.finishFromProvider().");
    const connect = (result && result.connect) || {};
    if (connect.purpose !== 'registration') {
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0016', OFF,
        [UNAVAILABLE], 'registerSocialFinish', 'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Purpose.");
      return;
    }
    const switches = RegistrationPolicy.switches();
    const decision = RegistrationPolicy.decide(switches,
      'registerSocialFinish', RegistrationPolicy.accountStatus());
    if (decision.allowed !== true) {
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0001', OFF,
        [UNAVAILABLE], 'registerSocialFinish', 'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Switches.");
      return;
    }
    if (decision.bot === 'required') {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0006', FAILED,
        [GENERIC], 'registerSocialFinish', 'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Bot.");
      return;
    }
    if (!this.providerListed(record)) {
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0016', OFF,
        [UNAVAILABLE], 'registerSocialFinish', 'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Provider.");
      return;
    }
    const username = String(connect.username || '').trim();
    if (!username) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        ['The field "username" is missing.'], 'registerSocialFinish',
        'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Username.");
      return;
    }
    const bag = (result && result.bag) || {};
    const submitted = String(connect.mail || '').trim();
    const mail = submitted || this.bagAddress(bag);
    const attributes = this.copyAttributes(connect.attributes);
    if (mail) {
      attributes.mail = [mail];
    }
    const profile = this.profileShape(attributes);
    if (!profile.ok) {
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, profile.status, profile.code, FAILED,
        profile.errors, 'registerSocialFinish', 'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Shape.");
      return;
    }
    const mailOk = this.mailShape(mail);
    if (!mailOk.ok) {
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, mailOk.status, mailOk.code, FAILED,
        mailOk.errors, 'registerSocialFinish', 'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Mail.");
      return;
    }
    const found = this.arrival(req);
    const ready: Ready = {
      body: {},
      switches: switches,
      decision: decision,
      sid: found && found.id ? String(found.id) : '',
      session: found && found.session ? found.session : null
    };
    const admitted = await this.admitAfter(req, res, ready,
      'registerSocialFinish', username, mail, 'redirect');
    if (!admitted) {
      log.debug("Leaving Registration.finishFromProvider(). " +
        "Not admitted.");
      return;
    }
    if (!this.bodyPrivileges(res, attributes, attributes,
        'registerSocialFinish', 'redirect')) {
      log.debug("Leaving Registration.finishFromProvider(). Privilege.");
      return;
    }
    const link = this.linkValueOf(record, result || {});
    if (!link.ok) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
        [GENERIC], 'registerSocialFinish', 'redirect');
      log.debug("Leaving Registration.finishFromProvider(). Subject.");
      return;
    }
    await this.createSocial(req, res, {
      username: username,
      mail: mail,
      attributes: attributes,
      consent: Array.isArray(connect.consent) ? connect.consent : [],
      fedId: String(record.fedId || ''),
      link: link,
      proved: this.providerProved(bag, mail)
    }, 'redirect');
    log.debug("Leaving Registration.finishFromProvider().");
  }

  /**
   * Steps 1 to 4. False after a refusal has been sent. admit is not
   * called here.
   *
   * @param req - the request
   * @param res - the response
   * @param operationId - the TypeSpec operation id
   * @param operation - the policy operation
   * @returns the parsed body and the decision, or null
   */
  private async prepare(req: Json, res: Json, operationId: string,
                        operation: string): Promise<Ready | null> {
    const { authn: door, authnApi: api, transactions: tx } = this.deps;
    log.debug("Entering Registration.prepare(). " + operationId);
    const existing = door.cookieSession(req, door.SESSION_COOKIE);
    if (!existing || !existing.session) {
      door.startArrivalSession(req, res, 'registration');
    }
    if (!api.bound(req, res)) {
      log.debug("Leaving Registration.prepare(). Not bound.");
      return null;
    }
    const caller = authnTransactions.AuthnTransactions.callerOf(req);
    const allowed = await tx.enforce({
      document: 'authn',
      operationId: operationId,
      method: req.method,
      req: req,
      res: res,
      caller: caller,
      refuse: function (response: Json, status: number, code: string,
                        errors: Json, extra: Json): void {
        errorCodes.mark(response, code);
        const sentence = errors && errors[0] ? String(errors[0]) : GENERIC;
        const token = extra && extra.error ? String(extra.error) : FAILED;
        response.status(status).json({
          ok: false, errors: [sentence], error: token
        });
      }
    });
    if (!allowed) {
      log.debug("Leaving Registration.prepare(). Not redeemed.");
      return null;
    }
    const body = this.bodyOf(req);
    const identity = this.textOf(body, 'username') ||
      this.textOf(body, 'user');
    if (!await this.withinLimits(req, res, identity,
        this.addressOf(body), operation)) {
      log.debug("Leaving Registration.prepare(). Limited.");
      return null;
    }
    const switches = RegistrationPolicy.switches();
    const decision = RegistrationPolicy.decide(switches, operation,
      RegistrationPolicy.accountStatus());
    if (decision.allowed !== true) {
      this.refuse(res, HttpStatus.FORBIDDEN, 'STS-SREG-0001', OFF,
        [UNAVAILABLE], operation);
      log.debug("Leaving Registration.prepare(). Switches.");
      return null;
    }
    if (decision.bot === 'required') {
      // The shipped verifier is an empty hook. Fail closed before admit
      // and before assess. Step 6 is not reached.
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0006', FAILED,
        [GENERIC], operation);
      log.debug("Leaving Registration.prepare(). Bot.");
      return null;
    }
    const found = this.arrival(req);
    log.debug("Leaving Registration.prepare().");
    return {
      body: body,
      switches: switches,
      decision: decision,
      sid: found && found.id ? String(found.id) : String(caller.sid || ''),
      session: found && found.session ? found.session : null
    };
  }

  /**
   * Step 6. When the risk arm is required, assess runs first and this
   * calls admit once with that result. When the arm is off, assess is
   * not called and admit is still called once, with the engine off,
   * which does not deny.
   *
   * @param req - the request
   * @param res - the response
   * @param ready - the prelude
   * @param operation - the policy operation
   * @param username - the submitted name
   * @param address - the submitted address, or empty
   * @returns whether the attempt is admitted
   */
  private async admitAfter(req: Json, res: Json, ready: Ready,
                           operation: string, username: string,
                           address: string, how?: string): Promise<boolean> {
    log.debug("Entering Registration.admitAfter().");
    let riskEngineOn = false;
    let riskPassed = false;
    if (ready.decision.risk === 'required') {
      const risk = await this.registrationRisk(req, ready.sid, username,
        address);
      riskEngineOn = risk.assessed === true;
      riskPassed = risk.passed === true;
    }
    const decision = RegistrationPolicy.admit(ready.switches, operation,
      RegistrationPolicy.accountStatus(), {
        botPassed: ready.decision.bot !== 'required',
        verifierConfigured: RegistrationPolicy.verifierConfigured(),
        riskPassed: riskPassed,
        riskEngineOn: riskEngineOn
      });
    if (decision.admitted !== true) {
      const code = ready.decision.risk === 'required' ?
        'STS-SREG-0007' : 'STS-SREG-0006';
      this.refuse(res, HttpStatus.CONFLICT, code, FAILED, [GENERIC],
        operation, how);
      log.debug("Leaving Registration.admitAfter(). Refused.");
      return false;
    }
    log.debug("Leaving Registration.admitAfter().");
    return true;
  }

  /**
   * The risk of a registration that has no directory subject yet.
   *
   * It does not send a response and it does not record STS-SREG-0007.
   * The one admit call does that. It does not read factsOf, and it does
   * not treat a null assessment as permission to continue.
   *
   * @param req - the request
   * @param arrivalSid - the arrival session id
   * @param username - the name being registered
   * @param address - the address, for the assessment context
   * @returns whether an assessment was made and whether it passed
   */
  async registrationRisk(req: Json, arrivalSid: string, username: string,
                         address: string):
      Promise<{ assessed: boolean; passed: boolean }> {
    log.debug("Entering Registration.registrationRisk().");
    const sid = String(arrivalSid || '');
    if (!sid) {
      log.debug("Leaving Registration.registrationRisk(). No session.");
      return { assessed: false, passed: false };
    }
    const engine = this.riskEngine();
    if (!engine || typeof engine.assess !== 'function') {
      log.debug("Leaving Registration.registrationRisk(). No engine.");
      return { assessed: false, passed: false };
    }
    let assessment: Json = null;
    try {
      assessment = await engine.assess({
        realm: String(this.deps.realms.currentId() || ''),
        subject: PROVISIONAL + sid,
        sessionId: sid,
        door: 'registration',
        clientId: '',
        context: { address: String(address || ''), credential: {} },
        userAgent: String((req.headers && req.headers['user-agent']) || ''),
        registeredDevice: null
      });
    } catch (e) {
      // assess does not reject. A throw is the same as no assessment:
      // the handler's admit then refuses, and no person is created.
      log.debug("Caught in Registration.registrationRisk(): " +
        ((e && e.message) || e));
      log.debug("Leaving Registration.registrationRisk(). Threw.");
      return { assessed: false, passed: false };
    }
    if (!assessment || assessment.unread === true) {
      log.debug("Leaving Registration.registrationRisk(). Null.");
      return { assessed: false, passed: false };
    }
    const reduced = typeof engine.riskOf === 'function' ?
      engine.riskOf(assessment) : null;
    if (!reduced || !reduced.level) {
      log.debug("Leaving Registration.registrationRisk(). No level.");
      return { assessed: true, passed: false };
    }
    const gate = this.issuance();
    if (!gate || typeof gate.check !== 'function') {
      log.debug("Leaving Registration.registrationRisk(). No gate.");
      return { assessed: true, passed: false };
    }
    const facts = {
      level: String(reduced.level),
      score: reduced.score === undefined ? null : reduced.score,
      signals: reduced.signals || [],
      satisfied: [],
      enforced: typeof engine.enforced === 'function' ?
        engine.enforced() : false,
      assessmentId: String(reduced.assessmentId || assessment.id || '')
    };
    let answer: Json = null;
    try {
      answer = gate.check({
        application: '',
        kind: gate.ISSUANCE.ACCOUNT,
        subject: { kind: 'user', name: username, authenticated: false },
        claims: null,
        risk: facts,
        rolesWaived: true,
        deviceDeferred: true
      });
    } catch (e) {
      // A throw from the gate is not permission. admit refuses.
      log.debug("Caught in Registration.registrationRisk(): " +
        ((e && e.message) || e));
      log.debug("Leaving Registration.registrationRisk(). Gate.");
      return { assessed: true, passed: false };
    }
    const observed = !!(answer && answer.risk &&
      answer.risk.observed === true);
    const passed = !!(answer &&
      (answer.allowed === true || observed));
    log.debug("Leaving Registration.registrationRisk().");
    return { assessed: true, passed: passed };
  }

  /**
   * Step 5 for a native create. Runs before any existence lookup and
   * before assess.
   *
   * @param ready - the prelude
   * @returns the fields to store, or the refusal
   */
  private shapeNative(ready: Ready, deferMail?: boolean): Json {
    log.debug("Entering Registration.shapeNative().");
    const body = ready.body || {};
    const names = RegistrationPolicy.creatableNames();
    const read = this.fieldsOf(body, names);
    if (read.problem) {
      log.debug("Leaving Registration.shapeNative(). Fields.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        read.problem.sentence);
    }
    const attributes = read.attributes;
    const sn = String(DomainMap.fieldOf('User', 'familyName',
      attributes) || '').trim();
    const cnValues = DomainMap.fieldOf('User', 'cn', attributes);
    const cn = cnValues ? String(cnValues[0] || '').trim() : '';
    const given = String(DomainMap.fieldOf('User', 'givenName',
      attributes) || '').trim();
    if (!sn) {
      log.debug("Leaving Registration.shapeNative(). No sn.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        'The field "sn" is missing.');
    }
    if (!cn && !given) {
      log.debug("Leaving Registration.shapeNative(). No cn.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        'The field "cn" or "givenName" is missing.');
    }
    const required = RegistrationPolicy.list(
      'selfService.requiredAttributes');
    for (let i = 0; i < required.length; i++) {
      const name = String(required[i] || '').trim();
      if (deferMail && name.toLowerCase() === 'mail') {
        continue;
      }
      if (name && !this.one(attributes, name)) {
        log.debug("Leaving Registration.shapeNative(). Required.");
        return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
          'The field "' + name + '" is missing.');
      }
    }
    const username = this.textOf(body, 'username');
    if (!username) {
      log.debug("Leaving Registration.shapeNative(). No username.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        'The field "username" is missing.');
    }
    if (RegistrationPolicy.usernameProblem(username) === 'shape') {
      log.debug("Leaving Registration.shapeNative(). Username shape.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        USERNAME_SHAPE);
    }
    const mail = read.mail;
    if (mail && !this.emailSyntax(mail)) {
      log.debug("Leaving Registration.shapeNative(). Mail syntax.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        'The field "mail" is not a valid email address.');
    }
    if (mail && !this.domainAllowed(mail)) {
      log.debug("Leaving Registration.shapeNative(). Domain.");
      return this.shapeRefusal('STS-SREG-0013', HttpStatus.BAD_REQUEST,
        'That email domain is not accepted.');
    }
    const must = ready.decision.mustAccept || {};
    const terms = RegistrationPolicy.text('selfService.termsVersion');
    const privacy = RegistrationPolicy.text('selfService.privacyVersion');
    if (must.terms === true &&
        this.textOf(body, 'termsVersion') !== terms) {
      log.debug("Leaving Registration.shapeNative(). Terms.");
      return this.shapeRefusal('STS-SREG-0008', HttpStatus.BAD_REQUEST,
        'The terms have changed.');
    }
    if (must.privacy === true &&
        this.textOf(body, 'privacyVersion') !== privacy) {
      log.debug("Leaving Registration.shapeNative(). Privacy.");
      return this.shapeRefusal('STS-SREG-0009', HttpStatus.BAD_REQUEST,
        'The privacy notice has changed.');
    }
    const gate = ready.switches.emailVerificationRequired === true;
    const mailRequired = gate || required.some(function (one) {
      return String(one || '').trim().toLowerCase() === 'mail';
    });
    if (!deferMail && mailRequired && !mail) {
      const code = gate && !required.some(function (one) {
        return String(one || '').trim().toLowerCase() === 'mail';
      }) ? 'STS-SREG-0026' : 'STS-SREG-0005';
      const sentence = code === 'STS-SREG-0026' ?
        'An email address is required.' :
        'The field "mail" is missing.';
      log.debug("Leaving Registration.shapeNative(). No mail.");
      return this.shapeRefusal(code, HttpStatus.BAD_REQUEST, sentence);
    }
    if (mail) {
      attributes.mail = [mail];
    }
    const consent = this.consentLines(body, must, terms, privacy,
      ready.decision.offersMarketing === true);
    log.debug("Leaving Registration.shapeNative().");
    return {
      ok: true,
      username: username,
      password: body.password == null ? '' : String(body.password),
      mail: mail,
      attributes: attributes,
      consent: consent
    };
  }

  /**
   * Step 7. A key the body must not carry is STS-SREG-0010, including a
   * role or a group the stored defaults would have allowed. The body
   * does not grant those.
   *
   * @param res - the response
   * @param body - the parsed body
   * @param attributes - the attributes shape kept
   * @returns whether the body may be stored
   */
  private bodyPrivileges(res: Json, body: Json, attributes: Json,
                         operation?: string, how?: string): boolean {
    const op = operation || 'registerNative';
    log.debug("Entering Registration.bodyPrivileges().");
    // BOTH LEVELS (#1395's review, D8): a forbidden name under
    // `attributes` was skipped by the shape and never reached this loop,
    // so `attributes: { userPassword }` answered 201 and dropped it.
    const nested = body && body.attributes &&
      typeof body.attributes === 'object' &&
      !Array.isArray(body.attributes) ? Object.keys(body.attributes) : [];
    const keys = (body && typeof body === 'object' ? Object.keys(body) :
      []).concat(nested);
    for (let i = 0; i < keys.length; i++) {
      if (this.forbiddenKey(keys[i])) {
        this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0010', FAILED,
          ['That field cannot be set.'], op, how);
        log.debug("Leaving Registration.bodyPrivileges(). Key.");
        return false;
      }
    }
    const facts = RegistrationPolicy.factsFor([]);
    facts.creatable = RegistrationPolicy.creatableNames();
    const problem = RegistrationPolicy.privilegeProblem({
      roles: [],
      groups: [],
      attributes: Object.keys(attributes || {}),
      facts: facts
    });
    if (problem.ok !== true) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0010', FAILED,
        ['That field cannot be set.'], op, how);
      log.debug("Leaving Registration.bodyPrivileges(). Attribute.");
      return false;
    }
    log.debug("Leaving Registration.bodyPrivileges().");
    return true;
  }

  /**
   * Step 8. The sentence is the password policy's. The code stays the
   * policy's code. An empty password is refused before createUser, in
   * both modes, because setPassword refuses it after the entry exists.
   *
   * @param res - the response
   * @param username - the person
   * @param password - the submitted password
   * @returns whether createUser may run
   */
  private passwordShape(res: Json, username: string,
                        password: string): boolean {
    log.debug("Entering Registration.passwordShape().");
    if (!password) {
      const said = Sentence.say('refusals.password.missing',
        { attribute: 'userPassword' });
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-AUTHN-0055', FAILED,
        [String(said)], 'registerNative');
      log.debug("Leaving Registration.passwordShape(). Empty.");
      return false;
    }
    const credentials = this.credentials();
    const problem = credentials ?
      credentials.passwordProblem(password, username) : '';
    if (problem) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-AUTHN-0056', FAILED,
        [String(problem)], 'registerNative');
      log.debug("Leaving Registration.passwordShape(). Policy.");
      return false;
    }
    log.debug("Leaving Registration.passwordShape().");
    return true;
  }

  /**
   * Step 9. A bad stored role or group refuses the registration. The
   * public sentence does not say which name. No person is created.
   *
   * @param res - the response
   * @returns the names to apply, or null when refused
   */
  private storedDefaults(res: Json, operation?: string,
                         how?: string): Json | null {
    const op = operation || 'registerNative';
    log.debug("Entering Registration.storedDefaults().");
    this.rolesModule();
    const roles = RegistrationPolicy.list('selfService.defaultRoles');
    const groups = RegistrationPolicy.list('selfService.defaultGroups');
    const facts = RegistrationPolicy.factsFor(roles);
    const problem = RegistrationPolicy.privilegeProblem({
      roles: roles, groups: groups, attributes: [], facts: facts
    });
    if (problem.ok !== true) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0011', FAILED,
        [GENERIC], op, how);
      log.debug("Leaving Registration.storedDefaults(). Refused.");
      return null;
    }
    log.debug("Leaving Registration.storedDefaults().");
    return { roles: roles, groups: groups, facts: facts };
  }

  /**
   * Step 12. Every configured lookup runs, including after a hit.
   *
   * It runs UNDER THE CLAIMS (claimAll(), #1395's review, blocker 5):
   * two requests for one name or one address cannot both find it free.
   *
   * A HIT IS A REFUSAL, AND NATIVE STEP 2 SAYS WHICH (email-first): its
   * caller proved the address, so "that name is taken" and "that address
   * has an account" are told (TAKEN). A social finish is a redirect, and
   * the status poll is empty. A held address's holders are sent the
   * registration-attempted notice on the social path, as they are at step
   * 1; at step 2 the caller IS the address's owner, and is told instead.
   * A reserved username is a hit like a taken one.
   *
   * @param res - the response
   * @param username - the submitted name
   * @param mail - the address, or empty
   * @param link - the external subject, or empty (social)
   * @param operation - the policy operation
   * @param how - json or redirect
   * @returns whether the create may go on
   */
  private collisions(res: Json, username: string, mail: string,
                     link: string, operation?: string,
                     how?: string): boolean {
    const op = operation || 'registerNative';
    const social = op === 'registerSocialFinish';
    log.debug("Entering Registration.collisions().");
    const dir = this.directory();
    if (!dir) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
        [GENERIC], op, how);
      log.debug("Leaving Registration.collisions(). No directory.");
      return false;
    }
    const codes: string[] = [];
    let userHit = false;
    let mailHit = false;
    let linkHit = false;
    let failed = false;
    let holders: string[] = [];
    const reserved = RegistrationPolicy.usernameProblem(username) !== '' ||
      this.namesAnApplication(username);
    let foldUnknown = false;
    try {
      // A name written like another person's Kerberos principal is a taken
      // name here, and the answer is the one a taken name gets (#3349).
      userHit = !!dir.existingUserEntry(username) ||
        !!dir.principalNamesake(username);
      if (!userHit) {
        const fold = this.lookalikeTaken(dir, username);
        foldUnknown = fold === null;
        userHit = fold === true;
      }
    } catch (e) {
      // A lookup that cannot be asked is not treated as "nobody".
      log.debug("Caught in Registration.collisions(): " +
        ((e && e.message) || e));
      failed = true;
    }
    if (mail) {
      const mailAnswer = this.mailTaken(dir, mail);
      mailHit = mailAnswer.taken === true;
      holders = mailAnswer.holders || [];
      if (mailAnswer.failed) {
        failed = true;
      }
    }
    if (link) {
      const linkAnswer = this.linkTaken(link);
      linkHit = linkAnswer.taken === true;
      if (linkAnswer.failed) {
        failed = true;
      }
    }
    if (failed) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
        [GENERIC], op, how);
      log.debug("Leaving Registration.collisions(). Lookup.");
      return false;
    }
    // A FOLD NOT YET KNOWN IS NOT FREE (round seven): the store is still
    // keying the folds of people written before #1395. Refused with a
    // sentence that says to try again; a native link can be tried again.
    if (foldUnknown && !reserved) {
      this.refuse(res, HttpStatus.SERVICE_UNAVAILABLE, 'STS-SREG-0041',
        FAILED, [INDEXING], op, how);
      log.debug("Leaving Registration.collisions(). Fold not known.");
      return false;
    }
    if (reserved) {
      codes.push('STS-SREG-0029');
    }
    if (userHit) {
      codes.push(social ? 'STS-SREG-0027' : 'STS-SREG-0002');
    }
    if (mailHit) {
      codes.push('STS-SREG-0003');
    }
    if (linkHit) {
      codes.push(social ? 'STS-SREG-0017' : 'STS-SREG-0004');
    }
    if (!codes.length) {
      log.debug("Leaving Registration.collisions(). None.");
      return true;
    }
    if (mailHit && social) {
      this.noticeHolders(holders);
    }
    this.taken(res, username, codes, op, how);
    log.debug("Leaving Registration.collisions(). Taken.");
    return false;
  }

  // AN APPLICATION'S NAME IS RESERVED. A person of an application's name is
  // read as its service account (#221) at the doors that take a name and a
  // password, so nobody may take one by registering themselves; an
  // administrator who means it creates the person.
  private namesAnApplication(username: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Registration.namesAnApplication().");
    let found = true;
    try {
      const applications = require('../common/applications');
      found = [username, username.toLowerCase()].some(function (name) {
        return !!(applications.get(name) || applications.forClientId(name));
      });
    } catch (e) {
      // A register that cannot be read has not said the name is free.
      log.debug("Caught in Registration.namesAnApplication(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving Registration.namesAnApplication(). " + found);
    return found;
  }

  /**
   * The answer to a name, an address or a link already held: one audit
   * row per code, the first code marked, and a 409 whose sentence is
   * TAKEN's for native step 2 and the generic one otherwise (a social
   * finish redirects).
   *
   * @param res - the response
   * @param username - the submitted name
   * @param codes - the collisions found
   * @param op - the policy operation
   * @param how - json or redirect
   * @returns nothing
   */
  private taken(res: Json, username: string, codes: string[], op: string,
                how?: string): void {
    log.debug("Entering Registration.taken().");
    for (let i = 0; i < codes.length; i++) {
      this.note('registration.collision', codes[i], 'refused', username,
        'Registration could not be completed.', { code: codes[i] });
    }
    errorCodes.mark(res, codes[0]);
    if (how === 'redirect') {
      this.redirectRegister(res);
    } else if (!res.headersSent) {
      const said = op === 'registerNative' && TAKEN[codes[0]] ?
        TAKEN[codes[0]] : GENERIC;
      res.status(HttpStatus.CONFLICT).json({
        ok: false, errors: [said], error: FAILED
      });
    }
    log.debug("Leaving Registration.taken().");
  }

  /**
   * Sends each holder of an address the registration-attempted notice.
   *
   * @param holders - the usernames holding it
   * @returns nothing
   */
  private noticeHolders(holders: string[]): void {
    log.debug("Entering Registration.noticeHolders().");
    const mail = this.mailUses();
    for (let i = 0; i < holders.length && mail; i++) {
      try {
        mail.notice('registration-attempted', holders[i], {
          dedupKey: 'registration-attempted:' + holders[i],
          via: 'self-registration'
        });
      } catch (e) {
        // notice() does not throw. The refusal stands either way.
        log.debug("Caught in Registration.noticeHolders(): " +
          ((e && e.message) || e));
      }
    }
    log.debug("Leaving Registration.noticeHolders().");
  }

  /**
   * Claims the name, the address and the link this request would create,
   * each one atomically across nodes, then the directory's own create
   * claim on the name — the one an administrator's create and SCIM's take
   * (`ldap_server.claimCreate()`), so a registration and one of theirs
   * cannot both make the name — and catches up with the store so
   * collisions() reads what the last holder of a claim wrote (#1395's
   * review, blocker 5). The pattern is common/holder_lock.js's: claim,
   * persistence.syncNow(), check again.
   *
   * A name, an address or a link another request holds is refused like a
   * taken one. A claim store that cannot be asked refuses.
   *
   * @param res - the response
   * @param username - the submitted name
   * @param mail - the address, or empty
   * @param link - the external subject, or empty
   * @param op - the policy operation
   * @param how - json or redirect
   * @returns `{ handles, created, sent }`; `created` is the directory
   *   claim to settle, or null
   */
  private async claimAll(res: Json, username: string, mail: string,
                         link: string, op: string,
                         how?: string): Promise<Json> {
    log.debug("Entering Registration.claimAll().");
    const handles: Json[] = [];
    const social = op === 'registerSocialFinish';
    // THE NAME FOLDED (#1395's review, D7 and the third round): two names
    // that differ only in case and separators (`alice`, `Al.ice`) claim one
    // value, so they cannot both be created at once on two nodes; this is
    // the cross-node half of collisions()'s lookup of the people already
    // here.
    const userValue = 'user:' + RegistrationPolicy.usernameFold(username);
    const wanted: { kind: string; value: string }[] = [
      { kind: 'user', value: userValue }
    ];
    if (mail) {
      wanted.push({ kind: 'mail', value: 'mail:' + mail.toLowerCase() });
    }
    if (link) {
      wanted.push({ kind: 'link', value: 'link:' + link });
    }
    let lost = false;
    let used = '';
    for (let i = 0; i < wanted.length; i++) {
      const claimed = await this.claimOne(wanted[i].value);
      if (claimed && claimed.handle) {
        handles.push(claimed.handle);
      }
      if (claimed && claimed.ok === true) {
        continue;
      }
      if (claimed && claimed.reason === 'used') {
        if (!used) {
          used = wanted[i].kind;
        }
      } else {
        lost = true;
      }
    }
    let created: Json = null;
    if (!lost && !used) {
      created = await this.claimDirectoryCreate(username);
      if (!created || created.ok !== true) {
        if (created && created.reason === 'used') {
          used = 'user';
        } else {
          lost = true;
        }
        created = null;
      }
    }
    if (lost || used) {
      let code = 'STS-SREG-0015';
      if (!lost && used === 'user') {
        code = social ? 'STS-SREG-0027' : 'STS-SREG-0002';
      } else if (!lost && used === 'mail') {
        code = 'STS-SREG-0003';
      } else if (!lost && used === 'link') {
        code = social ? 'STS-SREG-0017' : 'STS-SREG-0004';
      }
      if (code === 'STS-SREG-0015') {
        this.refuse(res, HttpStatus.CONFLICT, code, FAILED, [GENERIC], op,
          how);
      } else {
        this.taken(res, username, [code], op, how);
      }
      log.debug("Leaving Registration.claimAll(). Not claimed.");
      return { handles: handles, created: null, sent: true };
    }
    const store = this.persistence();
    try {
      if (store && typeof store.clusterStore === 'function' &&
          store.clusterStore() && typeof store.syncNow === 'function') {
        await store.syncNow();
      }
    } catch (e) {
      // The lookups then read what has replicated so far. The claims
      // still keep two requests on this name or address apart.
      log.debug("Caught in Registration.claimAll(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving Registration.claimAll().");
    return { handles: handles, created: created, sent: false };
  }

  /**
   * The directory's create claim on a name (`ldap_server.claimCreate()`),
   * the one an administrator's create takes. Inert — held at once — in a
   * process whose creates cannot race. A claim store that cannot be asked
   * is `{ ok: false, reason: 'store' }`.
   *
   * @param username - the name
   * @returns the claim, to settle with the create's outcome
   */
  private async claimDirectoryCreate(username: string): Promise<Json> {
    log.debug("Entering Registration.claimDirectoryCreate().");
    const dir = this.directory();
    if (!dir || typeof dir.claimCreate !== 'function') {
      log.debug("Leaving Registration.claimDirectoryCreate(). None.");
      return { ok: true, settle: function (): void {} };
    }
    let held: Json = null;
    try {
      held = await dir.claimCreate({ username: username });
    } catch (e) {
      log.debug("Caught in Registration.claimDirectoryCreate(): " +
        ((e && e.message) || e));
      held = { ok: false, reason: 'store' };
    }
    log.debug("Leaving Registration.claimDirectoryCreate().");
    return held || { ok: false, reason: 'store' };
  }

  /**
   * Settles the directory's create claim: given back once the write has
   * committed, or at once when nothing was made. Never rejects.
   *
   * @param created - the claim, or null
   * @param succeeded - whether the person was made
   * @returns nothing
   */
  private async settleCreate(created: Json,
                             succeeded: boolean): Promise<void> {
    log.debug("Entering Registration.settleCreate().");
    try {
      if (created && typeof created.settle === 'function') {
        await created.settle(succeeded);
      }
    } catch (e) {
      // A claim not given back lapses at its own ttl.
      log.debug("Caught in Registration.settleCreate(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving Registration.settleCreate().");
  }

  /**
   * THE QUOTA ON REGISTRATIONS NOBODY HAS ACTIVATED (#1395's review, round
   * four). One client could fill `ldap.maxEntries` with accounts that never
   * expire (the default status `inactive` waits for an administrator), and
   * then nobody, administrators included, could create a person. A
   * registration that would add such an account is refused once the realm
   * holds `selfService.maxPendingRegistrations` of them. It is asked after
   * the name is checked and before the address is looked at, so the
   * refusal is the same whether the address is held or not. A count that
   * cannot be read refuses. An administrator's create never comes here.
   * Two registrations at the same moment can each see one place left, so
   * the realm can pass the quota by the registrations in flight.
   *
   * @param res - the response
   * @param status - the status a new person would be given
   * @param op - the policy operation
   * @param how - json or redirect
   * @returns whether the create may go on
   */
  private withinQuota(res: Json, status: string, op: string,
                      how: string): boolean {
    log.debug("Entering Registration.withinQuota().");
    if (!RegistrationPolicy.unactivated(status)) {
      log.debug("Leaving Registration.withinQuota(). Not counted.");
      return true;
    }
    const limit = RegistrationPolicy.integer(
      'selfService.maxPendingRegistrations');
    if (!(limit > 0)) {
      log.debug("Leaving Registration.withinQuota(). No limit.");
      return true;
    }
    let count = limit;
    try {
      const dir = this.directory();
      count = Number(dir.unactivatedRegistrationCount(limit));
    } catch (e) {
      log.debug("Caught in Registration.withinQuota(): " +
        ((e && e.message) || e));
      count = limit;
    }
    if (!(count < limit)) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0032', FAILED,
        [GENERIC], op, how);
      log.debug("Leaving Registration.withinQuota(). Full.");
      return false;
    }
    log.debug("Leaving Registration.withinQuota(). " + count);
    return true;
  }

  /**
   * Whether an existing person's username folds as this one does (#1395's
   * review, D7; the fold is rcbj's third-round decision: case and the
   * separators `.`, `-` and `_`, nothing else). `Al.ice` beside `alice` is
   * taken; `bili` beside `bill` is not. Asked of the directory's username
   * index (personFoldTaken(), one Map read), never by listing the realm's
   * names.
   *
   * A WINDOWED PROCESS (a postgres-backed worker, #349) does not hold that
   * index and answers null; there the exact name is still found by
   * existingUserEntry() and two folds created at once are kept apart by
   * claimAll()'s folded claim, but a fold of a person created earlier is
   * not refused. docs/v1.3.x/self-registration.md says so.
   *
   * @param dir - the directory
   * @param username - the submitted name
   * @returns whether a person's name folds to this one
   */
  private lookalikeTaken(dir: Json, username: string): boolean | null {
    log.debug("Entering Registration.lookalikeTaken().");
    if (!dir || typeof dir.personFoldTaken !== 'function') {
      log.debug("Leaving Registration.lookalikeTaken(). No index.");
      return false;
    }
    const answer = dir.personFoldTaken(username);
    if (answer === null) {
      log.debug("Leaving Registration.lookalikeTaken(). Not known yet.");
      return null;
    }
    const found = answer === true;
    log.debug("Leaving Registration.lookalikeTaken(). " + found);
    return found;
  }

  /**
   * Steps 11 to 16 of native step 2. The claims are released after the
   * directory commit, including when the commit fails. A failure after
   * createUser and before the person is handed on deletes that entry with
   * deletePerson. The address is the sign-up link's, so it is stored
   * verified and the status is the one a verified address gets.
   *
   * @param req - the request
   * @param res - the response
   * @param shaped - the shape result
   * @param defaults - the roles and groups to apply
   * @returns whether a 201 was sent
   */
  private async createNative(req: Json, res: Json, shaped: Json,
                             defaults: Json, ready: Ready):
      Promise<boolean> {
    log.debug("Entering Registration.createNative().");
    const handles: Json[] = [];
    let created: Json = null;
    let dn = '';
    let handed = false;
    let wrote = false;
    try {
      const held = await this.claimAll(res, shaped.username, shaped.mail,
        '', 'registerNative');
      held.handles.forEach(function (one: Json) {
        handles.push(one);
      });
      created = held.created;
      if (held.sent) {
        log.debug("Leaving Registration.createNative(). Claim.");
        return false;
      }
      const status = RegistrationPolicy.initialStatus(ready.switches, true,
        RegistrationPolicy.accountStatus());
      await this.foldMarkSeen();
      if (!this.collisions(res, shaped.username, shaped.mail, '',
          'registerNative', 'json')) {
        log.debug("Leaving Registration.createNative(). Collision.");
        return false;
      }
      if (!this.withinQuota(res, status, 'registerNative', 'json')) {
        log.debug("Leaving Registration.createNative(). Quota.");
        return false;
      }
      const dir = this.directory();
      const made = dir.createUser(shaped.username, {
        invent: false,
        origin: 'self-registration',
        provisionedBy: 'self-registration',
        mailSource: '',
        attributes: shaped.attributes,
        note: 'self-registered',
        protocol: 'registration',
        channel: 'https',
        actor: ''
      });
      if (!made || made.ok !== true) {
        this.mapCreate(res, made);
        log.debug("Leaving Registration.createNative(). Create.");
        return false;
      }
      dn = String(made.dn || '');
      wrote = true;
      if (!this.finishPassword(res, shaped, dn)) {
        log.debug("Leaving Registration.createNative(). Password.");
        return false;
      }
      if (!this.applyDefaults(res, shaped.username, dn, defaults)) {
        log.debug("Leaving Registration.createNative(). Defaults.");
        return false;
      }
      const stored = this.writeFacts(shaped.username, status,
        shaped.consent, shaped.mail);
      if (!stored) {
        this.compensate(dn);
        this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
          [GENERIC], 'registerNative');
        log.debug("Leaving Registration.createNative(). Facts.");
        return false;
      }
      handed = true;
      this.remember(req, shaped.username);
      this.note('registration.create', '', 'success', shaped.username,
        shaped.username + ' self-registered.',
        { status: status, dn: dn, mailVerified: true });
      if (shaped.consent && shaped.consent.length) {
        this.note('registration.consent', '', 'success', shaped.username,
          'Registration consent was recorded.',
          { lines: shaped.consent.length });
      }
      log.info("registration: created " + shaped.username + '.');
      res.status(HttpStatus.CREATED).json({
        ok: true, status: status, verification: 'satisfied'
      });
      log.debug("Leaving Registration.createNative().");
      return true;
    } catch (e) {
      // A throw after the entry exists and before it is handed on
      // removes that entry. The client still sees the generic sentence.
      log.debug("Caught in Registration.createNative(): " +
        ((e && e.message) || e));
      if (dn && !handed) {
        this.compensate(dn);
      }
      if (!res.headersSent) {
        this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
          [GENERIC], 'registerNative');
      }
      log.debug("Leaving Registration.createNative(). Threw.");
      return false;
    } finally {
      if (wrote) {
        await this.commitWrites();
      }
      await this.settleCreate(created, handed);
      await this.releaseAll(handles);
    }
  }

  /**
   * Social steps 7 to 16. No password. The stamp is
   * self-registration:<fedId>. A failed link deletes only the entry
   * this request just created. proved recomputes initialStatus; the
   * decision's status was computed with mail unverified.
   *
   * @param req - the request
   * @param res - the response
   * @param spec - username, mail, attributes, consent, fedId, link
   * @param how - json or redirect
   * @returns nothing
   */
  private async createSocial(req: Json, res: Json, spec: Json,
                             how: string): Promise<void> {
    const op = 'registerSocialFinish';
    log.debug("Entering Registration.createSocial().");
    const username = String(spec.username || '').trim();
    const mail = String(spec.mail || '').trim();
    const attributes = spec.attributes || {};
    const link = spec.link || {};
    if (!username) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        ['The field "username" is missing.'], op, how);
      log.debug("Leaving Registration.createSocial(). Username.");
      return;
    }
    if (RegistrationPolicy.usernameProblem(username) === 'shape') {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        [USERNAME_SHAPE], op, how);
      log.debug("Leaving Registration.createSocial(). Username shape.");
      return;
    }
    const profile = this.profileShape(attributes);
    if (!profile.ok) {
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, profile.status, profile.code, FAILED,
        profile.errors, op, how);
      log.debug("Leaving Registration.createSocial(). Shape.");
      return;
    }
    const mailOk = this.mailShape(mail);
    if (!mailOk.ok) {
      // error-code: none — refuse() marks the code it is handed
      this.refuse(res, mailOk.status, mailOk.code, FAILED,
        mailOk.errors, op, how);
      log.debug("Leaving Registration.createSocial(). Mail.");
      return;
    }
    if (!link.ok || !link.value) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
        [GENERIC], op, how);
      log.debug("Leaving Registration.createSocial(). Subject.");
      return;
    }
    if (!this.bodyPrivileges(res, attributes, attributes, op, how)) {
      log.debug("Leaving Registration.createSocial(). Privilege.");
      return;
    }
    const defaults = this.storedDefaults(res, op, how);
    if (!defaults) {
      log.debug("Leaving Registration.createSocial(). Defaults.");
      return;
    }
    const handles: Json[] = [];
    let claimed: Json = null;
    let dn = '';
    let handed = false;
    let wrote = false;
    try {
      const held = await this.claimAll(res, username, mail,
        String(link.value), op, how);
      held.handles.forEach(function (one: Json) {
        handles.push(one);
      });
      claimed = held.created;
      if (held.sent) {
        log.debug("Leaving Registration.createSocial(). Claim.");
        return;
      }
      await this.foldMarkSeen();
      if (!this.collisions(res, username, mail, String(link.value), op,
          how)) {
        log.debug("Leaving Registration.createSocial(). Collision.");
        return;
      }
      const planned = RegistrationPolicy.initialStatus(
        RegistrationPolicy.switches(), spec.proved === true,
        RegistrationPolicy.accountStatus());
      if (!this.withinQuota(res, planned, op, how)) {
        log.debug("Leaving Registration.createSocial(). Quota.");
        return;
      }
      const fedId = String(spec.fedId || '');
      const dir = this.directory();
      const created = dir.createUser(username, {
        invent: false,
        origin: 'self-registration',
        provisionedBy: 'self-registration:' + fedId,
        mailSource: '',
        attributes: attributes,
        note: 'self-registered',
        protocol: 'registration',
        channel: 'https',
        actor: ''
      });
      if (!created || created.ok !== true) {
        this.mapCreate(res, created, op, how);
        log.debug("Leaving Registration.createSocial(). Create.");
        return;
      }
      dn = String(created.dn || '');
      wrote = true;
      if (!this.applyDefaults(res, username, dn, defaults, op, how)) {
        log.debug("Leaving Registration.createSocial(). Roles.");
        return;
      }
      const proved = spec.proved === true;
      const status = RegistrationPolicy.initialStatus(
        RegistrationPolicy.switches(), proved,
        RegistrationPolicy.accountStatus());
      const stored = this.writeFacts(username, status,
        spec.consent || [], proved ? mail : '');
      if (!stored) {
        this.compensate(dn);
        dn = '';
        this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
          [GENERIC], op, how);
        log.debug("Leaving Registration.createSocial(). Facts.");
        return;
      }
      const fed = this.federation();
      let linked: Json = null;
      try {
        linked = fed && typeof fed.writeFederationLink === 'function' ?
          fed.writeFederationLink(username, String(link.value), true,
            // Part of making the account, which nobody is told of.
            { notice: false }) : null;
      } catch (e) {
        // The entry exists and is not linked. It is removed below.
        log.debug("Caught in Registration.createSocial(): " +
          ((e && e.message) || e));
        linked = null;
      }
      if (!linked || linked.ok !== true) {
        this.linkFailed(res, dn, String(link.value), how);
        dn = '';
        log.debug("Leaving Registration.createSocial(). Link.");
        return;
      }
      const verification = await this.verificationOf(
        { username: username, mail: mail }, status, dn, res, op, how);
      if (!verification) {
        dn = '';
        log.debug("Leaving Registration.createSocial(). Mail send.");
        return;
      }
      handed = true;
      this.remember(req, username);
      this.note('registration.create', '', 'success', username,
        username + ' self-registered.',
        { status: status, dn: dn, relationship: fedId });
      if (spec.consent && spec.consent.length) {
        this.note('registration.consent', '', 'success', username,
          'Registration consent was recorded.',
          { lines: spec.consent.length });
      }
      log.info("registration: created " + username + '.');
      this.createdAnswer(res, how, status, verification);
      log.debug("Leaving Registration.createSocial().");
    } catch (e) {
      // A throw after the entry exists and before it is handed on
      // removes that entry. The client still sees the generic sentence.
      log.debug("Caught in Registration.createSocial(): " +
        ((e && e.message) || e));
      if (dn && !handed) {
        this.compensate(dn);
      }
      if (!res.headersSent) {
        this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
          [GENERIC], op, how);
      }
      log.debug("Leaving Registration.createSocial(). Threw.");
    } finally {
      if (wrote) {
        await this.commitWrites();
      }
      await this.settleCreate(claimed, handed);
      await this.releaseAll(handles);
    }
  }

  /**
   * The link could not be written. The person this request just created
   * is deleted. An existing holder is STS-SREG-0017 and is not modified.
   *
   * @param res - the response
   * @param dn - the entry just created
   * @param value - the link value
   * @param how - json or redirect
   * @returns nothing
   */
  private linkFailed(res: Json, dn: string, value: string,
                     how: string): void {
    log.debug("Entering Registration.linkFailed().");
    this.compensate(dn);
    const held = value ? this.linkTaken(value) :
      { taken: false, failed: true };
    if (!held.taken) {
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
        [GENERIC], 'registerSocialFinish', how);
      log.debug("Leaving Registration.linkFailed(). Store.");
      return;
    }
    this.note('registration.collision', 'STS-SREG-0017', 'refused', '',
      GENERIC, { code: 'STS-SREG-0017' });
    errorCodes.mark(res, 'STS-SREG-0017');
    if (how === 'redirect') {
      this.redirectRegister(res);
    } else if (!res.headersSent) {
      res.status(HttpStatus.CONFLICT).json({
        ok: false, errors: [GENERIC], error: FAILED
      });
    }
    log.debug("Leaving Registration.linkFailed().");
  }

  /**
   * 201 for the JSON door. The ACS redirects; the status poll is how
   * that browser learns the outcome. Neither starts a session.
   *
   * @param res - the response
   * @param how - json or redirect
   * @param status - the status just stored
   * @param verification - mailed, satisfied or not-required
   * @returns nothing
   */
  private createdAnswer(res: Json, how: string, status: string,
                        verification: string): void {
    log.debug("Entering Registration.createdAnswer().");
    if (how === 'redirect') {
      this.redirectRegister(res);
      log.debug("Leaving Registration.createdAnswer(). Redirect.");
      return;
    }
    if (!res.headersSent) {
      res.status(HttpStatus.CREATED).json({
        ok: true, status: status, verification: verification
      });
    }
    log.debug("Leaving Registration.createdAnswer().");
  }

  /**
   * Step 8a. Screens the chosen password against Pwned Passwords, leaving
   * the verdict `credentials.setPassword()` reads at step 14 (#3035). It
   * never refuses by itself: the refusal is setPassword's, so the sentence
   * and the code (STS-AUTHN-0222) are the ones every other door answers.
   * Screening that is off, or a range API that does not answer, decides
   * nothing here, as at every door (`common/breached_passwords.ts`).
   *
   * The verdict is a row in that module's per-process cache, keyed by a
   * digest of the password; setPassword reads it in this same request on
   * this same process, so no other process's state is involved.
   *
   * @param password - the chosen password
   * @returns once the verdict is remembered, or screening decided nothing
   */
  private async screenPassword(password: string): Promise<void> {
    log.debug("Entering Registration.screenPassword().");
    let breached: Json = null;
    try {
      breached = require('../common/breached_passwords');
    } catch (e) {
      log.debug("Caught in Registration.screenPassword(): " +
        ((e && e.message) || e));
      // Not loaded in this process: nothing screens, as in credentials.
      breached = null;
    }
    if (breached) {
      await breached.screen(String(password || ''));
    }
    log.debug("Leaving Registration.screenPassword().");
  }

  /**
   * Sets the password. On failure the entry this request just created
   * is deleted and the policy's sentence is returned.
   *
   * @param res - the response
   * @param shaped - the shape result
   * @param dn - the new entry
   * @returns whether the password was stored
   */
  private finishPassword(res: Json, shaped: Json, dn: string): boolean {
    log.debug("Entering Registration.finishPassword().");
    const credentials = this.credentials();
    let set: Json = null;
    try {
      set = credentials ? credentials.setPassword(shaped.username,
        shaped.password, { initiatingEntity: 'user',
                           via: 'self-registration' }) : null;
    } catch (e) {
      log.debug("Caught in Registration.finishPassword(): " +
        ((e && e.message) || e));
      set = null;
    }
    if (!set || set.ok !== true) {
      this.compensate(dn);
      const code = errorCodes.codeOf(set) || 'STS-AUTHN-0056';
      const sentence = set && set.errors && set.errors[0] ?
        String(set.errors[0]) : GENERIC;
      this.refuse(res, HttpStatus.BAD_REQUEST, code, FAILED, [sentence],
        'registerNative');
      log.debug("Leaving Registration.finishPassword(). Refused.");
      return false;
    }
    log.debug("Leaving Registration.finishPassword().");
    return true;
  }

  /**
   * Applies an allowed default role through its seed group, or as a
   * direct user member when the role has none (DEVICE_COMPLIANCE). An
   * allowed default group is addGroupMember. The console roster is not
   * called. A failure deletes the entry just created.
   *
   * @param res - the response
   * @param username - the person
   * @param dn - the new entry
   * @param defaults - roles, groups and the facts already judged
   * @returns whether every membership was written
   */
  private applyDefaults(res: Json, username: string, dn: string,
                        defaults: Json, operation?: string,
                        how?: string): boolean {
    const op = operation || 'registerNative';
    log.debug("Entering Registration.applyDefaults().");
    const dir = this.directory();
    const roles = defaults.roles || [];
    const groups = defaults.groups || [];
    const facts = defaults.facts || { roles: [] };
    for (let g = 0; g < groups.length; g++) {
      const name = String(groups[g] || '').trim();
      if (!name) {
        continue;
      }
      const added = dir.addGroupMember(name, username, {
        protocol: 'registration', channel: 'https',
        origin: 'self-registration'
      });
      if (!added || added.ok !== true) {
        this.compensate(dn);
        this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
          [GENERIC], op, how);
        log.debug("Leaving Registration.applyDefaults(). Group.");
        return false;
      }
    }
    for (let r = 0; r < roles.length; r++) {
      const name = String(roles[r] || '').trim();
      if (!name) {
        continue;
      }
      const fact = (facts.roles || []).filter(function (one: Json) {
        return one && one.name === name;
      })[0];
      const seeds = fact && fact.groups ? fact.groups : [];
      if (seeds.length) {
        for (let s = 0; s < seeds.length; s++) {
          const added = dir.addGroupMember(String(seeds[s]), username, {
            protocol: 'registration', channel: 'https',
            origin: 'self-registration'
          });
          if (!added || added.ok !== true) {
            this.compensate(dn);
            this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
              [GENERIC], op, how);
            log.debug("Leaving Registration.applyDefaults(). Seed.");
            return false;
          }
        }
      } else if (!this.addDirectMember(name, username)) {
        this.compensate(dn);
        this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
          [GENERIC], op, how);
        log.debug("Leaving Registration.applyDefaults(). Direct.");
        return false;
      }
    }
    log.debug("Leaving Registration.applyDefaults().");
    return true;
  }

  /**
   * Adds the person as a direct user member of a role that has no seed
   * group. The write is the role register's, the same one /admin/roles
   * uses. It is not the console roster.
   *
   * @param role - the role name
   * @param username - the person
   * @returns whether the member was stored
   */
  private addDirectMember(role: string, username: string): boolean {
    log.debug("Entering Registration.addDirectMember().");
    const roles = this.rolesModule();
    if (!roles || typeof roles.read !== 'function' ||
        typeof roles.write !== 'function') {
      log.debug("Leaving Registration.addDirectMember(). No register.");
      return false;
    }
    const row = roles.read(role);
    if (!row) {
      log.debug("Leaving Registration.addDirectMember(). No role.");
      return false;
    }
    const users = (row.users || []).slice();
    const lower = username.toLowerCase();
    const held = users.some(function (one: Json) {
      return String(one || '').toLowerCase() === lower;
    });
    if (!held) {
      users.push(username);
    }
    const written = roles.write(role, {
      description: row.description,
      users: users,
      groups: row.groups,
      applications: row.applications,
      permissions: row.permissions,
      application: row.application,
      displayName: row.displayName,
      memberTypes: row.memberTypes
    });
    log.debug("Leaving Registration.addDirectMember().");
    return !!(written && written.ok === true);
  }

  /**
   * Mails the verification link when the status still requires it.
   * A failure deletes the entry. The public sentence is the mail
   * module's when it does not contain a code.
   *
   * @param shaped - the shape result
   * @param status - the status just stored
   * @param dn - the new entry
   * @param res - the response
   * @returns mailed, satisfied or not-required, or empty when refused
   */
  private async verificationOf(shaped: Json, status: string, dn: string,
                               res: Json, operation?: string,
                               how?: string): Promise<string> {
    const op = operation || 'registerNative';
    log.debug("Entering Registration.verificationOf().");
    const needs = status === 'pending' || status === 'pending-verification';
    if (!needs) {
      log.debug("Leaving Registration.verificationOf(). Not required.");
      return 'not-required';
    }
    const mail = this.mailUses();
    if (!mail) {
      this.compensate(dn);
      this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
        [GENERIC], op, how);
      log.debug("Leaving Registration.verificationOf(). No mail.");
      return '';
    }
    let sent: Json = null;
    try {
      sent = mail.startVerification(shaped.username, 'registration',
        shaped.username);
    } catch (e) {
      log.debug("Caught in Registration.verificationOf(): " +
        ((e && e.message) || e));
      sent = null;
    }
    if (sent && sent.verified === true) {
      log.debug("Leaving Registration.verificationOf(). Satisfied.");
      return 'satisfied';
    }
    if (!sent || sent.ok !== true) {
      // A LINK THAT COULD NOT BE QUEUED is recorded, and the registration
      // stands (#1395's review, D4). Only a social registration comes
      // here — a native one is made with its address already proved — and
      // social registration does not need mail (rcbj, PR #2754's sixth
      // round). The person stays pending verification, cannot sign in,
      // can ask again at /authn-api/register/resend once mail works, and
      // the expiry job removes them otherwise; the operator finds the
      // code on the audit row.
      const code = errorCodes.codeOf(sent) || 'STS-MAIL-0001';
      log.warn(errorCodes.tag(code) + 'registration: the verification ' +
               'link for ' + shaped.username + ' was not queued: ' +
               String(sent && sent.errors && sent.errors[0] || 'refused') +
               '. The registration stands, pending verification.');
      this.note('registration.verify', code, 'refused',
        shaped.username, 'The verification link was not sent.',
        { code: code, status: status });
      log.debug("Leaving Registration.verificationOf(). Not sent.");
      return 'mailed';
    }
    log.debug("Leaving Registration.verificationOf().");
    return 'mailed';
  }

  /**
   * Maps createUser's refusal. STS-LDAP-0005 and STS-LDAP-0312 are the
   * generic collision.
   * STS-LDAP-0162 is HTTP 400 naming missing. Anything else is the
   * generic completion sentence.
   *
   * @param res - the response
   * @param created - createUser's answer
   * @returns nothing
   */
  private mapCreate(res: Json, created: Json, operation?: string,
                    how?: string): void {
    const op = operation || 'registerNative';
    const social = op === 'registerSocialFinish';
    log.debug("Entering Registration.mapCreate().");
    const code = errorCodes.codeOf(created);
    if (code === 'STS-LDAP-0005' || code === 'STS-LDAP-0312') {
      const mapped = social ? 'STS-SREG-0027' : 'STS-SREG-0002';
      this.note('registration.collision', mapped, 'refused', '',
        'Registration could not be completed.', { directory: code });
      errorCodes.mark(res, mapped);
      if (how === 'redirect') {
        this.redirectRegister(res);
      } else if (!res.headersSent) {
        res.status(HttpStatus.CONFLICT).json({
          ok: false, errors: [social ? GENERIC : TAKEN[mapped]],
          error: FAILED
        });
      }
      log.debug("Leaving Registration.mapCreate(). Username.");
      return;
    }
    if (code === 'STS-LDAP-0162') {
      const missing = created && created.missing ?
        (Array.isArray(created.missing) ? created.missing[0] :
          created.missing) : 'sn';
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-SREG-0005', FAILED,
        ['The field "' + String(missing) + '" is missing.'], op, how);
      log.debug("Leaving Registration.mapCreate(). Missing.");
      return;
    }
    this.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
      [GENERIC], op, how);
    log.debug("Leaving Registration.mapCreate().");
  }

  /**
   * Deletes an entry this request just created and has not handed on.
   * The expiry job does not use this path.
   *
   * @param dn - the entry
   * @returns nothing
   */
  private compensate(dn: string): void {
    log.debug("Entering Registration.compensate().");
    if (!dn) {
      log.debug("Leaving Registration.compensate(). None.");
      return;
    }
    // THE UNIT FIRST (#1590 P8): where it holds the entry's image, its
    // rollback undoes the entry and everything the request wrote after it
    // (the password, the defaults, the facts), and tells no observer of
    // a person who never stood. The delete below is for where it cannot.
    if (writeScope.undoOperation('a registration that did not finish',
                                 [['d', dn]])) {
      log.debug("Leaving Registration.compensate(). The unit undoes it.");
      return;
    }
    const dir = this.directory();
    try {
      if (dir && typeof dir.deletePerson === 'function') {
        dir.deletePerson(dn, { door: 'a registration that did not finish' });
      }
    } catch (e) {
      // The entry may remain and the expiry job can still remove an
      // unverified one. The client is not told a second sentence.
      log.debug("Caught in Registration.compensate(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving Registration.compensate().");
  }

  /**
   * Writes status and consent, and the address as verified when the
   * caller proved it: native step 2 always (the sign-up link), a social
   * finish when its provider did.
   *
   * @param username - the person
   * @param status - the initial status
   * @param consent - the consent lines
   * @returns whether the write landed
   */
  private writeFacts(username: string, status: string,
                     consent: string[], mailVerified?: string): boolean {
    log.debug("Entering Registration.writeFacts().");
    const dir = this.directory();
    const facts: Json = { status: status, consent: consent || [] };
    if (mailVerified) {
      facts.mailVerified = mailVerified;
    }
    let written: Json = null;
    try {
      written = dir.setRegistrationFacts(username, facts);
    } catch (e) {
      log.debug("Caught in Registration.writeFacts(): " +
        ((e && e.message) || e));
      written = null;
    }
    log.debug("Leaving Registration.writeFacts().");
    return !!(written && written.ok === true);
  }

  /**
   * Remembers the username on the arrival session so GET status can
   * answer without a query. This does not authenticate the session.
   *
   * @param username - the person just created
   * @returns nothing
   */
  private remember(req: Json, username: string): void {
    const { authn: door } = this.deps;
    log.debug("Entering Registration.remember().");
    let found: Json = null;
    try {
      found = door.cookieSession(req, door.SESSION_COOKIE);
    } catch (e) {
      // The person exists. A later status poll with no name answers
      // empty rather than asking the directory for a name.
      log.debug("Caught in Registration.remember(): " +
        ((e && e.message) || e));
      found = null;
    }
    if (!found || !found.session) {
      log.debug("Leaving Registration.remember(). No session.");
      return;
    }
    found.session.registrationUsername = username;
    try {
      door.noteSessionChanged(found.session);
    } catch (e) {
      // The live row still carries the name in this process. A journal
      // miss leaves another node without it until the next write.
      log.debug("Caught in Registration.remember(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving Registration.remember().");
  }

  /**
   * The shared registration bucket, then the per-address cap when that
   * setting is not 0. 0 skips only the extra cap.
   *
   * @param req - the request
   * @param res - the response
   * @param identity - the username, or empty
   * @param address - the mail, or empty
   * @returns whether the attempt may continue
   */
  private async withinLimits(req: Json, res: Json, identity: string,
                             address: string, operation: string):
      Promise<boolean> {
    const { websecurity: limits } = this.deps;
    log.debug("Entering Registration.withinLimits().");
    let first: Json = null;
    try {
      first = await limits.attemptShared('registration', req,
        identity || undefined);
    } catch (e) {
      // An uncounted attempt would skip the cap. Fail closed.
      log.debug("Caught in Registration.withinLimits(): " +
        ((e && e.message) || e));
      first = { ok: false };
    }
    if (!first || first.ok === false) {
      this.limited(res, first, operation);
      log.debug("Leaving Registration.withinLimits(). Shared.");
      return false;
    }
    const cap = RegistrationPolicy.integer(
      'selfService.attemptsPerAddress');
    if (!(cap > 0) || !address) {
      log.debug("Leaving Registration.withinLimits().");
      return true;
    }
    let second: Json = null;
    try {
      // ONE MAILBOX, ONE BUCKET (round seven): `bomb+1@`, `bomb+2@` are
      // the same mailbox and no longer get a bucket each.
      second = await limits.attemptShared('registration-address', req,
        this.mailModule().mailboxKey(address),
        { identity: cap, identityOnly: true });
    } catch (e) {
      log.debug("Caught in Registration.withinLimits(): " +
        ((e && e.message) || e));
      second = { ok: false };
    }
    if (!second || second.ok === false) {
      this.limited(res, second, operation);
      log.debug("Leaving Registration.withinLimits(). Address.");
      return false;
    }
    log.debug("Leaving Registration.withinLimits().");
    return true;
  }

  /**
   * HTTP 429. The sentence does not say which bucket fired.
   *
   * @param res - the response
   * @param answer - the limiter's answer
   * @param operation - the policy operation being limited
   * @returns nothing
   */
  private limited(res: Json, answer: Json, operation: string): void {
    log.debug("Entering Registration.limited().");
    if (answer && answer.retryAfterS) {
      res.set('Retry-After', String(answer.retryAfterS));
    }
    this.refuse(res, HttpStatus.TOO_MANY_REQUESTS, 'STS-SREG-0022', FAILED,
      ['Too many registration attempts.'], operation);
    log.debug("Leaving Registration.limited().");
  }

  /**
   * One claim. A used or store result is not ok. The call never rejects.
   *
   * @param value - the normalized username or link
   * @returns the claim result
   */
  private async claimOne(value: string): Promise<Json> {
    log.debug("Entering Registration.claimOne().");
    const claims = this.claims();
    if (!claims) {
      log.debug("Leaving Registration.claimOne(). No store.");
      return { ok: false };
    }
    let taken: Json = null;
    try {
      taken = await claims.claim({
        scope: CLAIM_SCOPE,
        value: value,
        ttlMs: CLAIM_TTL_MS,
        realm: this.deps.realms.currentId()
      });
    } catch (e) {
      // claim() does not reject. A throw is a lost claim.
      log.debug("Caught in Registration.claimOne(): " +
        ((e && e.message) || e));
      taken = { ok: false };
    }
    log.debug("Leaving Registration.claimOne().");
    return taken || { ok: false };
  }

  /**
   * Gives every claim from this request back.
   *
   * @param handles - the handles claim() returned
   * @returns nothing
   */
  private async releaseAll(handles: Json[]): Promise<void> {
    log.debug("Entering Registration.releaseAll().");
    const claims = this.claims();
    if (claims && typeof claims.release === 'function') {
      for (let i = 0; i < handles.length; i++) {
        try {
          await claims.release(handles[i]);
        } catch (e) {
          // release() does not reject. A throw leaves the claim until
          // its ttl, which is the registry's own rule.
          log.debug("Caught in Registration.releaseAll(): " +
            ((e && e.message) || e));
        }
      }
    }
    log.debug("Leaving Registration.releaseAll().");
  }

  /**
   * Waits for the directory writes. A failure is logged and not given
   * a new code: the caller already has the person's answer.
   *
   * @returns nothing
   */
  private async commitWrites(): Promise<void> {
    log.debug("Entering Registration.commitWrites().");
    const store = this.persistence();
    if (!store || typeof store.commitThrough !== 'function') {
      log.debug("Leaving Registration.commitWrites(). None.");
      return;
    }
    try {
      await store.commitThrough();
    } catch (e) {
      // The in-process entry exists. The claim is still released by
      // the caller. A later read sees the entry or the store's retry.
      log.debug("Caught in Registration.commitWrites(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving Registration.commitWrites().");
  }

  /**
   * The closed discovery document. Providers stay empty until the
   * registration-provider predicate exists; the boolean is still the
   * effective product, so a client does not offer a redirect this
   * door cannot start.
   *
   * @returns the document
   */
  private discoveryDocument(): Json {
    log.debug("Entering Registration.discoveryDocument().");
    const switches = RegistrationPolicy.switches();
    const on = switches.enabled === true;
    const termsOn = on && switches.termsAcceptanceRequired === true;
    const privacyOn = on && switches.privacyConsentRequired === true;
    const approval = switches.administratorApprovalRequired === true;
    const inactive = RegistrationPolicy.accountStatus() !== 'active';
    const terms: Json = { required: termsOn };
    const privacy: Json = { required: privacyOn };
    if (termsOn) {
      terms.version = RegistrationPolicy.text('selfService.termsVersion');
      terms.url = RegistrationPolicy.text('selfService.termsUrl');
    }
    if (privacyOn) {
      privacy.version = RegistrationPolicy.text(
        'selfService.privacyVersion');
      privacy.url = RegistrationPolicy.text('selfService.privacyUrl');
    }
    const social = on && switches.socialRegistration === true;
    log.debug("Leaving Registration.discoveryDocument().");
    return {
      enabled: on,
      // Native registration mails a link first, so a realm that cannot
      // mail does not offer it (STS-SREG-0034 refuses it there).
      nativeRegistration: on && switches.nativeRegistration === true &&
        !RegistrationPolicy.nativeMailBlocked(),
      socialRegistration: social,
      identityLinking: on && switches.identityLinking === true,
      emailVerificationRequired: on &&
        switches.emailVerificationRequired === true,
      additionalSteps: on && (approval || inactive),
      terms: terms,
      privacy: privacy,
      marketingOffered: on && switches.marketingConsent === true,
      requiredAttributes: on ?
        RegistrationPolicy.list('selfService.requiredAttributes') : [],
      allowedEmailDomains: on ?
        RegistrationPolicy.list('selfService.allowedEmailDomains') : [],
      providers: social ? this.listedProviders() : []
    };
  }

  /**
   * sn, and cn or givenName, and every required attribute except mail.
   * Mail is mailShape, because a provider may supply it at the finish.
   *
   * @param attributes - the bag that will be stored
   * @returns ok, or the shape refusal
   */
  private profileShape(attributes: Json): Json {
    log.debug("Entering Registration.profileShape().");
    const sn = String(DomainMap.fieldOf('User', 'familyName',
      attributes) || '').trim();
    const cnValues = DomainMap.fieldOf('User', 'cn', attributes);
    const cn = cnValues ? String(cnValues[0] || '').trim() : '';
    const given = String(DomainMap.fieldOf('User', 'givenName',
      attributes) || '').trim();
    if (!sn) {
      log.debug("Leaving Registration.profileShape(). No sn.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        'The field "sn" is missing.');
    }
    if (!cn && !given) {
      log.debug("Leaving Registration.profileShape(). No cn.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        'The field "cn" or "givenName" is missing.');
    }
    const required = RegistrationPolicy.list(
      'selfService.requiredAttributes');
    for (let i = 0; i < required.length; i++) {
      const name = String(required[i] || '').trim();
      if (!name || name.toLowerCase() === 'mail') {
        continue;
      }
      if (!this.one(attributes, name)) {
        log.debug("Leaving Registration.profileShape(). Required.");
        return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
          'The field "' + name + '" is missing.');
      }
    }
    log.debug("Leaving Registration.profileShape().");
    return { ok: true };
  }

  /**
   * Syntax, the domain list, and a missing address when mail is
   * required by the gate or by requiredAttributes.
   *
   * @param mail - the address that will be stored, or empty
   * @returns ok, or the shape refusal
   */
  private mailShape(mail: string): Json {
    log.debug("Entering Registration.mailShape().");
    if (mail && !this.emailSyntax(mail)) {
      log.debug("Leaving Registration.mailShape(). Syntax.");
      return this.shapeRefusal('STS-SREG-0005', HttpStatus.BAD_REQUEST,
        'The field "mail" is not a valid email address.');
    }
    if (mail && !this.domainAllowed(mail)) {
      log.debug("Leaving Registration.mailShape(). Domain.");
      return this.shapeRefusal('STS-SREG-0013', HttpStatus.BAD_REQUEST,
        'That email domain is not accepted.');
    }
    const required = RegistrationPolicy.list(
      'selfService.requiredAttributes');
    const named = required.some(function (one) {
      return String(one || '').trim().toLowerCase() === 'mail';
    });
    const gate = RegistrationPolicy.switches()
      .emailVerificationRequired === true;
    if ((gate || named) && !mail) {
      const code = gate && !named ? 'STS-SREG-0026' : 'STS-SREG-0005';
      const sentence = code === 'STS-SREG-0026' ?
        'An email address is required.' :
        'The field "mail" is missing.';
      log.debug("Leaving Registration.mailShape(). Required.");
      return this.shapeRefusal(code, HttpStatus.BAD_REQUEST, sentence);
    }
    log.debug("Leaving Registration.mailShape().");
    return { ok: true };
  }

  /**
   * A copy of the attributes stored on the connect object, so a mail
   * value added at the finish does not mutate the held context.
   *
   * @param source - the stored bag
   * @returns the copy
   */
  private copyAttributes(source: Json): Json {
    log.debug("Entering Registration.copyAttributes().");
    const out: Json = {};
    const given = source && typeof source === 'object' &&
      !Array.isArray(source) ? source : {};
    Object.keys(given).forEach(function (key) {
      out[key] = given[key];
    });
    log.debug("Leaving Registration.copyAttributes().");
    return out;
  }

  /**
   * The address the provider sent, email then mail. Absence is empty.
   *
   * @param bag - the verified claim bag
   * @returns the trimmed address, or empty
   */
  private bagAddress(bag: Json): string {
    log.debug("Entering Registration.bagAddress().");
    const email = this.bagText(bag, 'email');
    const mail = email || this.bagText(bag, 'mail');
    log.debug("Leaving Registration.bagAddress().");
    return mail;
  }

  /**
   * One claim, or its first value when the partner sent a list.
   *
   * @param bag - the claim bag
   * @param name - the claim name
   * @returns the trimmed text, or empty
   */
  private bagText(bag: Json, name: string): string {
    log.debug("Entering Registration.bagText().");
    const raw = bag ? bag[name] : '';
    const value = Array.isArray(raw) ? raw[0] : raw;
    const text = value == null ? '' : String(value).trim();
    log.debug("Leaving Registration.bagText().");
    return text;
  }

  /**
   * The provider proved this exact address. email_verified must be
   * true, as a boolean or the string true. Absence is not proved.
   * The address must equal the one that will be stored.
   *
   * @param bag - the verified claim bag
   * @param mail - the address that will be stored
   * @returns whether the gate may be skipped for that address
   */
  private providerProved(bag: Json, mail: string): boolean {
    log.debug("Entering Registration.providerProved().");
    if (!mail) {
      log.debug("Leaving Registration.providerProved(). No address.");
      return false;
    }
    const raw = bag ? bag.email_verified : undefined;
    const value = Array.isArray(raw) ? raw[0] : raw;
    const yes = value === true || String(value).toLowerCase() === 'true';
    const sent = this.bagAddress(bag).toLowerCase();
    const same = sent === mail.toLowerCase();
    log.debug("Leaving Registration.providerProved().");
    return yes && same;
  }

  /**
   * Whether registrationProviders still names this relationship.
   *
   * @param record - the relationship, or an object with fedId
   * @returns whether it may finish a registration
   */
  private providerListed(record: Json): boolean {
    log.debug("Entering Registration.providerListed().");
    const id = String(record && record.fedId || '');
    const fed = this.federationSp();
    let rows: Json[] = [];
    try {
      rows = fed && typeof fed.registrationProviders === 'function' ?
        fed.registrationProviders() : [];
    } catch (e) {
      log.debug("Caught in Registration.providerListed(): " +
        ((e && e.message) || e));
      rows = [];
    }
    const found = id !== '' && (Array.isArray(rows) ? rows : [])
      .some(function (row: Json) {
        return row && String(row.id || '') === id;
      });
    log.debug("Leaving Registration.providerListed().");
    return found;
  }

  /**
   * The link value a verified result carries. A missing or transient
   * subject is not ok, and nobody is created.
   *
   * @param record - the relationship
   * @param result - subject and issuer, as the protocol branch left them
   * @returns stableSubjectOf's answer, or `{ ok: false }`
   */
  private linkValueOf(record: Json, result: Json): Json {
    log.debug("Entering Registration.linkValueOf().");
    let links: Json = null;
    try {
      links = require('../federation/federation_links');
    } catch (e) {
      log.debug("Caught in Registration.linkValueOf(): " +
        ((e && e.message) || e));
      links = null;
    }
    if (!links || typeof links.stableSubjectOf !== 'function') {
      log.debug("Leaving Registration.linkValueOf(). No links.");
      return { ok: false };
    }
    let stable: Json = null;
    try {
      stable = links.stableSubjectOf(record, result || {});
    } catch (e) {
      log.debug("Caught in Registration.linkValueOf(): " +
        ((e && e.message) || e));
      stable = null;
    }
    const answer = stable && stable.ok === true ? stable : { ok: false };
    log.debug("Leaving Registration.linkValueOf().");
    return answer;
  }

  /**
   * Providers advertised on discovery. id, name and protocol only.
   *
   * @returns the rows, or an empty list
   */
  private listedProviders(): Json[] {
    log.debug("Entering Registration.listedProviders().");
    const fed = this.federationSp();
    let rows: Json[] = [];
    try {
      if (fed && typeof fed.registrationProviders === 'function') {
        rows = fed.registrationProviders() || [];
      }
    } catch (e) {
      // A register that cannot be listed advertises nobody.
      log.debug("Caught in Registration.listedProviders(): " +
        ((e && e.message) || e));
      rows = [];
    }
    const out: Json[] = [];
    (Array.isArray(rows) ? rows : []).forEach(function (row: Json) {
      if (!row) {
        return;
      }
      out.push({
        id: String(row.id || ''),
        name: String(row.name || row.id || ''),
        protocol: String(row.protocol || '')
      });
    });
    log.debug("Leaving Registration.listedProviders().");
    return out;
  }

  /**
   * A refusal. The code is marked and audited. The JSON has ok, errors
   * and error, and no STS-* text.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param code - the operator code
   * @param error - registration_failed or registration_unavailable
   * @param errors - the public sentences
   * @param operation - the policy operation, for the audit
   * @returns nothing
   */
  // error-code: none — this marks the code argument before writing
  private refuse(res: Json, status: number, code: string, error: string,
                 errors: string[], operation: string, how?: string): void {
    log.debug("Entering Registration.refuse().");
    const clean: string[] = [];
    for (let i = 0; i < errors.length; i++) {
      const sentence = String(errors[i] || '');
      if (sentence.indexOf('STS-') < 0) {
        clean.push(sentence);
      }
    }
    if (!clean.length) {
      clean.push(GENERIC);
    }
    this.note('registration.refuse', code, 'refused', '',
      clean[0], { operation: operation });
    errorCodes.mark(res, code);
    if (!res.headersSent && how === 'redirect') {
      this.redirectRegister(res);
      log.debug("Leaving Registration.refuse(). Redirect.");
      return;
    }
    if (!res.headersSent) {
      res.status(status).json({ ok: false, errors: clean, error: error });
    }
    log.debug("Leaving Registration.refuse().");
  }

  /**
   * The ACS answer. The code is already marked. The browser learns the
   * outcome from the status poll, not from this body.
   *
   * @param res - the response
   * @returns nothing
   */
  private redirectRegister(res: Json): void {
    log.debug("Entering Registration.redirectRegister().");
    res.status(HttpStatus.SEE_OTHER).set('Cache-Control', 'no-store')
      .set('Location', '/authn/register').end();
    log.debug("Leaving Registration.redirectRegister().");
  }

  /**
   * One audit row. A throw here does not change the HTTP answer.
   *
   * @param action - the registration action
   * @param code - the error code, or empty on success
   * @param outcome - success or refused
   * @param username - the actor and, with no dn, the target
   * @param summary - the sentence
   * @param detail - the detail object
   * @returns nothing
   */
  private note(action: string, code: string, outcome: string,
               username: string, summary: string, detail: Json): void {
    log.debug("Entering Registration.note().");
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
      // audit.audit swallows its own failures. This catch keeps a
      // throw from turning a finished registration into a 500.
      log.debug("Caught in Registration.note(): " +
        ((e && e.message) || e));
    }
    log.debug("Leaving Registration.note().");
  }

  /**
   * Turns a rejected promise into the generic sentence when the handler
   * did not already answer.
   *
   * @param pending - the handler
   * @param res - the response
   * @returns nothing
   */
  private settle(pending: Promise<void>, res: Json): void {
    const self = this;
    log.debug("Entering Registration.settle().");
    Promise.resolve(pending).then(function () {
      log.debug("Leaving Registration.settle().");
    }, function (e: Json) {
      // The handler threw after its own catch. Answer once, with no
      // code in the JSON.
      log.debug("Caught in Registration.settle(): " +
        ((e && e.message) || e));
      if (!res.headersSent) {
        self.refuse(res, HttpStatus.CONFLICT, 'STS-SREG-0015', FAILED,
          [GENERIC], 'registerNative');
      }
      log.debug("Leaving Registration.settle(). Caught.");
    });
  }

  /**
   * The JSON body. An array or a value that is not an object is an
   * empty object, which shape then refuses.
   *
   * @param req - the request
   * @returns the body object
   */
  private bodyOf(req: Json): Json {
    log.debug("Entering Registration.bodyOf().");
    let body: Json = null;
    if (req.body && typeof req.body === 'object' &&
        !Array.isArray(req.body)) {
      body = req.body;
    } else {
      body = this.deps.helpers.parseBody(req);
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      body = {};
    }
    log.debug("Leaving Registration.bodyOf().");
    return body;
  }

  /**
   * A trimmed string field of the body.
   *
   * @param body - the body
   * @param name - the field
   * @returns the text, or empty
   */
  private textOf(body: Json, name: string): string {
    log.debug("Entering Registration.textOf().");
    const value = body ? body[name] : '';
    const text = value == null ? '' : String(value).trim();
    log.debug("Leaving Registration.textOf().");
    return text;
  }

  /**
   * The address the body offered: fieldsOf()'s, and so the one the
   * per-address cap, the domain check, the existence check, the claim and
   * the create all read (#1395's review, blocker 4 and its second round).
   * A body fieldsOf() refuses offers no address here, and is refused by
   * shapeNative() before anything reads one.
   *
   * @param body - the body
   * @returns the trimmed address, or empty
   */
  private addressOf(body: Json): string {
    log.debug("Entering Registration.addressOf().");
    const read = this.fieldsOf(body, RegistrationPolicy.creatableNames());
    const found = read.problem ? '' : read.mail;
    log.debug("Leaving Registration.addressOf().");
    return found;
  }

  /**
   * THE ONE READING OF A REGISTRATION BODY'S ATTRIBUTES (#1395's review,
   * round two, D1 and D8). addressOf(), the shape checks and the create
   * used to read the body separately, and disagreed: `mail: ['', victim]`
   * was an empty address to the checks and the victim's address to the
   * create. Now every one of them reads this answer, so they cannot.
   *
   * The top level (less the ceremony controls) and `attributes` are read
   * alike. A name the catalogue does not list, a name given twice in any
   * spelling or at both levels, an `attributes` that is not an object, a
   * `null`, a value that is neither text nor a number, an empty entry in a
   * list, and an address that is anything but one string are each
   * refused. A forbidden name (a role, `userPassword`, `memberOf`,
   * `__proto__`) is not refused here; it is listed in `forbidden` and
   * bodyPrivileges() refuses it, at either level, with its own code.
   * An empty string is no value: the hosted form sends its empty boxes.
   *
   * @param body - the body
   * @param names - the creatable catalogue, or null for any name
   * @returns `{ problem, attributes, mail, forbidden }`; `problem` is
   *   `{ field, sentence }` or null
   */
  private fieldsOf(body: Json, names: string[] | null): Json {
    log.debug("Entering Registration.fieldsOf().");
    const self = this;
    const out: Json = { problem: null, attributes: {}, mail: '',
                        forbidden: [] };
    const seen: { [name: string]: boolean } = {};
    const refuse = function (field: string, sentence: string): void {
      if (!out.problem) {
        out.problem = { field: field, sentence: sentence };
      }
    };
    const nested = body ? body.attributes : undefined;
    if (nested !== undefined && !Registration.plainObject(nested)) {
      refuse('attributes', 'The field "attributes" must be an object.');
    }
    const read = function (source: Json, top: boolean): void {
      if (out.problem || !Registration.plainObject(source)) {
        return;
      }
      const keys = Object.keys(source);
      for (let i = 0; i < keys.length && !out.problem; i++) {
        const key = keys[i];
        const lower = key.trim().toLowerCase();
        if (top && CEREMONY[lower] === true && lower !== 'email') {
          continue;
        }
        if (self.forbiddenKey(key)) {
          out.forbidden.push(key);
          continue;
        }
        const name = lower === 'email' ? 'mail' :
          (RegistrationPolicy.canonicalName(lower) || key);
        if (Array.isArray(names) && !names.some(function (one) {
          return String(one || '').trim().toLowerCase() ===
            name.toLowerCase();
        })) {
          refuse(key, 'The field "' + key + '" is not accepted.');
          return;
        }
        if (seen[name.toLowerCase()] === true) {
          refuse(name, 'The field "' + name + '" is given more than once.');
          return;
        }
        seen[name.toLowerCase()] = true;
        const values = Registration.valuesOf(source[key], name === 'mail');
        if (values === null) {
          refuse(name, name === 'mail' ?
            'The field "mail" must be one email address.' :
            'The field "' + name + '" has a value that is empty or ' +
            'not text.');
          return;
        }
        if (!values.length) {
          continue;
        }
        if (name === 'mail') {
          out.mail = values[0];
        }
        out.attributes[name] = values;
      }
    };
    read(body, true);
    read(nested, false);
    log.debug("Leaving Registration.fieldsOf(). " +
      (out.problem ? 'Refused: ' + out.problem.field : 'Read.'));
    return out;
  }

  /**
   * Whether a value is an object made by a JSON object literal: not
   * null, not an array, and with no prototype but Object's.
   *
   * @param value - the value
   * @returns whether it is a plain object
   */
  private static plainObject(value: Json): boolean {
    log.debug("Entering Registration.plainObject().");
    const plain = !!value && typeof value === 'object' &&
      !Array.isArray(value) &&
      (Object.getPrototypeOf(value) === Object.prototype ||
       Object.getPrototypeOf(value) === null);
    log.debug("Leaving Registration.plainObject().");
    return plain;
  }

  /**
   * One field's values, trimmed. An empty string is no value. `null`, a
   * boolean, an object, an empty list and a list holding an empty or
   * non-text entry are refused (null). An address is one string only.
   *
   * @param value - the body's value
   * @param address - whether the field is `mail`
   * @returns the values, `[]` for none, or null when refused
   */
  private static valuesOf(value: Json, address: boolean): string[] | null {
    log.debug("Entering Registration.valuesOf().");
    const one = function (item: Json): string | null {
      if (typeof item === 'string') {
        return item.trim();
      }
      if (typeof item === 'number' && isFinite(item) && !address) {
        return String(item);
      }
      return null;
    };
    if (Array.isArray(value)) {
      if (address || !value.length) {
        log.debug("Leaving Registration.valuesOf(). A list refused.");
        return null;
      }
      const list: string[] = [];
      for (let i = 0; i < value.length; i++) {
        const text = one(value[i]);
        if (!text) {
          log.debug("Leaving Registration.valuesOf(). An empty entry.");
          return null;
        }
        list.push(text);
      }
      log.debug("Leaving Registration.valuesOf(). A list.");
      return list;
    }
    const text = one(value);
    if (text === null) {
      log.debug("Leaving Registration.valuesOf(). Not text.");
      return null;
    }
    log.debug("Leaving Registration.valuesOf().");
    return text ? [text] : [];
  }

  /**
   * Whether the address has one @ and a domain with a dot.
   *
   * @param value - the address
   * @returns whether it is syntactically an email address
   */
  private emailSyntax(value: string): boolean {
    log.debug("Entering Registration.emailSyntax().");
    const text = String(value || '').trim();
    const at = text.indexOf('@');
    let ok = at > 0 && at === text.lastIndexOf('@') &&
      text.indexOf(' ') < 0;
    const domain = ok ? text.slice(at + 1) : '';
    if (!domain || domain.charAt(0) === '.' ||
        domain.charAt(domain.length - 1) === '.' ||
        domain.indexOf('.') < 1 || domain.indexOf('..') >= 0) {
      ok = false;
    }
    log.debug("Leaving Registration.emailSyntax().");
    return ok;
  }

  /**
   * Whether the address's domain is on the allow list. An empty list
   * accepts any syntactically valid domain.
   *
   * @param value - the address
   * @returns whether the domain is accepted
   */
  private domainAllowed(value: string): boolean {
    log.debug("Entering Registration.domainAllowed().");
    const list = RegistrationPolicy.list('selfService.allowedEmailDomains');
    if (!list.length) {
      log.debug("Leaving Registration.domainAllowed(). Any.");
      return true;
    }
    const at = value.lastIndexOf('@');
    const domain = at >= 0 ? value.slice(at + 1).toLowerCase() : '';
    const found = list.some(function (one) {
      return String(one || '').trim().toLowerCase() === domain;
    });
    log.debug("Leaving Registration.domainAllowed().");
    return found;
  }

  /**
   * Whether a key is one the body must not carry.
   *
   * @param key - the field name
   * @returns true when the privilege step refuses it
   */
  private forbiddenKey(key: string): boolean {
    log.debug("Entering Registration.forbiddenKey().");
    const lower = String(key || '').trim().toLowerCase();
    // A NAME THAT REACHES AN OBJECT'S PROTOTYPE (#1395's review, D8) is
    // refused here, at either level: copied, it set no attribute and
    // changed the copy's prototype, and the request answered 201.
    const forbidden = HARD[lower] === true || lower.indexOf('sts') === 0 ||
      lower === '__proto__' || lower === 'constructor' ||
      lower === 'prototype';
    log.debug("Leaving Registration.forbiddenKey().");
    return forbidden;
  }

  /**
   * The first stored value of an attribute, compared without case.
   *
   * @param attributes - the bag
   * @param name - the attribute
   * @returns the value, or empty
   */
  private one(attributes: Json, name: string): string {
    log.debug("Entering Registration.one().");
    const wanted = name.toLowerCase();
    const keys = Object.keys(attributes || {});
    let value = '';
    for (let i = 0; i < keys.length; i++) {
      if (keys[i].toLowerCase() === wanted) {
        const held = attributes[keys[i]];
        value = Array.isArray(held) ? String(held[0] || '') :
          String(held || '');
        break;
      }
    }
    log.debug("Leaving Registration.one().");
    return value.trim();
  }

  /**
   * Consent lines for the versions the body accepted. Terms do not
   * write a marketing line. Marketing is written only when the offer
   * is on and the body asked for it.
   *
   * @param body - the body
   * @param must - terms and privacy required
   * @param terms - the configured terms version
   * @param privacy - the configured privacy version
   * @param marketing - whether the offer is on
   * @returns the lines
   */
  private consentLines(body: Json, must: Json, terms: string,
                       privacy: string, marketing: boolean): string[] {
    log.debug("Entering Registration.consentLines().");
    const stamp = this.stamp();
    const lines: string[] = [];
    if (must.terms === true) {
      lines.push(stamp + ' terms ' + terms);
    }
    if (must.privacy === true) {
      lines.push(stamp + ' privacy ' + privacy);
    }
    if (marketing && (body.marketing === true || body.marketing === 'true')) {
      lines.push(stamp + ' marketing 1');
    }
    log.debug("Leaving Registration.consentLines().");
    return lines;
  }

  /**
   * A generalized time, UTC, with no fraction.
   *
   * @returns YYYYMMDDHHMMSSZ
   */
  private stamp(): string {
    log.debug("Entering Registration.stamp().");
    const now = new Date();
    const pad = function (n: number): string {
      return (n < 10 ? '0' : '') + String(n);
    };
    const text = String(now.getUTCFullYear()) +
      pad(now.getUTCMonth() + 1) + pad(now.getUTCDate()) +
      pad(now.getUTCHours()) + pad(now.getUTCMinutes()) +
      pad(now.getUTCSeconds()) + 'Z';
    log.debug("Leaving Registration.stamp().");
    return text;
  }

  /**
   * A shape refusal, not yet sent.
   *
   * @param code - the code
   * @param status - the HTTP status
   * @param sentence - the public sentence
   * @returns the refusal
   */
  private shapeRefusal(code: string, status: number,
                       sentence: string): Json {
    log.debug("Entering Registration.shapeRefusal().");
    log.debug("Leaving Registration.shapeRefusal().");
    return {
      ok: false, code: code, status: status, error: FAILED,
      errors: [sentence]
    };
  }

  /**
   * The arrival session behind the cookie, or null.
   *
   * @param req - the request
   * @returns cookieSession's answer
   */
  private arrival(req: Json): Json {
    const { authn: door } = this.deps;
    log.debug("Entering Registration.arrival().");
    let found: Json = null;
    try {
      found = door.cookieSession(req, door.SESSION_COOKIE);
    } catch (e) {
      log.debug("Caught in Registration.arrival(): " +
        ((e && e.message) || e));
      found = null;
    }
    log.debug("Leaving Registration.arrival().");
    return found && found.session ? found : null;
  }

  /**
   * The registration status stored on the person, or empty.
   *
   * @param username - the person
   * @returns the status value
   */
  private storedStatus(username: string): string {
    log.debug("Entering Registration.storedStatus().");
    const dir = this.directory();
    let entry: Json = null;
    try {
      entry = dir ? dir.existingUserEntry(username) : null;
    } catch (e) {
      log.debug("Caught in Registration.storedStatus(): " +
        ((e && e.message) || e));
      entry = null;
    }
    const attrs = entry && entry.attributes ? entry.attributes : {};
    const values = attrs.stsregistrationstatus || [];
    const status = values[0] ? String(values[0]) : '';
    log.debug("Leaving Registration.storedStatus().");
    return status;
  }

  /**
   * Whether a person in this realm holds the address, compared without
   * case, and who. The directory's own lookup (#1395's review, blocker
   * 2): this asked a name the directory did not export, so every address
   * read as a failed lookup and every registration with one was refused.
   *
   * @param dir - the directory
   * @param mail - the address
   * @returns whether a person has it, who, and whether the lookup failed
   */
  private mailTaken(dir: Json, mail: string):
      { taken: boolean; failed: boolean; holders: string[] } {
    log.debug("Entering Registration.mailTaken().");
    let holders: string[] = [];
    let failed = false;
    try {
      if (!dir || typeof dir.peopleByMail !== 'function') {
        failed = true;
      } else {
        const found = dir.peopleByMail(String(mail || '').toLowerCase());
        holders = (Array.isArray(found) ? found : []).map(
          function (one: Json): string {
            return String((one && one.username) || '');
          }).filter(function (one: string): boolean {
          return one !== '';
        });
      }
    } catch (e) {
      // A thrown lookup is not "nobody".
      log.debug("Caught in Registration.mailTaken(): " +
        ((e && e.message) || e));
      failed = true;
    }
    log.debug("Leaving Registration.mailTaken().");
    return { taken: holders.length > 0, failed: failed, holders: holders };
  }

  /**
   * Whether the external subject is already linked. Native passes empty
   * and does not call this.
   *
   * @param link - the link value
   * @returns whether somebody holds it, and whether the lookup threw
   */
  private linkTaken(link: string): { taken: boolean; failed: boolean } {
    log.debug("Entering Registration.linkTaken().");
    let taken = false;
    let failed = false;
    try {
      const fed = this.federation();
      if (!fed || typeof fed.peopleLinkedBy !== 'function') {
        failed = true;
      } else {
        const rows = fed.peopleLinkedBy(link);
        taken = Array.isArray(rows) && rows.length > 0;
      }
    } catch (e) {
      // A thrown lookup is not a collision and not "nobody".
      log.debug("Caught in Registration.linkTaken(): " +
        ((e && e.message) || e));
      failed = true;
    }
    log.debug("Leaving Registration.linkTaken().");
    return { taken: taken, failed: failed };
  }

  /**
   * The directory, required when a request asks.
   *
   * @returns the ldap module, or null
   */
  private directory(): Json {
    log.debug("Entering Registration.directory().");
    let dir: Json = null;
    try {
      dir = require('../ldap/ldap_server');
    } catch (e) {
      // No directory means no create. The caller refuses without one.
      log.debug("Caught in Registration.directory(): " +
        ((e && e.message) || e));
      dir = null;
    }
    log.debug("Leaving Registration.directory().");
    return dir;
  }

  /**
   * The credential store, required when a password is judged.
   *
   * @returns the credentials module, or null
   */
  private credentials(): Json {
    log.debug("Entering Registration.credentials().");
    let mod: Json = null;
    try {
      mod = require('../common/credentials');
    } catch (e) {
      log.debug("Caught in Registration.credentials(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.credentials().");
    return mod;
  }

  /**
   * The mail uses, required when a link is sent or spent.
   *
   * @returns the module, or null
   */
  private mailUses(): Json {
    log.debug("Entering Registration.mailUses().");
    let mod: Json = null;
    try {
      mod = require('../common/mail_uses');
    } catch (e) {
      log.debug("Caught in Registration.mailUses(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.mailUses().");
    return mod;
  }

  /**
   * The role register, required so a stored default's seed group can
   * be read. Requiring it fills the cache the policy's facts read.
   *
   * @returns the module, or null
   */
  private rolesModule(): Json {
    log.debug("Entering Registration.rolesModule().");
    let mod: Json = null;
    try {
      mod = require('../common/roles');
    } catch (e) {
      log.debug("Caught in Registration.rolesModule(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.rolesModule().");
    return mod;
  }

  /**
   * The federation register, for the second mail lookup and for links.
   *
   * @returns the module, or null
   */
  private federation(): Json {
    log.debug("Entering Registration.federation().");
    let mod: Json = null;
    try {
      mod = require('../federation/federation');
    } catch (e) {
      log.debug("Caught in Registration.federation(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.federation().");
    return mod;
  }

  /**
   * The federation relying-party door.
   *
   * @returns the module, or null
   */
  private federationSp(): Json {
    log.debug("Entering Registration.federationSp().");
    let mod: Json = null;
    try {
      mod = require('../federation/federation_sp');
    } catch (e) {
      log.debug("Caught in Registration.federationSp(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.federationSp().");
    return mod;
  }

  /**
   * The claim registry.
   *
   * @returns the module, or null
   */
  private claims(): Json {
    log.debug("Entering Registration.claims().");
    let mod: Json = null;
    try {
      mod = require('../cluster/cluster_claims');
    } catch (e) {
      log.debug("Caught in Registration.claims(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.claims().");
    return mod;
  }

  /**
   * The mail module, for the sign-up link (`sendToSignupAddress()`).
   *
   * @returns the module
   */
  private mailModule(): Json {
    log.debug("Entering Registration.mailModule().");
    log.debug("Leaving Registration.mailModule().");
    return require('../common/mail');
  }

  /**
   * THE FOLD MARK, ASKED BEFORE IT IS JUDGED (#3024). `personFoldTaken()`
   * answers a miss as "not known" until this process has SEEN the fold key
   * backfill's done mark, and a process only learns the mark from a read it
   * starts without waiting (`fold_index_backfill.primeAsync()`). A request
   * worker whose store was not open when the job was installed had never
   * read it, so the first step 2 it served was refused STS-SREG-0041 on a
   * store whose keys had long been complete — every native registration on
   * a fresh postgres deployment, once per worker. So the read is awaited
   * here, before the collisions: one query until the mark is seen, none
   * after. It never rejects; a store that cannot be asked leaves the answer
   * as it was, and the refusal stands.
   *
   * @returns a promise of nothing
   */
  private async foldMarkSeen(): Promise<void> {
    log.debug("Entering Registration.foldMarkSeen().");
    let backfill: Json = null;
    try {
      backfill = require('../persistence/fold_index_backfill');
    } catch (e) {
      log.debug("Caught in Registration.foldMarkSeen(): " +
        ((e && e.message) || e));
      backfill = null;
    }
    if (backfill && typeof backfill.primeAsync === 'function') {
      await backfill.primeAsync();
    }
    log.debug("Leaving Registration.foldMarkSeen().");
  }

  /**
   * The persistence store, for commitThrough.
   *
   * @returns the module, or null
   */
  private persistence(): Json {
    log.debug("Entering Registration.persistence().");
    let mod: Json = null;
    try {
      mod = require('../persistence/persistence');
    } catch (e) {
      log.debug("Caught in Registration.persistence(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.persistence().");
    return mod;
  }

  /**
   * The risk engine, required only when the risk arm is on.
   *
   * @returns the module, or null
   */
  private riskEngine(): Json {
    log.debug("Entering Registration.riskEngine().");
    let mod: Json = null;
    try {
      mod = require('../risk/risk_engine');
    } catch (e) {
      log.debug("Caught in Registration.riskEngine(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.riskEngine().");
    return mod;
  }

  /**
   * The issuance gate.
   *
   * @returns the module, or null
   */
  private issuance(): Json {
    log.debug("Entering Registration.issuance().");
    let mod: Json = null;
    try {
      mod = require('../common/issuance_gate');
    } catch (e) {
      log.debug("Caught in Registration.issuance(): " +
        ((e && e.message) || e));
      mod = null;
    }
    log.debug("Leaving Registration.issuance().");
    return mod;
  }
}

const slot = new InstanceSlot<Registration>(
  'authn/registration',
  function (): Registration {
    return new Registration(Registration.defaultDeps());
  },
  null,
  log);

slot.buildNowUnlessDeferred();

/**
 * Anonymous self-registration (#1395).
 *
 * Exports the class and the routes. The provider finish is forwarded
 * so the federation callback can call it without a second create path.
 * @namespace
 */
export = {
  Registration: Registration,
  installInstance: function (instance: Registration): void {
    slot.install(instance);
  },
  instanceOrigin: function (): string {
    return slot.origin();
  },
  registerRoutes: slot.forward('registerRoutes'),
  registrationRisk: slot.forward('registrationRisk'),
  finishFromProvider: slot.forward('finishFromProvider'),
  whenIdle: slot.forward('whenIdle')
};
