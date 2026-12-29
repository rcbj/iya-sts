// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_authn.ts
//
// ---------------------------------------------------------------------------
// THE SIGN-IN SURFACE'S RUNTIME (#571, 2026-10-12).
//
// `authn/authn-spa.js`, served at `/authn/signin.js`, is built from this. It
// is the public surfaces' runtime (`common/web_surface.ts`) over the sign-in
// page table (`web_authn_pages.ts`), with what a sign-in needs beyond a form
// sent as JSON:
//
//   * THE CSRF BINDING (rcbj's decision 2 on #571): every act carries
//     `X-CSRF-Token` — the `csrf` the page's view answered, the token of the
//     browser's `sts_session` cookie — and `Content-Type: application/json`;
//     the browser adds the `Origin` (`authn/authn_api.ts` checks all three).
//   * WHICH OPERATION A BUTTON IS: the screen is one form with several
//     submit buttons, and each button's `action` is one operation, read off
//     the API's index (`mirrors` and `action`) — a control no operation is
//     the door of is refused rather than guessed, the surface's rule.
//   * THE NEXT STEP an act answers: `redirect`, `mfa` and `password-change`
//     navigate to `location`; `home-cell` sends the form it names exactly as
//     the re-post page #98 drew did (its method, its address, its fields);
//     a refusal draws the screen again with the sentence, from a fresh view.
//   * THE PASSKEY WITH NO USERNAME (#474): the button and the username
//     field's autofill (conditional mediation, WebAuthn Level 3 section
//     5.1.4) run the ceremony here — `/authn/webauthn.js` did it for the
//     server-drawn screen — over `POST …/passkey/options` and `POST
//     …/passkey`, a refused credential nobody holds signalled to the
//     credential manager (section 5.1.10), and the autofill not armed again
//     after a refusal, or an authenticator that answers it unasked loops.
//   * THE STEPS AFTER THE SCREEN (#572, #573): the second-factor pages and
//     the emailed factor's, each act a `POST /authn-api/mfa/{id}/…` named by
//     the form's page and the button pressed (`STEP_ACTS`); the passkey
//     step's ceremony (`stepPasskey()`), armed by `…/webauthn/options` and
//     answered to `…/webauthn` over `common/web_webauthn.ts`, which the
//     portal's ceremonies and the screen's passkey share — the script
//     `/authn/webauthn.js` ran it until #572; the waiting page of a mailed
//     link asking again every few seconds (`poll()`), which was a `<meta>`
//     refresh; and an answer that ENDS an emailed factor's page (`end`),
//     drawn as the end page the server drew.
//   * A TRANSACTION IDENTIFIER (#2447), only when the index marks that
//     act. The sign-in screens' operations are unmarked, so `send()` stays
//     today's request. A marked act creates an identifier first and sends
//     it as `Iya-Transaction-ID`. Create itself is unmarked, so it does
//     not recurse. The screens do not call the probes.
//
//   * THE BROWSER FINGERPRINT (#62 P6), only where the view says the realm
//     asks for one: `/authn/fingerprint.js` loaded beside this script — the
//     library is not a `web_` module and cannot be bundled into one — and
//     its visitorId sent with the act.
//
//   * THE SPNEGO SIGN-IN'S BODIES (#575): `/authn/spnego`'s first 401, its
//     403 when off and its signed-in 200 are the shell with the page's
//     state in `data-sts-state`, drawn from it and never fetched — the
//     RFC 4559 exchange is the browser's navigation, untouched.
//
//   * THE OAUTH CONSENT SCREEN (#576): `/oauth2/consent` is a page of this
//     surface although it is not under `/authn` — the address the
//     authorization endpoint has always sent a person to — so the runtime
//     owns that one path beside its base (`surfacePath()`). Allow and Deny
//     go to `POST /authn-api/consent/{id}` with the limits a person
//     lowered, bound as every act here is, and the answer names the
//     authorization request to go back to. The bundle is served at
//     `/oauth2/consent.js` as well as `/authn/signin.js`, so the page's
//     listener serves its script whichever listener `/authn` is on (#472).
//
// `authn-spa.js` and never `authn.js` on disk: `authn/authn.js` is the server
// module `authn.ts` compiles to, and the bundle would overwrite it.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// Its browser objects arrive in `env`.
// ---------------------------------------------------------------------------

import WebSurface = require('../common/web_surface');
import WebPage = require('../common/web_page');
import WebWebAuthn = require('../common/web_webauthn');
import AuthnPages = require('./web_authn_pages');
// THE WALLET'S PAGES RUN (#574): the start, the poll, the Digital
// Credentials API call — `/authn/wallet.js` until then.
import WebVcSignin = require('../oid4vc/web_vc_signin');
import WebTransactions = require('../common/web_transactions');
import HttpStatus = require('../common/http_status');

type Json = any;

declare const HTMLFormElement: any;

// The script the fingerprint comes from, and the window member it leaves
// the visitorId in.
const FINGERPRINT_SCRIPT = '/authn/fingerprint.js';

// The consent screen's page (#576): the one path of this surface outside
// `/authn`.
const CONSENT_PATH = '/oauth2/consent';

// The account picker's page (#561), whose three buttons are three
// operations told apart by `action`, as the screen's are.
const ACCOUNTS_PATH = '/authn/accounts';

// How long a pressed ceremony waits before asking once more, where it was
// refused as pending just after it aborted the autofill.
const PENDING_RETRY_MS = 300;

// THE STEPS' ACTS (#572, #573): for each page, the `action` of each of its
// buttons, the operation under `/authn-api/mfa/{id}/` it is, and the body
// it sends from the form's fields (and, for the mailed link, the token off
// the location). A button this table does not name is refused rather than
// guessed, the surface's rule.
const STEP_ACTS: Json = {
  '/authn/totp': {
    totp: { op: 'totp', body: function (f: Json): Json {
      return { code: f.code };
    } },
    // An HOTP token's two-code resynchronisation (the #1955 review).
    resync: { op: 'totp', body: function (f: Json): Json {
      return { code: f.resync1, code2: f.resync2 };
    } } },
  '/authn/backup-code': {
    'backup-code': { op: 'backup-code', body: function (f: Json): Json {
      return { code: f.code };
    } } },
  '/authn/password-factor': {
    password: { op: 'password', body: function (f: Json): Json {
      return { password: f.password };
    } } },
  '/authn/mfa-setup': {
    totp: { op: 'setup/totp', body: function (): Json {
      return {};
    } },
    'confirm-totp': { op: 'setup/confirm', body: function (f: Json): Json {
      return { code: f.code };
    } },
    webauthn: { op: 'setup/webauthn', body: function (): Json {
      return {};
    } },
    ignore: { op: 'skip', body: function (): Json {
      return {};
    } } },
  // THE ROLE STEP (#1072): Continue, with the roles ticked.
  '/authn/roles': {
    choose: { op: 'roles', body: function (f: Json): Json {
      return { roles: [].concat(f.roles || []).map(String) };
    } } },
  // THE TERMS STEP (#1395): Accept, or Decline.
  '/authn/terms': {
    accept: { op: 'terms', body: function (): Json {
      return { accept: true };
    } },
    decline: { op: 'terms', body: function (): Json {
      return { accept: false };
    } } },
  // THE POST-LOGIN ACTIVITY (#1096): Register, and Skip.
  '/authn/post-login': {
    register: { op: 'post-login/register', body: function (): Json {
      return {};
    } },
    skip: { op: 'post-login/skip', body: function (): Json {
      return {};
    } },
    // THE MAIL-ENCRYPTION ACTIVITY (#2009 P2): the challenge, an OpenPGP
    // key with its signed challenge, or an S/MIME certificate.
    'openpgp-challenge': { op: 'post-login/mail', body: function (): Json {
      return { act: 'openpgp-challenge' };
    } },
    'openpgp-register': { op: 'post-login/mail',
      body: function (f: Json): Json {
        return { act: 'openpgp-register', publicKey: f.publicKey || '',
                 signed: f.signed || '' };
      } },
    'smime-register': { op: 'post-login/mail',
      body: function (f: Json): Json {
        return { act: 'smime-register', certificate: f.certificate || '' };
      } },
    // THE PIV RE-ISSUE (#2009 P3): one slot's request and attestations, or
    // going on once every slot has a new certificate.
    'piv-enrol': { op: 'post-login/piv', body: function (f: Json): Json {
      return { act: 'piv-enrol', slot: f.slot || '', csr: f.csr || '',
               slotPem: f.slotPem || '',
               attestationPem: f.attestationPem || '' };
    } },
    'piv-continue': { op: 'post-login/piv', body: function (): Json {
      return { act: 'piv-continue' };
    } } },
  '/authn/email-code': {
    send: { op: 'email/send', body: function (): Json {
      return { kind: 'code' };
    } },
    verify: { op: 'email/code', body: function (f: Json): Json {
      return { code: f.code };
    } } },
  '/authn/email-link': {
    send: { op: 'email/send', body: function (): Json {
      return { kind: 'link' };
    } } },
  '/authn/email-link/open': {
    open: { op: 'email-link/open', body: function (f: Json, q: Json): Json {
      // FROM THE FRAGMENT (#1454): a browser does not send it to any server.
      const hash = String(window.location.hash || '').replace(/^#/, '');
      return { t: new URLSearchParams(hash).get('t') || q.t || undefined };
    } } }
};

/**
 * The sign-in surface's runtime.
 */
class AuthnSurface extends WebSurface {
  // The sentence the last act was refused with, drawn once.
  private actError: string;
  // Whether the passkey autofill may be armed (not after a refused passkey).
  private autofill: boolean;
  // The conditional ceremony in flight, to abort for the button's own.
  private pendingAutofill: Json;
  // ONE WEBAUTHN REQUEST AT A TIME (#660, 2026-10-16): a document has one pending
  // request, a second is refused with an OperationError ("A request is
  // already pending" in Chrome), and an aborted one is pending until its
  // promise settles. `lastCall` settles when the last call did, and
  // `pressed` is a button's ceremony in flight, so a second press is
  // ignored rather than refused.
  private lastCall: Promise<void>;
  private pressed: boolean;
  // Whether an act is on its way or its answer is being drawn.
  private acting = false;
  // The RP ID of the last ceremony, for a signal.
  private rpId: string;
  // Whether the fingerprint's script is on the page.
  private fingerprintLoaded: boolean;
  // What a step's act left to say on the page drawn next (#573: `resent`).
  private notice: string;
  // The waiting page's next poll (#573), cleared whenever a page is drawn.
  private pollTimer: Json;
  // The wallet sign-in's pages' runtime (#574).
  private walletFlow: Json;
  // A certificate continuation the fragment carried (#1342), stripped
  // before any act body is built. A transfer wins over a navigation token.
  private certcont: string;
  private certxfer: string;
  private certHandoff: string;
  // Discovery, only when native or social registration is effectively on.
  private registrationOffer: Json;
  // The sign-up link's token (#1395, email-first step 2), taken off the
  // address bar as soon as it is read and kept only in memory.
  private signupToken: string;

  /**
   * Makes the runtime.
   *
   * @param env - the browser's objects
   */
  constructor(env: Json) {
    super(env, { base: '/authn', api: '/authn-api',
                 pages: AuthnPages.PAGES,
                 namespaces: AuthnSurface.namespacesAt(env),
                 frame: AuthnPages.frame, brand: '' });
    this.actError = '';
    this.autofill = true;
    this.pendingAutofill = null;
    this.lastCall = Promise.resolve();
    this.pressed = false;
    this.rpId = '';
    this.fingerprintLoaded = false;
    this.notice = '';
    this.pollTimer = null;
    this.walletFlow = new WebVcSignin.Flow(this);
    this.certcont = '';
    this.certxfer = '';
    this.certHandoff = '';
    this.registrationOffer = null;
    this.signupToken = '';
  }

  /**
   * The context a renderer is handed: the surface's, with the refusal of
   * the last act and whether the autofill is armed.
   *
   * @param query - the location's query
   * @returns the context
   */
  context(query: Json): Json {
    const ctx = super.context(query);
    ctx.error = this.actError;
    ctx.autofill = this.autofill;
    ctx.notice = this.notice;
    return ctx;
  }

  /**
   * Puts a page in the document, then wires what a page of this surface
   * runs: the passkey autofill and the fingerprint.
   *
   * @param title - the document's title
   * @param body - the page's body
   * @param ctx - the context
   * @returns nothing
   */
  put(title: string, body: string, ctx: Json): void {
    // A PAGE WITH NOWHERE TO GO. The language chooser redraws this same
    // page. A link or a button is a way on. The problem page — a sign-in
    // this service no longer has, and any other refusal that drew no view —
    // and every other screen that draws neither, tell the person to close
    // the browser tab or window and start over, and link the realm's root
    // page. The problem page draws its own card, and the line goes in it.
    if (!AuthnSurface.hasWayOn(body)) {
      const way = AuthnSurface.wayOut(this.t);
      const close = '</div>';
      if (body.indexOf('<div class="card">') === 0 &&
          body.slice(-close.length) === close) {
        body = body.slice(0, -close.length) + way + close;
      } else {
        body += way;
      }
    }
    super.put(title, body, ctx);
    if (this.stepsHidden()) {
      const links = this.env.document.querySelectorAll('a[href]');
      for (let i = 0; i < links.length; i++) {
        const href = String(links[i].getAttribute('href'));
        const moved = WebPage.stepToFragment(href);
        if (moved !== href) {
          links[i].setAttribute('href', moved);
        }
      }
    }
    this.actError = '';
    this.notice = '';
    if (this.pollTimer && this.env.window) {
      this.env.window.clearTimeout(this.pollTimer);
    }
    this.pollTimer = null;
    const view = ctx && ctx.view;
    // A wallet page's start, poll and button (#574); any other page stops
    // a poll the last one armed.
    this.walletFlow.onPut(view, ctx);
    if (!view) {
      return;
    }
    // THE WAITING PAGE ASKS AGAIN (#573), as its `<meta>` refresh did.
    // (`kind` too: a wallet's view carries a `state` of its own, #574.)
    if (view.state === 'wait' && view.kind === 'link' && this.env.window) {
      const self = this;
      this.pollTimer = this.env.window.setTimeout(function () {
        self.poll();
      }, Math.max(1, Number(view.seconds) || 4) * 1000);
    }
    if (view.fingerprint) {
      this.loadFingerprint();
    }
    // No username field to fill where none is asked for (#608).
    if (view.passkey && !view.usernameless && this.autofill) {
      this.armAutofill();
    } else {
      // THE AUTOFILL ENDS WITH ITS PAGE (#660, 2026-10-16): a page drawn in place
      // keeps the document, so the username screen's autofill was still
      // pending on the passkey step after a password, and the step's
      // ceremony was refused as pending at every press.
      this.stopAutofill();
    }
  }

  // --- the SPNEGO sign-in's bodies (#575) -----------------------------------
  //
  // `/authn/spnego` is an RFC 4559 exchange this runtime never drives: the
  // browser's own Negotiate (or a person reading a 401) is the navigation,
  // and the response it got is the shell, carrying the state its page is
  // drawn from in `data-sts-state` — there is nothing to fetch and no
  // operation to fetch it from, since the verdict and the session it drew
  // exist only on that one response. So an EMBEDDED page is drawn from the
  // shell, a link on it is the browser's (to the password screen, a full
  // navigation that mints its arrival cookie as `/authn/login` always does),
  // and a chosen language draws it again from the same state.

  /**
   * The catalog namespaces the page at the location draws: the SPNEGO
   * sign-in's `spnego` beside `authn` there, the consent screen's `consent`
   * alone (#576), `authn` and `wallet` (#574) everywhere else.
   *
   * @param env - the browser's objects
   * @returns the namespaces
   */
  static namespacesAt(env: Json): string[] {
    const path = String((env && env.location && env.location.pathname) || '');
    // THE WALLET'S CATALOG (#574) on every other page: the screen's wallet
    // button is followed IN PLACE, to a page drawn from it.
    // THE EMAILED FACTOR'S (#573) on every page but SPNEGO's, for the same
    // reason: the screen's email buttons are followed in place.
    if (/\/oauth2\/consent$/.test(path)) {
      // THE CONSENT SCREEN'S OWN (#576): it draws nothing of the sign-in's.
      return ['consent'];
    }
    return /\/authn\/spnego$/.test(path) ? ['authn', 'spnego']
                                          : ['authn', 'wallet', 'emailFactor'];
  }

  /**
   * The state the shell carried, or null where it carried none or it does
   * not read.
   *
   * @param env - the browser's objects
   * @returns `{ view, uiLocales?, preferredLanguage? }`, or null
   */
  static embeddedState(env: Json): Json {
    const text = WebPage.attribute(env, 'data-sts-state');
    if (!text) {
      return null;
    }
    try {
      const state = JSON.parse(text);
      return state && typeof state === 'object' && state.view ? state : null;
    } catch {
      // Not JSON: the page says it could not be drawn.
      return null;
    }
  }

  /**
   * Whether the page in hand is an embedded one.
   *
   * @returns true on the SPNEGO sign-in's bodies
   */
  embeddedHere(): boolean {
    const path = this.surfacePath(this.env.location.pathname) || '';
    const page: Json = this.find(path);
    return !!(page && page.embedded);
  }

  /**
   * Draws the page the location names; an embedded page from the shell's
   * state, any other from its operation.
   *
   * @returns nothing
   */
  async route(): Promise<void> {
    this.keepCertificateReturn();
    const path = this.surfacePath(this.env.location.pathname) || '';
    if (path === '/authn/login' || path === '/authn/register') {
      await this.loadRegistrationOffer();
    }
    if (path === '/authn/register') {
      this.keepSignupToken();
      await this.routeRegister();
      return;
    }
    if (!this.embeddedHere()) {
      await super.route();
      await this.offerCertificateReturn();
      return;
    }
    const page: Json = this.find(path);
    const query = this.pageQuery();
    const state = AuthnSurface.embeddedState(this.env);
    const ui = query.ui_locales ||
      String((state && state.uiLocales) || '');
    this.t = await this.i18n.load({
      uiLocales: ui, own: state ? state.preferredLanguage : undefined });
    if (!state) {
      this.view = null;
      this.drawProblem(this.refusal('refusals.web.notDrawnTitle', {},
                                    'This page could not be drawn'),
        this.refusal('refusals.web.noState', {},
                     'The service sent no state for it.'));
      return;
    }
    this.lastAnswer = state;
    this.view = { page: page, query: query, json: state.view };
    this.drawView();
    await this.offerCertificateReturn();
  }

  /**
   * Reads discovery. A failure, or both doors off, leaves the sign-in
   * page unchanged. This module is the browser bundle and logs nothing.
   *
   * @returns nothing
   */
  async loadRegistrationOffer(): Promise<void> {
    this.registrationOffer = null;
    try {
      const answer = await this.publicJson('GET',
        '/authn-api/register/discovery');
      const json = answer && answer.json;
      if (answer && answer.status === HttpStatus.OK && json &&
          (json.nativeRegistration === true ||
           json.socialRegistration === true)) {
        this.registrationOffer = json;
      }
    } catch (e) {
      // Discovery is optional on the sign-in page. A failure draws the
      // page that already existed, with no Register link.
      void e;
      this.registrationOffer = null;
    }
  }

  /**
   * The registration shell. Discovery stays free of the CSRF token. The
   * status answer carries it, and the next POST reads lastAnswer.
   *
   * @returns nothing
   */
  async routeRegister(): Promise<void> {
    const query = this.pageQuery();
    this.t = await this.i18n.load({ uiLocales: query.ui_locales });
    const page = this.find('/authn/register');
    const discovery = this.registrationOffer ||
      AuthnSurface.registrationClosed();
    let ceremonyStatus = '';
    try {
      const status = await this.publicJson('GET',
        '/authn-api/register/status');
      if (status && status.status === HttpStatus.OK && status.json) {
        this.lastAnswer = status.json;
        ceremonyStatus = String(status.json.status || '');
      }
    } catch (e) {
      // Without a status the page still draws. A later POST is refused
      // by the binding, which is the same as an empty token.
      void e;
    }
    this.view = {
      page: page,
      query: query,
      json: Object.assign({}, discovery, {
        ceremonyStatus: ceremonyStatus,
        signupStep: this.signupToken ? 2 : 1
      })
    };
    this.drawView();
  }

  /**
   * Reads a sign-up link's `token` from the fragment and takes it off the
   * address bar, so it is in no history entry and no later page's
   * address (#1395, email-first). It is kept only in memory.
   */
  private keepSignupToken(): void {
    const loc = this.env.location;
    const hash = String((loc && loc.hash) || '').replace(/^#/, '');
    if (!hash) {
      return;
    }
    const params = new URLSearchParams(hash);
    const token = params.get('token');
    if (!token) {
      return;
    }
    this.signupToken = String(token);
    params.delete('token');
    const rest = params.toString();
    const next = String(loc.pathname || '') + String(loc.search || '') +
      (rest ? '#' + rest : '');
    if (this.env.history && this.env.history.replaceState) {
      this.env.history.replaceState(null, '', next);
    }
    loc.hash = rest ? '#' + rest : '';
  }

  /**
   * Discovery with every door off. The same shape the service returns
   * when the master is off, and no csrf field.
   *
   * @returns the closed document
   */
  static registrationClosed(): Json {
    return {
      enabled: false,
      nativeRegistration: false,
      socialRegistration: false,
      identityLinking: false,
      emailVerificationRequired: false,
      additionalSteps: false,
      terms: { required: false },
      privacy: { required: false },
      marketingOffered: false,
      requiredAttributes: [],
      allowedEmailDomains: [],
      providers: []
    };
  }

  /**
   * A registration form. Native fields go to the native create. A
   * provider button starts that provider. Success with a location leaves
   * this origin. Success without one draws the status again.
   *
   * @param fields - the form
   * @returns nothing
   */
  async registerAct(fields: Json): Promise<void> {
    const typed = this.registrationInputs();
    const provider = String((fields && fields.provider) || '');
    let answer: Json = null;
    if (provider) {
      answer = await this.sendProtected(
        '/authn-api/register/social/start',
        this.consentOf(typed, { provider: provider,
          username: typed.username, sn: typed.sn,
          givenName: typed.givenName, cn: typed.cn, mail: typed.mail }),
        { operationId: 'postAuthnRegisterSocialStart', type: 'api' });
    } else if (this.signupToken) {
      // STEP 2: the link's token, and the name and password chosen now.
      // The address is the link's; the form has no box for it.
      answer = await this.sendProtected('/authn-api/register/native',
        this.consentOf(typed, {
          token: this.signupToken,
          username: typed.username,
          password: typed.password,
          sn: typed.sn,
          givenName: typed.givenName,
          cn: typed.cn
        }),
        { operationId: 'postAuthnRegisterNative', type: 'api' });
    } else {
      // STEP 1: the address only. The answer is the same for every one.
      answer = await this.sendProtected('/authn-api/register/start',
        { mail: typed.startMail },
        { operationId: 'postAuthnRegisterStart', type: 'api' });
      const said = answer && answer.json;
      if (said && said.ok === true) {
        this.flash = { message: String(said.message || '') };
        await this.route();
        return;
      }
    }
    const json = answer && answer.json;
    if (json && json.location) {
      await this.goTo(String(json.location));
      return;
    }
    if (json && json.ok === true) {
      this.signupToken = '';
      await this.route();
      return;
    }
    this.flash = { error: this.said(json || {}) };
    await this.route();
  }

  /**
   * Adds the boxes the person ticked to a registration body: the native
   * create and a provider start both carry them.
   *
   * @param typed - registrationInputs()
   * @param body - the body so far
   * @returns the body
   */
  consentOf(typed: Json, body: Json): Json {
    if (typed.termsVersion) {
      body.termsVersion = typed.termsVersion;
    }
    if (typed.privacyVersion) {
      body.privacyVersion = typed.privacyVersion;
    }
    if (typed.marketing) {
      body.marketing = true;
    }
    return body;
  }

  /**
   * The registration form's inputs, read from the document so a provider
   * button in its own form still sends the names the person typed.
   *
   * @returns the fields, empty when the document has none
   */
  registrationInputs(): Json {
    const doc = this.env && this.env.document;
    const read = function (id: string): string {
      const el = doc && doc.getElementById && doc.getElementById(id);
      return el && el.value ? String(el.value) : '';
    };
    const box = doc && doc.getElementById &&
      doc.getElementById('reg-marketing');
    // A consent box sends its value, the version, only when ticked.
    const ticked = function (id: string): string {
      const el = doc && doc.getElementById && doc.getElementById(id);
      return el && el.checked && el.value ? String(el.value) : '';
    };
    return {
      username: read('reg-username'),
      password: read('reg-password'),
      sn: read('reg-sn'),
      givenName: read('reg-given'),
      cn: read('reg-cn'),
      mail: read('reg-mail'),
      startMail: read('reg-start-mail'),
      termsVersion: ticked('reg-terms'),
      privacyVersion: ticked('reg-privacy'),
      marketing: !!(box && box.checked)
    };
  }

  /**
   * Draws the page in hand again — an embedded page from its state, in the
   * language just chosen.
   *
   * @returns nothing
   */
  redraw(): void {
    if (this.embeddedHere()) {
      this.route();
      return;
    }
    super.redraw();
  }

  /**
   * Follows a link in place, except on an embedded page, whose links are
   * the browser's — and except a link TO an embedded page, which is a
   * navigation the server has to answer: the SPNEGO sign-in's state (and
   * the RFC 4559 challenge itself) arrives only on that response, so a page
   * routed in place had none and said it could not be drawn (2026-10-12).
   *
   * @param event - the click
   * @returns nothing
   */
  onClick(event: Json): void {
    if (this.embeddedHere()) {
      return;
    }
    let el = event && event.target;
    while (el && el.tagName !== 'A') {
      el = el.parentElement;
    }
    if (el && el.getAttribute) {
      const url = new URL(el.getAttribute('href') || '',
                          this.env.location.href);
      const path = url.origin === this.env.location.origin
        ? this.surfacePath(url.pathname) : null;
      const page: Json = path ? this.find(path) : null;
      if (page && page.embedded) {
        return;
      }
    }
    super.onClick(event);
  }

  // --- the consent screen (#576) --------------------------------------------

  /**
   * The surface's path of a full path, or null: every path under `/authn`,
   * and the consent screen's, which the authorization endpoint sends a
   * person to at `/oauth2/consent` (#576).
   *
   * @param pathname - the path
   * @returns the path without the prefix, or null
   */
  surfacePath(pathname: string): string | null {
    const own = super.surfacePath(pathname);
    if (own !== null) {
      return own;
    }
    const path = String(pathname || '');
    return path === this.prefix + CONSENT_PATH ? CONSENT_PATH : null;
  }

  /**
   * Sends Allow or Deny, with the limits a person lowered, to the
   * operation the index says is the consent screen's door.
   *
   * @param fields - the form's fields: `action` and the limit controls
   * @returns nothing
   */
  async consentAct(fields: Json): Promise<void> {
    if (!await this.ensureIndex()) {
      this.refused(this.refusal('refusals.web.unreachable', {},
        'The service\'s API could not be reached.'));
      return;
    }
    const op = this.operationFor(CONSENT_PATH, String(fields.action || ''));
    if (!op) {
      this.refused(this.refusal('refusals.web.noOperation',
        { control: CONSENT_PATH },
        'This control has no API operation (' + CONSENT_PATH +
        '), so the page refuses it rather than guess.'));
      return;
    }
    const answer = await this.send(String(op.path)
      .replace('{id}', encodeURIComponent(this.idHere())), fields);
    await this.next(answer);
  }

  // --- the account picker (#561) -------------------------------------------

  /**
   * Sends the account picker's act — Continue or Sign in again (`select`),
   * Forget, or Use another account — to the operation the index names for
   * the button pressed, with the account's key (never a sid).
   *
   * @param fields - the form's fields: `action` and `account`
   * @returns nothing
   */
  async accountsAct(fields: Json): Promise<void> {
    if (!await this.ensureIndex()) {
      this.refused(this.refusal('refusals.web.unreachable', {},
        'The service\'s API could not be reached.'));
      return;
    }
    const action = String(fields.action || '');
    const op = this.operationFor(ACCOUNTS_PATH, action);
    if (!op) {
      this.refused(this.refusal('refusals.web.noOperation',
        { control: ACCOUNTS_PATH + ' ' + action },
        'This control has no API operation (' + ACCOUNTS_PATH +
        ' ' + action + '), so the page refuses it rather than guess.'));
      return;
    }
    const body = action === 'another' ? {}
      : { account: String(fields.account || '') };
    const answer = await this.send(String(op.path)
      .replace('{id}', encodeURIComponent(this.idHere())), body);
    await this.next(answer);
  }

  // --- the act ---------------------------------------------------------------

  /**
   * The pending sign-in's or the step's id, off the location.
   *
   * @returns the id
   */
  idHere(): string {
    const query = this.pageQuery();
    return String(query.authn || query.change || query.mfa ||
                  query.consent || '');
  }

  // WHETHER THIS SHELL WANTS STEP IDS KEPT OUT OF ADDRESSES (#1454): the
  // server's answer, on the shell, in product mode.
  private stepsHidden(): boolean {
    const root = this.env.document && this.env.document.documentElement;
    return !!(root && root.getAttribute &&
              root.getAttribute('data-sts-step-fragment') === '1');
  }

  /**
   * The parameters this page was reached with, the fragment's included.
   *
   * @returns them
   */
  pageQuery(): Json {
    const query = WebPage.queryOf(this.env.location.search);
    const hash = String(this.env.location.hash || '').replace(/^#/, '');
    const merged = this.stepsHidden() && hash
      ? Object.assign(query, WebPage.queryOf('?' + hash)) : query;
    // A certificate return is a confirmation, never an act field (#1342).
    delete merged.certcont;
    delete merged.certxfer;
    delete merged.h;
    return merged;
  }

  /**
   * Saves `certcont`, `certxfer` and `h` from the fragment and takes them
   * off the address before a page query is read (#1342).
   */
  private keepCertificateReturn(): void {
    const loc = this.env.location;
    if (!loc) {
      return;
    }
    const hash = String(loc.hash || '').replace(/^#/, '');
    if (!hash) {
      return;
    }
    const params = new URLSearchParams(hash);
    const cont = params.get('certcont');
    const xfer = params.get('certxfer');
    const id = params.get('h');
    if (cont) {
      this.certcont = String(cont);
    }
    if (xfer) {
      this.certxfer = String(xfer);
    }
    if ((cont || xfer) && id) {
      this.certHandoff = String(id);
    }
    if (!cont && !xfer) {
      return;
    }
    params.delete('certcont');
    params.delete('certxfer');
    params.delete('h');
    const rest = params.toString();
    const next = String(loc.pathname || '') + String(loc.search || '') +
      (rest ? '#' + rest : '');
    if (this.env.history && this.env.history.replaceState) {
      this.env.history.replaceState(null, '', next);
    }
    loc.hash = rest ? '#' + rest : '';
  }

  /**
   * After the page is drawn: a saved transfer asks who the certificate was,
   * and a navigation token is filled only when no transfer was saved.
   */
  private async offerCertificateReturn(): Promise<void> {
    if (this.certxfer && this.certHandoff) {
      this.hideCertificate('kc-certificate-nav');
      await this.confirmTransfer();
      return;
    }
    if (this.certcont && this.certHandoff) {
      this.hideCertificate('kc-certificate');
      const named = this.view && this.view.json &&
        this.view.json.certificate && this.view.json.certificate.name;
      this.showContinueAs(String(named || ''));
      return;
    }
    const token = this.lastAnswer && this.lastAnswer.navigationToken;
    const input = this.env.document && this.env.document.getElementById
      ? this.env.document.getElementById('navigation-token') : null;
    if (token && input) {
      input.value = String(token);
    }
  }

  /**
   * Hides a certificate control so the confirmation is the only click.
   *
   * @param id - the element
   */
  private hideCertificate(id: string): void {
    const doc = this.env.document;
    const el = doc && doc.getElementById ? doc.getElementById(id) : null;
    if (el && el.style) {
      el.style.display = 'none';
    }
  }

  /**
   * Asks the public host who the direct-name certificate signed in, and
   * draws the confirmation. Writes nothing on the handoff.
   */
  private async confirmTransfer(): Promise<void> {
    const res = await this.env.fetch(this.url('/authn/certificate/holder?h=' +
      encodeURIComponent(this.certHandoff)), {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Accept': 'application/json',
                 'Content-Type': 'application/json',
                 'X-CSRF-Token': String((this.lastAnswer &&
                   this.lastAnswer.csrf) || '') },
      body: JSON.stringify({ continuation: this.certxfer }) });
    const json = await res.json().catch(function () {
      return null;
    });
    if (json && json.name) {
      this.showContinueAs(String(json.name));
    }
  }

  /**
   * The confirmation button. One click posts the continuation; nothing is
   * redeemed while the page is drawing.
   *
   * @param name - the holder, for the button's sentence
   */
  private showContinueAs(name: string): void {
    const doc = this.env.document;
    if (!doc || !doc.createElement || !doc.getElementById) {
      return;
    }
    let box = doc.getElementById('kc-certificate-confirm');
    if (!box) {
      box = doc.createElement('div');
      box.id = 'kc-certificate-confirm';
      const host = doc.getElementById('kc-certificate') ||
        doc.getElementById('kc-certificate-nav');
      const parent = host && host.parentNode ? host.parentNode
        : doc.body;
      if (parent && parent.appendChild) {
        parent.appendChild(box);
      }
    }
    const button = doc.createElement('button');
    button.type = 'button';
    button.id = 'kc-certificate-accept';
    button.textContent = this.t.text('authn.options.certificateButton',
      { name: String(name || '') });
    const self = this;
    button.addEventListener('click', function () {
      self.acceptCertificateReturn();
    });
    if (box.appendChild) {
      box.appendChild(button);
    }
  }

  /**
   * Posts the saved continuation. A 303 is the caller's redirect; a transfer
   * that answers JSON goes to this realm's front door.
   */
  private async acceptCertificateReturn(): Promise<void> {
    const which = this.certxfer ? 'certxfer' : 'certcont';
    const continuation = this.certxfer || this.certcont;
    const res = await this.env.fetch(this.url(
      '/authn/certificate/accept?h=' +
      encodeURIComponent(this.certHandoff)), {
      method: 'POST', credentials: 'same-origin', redirect: 'manual',
      headers: { 'Accept': 'application/json',
                 'Content-Type': 'application/json',
                 'X-CSRF-Token': String((this.lastAnswer &&
                   this.lastAnswer.csrf) || '') },
      body: JSON.stringify({ continuation: continuation }) });
    const loc = res.headers && res.headers.get
      ? res.headers.get('Location') : '';
    if ((res.status === HttpStatus.SEE_OTHER || res
      .type === 'opaqueredirect') && loc &&
        this.env.location && this.env.location.assign) {
      this.env.location.assign(loc);
      return;
    }
    const json = await res.json().catch(function () {
      return null;
    });
    if (json && json.ok && which === 'certxfer' && this.env.location &&
        this.env.location.assign) {
      this.env.location.assign(this.url('/'));
    }
  }

  /**
   * An operation that takes no token, its step id in a header where asked.
   *
   * @param method - the HTTP method
   * @param path - the address
   * @param body - the body
   * @param headers - further headers
   * @returns the answer
   */
  async publicJson(method: string, path: string, body?: Json,
                   headers?: Json): Promise<Json> {
    const hidden = this.stepsHidden() ? WebPage.stepToHeaders(path)
      : { path: path, headers: {} };
    return super.publicJson(method, hidden.path, body,
                            Object.assign({}, headers || {}, hidden.headers));
  }

  /**
   * Sends an act: JSON, with the page's CSRF token. A call the index
   * marks as redeeming an identifier asks for one first (#2447). Until
   * that index is loaded, and for every operation it does not mark, the
   * call is today's request.
   *
   * @param path - the operation's path, its `{id}` filled
   * @param body - the act's fields
   * @returns `{ status, json }`
   */
  async send(path: string, body: Json): Promise<Json> {
    await this.ensureTransactions();
    const spec = this.transactionSpec(path);
    if (spec) {
      return this.sendProtected(path, body, spec);
    }
    return this.dispatch(path, body);
  }

  /**
   * One POST, JSON, with the page's CSRF token. A transaction identifier,
   * when one is passed, is sent with it. Create and status are unmarked,
   * so they come through here and do not ask for another identifier.
   *
   * @param path - the operation's path, its `{id}` filled
   * @param body - the act's fields
   * @param transactionId - the identifier, or nothing
   * @returns `{ status, json }`
   */
  async dispatch(path: string, body: Json,
                 transactionId?: string): Promise<Json> {
    const csrf = String((this.lastAnswer && this.lastAnswer.csrf) || '');
    const hidden = this.stepsHidden() ? WebPage.stepToHeaders(path)
      : { path: path, headers: {} };
    const headers: Json = Object.assign({
      'Accept': 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf
    }, hidden.headers);
    if (transactionId) {
      headers['Iya-Transaction-ID'] = transactionId;
    }
    const res = await this.env.fetch(this.url(hidden.path), {
      method: 'POST', credentials: 'same-origin',
      headers: headers,
      body: JSON.stringify(body) });
    const json = await res.json().catch(function () {
      // A body that is not JSON is the same as none.
      return null;
    });
    return { status: res.status, json: json };
  }

  /**
   * The sign-in path: no scheme, host, query or hash, and without this
   * realm's prefix. Index paths keep `{id}`; a call has already filled it.
   *
   * @param target - the path or absolute URL
   * @returns the path
   */
  authnPath(target: string): string {
    let path = String(target || '');
    const scheme = /^https?:\/\/[^/]+/i.exec(path);
    if (scheme) {
      path = path.slice(scheme[0].length);
    }
    const cut = path.search(/[?#]/);
    if (cut >= 0) {
      path = path.slice(0, cut);
    }
    if (this.prefix && path.indexOf(this.prefix) === 0) {
      path = path.slice(this.prefix.length);
    }
    return path;
  }

  /**
   * What the index says this POST redeems, or null. A template `{id}`
   * matches one path segment. An empty map means the index was read and
   * nothing is protected.
   *
   * @param path - the call's path
   * @returns `{ operationId, type }`, or null
   */
  transactionSpec(path: string): Json {
    if (!this.transactionByCall) {
      return null;
    }
    const clean = this.authnPath(path);
    const direct = this.transactionByCall['POST ' + clean];
    if (direct) {
      return direct;
    }
    const keys = Object.keys(this.transactionByCall);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      if (key.indexOf('POST ') !== 0) {
        continue;
      }
      const template = key.slice(5);
      if (template.indexOf('{') < 0) {
        continue;
      }
      const pattern = '^' + template.replace(/\{[A-Za-z0-9_]+\}/g,
        '[^/]+') + '$';
      if (new RegExp(pattern).test(clean)) {
        return this.transactionByCall[key];
      }
    }
    return null;
  }

  /**
   * Reads which operations redeem an identifier, once. Through
   * `publicJson`, so `send` cannot recurse. A failure leaves the map
   * unset and the act goes on unmarked; the next act tries again.
   *
   * @returns nothing
   */
  async ensureTransactions(): Promise<void> {
    if (this.transactionByCall) {
      return;
    }
    let rows = this.indexRows;
    if (!rows) {
      let index: Json = null;
      try {
        index = await this.publicJson('GET', '/authn-api');
      } catch {
        // The index did not come back. The act goes on unmarked, and
        // the next act tries again.
        return;
      }
      if (!index || index.status !== HttpStatus.OK || !index.json) {
        return;
      }
      rows = index.json.operations || [];
      this.indexRows = rows;
    }
    const txns: Json = {};
    (rows || []).forEach(function (op: Json): void {
      const kind = op.transaction && op.transaction.type;
      if (kind === 'api' || kind === 'navigation') {
        txns[String(op.method || '').toUpperCase() + ' ' +
          String(op.path || '')] = {
            operationId: op.operationId, type: kind
          };
      }
    });
    this.transactionByCall = txns;
  }

  /**
   * Asks what became of an identifier whose call did not come back. A
   * failure here is null.
   *
   * @param handle - the status handle
   * @returns the status view, or null
   */
  async askStatus(handle: string): Promise<Json> {
    try {
      const answer = await this.dispatch('/authn-api/transactions/status',
        { statusHandle: handle });
      return answer && answer.status === HttpStatus.OK && answer.json &&
        answer.json.ok === true ? answer.json : null;
    } catch {
      // The status ask is how a lost call is described. Its own failure
      // is unknown, never another throw the page did not make.
      return null;
    }
  }

  /**
   * One protected sign-in call (#2447). Creates an identifier, sends it
   * on that one call, and returns `{ status, json }` as `send` always
   * has. The screens do not call a protected operation.
   *
   * @param path - the operation's path
   * @param body - the act's fields
   * @param spec - `{ operationId, type }`
   * @returns `{ status, json }`
   */
  async sendProtected(path: string, body: Json, spec: Json): Promise<Json> {
    const created = await this.dispatch('/authn-api/transactions', {
      operation: spec.operationId, type: spec.type
    });
    const issued = created && created.json;
    if (!issued || !issued.transactionId || !issued.statusHandle) {
      return created;
    }
    const transactionId = String(issued.transactionId);
    const handle = String(issued.statusHandle);
    for (let attempt = 0; attempt < 2; attempt++) {
      let answer: Json = null;
      try {
        answer = await this.dispatch(path, body, transactionId);
      } catch {
        // The call never came back. Say what the registry still holds,
        // and do not throw the network error past a held handle.
        const lost = WebTransactions.lost(await this.askStatus(handle));
        return { status: lost.status, json: await lost.json() };
      }
      const err = answer && answer.json && answer.json.error
        ? String(answer.json.error) : '';
      if (err === 'transaction_unavailable' && attempt < 1) {
        continue;
      }
      if (err === 'transaction_unavailable' ||
          WebTransactions.settled(err)) {
        await this.askStatus(handle);
      }
      return answer;
    }
    const lost = WebTransactions.lost(null);
    return { status: lost.status, json: await lost.json() };
  }

  /**
   * The operation a form's button is, from the API's index.
   *
   * @param path - the surface's path the form is on
   * @param action - the button's `action`, for the screen
   * @returns the operation, or null
   */
  operationFor(path: string, action: string): Json {
    const rows = (this.indexRows || []).filter(function (op: Json) {
      return op.method === 'POST' && op.mirrors === 'POST ' + path &&
        ((path !== '/authn/login' && path !== ACCOUNTS_PATH) ||
         op.action === action);
    });
    return rows.length ? rows[0] : null;
  }

  // The index's operations, once; the wallet's runtime reads them too.
  indexRows: Json[] | null = null;
  // Which calls redeem an identifier (#2447). Null until the index has
  // been read; an empty object means it was read and nothing is protected.
  transactionByCall: Json = null;

  /**
   * Reads the API's index, once.
   *
   * @returns whether it is in hand
   */
  async ensureIndex(): Promise<boolean> {
    if (this.indexRows) {
      return true;
    }
    const index = await this.publicJson('GET', '/authn-api');
    if (index.status !== HttpStatus.OK || !index.json) {
      return false;
    }
    this.indexRows = index.json.operations || [];
    return true;
  }

  /**
   * The fingerprint to send, where the script computed one.
   *
   * @returns the visitorId, or ''
   */
  fingerprint(): string {
    const field = this.env.document.getElementById &&
      this.env.document.getElementById('device-fp');
    const own = field && field.value ? String(field.value) : '';
    return own || String((this.env.window &&
                          this.env.window.stsDeviceFingerprint) || '');
  }

  /**
   * Sends a form of this surface to the operation its button is.
   *
   * @param form - the form
   * @param submitter - the button pressed, if any
   * @returns nothing
   */
  async submit(form: Json, submitter: Json): Promise<void> {
    const target = new URL(form.getAttribute('action') || this.here(),
                           this.env.location.href);
    const path = this.surfacePath(target.pathname) || '';
    const fields = this.formFields(form, submitter);
    // START OVER (rcbj, 2026-10-12): the one button every step's page
    // carries, whichever page it is on, so it is asked before the page's own
    // acts — the passkey page's form is otherwise always its ceremony.
    if (String(fields.action || '') === 'start-over') {
      await this.startOver();
      return;
    }
    if (path === '/authn/webauthn') {
      // The lane a registration is made in (#643), where the page asked;
      // the classical retry (#944) where its button was the one pressed.
      await this.stepPasskey(String(fields.key || ''),
                             String(fields.lane || ''),
                             String(fields.action || '') ===
                               'webauthn-classical');
      return;
    }
    // ONE ACT AT A TIME (#3028). The next step is drawn in place, and until
    // it is the form of the last one is still on the page. Pressed again
    // there, it was sent for a sign-in already spent, and the refusal was
    // drawn over the step that had begun. A passkey asked for by its button
    // has a guard of its own, and leaves the password open.
    if (this.acting) {
      return;
    }
    this.acting = String(fields.action || '') !== 'passkey';
    try {
      await this.act(path, fields);
    } finally {
      this.acting = false;
    }
  }

  /**
   * Sends what a form of this surface asks, and follows the answer.
   *
   * @param path - the page the form is on
   * @param fields - the form's fields, the pressed button's `action` among
   *   them
   * @returns nothing, once the answer is drawn
   */
  private async act(path: string, fields: Json): Promise<void> {
    if (path === CONSENT_PATH) {
      await this.consentAct(fields);
      return;
    }
    if (path === ACCOUNTS_PATH) {
      await this.accountsAct(fields);
      return;
    }
    if (path === '/authn/register') {
      await this.registerAct(fields);
      return;
    }
    if (STEP_ACTS[path]) {
      await this.stepAct(path, fields);
      return;
    }
    const pressed = String(fields.action || 'login');
    const action = pressed === 'email-code' || pressed === 'email-link'
      ? 'email' : pressed;
    if (!await this.ensureIndex()) {
      this.refused(this.refusal('refusals.web.unreachable', {},
        'The service\'s API could not be reached.'));
      return;
    }
    const op = action === 'passkey'
      ? this.operationFor(path, 'passkey') : this.operationFor(path, action);
    if (!op) {
      this.refused(this.refusal('refusals.web.noOperation',
        { control: path + ' ' + action },
        'This control has no API operation (' + path + ' ' +
        action + '), so the page refuses it rather than guess.'));
      return;
    }
    if (action === 'passkey') {
      await this.passkey(false);
      return;
    }
    // THE AUTOFILL ENDS WITH THE FORM'S SUBMIT (#3028): the act spends the
    // pending sign-in, and a passkey answered after it was sent for a
    // sign-in that was gone. A refused act draws the screen again, which
    // arms it again.
    this.stopAutofill();
    const fp = this.fingerprint();
    const remember = this.rememberSent();
    // "Choose roles for this sign-in" (#1072), sent beside it.
    const roles = fields.choose_roles ? '1' : undefined;
    let body: Json = {};
    // THE FORCED PASSWORD CHANGE IS ASKED BY ITS PATH, FIRST: its form posts
    // no `action`, so `pressed` defaults to `login`, and asked after the
    // login branch it sent a login body — no new_password reached the
    // service, which answered "Enter a new password." to every try and the
    // change could never be made (2026-10-12, a fresh product instance).
    if (path === '/authn/password-change') {
      body = { new_password: fields.new_password,
               confirm_password: fields.confirm_password };
    } else if (action === 'login') {
      body = { username: fields.username, password: fields.password,
               use_webauthn: fields.use_webauthn ? '1' : undefined,
               webauthn_only: fields.webauthn_only ? '1' : undefined,
               remember_browser: remember, choose_roles: roles,
               device_fp: fp || undefined };
    } else if (action === 'anonymous' || action === 'certificate') {
      // The certificate (#1051) is the connection's: nothing is typed.
      body = { remember_browser: remember, choose_roles: roles,
               device_fp: fp || undefined };
    } else if (action === 'email') {
      body = { username: fields.username,
               kind: pressed === 'email-link' ? 'link' : 'code',
               remember_browser: remember, choose_roles: roles,
               device_fp: fp || undefined };
    }
    const answer = await this.send(String(op.path)
      .replace('{id}', encodeURIComponent(this.idHere())), body);
    await this.next(answer);
  }

  /**
   * Draws a view an act answered in place of the page in hand, under the
   * act's sentence (#574: a wallet sign-in's refusal), or a problem page
   * where the answer carried none.
   *
   * @param json - the view, or null
   * @param error - the sentence, in the page's language (#2006)
   * @returns nothing
   */
  showView(json: Json, error: string): void {
    const page = this.find(this.surfacePath(this.env.location.pathname) ||
                           '');
    if (!page || !json) {
      this.view = null;
      this.drawProblem(this.refusal('refusals.web.nobodySignedIn', {},
                                    'Nobody was signed in'), error);
      return;
    }
    this.view = { page: page, query: this.pageQuery(),
                  json: json };
    this.flash = error ? { error: error } : null;
    this.drawView();
  }

  /**
   * Draws the screen again with a refusal on it, from a fresh view.
   *
   * @param why - the sentence, in the page's language where its answer
   *   named a catalog message (#2006)
   * @returns nothing, once the screen is drawn
   */
  async refused(why: string): Promise<void> {
    this.actError = why;
    await this.route();
  }

  // ---------------------------------------------------------------------------
  // WHAT AN ACT ANSWERED: the next step.
  // ---------------------------------------------------------------------------
  /**
   * Follows an act's answer.
   *
   * @param answer - `{ status, json }`
   * @returns nothing
   */
  async next(answer: Json): Promise<void> {
    const json = answer.json;
    if (!json) {
      await this.refused(this.answeredStatus(answer.status));
      return;
    }
    if (json.ok && json.next === 'stay') {
      this.notice = String(json.notice || '');
      await this.route();
      return;
    }
    if (json.ok && (json.next === 'redirect' || json.next === 'mfa' ||
                    json.next === 'password-change') && json.location) {
      await this.goTo(String(json.location));
      return;
    }
    // AN EMAILED FACTOR'S PAGE ENDS HERE (#573): the end page, as the
    // server drew it, from the answer.
    if (json.end && this.view) {
      this.view = { page: this.view.page, query: this.view.query,
                    json: { state: 'end',
                            title: json.end.titleRefusal
                              ? this.said(json.end.titleRefusal)
                              : String(json.end.title),
                            sentence: this.said(json) } };
      this.drawView();
      return;
    }
    // A SESSION REFUSED AT THE END OF A STEP (#572): the screen says it.
    if (json.location && json.next === 'refused') {
      await this.goTo(String(json.location));
      return;
    }
    if (json.ok && json.next === 'home-cell' && json.form) {
      this.sendForm(json.form);
      return;
    }
    if (json.passkey) {
      this.autofill = !!json.passkey.autofill;
      this.signalUnknown(String(json.passkey.unknownCredential || ''));
    }
    await this.refused(this.said(json) || this.answeredStatus(answer.status));
  }

  /**
   * Sends the form a restart at the home cell names, as the page #98 drew
   * sent it: a GET is followed, a POST is posted with its fields.
   *
   * @param form - `{ method, action, fields }`
   * @returns nothing
   */
  sendForm(form: Json): void {
    if (String(form.method).toUpperCase() !== 'POST') {
      this.env.location.assign(String(form.action));
      return;
    }
    const doc = this.env.document;
    const el = doc.createElement('form');
    el.method = 'post';
    el.action = String(form.action);
    Object.keys(form.fields || {}).forEach(function (name) {
      const input = doc.createElement('input');
      input.type = 'hidden';
      input.name = name;
      input.value = String(form.fields[name]);
      el.appendChild(input);
    });
    doc.body.appendChild(el);
    // A native submit: the protocol request goes to its endpoint as it
    // arrived, which is not this surface's to send as JSON.
    HTMLFormElement.prototype.submit.call(el);
  }

  /**
   * Goes where an answer names: in place where it is one of this surface's
   * pages on this origin — a step after the screen, the same page again —
   * and as a navigation otherwise (back to the caller, another surface).
   *
   * @param location - the address, as the answer named it
   * @returns nothing
   */
  async goTo(location: string): Promise<void> {
    const url = new URL(location, this.env.location.href);
    const path = url.origin === this.env.location.origin
      ? this.surfacePath(url.pathname) : null;
    const to = this.stepsHidden() ? WebPage.stepToFragment(url.toString())
      : url.toString();
    const moved = new URL(to);
    if (path && this.find(path) && this.env.history) {
      await this.go(path + moved.search + moved.hash);
      return;
    }
    this.env.location.assign(to);
  }

  /**
   * Draws the page in hand; an end page carries its own refusal, so the
   * view's status is not said over it a second time.
   *
   * @returns nothing
   */
  drawView(): void {
    const offer = this.registrationOffer;
    if (offer && this.view && this.view.json &&
        (offer.nativeRegistration || offer.socialRegistration)) {
      this.view.json.registration = {
        native: offer.nativeRegistration === true,
        social: offer.socialRegistration === true
      };
    }
    if (this.view && this.view.json && this.view.json.state === 'end') {
      this.flash = null;
    }
    super.drawView();
  }

  /**
   * A page that could not be drawn: where an act was just refused and the
   * page it was on can no longer be drawn (the step it named is gone), the
   * act's sentence is the one that says why. `put()` adds the way off,
   * since this page draws neither a link nor a button.
   *
   * @param title - what went wrong
   * @param detail - the detail
   * @param more - optional; markup drawn after the detail
   * @returns nothing
   */
  drawProblem(title: string, detail: string, more?: string): void {
    super.drawProblem(title, this.actError || detail, more);
  }

  /**
   * Whether a page's body already offers a way on: a link, or a button.
   * The language chooser is drawn around the body and is not one.
   *
   * @param body - the page's body
   * @returns true when the body has a link or a button
   */
  static hasWayOn(body: string): boolean {
    const html = String(body || '');
    return /<a\b[^>]*\bhref\s*=/i.test(html) ||
      /<button\b/i.test(html) ||
      /<input\b[^>]*\btype\s*=\s*["']submit["']/i.test(html);
  }

  /**
   * The way off a page that has none: close this tab and start over, and
   * a link to the realm's root page (`href="/"`, prefixed with the realm
   * when the page is put). In the page's language where the `authn`
   * catalog is loaded, and in English where it is not — the consent
   * screen loads none of it. A refusal's own sentence is drawn from the
   * `refusals` catalogs (#2006). The English here is `authn/en.json`'s
   * `stuck.close` and `stuck.home`.
   *
   * @param t - the page's translator
   * @returns the markup
   */
  static wayOut(t: Json): string {
    const known = t && typeof t.has === 'function';
    const close = known && t.has('authn.stuck.close')
      ? t.html('authn.stuck.close')
      : 'Close this browser tab or window and start over.';
    const home = known && t.has('authn.stuck.home')
      ? t.html('authn.stuck.home')
      : 'Return to the home page';
    return '<p class="meta" id="authn-way-out">' + close + '</p>' +
      '<p><a id="authn-home" href="/">' + home + '</a></p>';
  }

  // --- the steps after the screen (#572, #573) -------------------------------

  /**
   * Sends a step's form to the operation its button is.
   *
   * @param path - the page the form is on
   * @param fields - the form's fields, the pressed button's `action` among
   *   them
   * @returns nothing
   */
  async stepAct(path: string, fields: Json): Promise<void> {
    const acts = STEP_ACTS[path] || {};
    const action = String(fields.action || Object.keys(acts)[0] || '');
    const act = acts[action];
    if (!act) {
      this.refused(this.refusal('refusals.web.noOperation',
        { control: path + ' ' + action },
        'This control has no API operation (' + path + ' ' +
        action + '), so the page refuses it rather than guess.'));
      return;
    }
    const query = this.pageQuery();
    const answer = await this.send('/authn-api/mfa/' +
      encodeURIComponent(this.idHere()) + '/' + act.op,
      act.body(fields, query));
    await this.next(answer);
  }

  /**
   * A step's Start over: the step named in the location (`mfa` for a second
   * factor, set-up or emailed factor, `change` for the forced password
   * change) is ended, and the answer sends the browser to the sign-in screen
   * for the same request.
   *
   * @returns nothing
   */
  async startOver(): Promise<void> {
    const query = this.pageQuery();
    const path = query.mfa
      ? '/authn-api/mfa/' + encodeURIComponent(String(query.mfa)) +
        '/start-over'
      : (query.change
        ? '/authn-api/password-change/' +
          encodeURIComponent(String(query.change)) + '/start-over'
        : '');
    if (!path) {
      this.refused(this.refusal('refusals.web.noStepToRestart', {},
        'This page names no sign-in step to start over from.'));
      return;
    }
    const answer = await this.send(path, {});
    await this.next(answer);
  }

  /**
   * The passkey step's ceremony: armed by the API, run by the browser, and
   * its result sent back — a registration where the step enrols a key, an
   * assertion otherwise (the API's `mode`).
   *
   * @param key - the passkey chosen (#534), or ''
   * @param lane - the lane a registration is made in (#643), or ''
   * @param classical - the classical retry of a registration (#944): the
   *   API is asked for the classical algorithms only, and refuses where
   *   the realm forbids it
   * @returns nothing
   */
  async stepPasskey(key: string, lane?: string,
                    classical?: boolean): Promise<void> {
    if (this.pressed) {
      return;
    }
    this.pressed = true;
    try {
      const aborted = this.stopAutofill();
      const base = '/authn-api/mfa/' + encodeURIComponent(this.idHere());
      const asked: Json = key ? { key: key } : {};
      if (lane) {
        asked.lane = lane;
      }
      if (classical) {
        asked.algorithms = 'classical';
      }
      const armed = await this.send(base + '/webauthn/options', asked);
      if (!armed.json || !armed.json.ok) {
        await this.next(armed);
        return;
      }
      const c = armed.json;
      this.rpId = String(c.rpId || '');
      const nav = this.env.navigator;
      let credential: Json = null;
      if (!nav || !nav.credentials) {
          credential = { error: 'NotSupportedError' };
      } else {
        try {
          credential = c.mode === 'create'
            ? WebWebAuthn.created(await this.webauthn('create',
                { publicKey: AuthnSurface.creationOptions(c) }, aborted))
            : WebWebAuthn.asserted(await this.webauthn('get',
                { publicKey: AuthnSurface.stepRequestOptions(c) }, aborted));
        } catch (e) {
          // A REGISTRATION THAT ASKED FOR ML-DSA AND FAILED ON THE DEVICE
          // (#944): the page's guidance — the classical retry where the
          // realm allows it, the sentence that this device cannot make the
          // required key where it does not — is shown in place, and
          // nothing is sent: the step stays armed for the retry, and the
          // failure goes to the ceremony log's hook (#943).
          if (c.mode === 'create' &&
              await WebWebAuthn.offerFallback(this.env.document,
                this.env.window, e, { surface: 'authn',
                  fallback: c.fallback,
                  report: (error: string, capabilities: Json): void => {
                    // This is the same CSRF-bound, rate-limited ceremony
                    // operation. Its refusal records the event and keeps the
                    // pending step armed for the classical retry.
                    void this.send(base + '/webauthn', {
                      credential: JSON.stringify({ error: error,
                        capabilities: capabilities }) });
                  } })) {
            return;
          }
          // The browser's error is deliberately ambiguous — no credential,
          // declined and timed out are one — so it is reported as given.
          credential = { error: e && e.name };
        }
      }
      const answer = await this.send(base + '/webauthn',
                                     { credential: JSON.stringify(credential) });
      await this.next(answer);
    } finally {
      this.pressed = false;
    }
  }

  /**
   * Runs one WebAuthn call once the last has settled (`lastCall`).
   *
   * @param kind - `get` or `create`
   * @param ask - the call's options
   * @param retry - whether this ceremony just aborted the autofill: Chrome
   *   can refuse the next call as pending for a moment after an abort, so
   *   an OperationError is asked once more
   * @returns the credential, or null
   */
  async webauthn(kind: string, ask: Json, retry: boolean): Promise<Json> {
    const nav = this.env.navigator;
    const settled = function (): void {
      return undefined;
    };
    for (let attempt = 0; ; attempt++) {
      await this.lastCall;
      const call = kind === 'create' ? nav.credentials.create(ask)
                                     : nav.credentials.get(ask);
      this.lastCall = Promise.resolve(call).then(settled, settled);
      try {
        return await call;
      } catch (e) {
        if (!retry || attempt > 0 || !e || e.name !== 'OperationError') {
          throw e;
        }
      }
      await this.pause(PENDING_RETRY_MS);
    }
  }

  /**
   * A promise that resolves after a while.
   *
   * @param ms - how long, in milliseconds
   * @returns the promise
   */
  pause(ms: number): Promise<void> {
    const win = this.env.window;
    return new Promise(function (resolve: () => void) {
      win.setTimeout(resolve, ms);
    });
  }

  /**
   * Aborts the autofill's ceremony, where one is in flight.
   *
   * @returns whether one was
   */
  stopAutofill(): boolean {
    const pending = this.pendingAutofill;
    if (!pending) {
      return false;
    }
    this.pendingAutofill = null;
    pending.abort();
    return true;
  }

  /**
   * A registration's options from the armed step: what `/authn/webauthn.js`
   * built from the page's data attributes.
   *
   * @param c - `POST …/webauthn/options`'s answer
   * @returns the publicKey options
   */
  static creationOptions(c: Json): Json {
    const o = c.options || {};
    const user = c.user || {};
    const algs = (o.algorithms && o.algorithms.length ? o.algorithms
                                                       : [-7, -257])
      .map(function (a: number): Json {
        return { type: 'public-key', alg: a };
      });
    return {
      rp: o.rp || { name: 'Iya-STS', id: c.rpId },
      // THE USER HANDLE (#474): random bytes, never the username.
      user: { id: WebWebAuthn.bytes(String(user.id || '')),
              name: String(user.name || ''),
              displayName: String(user.displayName || user.name || '') },
      challenge: WebWebAuthn.bytes(c.challenge),
      pubKeyCredParams: algs,
      authenticatorSelection: o.authenticatorSelection ||
                              { userVerification: 'preferred' },
      // WebAuthn's own "do not enrol this authenticator twice".
      excludeCredentials: (c.exclude || []).map(function (id: string): Json {
        return { type: 'public-key', id: WebWebAuthn.bytes(id) };
      }),
      // credProps, CTAP 2.1's minPinLength (#529) and credProtect, and the
      // U2F appidExclude (#1955 P7), where the server asks for them.
      extensions: WebWebAuthn.creationExtensions(o),
      hints: o.hints && o.hints.length ? o.hints : undefined,
      attestation: o.attestation || 'direct',
      timeout: o.timeout || 60000 };
  }

  /**
   * An assertion's options from the armed step: every key the person
   * holds (no key has a role since #1135), the authenticator picking.
   *
   * @param c - `POST …/webauthn/options`'s answer
   * @returns the publicKey options
   */
  static stepRequestOptions(c: Json): Json {
    const o = c.options || {};
    const allow = c.allow || [];
    return { challenge: WebWebAuthn.bytes(c.challenge),
             rpId: o.rpId || c.rpId,
             allowCredentials: allow.length ? allow.map(function (id: string) {
               return { type: 'public-key', id: WebWebAuthn.bytes(id) };
             }) : undefined,
             userVerification: o.userVerification || 'preferred',
             hints: o.hints && o.hints.length ? o.hints : undefined,
             // The legacy U2F appid (#1955 P7), where the step names a key
             // imported under it.
             extensions: WebWebAuthn.requestExtensions(o),
             timeout: o.timeout || 60000 };
  }

  /**
   * The waiting page asks whether its link was opened; the page is drawn
   * again only when the answer changed (opened elsewhere, ended).
   *
   * @returns nothing
   */
  async poll(): Promise<void> {
    this.pollTimer = null;
    const row = this.view && this.view.page;
    if (!row || typeof row.operation !== 'function') {
      return;
    }
    const answer = await this.publicJson('GET',
      row.operation(this.view.query));
    const json = answer.json || {};
    if (answer.status === HttpStatus.OK && json.view && json.view
      .state === 'wait') {
      const self = this;
      this.pollTimer = this.env.window.setTimeout(function () {
        self.poll();
      }, Math.max(1, Number(json.view.seconds) || 4) * 1000);
      return;
    }
    await this.route();
  }

  // --- the passkey -----------------------------------------------------------

  /**
   * The ceremony's request options from the armed challenge.
   *
   * @param armed - `POST …/passkey/options`'s answer
   * @returns the publicKey options
   */
  static requestOptions(armed: Json): Json {
    const o = armed.options || {};
    return { challenge: WebWebAuthn.bytes(armed.challenge),
             rpId: o.rpId || armed.rpId, allowCredentials: [],
             hints: o.hints && o.hints.length ? o.hints : undefined,
             userVerification: 'required', timeout: o.timeout || 60000 };
  }

  /**
   * Arms a ceremony on the pending sign-in.
   *
   * @param wanted - for the autofill, whether its page still wants it; a
   *   refusal nobody waits for is not drawn over the page in hand
   * @returns the armed options, or null with the refusal drawn
   */
  async armPasskey(wanted?: () => boolean): Promise<Json> {
    const answer = await this.send('/authn-api/pending/' +
      encodeURIComponent(this.idHere()) + '/passkey/options', {});
    if (!answer.json || !answer.json.ok) {
      if (wanted && !wanted()) {
        return null;
      }
      await this.next(answer);
      return null;
    }
    this.rpId = String(answer.json.rpId || '');
    return answer.json;
  }

  /**
   * "Remember this browser" as an act sends it: UNTICKED IS SAID (`0`), so
   * the service stops ticking it for this browser session (#3610), and a
   * screen that did not draw the box says nothing.
   *
   * @returns `1`, `0`, or undefined where the screen has no such box
   */
  rememberSent(): string | undefined {
    const box = this.env.document.getElementById &&
      this.env.document.getElementById('remember_browser');
    return box ? (box.checked ? '1' : '0') : undefined;
  }

  /**
   * Sends a ceremony's result (or why there is none) to the sign-in.
   *
   * @param credential - the assertion's JSON form, or `{ error, message }`
   * @param wanted - for the autofill, whether its page still wants it: a
   *   form submitted meanwhile has the sign-in, and the refusal of the
   *   passkey that came second is not drawn over what the form answered
   * @returns nothing
   */
  async sendPasskey(credential: Json,
                    wanted?: () => boolean): Promise<void> {
    const roles = this.env.document.getElementById &&
      this.env.document.getElementById('choose_roles');
    const answer = await this.send('/authn-api/pending/' +
      encodeURIComponent(this.idHere()) + '/passkey', {
        credential: JSON.stringify(credential),
        remember_browser: this.rememberSent(),
        choose_roles: roles && roles.checked ? '1' : undefined,
        device_fp: this.fingerprint() || undefined });
    if (wanted && !wanted() && !(answer.json && answer.json.ok)) {
      return;
    }
    if (wanted) {
      this.pendingAutofill = null;
    }
    await this.next(answer);
  }

  /**
   * The button's ceremony, or the autofill's.
   *
   * @param conditional - the autofill's (conditional mediation)
   * @returns nothing
   */
  async passkey(conditional: boolean): Promise<void> {
    if (conditional) {
      await this.autofillCeremony();
      return;
    }
    if (this.pressed) {
      return;
    }
    this.pressed = true;
    try {
      const aborted = this.stopAutofill();
      const nav = this.env.navigator;
      const armed = await this.armPasskey();
      if (!armed) {
        return;
      }
      if (!nav || !nav.credentials) {
        await this.sendPasskey({ error: 'NotSupportedError',
                                 message: 'no WebAuthn in this browser' });
        return;
      }
      let credential: Json = null;
      try {
        const a = await this.webauthn('get',
          { publicKey: AuthnSurface.requestOptions(armed) }, aborted);
        credential = a ? WebWebAuthn.asserted(a) : null;
      } catch (e) {
        credential = { error: e && e.name, message: e && e.message };
      }
      if (credential) {
        await this.sendPasskey(credential);
      }
    } finally {
      this.pressed = false;
    }
  }

  /**
   * The username field's autofill (conditional mediation). Its controller is
   * claimed before the first await, so a page drawn twice arms it once, and
   * a page drawn meanwhile can abort it before it asks.
   *
   * @returns nothing
   */
  async autofillCeremony(): Promise<void> {
    const nav = this.env.navigator;
    const controller = new this.env.window.AbortController();
    this.pendingAutofill = controller;
    const self = this;
    const mine = function (): boolean {
      return self.pendingAutofill === controller;
    };
    const armed = await this.armPasskey(mine);
    if (!armed || !mine() || !nav || !nav.credentials) {
      if (mine()) {
        this.pendingAutofill = null;
      }
      return;
    }
    let credential: Json = null;
    try {
      const a = await this.webauthn('get', {
        publicKey: AuthnSurface.requestOptions(armed),
        mediation: 'conditional', signal: controller.signal }, false);
      credential = a ? WebWebAuthn.asserted(a) : null;
    } catch {
      // An aborted or declined autofill is the page going on as a form.
      credential = null;
    }
    if (!mine()) {
      return;
    }
    if (!credential) {
      this.pendingAutofill = null;
      return;
    }
    // Still the autofill's until it is answered, so a submit can end it.
    await this.sendPasskey(credential, mine);
  }

  /**
   * Arms the username field's passkey autofill where the browser has it.
   *
   * @returns nothing
   */
  armAutofill(): void {
    const PKC = this.env.window && this.env.window.PublicKeyCredential;
    if (this.pendingAutofill || !PKC ||
        !PKC.isConditionalMediationAvailable ||
        !this.env.window.AbortController) {
      return;
    }
    const self = this;
    PKC.isConditionalMediationAvailable().then(function (yes: boolean) {
      if (yes && !self.pendingAutofill) {
        return self.passkey(true);
      }
      return null;
    }).catch(function () {
      return null;
    });
  }

  /**
   * Tells the credential manager of a credential this realm holds for
   * nobody (WebAuthn Level 3 section 5.1.10), where the answer named one.
   *
   * @param credentialId - the credential's id, or ''
   * @returns nothing
   */
  signalUnknown(credentialId: string): void {
    const PKC = this.env.window && this.env.window.PublicKeyCredential;
    if (!credentialId || !PKC || !PKC.signalUnknownCredential) {
      return;
    }
    PKC.signalUnknownCredential({ rpId: this.rpId,
                                  credentialId: credentialId })
      .catch(function () {
        return null;
      });
  }

  // --- the fingerprint -------------------------------------------------------

  /**
   * Loads `/authn/fingerprint.js` once, where the view asks for it.
   *
   * @returns nothing
   */
  loadFingerprint(): void {
    if (this.fingerprintLoaded || !this.env.document.createElement) {
      return;
    }
    this.fingerprintLoaded = true;
    const el = this.env.document.createElement('script');
    el.src = this.url(FINGERPRINT_SCRIPT);
    // THE SHELL'S NONCE, so it loads under a policy that names scripts by
    // hash and nonce rather than 'self' (ASVS 5.0.0 3.4.3, #2402).
    const doc = this.env.document;
    const nonced = doc.querySelector ? doc.querySelector('script[nonce]')
                                     : null;
    const nonce = nonced ? String(nonced.nonce || '') : '';
    if (nonce) {
      el.nonce = nonce;
    }
    this.env.document.head.appendChild(el);
  }
}

declare const window: any;
declare const document: any;

// NOT WHERE THE BROWSER CHECK SAID THIS BROWSER FALLS SHORT (#2220): its
// notice is the page.
if (typeof window !== 'undefined' && typeof document !== 'undefined' &&
    !AuthnSurface.browserFellShort(document)) {
  new AuthnSurface({
    fetch: window.fetch.bind(window), location: window.location,
    history: window.history, document: document,
    navigator: window.navigator, window: window
  }).start();
}

export = AuthnSurface;
