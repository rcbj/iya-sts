// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_runtime.ts
//
// ---------------------------------------------------------------------------
// THE STATIC CONSOLE'S RUNTIME (#446, step 5).
//
// The console in the browser: it signs in as the public client
// `sts-admin-console`, holds its tokens in memory, sends every request with
// a DPoP proof, draws every page from its `/admin-api` answer with the
// renderers `web_pages.ts` registers, and sends every form to the operation
// that mirrors it. What it does, in the order a page load meets it:
//
//   * SIGN-IN (rcbj's decision 1 on #446): the authorization code flow with
//     PKCE (S256) at the authorization server of the realm the console was
//     opened in — the realm of the URL, as the server-rendered console's
//     flow ran, so a sign-on session the portal holds answers it — with
//     `resource` naming that realm's `/admin-api`. The verifier, the state
//     and the page to come back to cross the redirect in sessionStorage,
//     which holds no credential; the TOKENS are held in this object only
//     and a full reload signs in again (silently, while the sign-on session
//     lasts).
//   * DPoP (RFC 9449), mandatory for this client: one P-256 key per page
//     load, generated NON-EXTRACTABLE, so script can sign with it and
//     nothing can copy it out. Every token request and every API request
//     carries a proof; an API proof carries `ath`; a server's `DPoP-Nonce`
//     is kept and a `use_dpop_nonce` refusal is retried once with it. The
//     refresh token is bound to the same key and rotated on every use.
//   * ROUTING on the console's own paths and queries, so a deep link and the
//     browser's history work as they did: a same-origin link under the
//     realm's `/admin` is followed in place, the page drawn from
//     `WebPages.render()` inside `WebShell.frame()` (the shell answer is
//     `GET /admin-api/console`, fetched once per realm).
//   * FORMS: a GET form navigates; a POST form goes to the operation
//     `WebForms.resolve()` names (a form it names none for is REFUSED, not
//     guessed), and its answer is drawn as the server-rendered console drew
//     it — the page again with the notice, the refusal in the strip, a
//     revealed credential on the page that asked, a file saved.
//   * THE REALM SWITCHER moves to another realm's pages in place, keeping
//     the token: a default-realm token's audience is accepted in every
//     realm (`AdminApi.wantedAudiences()`).
//   * ONE ACCOUNT PER TAB (#561, with `authn.multipleAccounts` on): the
//     tab's account in sessionStorage sent as `login_hint` on every sign-in,
//     the account menu's Switch, Sign in with another account and Sign
//     out…, and a switch that asks first over unsaved changes, aborts what
//     is in flight, discards every view this tab holds and refuses an answer
//     for another subject (`switchAccount()`, below). With the setting off
//     none of it is drawn or sent.
//
// Everything it touches in the browser — `fetch`, `crypto`, `location`,
// `history`, `document`, `sessionStorage` — arrives through the
// constructor, so a test drives it in node with stand-ins.
//
// A `web_` MODULE, on `web_kit.ts`'s terms: it requires other `web_` modules
// only, logs nothing, and is bundled for a browser by `build-typescript.sh`.
// Unlike the renderers it HOLDS STATE — the tokens, the key, the nonce, the
// shell — which is what a runtime is, and it holds it in one instance.
// ---------------------------------------------------------------------------

import kit = require('./web_kit');
import WebSafeDom = require('../common/web_safe_dom');
import SpaClient = require('../common/web_spa_client');
import WebAnnouncements = require('../common/web_announcements');
import WebPages = require('./web_pages');
import WebShell = require('./web_shell');
import WebNavSections = require('../common/web_nav_sections');
import WebForms = require('./web_forms');
import SettingsForms = require('./web_settings');
import ConfigPage = require('./web_config');
import SettingChanges = require('./web_setting_changes');
import SettingEntries = require('./web_setting_entries');
import WebAnswers = require('./web_answers');
import XacmlFields = require('./web_xacml_fields');
import AgentPeople = require('./web_agent_people');
import AgentFinds = require('./web_agent_finds');
import AgentsPage = require('./web_agents');
import WebWebAuthn = require('../common/web_webauthn');
import WebMessages = require('../common/web_messages');
import WebLeaving = require('../common/web_leaving');
import WebMask = require('../common/web_mask');
import WebAccounts = require('../common/web_accounts');
import WebFooter = require('../common/web_footer');
import WebWsTrustProtection = require('./web_wstrust_protection');
import WebCertSignIn = require('./web_cert_sign_in');
import PkiPage = require('./web_pki');
import WebClipboard = require('../common/web_clipboard');
import WebPageState = require('../common/web_page_state');
import ReasonField = require('../common/web_reason_field');
import WebTransactions = require('../common/web_transactions');
import HttpStatus = require('../common/http_status');

type Json = any;

// The console's client: public, DPoP-bound (`sender_constraints.ts`,
// `DPOP_BOUND_PUBLIC_CLIENTS`).
const CLIENT_ID = 'sts-admin-console';
// What it signs in with: an ID Token for who signed in, `admin:read`,
// narrowed at issuance to the roles the person holds, and the console's own
// (#454), which every person signing in here is issued through the
// ADMIN_CONSOLE role this client confers. READ SCOPES ONLY SINCE #2168
// (ASVS 5.0.0 10.2.3, rcbj's decision): a person who only browses holds no
// write scope. The first write the management API refuses for want of
// `admin:write` or `admin:security` asks for it by a second authorization
// (`SpaClient.stepUp()`), silently while the sign-on session holds and with
// a fresh sign-in for `admin:security`; reads keep the read token.
const SCOPE = 'openid admin:read admin:console';
// What a second authorization may add, and which of it needs a fresh
// sign-in (#2168).
// How often a hierarchy act that runs after its answer is asked about (#1651).
const RUN_POLL_MS = 3000;
// Thirty minutes of asking: twice the job's time limit.
const RUN_POLLS_MAX = 600;
// How long typing rests, and how much was typed, before names are looked for.
const EXISTING_WAIT_MS = 300;
const EXISTING_MIN = 2;
// How many names one drawing asks for. What it already knows is not counted.
const NAMES_MAX = 20;
const WRITE_SCOPES = ['admin:write', 'admin:security'];
const FRESH_SCOPES = ['admin:security'];
// What `sendOnce()` answers when the write token it sent met RFC 9470's
// `insufficient_user_authentication` (#1538): the write is stepped up again
// with a fresh sign-in rather than the read token's session signed in again.
const NEEDS_FRESH_STEP = { needsFreshStep: true };
// The key the sign-in's one-use values cross the redirect under.
const SIGNIN_KEY = 'sts-console-signin';
// How long before an access token's expiry it is refreshed, in seconds.
const REFRESH_EARLY = 30;
// A SIGN-IN AGAIN WITHOUT LEAVING THE PAGE (#508): a popup's sign-in is
// told apart at the callback by its state's prefix, and hands its answer
// back to the page that opened it over this channel.
const POPUP_STATE_PREFIX = 'popup.';
const POPUP_CHANNEL = 'sts-console-signin';
// What a page held when a sign-in had to leave it (#508), kept across the
// redirect and put back after (`common/web_page_state.ts`).
const RESTORE_KEY = 'sts-console-restore';
// What `sendOnce()` answers when the request needs a sign-in first.
const NEEDS_SIGN_IN = { needsSignIn: true };
// What it answers for a request the tab's account changed under (#561):
// aborted, or answered after the switch — either way not believed.
const ABORTED = { aborted: true };
// Where the tab's account is kept (#561), beside the sign-in's record.
const ACCOUNT_KEY = 'sts-console-account';
// The calls that negotiate the console's language (#543), which are sent
// the browser's own Accept-Language rather than the console's answer.
const LANGUAGE_CALLS = /\/admin-api\/console(\/language)?([?#]|$)/;

/**
 * The static console's runtime: sign-in, DPoP, routing and forms.
 */
class ConsoleRuntime extends SpaClient {
  private shell: Json;
  // The console's translator (#539 phase 5), from the shell's `locale`.
  private t: Json;
  private shellPrefix: string;
  private me: Json;
  // The announcement banner's poller (#1086), once the shell is in hand.
  private announcements: WebAnnouncements | null = null;
  // The pointer is down: the search held open, and what got the focus.
  private press: { held: Json, focused: Json } | null = null;
  private formTable: Json;
  // `{ path: names }` of each GET operation's query (#1476).
  private declaredQueries: Json;
  // `{ "METHOD path": { operationId, type } }` once the operations index
  // has been read (#2447). Null until then: a call is today's request.
  private transactionByCall: Json;
  private view: Json;
  // What the ids on the page name, by `nameKey()`: null for one that names
  // nothing. Of the page that is open.
  private names: Map<string, string | null> = new Map();
  // The static files pages are drawn over, by path, once fetched (#444).
  private assets: Json = {};
  // The path and query of the page last drawn: a `popstate` that changes
  // neither is a fragment's, which the browser has already answered.
  private drawnAt: string;
  // Whose settings page is drawn (path and person), and the settings the
  // last act saved or reset (#3256).
  private settingsOf: string;
  private settledSettings: string[];
  // What the trail of the page last drawn is drawn from, and its tab tree
  // (`WebShell.tabTreeOf()`), so a fragment change draws the trail again
  // without drawing the page (redrawTrail()). Null on a page with none.
  private trailOf: Json;
  private spec: Json;
  // The sign-in again in progress, while the session that ended is replaced
  // (#508): its one-use values, the requests waiting on it and the channel
  // the popup answers on. Null when none is.
  private reauth: Json;
  private freshSignIn: boolean;
  // The form being sent, so a sign-in that has to leave the page knows
  // which one was pressed (#508).
  private submitting: Json;
  // WHETHER A FORM ON THE PAGE DRAWN HAS BEEN TYPED IN (#561): a switch asks
  // first while one has. Set by an `input` or `change` inside a form, and
  // cleared by every drawing.
  private dirty: boolean;
  // THE SIDEBAR SECTION DRAWN OPEN (#750), by its `data-section` key.
  // Null until this load chooses: the first drawing opens the section that
  // holds the page, so a reload shows the list open where the reader is.
  // After that it is the key they opened, or '' when they closed it, and
  // every drawing draws that one open and every other closed. Held here and
  // nowhere else — a page is drawn in place, never loaded, so this object
  // outlives every move between console pages. A new load has no choice to
  // restore and derives one from the page.
  private openSection: string | null;
  // WHAT `GET /admin-api/console` ANSWERED WHEN IT REFUSED THIS TAB'S
  // ACCOUNT (#751): `{ status, json }`, so `route()` draws a page that says
  // so — with the account menu's Switch user group where the setting is on
  // — rather than leaving the tab blank. Null otherwise.
  private shellRefusal: Json;

  /**
   * Makes the runtime.
   *
   * @param env - the browser's objects: `fetch`, `crypto` (WebCrypto),
   *   `location`, `history`, `document`, `sessionStorage`, `navigator`,
   *   `window`, and, for a test, `now` (milliseconds; `Date.now` where left
   *   out) and `formDataOf` (a form's FormData)
   */
  constructor(env: Json) {
    // The OAuth half — the key, the proofs, the tokens, the addresses of the
    // authorization server and the API — is `SpaClient`'s, shared with the
    // portal (#568).
    super(env, ConsoleRuntime.prefixOf(env.location.pathname), {
      clientId: CLIENT_ID, scope: SCOPE,
      elsewhere: { '/oauth2': 'data-sts-oauth', '/admin-api': 'data-sts-api',
                   '/logout': 'data-sts-authn' },
      accountKey: ACCOUNT_KEY,
      writeScopes: WRITE_SCOPES, freshScopes: FRESH_SCOPES });
    this.shell = null;
    this.t = kit.context().t;
    this.shellPrefix = '';
    this.me = null;
    this.formTable = null;
    this.declaredQueries = null;
    this.transactionByCall = null;
    this.view = null;
    this.drawnAt = '';
    this.settingsOf = '';
    this.settledSettings = [];
    this.trailOf = null;
    this.spec = null;
    this.reauth = null;
    this.freshSignIn = false;
    this.submitting = null;
    this.dirty = false;
    this.openSection = null;
    this.shellRefusal = null;
  }

  // --- paths ---------------------------------------------------------------

  /**
   * Splits a path at the console: the realm prefix before `/admin`.
   *
   * @param pathname - a path, `/realm/acme/admin/users` or `/admin`
   * @returns the prefix, '' in the default realm
   */
  static prefixOf(pathname: string): string {
    return ConsoleRuntime.prefixAt(pathname, '/admin');
  }

  /**
   * The console path of a full path under this realm, or null for one that
   * is not a console page.
   *
   * @param pathname - the path
   * @returns `/admin...` without the prefix, or null
   */
  consolePath(pathname: string): string | null {
    const path = String(pathname || '');
    if (path.indexOf(this.prefix + '/admin') !== 0) {
      return null;
    }
    const rest = path.slice(this.prefix.length);
    if (!/^\/admin(\/|$)/.test(rest) || /^\/admin-api(\/|$)/.test(rest)) {
      return null;
    }
    return rest;
  }

  // --- the authorization server --------------------------------------------

  /**
   * The origin the management API answers on: this page's, or the API's
   * listener's where it is on another (#472).
   *
   * @returns the origin
   */
  apiOrigin(): string {
    const api = (this.elsewhere || {})['/admin-api'];
    return api ? new URL(api).origin : this.env.location.origin;
  }

  // The resource this console's tokens are for: the management API of the
  // realm it signed in at (`AdminApi.wantedAudiences()` and
  // `realmAudienceAccepted()` say which audiences it accepts) — THAT realm's
  // after the realm switcher has moved the pages (#2200), so a second
  // authorization's write token is for the same audience as the read token
  // it sits beside, and is kept under the same key.
  /**
   * The management API this console's tokens are audienced to.
   *
   * @returns the resource indicator
   */
  resource(): string {
    return this.issuerUrl('/admin-api');
  }

  /**
   * Sends the browser to sign in, remembering where to come back to.
   *
   * @param returnTo - the path and query to land on after
   * @param extra - for a switch (#561): `login_hint` (the account; '' for
   *   none), `prompt`, `expect` (the subject the answer must be for) and
   *   `another` (a sign-in as another account); `kept` where the page's
   *   state was kept for this sign-in; nothing otherwise
   * @returns nothing
   */
  async beginSignIn(returnTo: string, extra?: Json): Promise<void> {
    const verifier = this.random(32);
    const state = this.random(16);
    const asked = extra || {};
    if (!asked.kept) {
      // What was kept belongs to the sign-in the page left for (#3028).
      this.env.sessionStorage.removeItem(RESTORE_KEY);
    }
    // `expect` and `another` are written only where a switch set them, so
    // the record of an ordinary sign-in is the one it always was.
    const record: Json = { verifier: verifier, state: state,
                           returnTo: returnTo, prefix: this.prefix };
    if (asked.expect) {
      record.expect = String(asked.expect);
    }
    if (asked.another) {
      record.another = true;
    }
    this.env.sessionStorage.setItem(SIGNIN_KEY, JSON.stringify(record));
    this.env.location.assign(await this.authorizeUrl(state, verifier,
                                                     asked));
  }

  /**
   * Finishes a sign-in on the callback: checks the state, redeems the code
   * with the verifier and a proof, and goes where the sign-in began.
   *
   * @returns nothing
   */
  async finishSignIn(): Promise<void> {
    // A JARM answer is opened and checked first (#568, `SpaClient`).
    const query = await this.openAuthorizationResponse(
      this.callbackParameters());
    // A SECOND AUTHORIZATION'S WINDOW (#2168) hands its answer back the same
    // way, to the page whose write is waiting on it.
    if (this.handBackStepUp(query, this.prefix + '/admin/callback')) {
      return;
    }
    // A POPUP'S SIGN-IN (#508) is the opener's to redeem: it holds the
    // verifier and the key, and this window hands the answer back.
    if (String(query.state || '').indexOf(POPUP_STATE_PREFIX) === 0) {
      this.handBackFromPopup(query);
      return;
    }
    let saved: Json = null;
    try {
      saved = JSON.parse(this.env.sessionStorage.getItem(SIGNIN_KEY) || 'null');
    } catch (e) {
      // A value that is not JSON is no sign-in this page started, which the
      // state check below then says.
      saved = { unreadable: String((e && e.message) || e) };
    }
    this.env.sessionStorage.removeItem(SIGNIN_KEY);
    if (query.error) {
      this.drawProblem('Signing in was refused',
        String(query.error_description || query.error));
      return;
    }
    if (!saved || saved.unreadable || !query.code ||
        query.state !== saved.state || !await this.issuerMatches(query)) {
      // THE RETURN TAB of a same-device wallet holds no PKCE record. The
      // tab that opened the console still does, and it redeems the code.
      if (query.code && query.state &&
          await this.handCallbackToStarter(query)) {
        this.env.history.replaceState(null, '',
          this.prefix + '/admin/callback');
        this.drawProblem('Continue in your other tab',
          'This sign-in is finishing in the tab where you opened the ' +
          'console. You can close this one.');
        return;
      }
      // THE SESSION IS ALREADY THERE, as on the portal: the wallet and the
      // passkey finished in this tab. No waiting tab took the callback.
      // Open the console under the old refusal started a fresh request,
      // which that session accepts.
      this.env.history.replaceState(null, '', this.prefix + '/admin');
      await this.beginSignIn('/admin');
      return;
    }
    const answer = await this.tokenRequest({
      grant_type: 'authorization_code', code: query.code,
      redirect_uri: this.url('/admin/callback'), client_id: CLIENT_ID,
      code_verifier: saved.verifier, resource: this.resource()
    });
    if (answer.status !== HttpStatus.OK || !answer.json.access_token) {
      this.drawProblem('Signing in failed',
        String(answer.json.error_description || answer.json.error ||
               'The token endpoint answered ' + answer.status + '.'));
      return;
    }
    if (!await this.nonceMatches(answer.json.id_token, saved.verifier)) {
      this.drawProblem('Signing in failed',
        'The ID Token does not carry the nonce this sign-in sent. Open the ' +
        'console again to sign in.');
      return;
    }
    // A SWITCH IS FOR ONE ACCOUNT (#561): an answer for another subject is
    // refused and its tokens are not kept, so the tab stays the account it
    // was — a reload resumes that one, by its hint.
    if (saved.expect &&
        !ConsoleRuntime.answerIsFor(String(saved.expect),
                                    answer.json.id_token)) {
      this.drawProblem('Switching accounts was refused',
        'The sign-in came back as another account than the one chosen, so ' +
        'this tab did not take it. Open the console again to carry on as ' +
        'the account it was.');
      return;
    }
    const before = this.storedAccount();
    this.keepTokens(answer.json);
    // THE REALM THAT ISSUED THEM (#2200), which the realm switcher keeps:
    // every later token request asks it, whatever realm is on screen.
    this.issuerPrefix = this.prefix;
    const to = String(saved.returnTo || '/admin');
    this.env.history.replaceState(null, '', this.prefix + to);
    await this.route();
    // What the page held when the sign-in had to leave it (#508).
    await this.restorePageState();
    // AN ACCOUNT THIS TAB ADDED TO THE BROWSER is announced, so the other
    // tabs' menus are read again (#561); a reload as the same account is
    // not a change.
    if (saved.another || (before && before.sub !== this.subject)) {
      this.announceAccounts('added');
    }
  }

  /**
   * Swaps the refresh token for a new pair, with a proof by the same key.
   *
   * @returns whether it worked
   */
  async refresh(): Promise<boolean> {
    if (!this.refreshToken) {
      return false;
    }
    const answer = await this.tokenRequest({
      grant_type: 'refresh_token', refresh_token: this.refreshToken,
      client_id: CLIENT_ID, resource: this.resource()
    });
    if (answer.status !== HttpStatus.OK || !answer.json.access_token) {
      this.refreshToken = '';
      return false;
    }
    this.keepTokens(answer.json);
    return true;
  }

  // ---------------------------------------------------------------------------
  // SIGNING IN AGAIN WITHOUT LOSING THE PAGE (#508, rcbj 2026-10-07).
  //
  // A sign-on session is absolute (`authn.sessionLifetimeS`), so the refresh
  // grant stops working when it ends, and until this the console sent the
  // whole window to sign in: the page came back from its path alone, without
  // its tab, what had been typed or the act that was pressed.
  //
  // **THE CENTRAL SIGN-IN IS STILL THE ONLY WAY BACK** (rcbj: every other
  // gate depends on it). Nothing here authenticates anybody, extends a
  // session or keeps one alive: the popup and the redirect both go to the
  // realm's `/oauth2/authorize`, the sign-in service asks for whatever it
  // asks for, and this page only redeems the code it was issued, with its
  // own PKCE verifier and its own DPoP key.
  //
  // TWO WAYS, the first preferred:
  //   * IN A POPUP. The page stays as it is under a bar that says the
  //     session ended. Its button opens the sign-in in a window of its own
  //     (a click, so no blocker stops it, which is why it is not opened by
  //     itself); that window's callback hands the code back over a
  //     BroadcastChannel and closes, and this page redeems it. Every request
  //     that was waiting — the Save that met the ended session among them —
  //     is then sent, once. A different `sub` coming back sends none of them
  //     and draws the page again for whoever it is.
  //   * ON THIS PAGE, when the reader asks, or the popup cannot work. The
  //     forms' values, the page's address with its tab and which form was
  //     being sent are kept in sessionStorage across the redirect, and put
  //     back after it for the same realm, page and person, with a note that
  //     NOTHING WAS SENT: after a full reload the reader presses Save again,
  //     rather than an act going out that they last saw half an hour ago.
  //     A password, a file, a hidden field and anything named for a secret
  //     are never kept (`keepsField()`).
  // ---------------------------------------------------------------------------
  /**
   * The page's path and query with its fragment, which is the tab it is on.
   *
   * @returns `/admin/...?...#...`
   */
  hereWithFragment(): string {
    return this.here() + String(this.env.location.hash || '');
  }

  /**
   * Keeps what the page holds and sends the window to sign in.
   *
   * @returns nothing
   */
  async leaveToSignIn(): Promise<void> {
    const kept = await this.savePageState();
    await this.beginSignIn(this.hereWithFragment(), { kept: kept });
  }

  /**
   * Waits for the person to sign in again, keeping the page.
   *
   * @returns true when the same person is signed in again and a waiting
   *   request may be sent; false when the window left to sign in or a
   *   different person came back
   */
  signInAgain(): Promise<boolean> {
    const self = this;
    // NO PAGE TO KEEP, or no way to open a window: the sign-in leaves, and
    // what the page held goes with it in sessionStorage.
    if (!this.view || !this.subject || !this.env.window ||
        typeof this.env.window.open !== 'function') {
      return this.leaveToSignIn().then(function () {
        return false;
      });
    }
    if (!this.reauth) {
      const BC = this.env.window.BroadcastChannel;
      this.reauth = { waiting: [], verifier: '', state: '', url: '',
                      message: '', popup: null,
                      channel: typeof BC === 'function'
                        ? new BC(POPUP_CHANNEL) : null };
      if (this.reauth.channel) {
        this.reauth.channel.onmessage = function (event: Json) {
          self.onPopupAnswer(event && event.data);
        };
      }
      this.prepareReauth().then(function () {
        const t = self.t;
        // In English where no catalog has it yet (drawReauthBar()).
        self.drawReauthBar(self.reauth && self.reauth.channel ? ''
          : t.has('consoleRuntime.reauth.noPopup')
            ? t.text('consoleRuntime.reauth.noPopup')
            : 'This browser cannot hand a sign-in back from another ' +
              'window, so sign in on this page.');
      }, function () {
        // NO VERIFIER COULD BE MADE: the popup cannot be offered, and the
        // way that is left is the one every browser has.
        self.leaveToSignIn();
      });
    }
    return new Promise(function (resolve) {
      self.reauth.waiting.push(resolve);
    });
  }

  /**
   * Makes the popup's one-use values and its address: a fresh verifier and
   * a state marked as a popup's, for the realm's own authorization request.
   *
   * @returns nothing
   */
  async prepareReauth(): Promise<void> {
    const r = this.reauth;
    if (!r) {
      return;
    }
    r.verifier = this.random(32);
    r.state = POPUP_STATE_PREFIX + this.random(16);
    r.url = await this.authorizeUrl(r.state, r.verifier,
      this.freshSignIn ? { prompt: 'login' } : undefined);
    this.freshSignIn = false;
  }

  /**
   * The realm's authorization request for this client.
   *
   * @param state - the state
   * @param verifier - the PKCE verifier
   * @param extra - `login_hint` and `prompt` for a switch (#561), or
   *   nothing
   * @returns the URL
   */
  async authorizeUrl(state: string, verifier: string,
                     extra?: Json): Promise<string> {
    const params: Json = {
      response_type: 'code', client_id: CLIENT_ID,
      // THE SIGNING-IN REALM'S CALLBACK (#2200), the one its client
      // registers, whatever realm the switcher has moved the page to.
      redirect_uri: this.issuerUrl('/admin/callback'),
      // The read scopes, or a second authorization's (#2168).
      scope: (extra && extra.scope) || SCOPE,
      state: state, code_challenge: await this.sha256(verifier),
      code_challenge_method: 'S256', resource: this.resource(),
      // OpenID Connect's nonce, which FAPI 1.0 requires (`SpaClient`).
      nonce: await this.nonceFor(verifier)
    };
    // THE TAB'S ACCOUNT (#561), on every sign-in — the popup's and a
    // reload's among them — so the authorization server answers for this
    // tab's session and no other; none where the tab keeps none, which is
    // every tab with the setting off.
    const hint = this.hintFor(extra);
    if (hint) {
      params.login_hint = hint;
    }
    if (extra && extra.prompt) {
      params.prompt = String(extra.prompt);
    }
    // A fresh sign-in for `admin:security` (#2168, OpenID Connect Core
    // section 3.1.2.1's `max_age=0`), beside `prompt=login`.
    if (extra && extra.max_age !== undefined && extra.max_age !== '') {
      params.max_age = String(extra.max_age);
    }
    // Pushed first where the realm requires it (RFC 9126, #568's
    // `SpaClient.authorizationRequestUrl()`).
    return this.authorizationRequestUrl(params);
  }

  // THE CONSOLE'S HALF OF A SECOND AUTHORIZATION (#2168, `SpaClient`'s
  // `stepUp()`): its callback, where it goes when no window can be opened —
  // keeping what the page holds as #508 does, because the write waiting is
  // lost — and the bar's words in the reader's language.
  /**
   * The console's callback, a second authorization's `redirect_uri`.
   *
   * @returns the URL
   */
  callbackUrl(): string {
    return this.issuerUrl('/admin/callback');
  }

  /**
   * Signs in on this page for a write scope, keeping what the page holds.
   *
   * @param scope - the scope to sign in with
   * @param prompt - `login`, or '' for none
   * @returns nothing
   */
  async leaveForStepUp(scope: string, prompt: string): Promise<void> {
    const kept = await this.savePageState();
    await this.beginSignIn(this.hereWithFragment(), prompt
      ? { scope: scope, prompt: prompt, max_age: '0', kept: kept }
      : { scope: scope, kept: kept });
  }

  /**
   * The step's bar's words, from the console's catalog where it has them.
   *
   * @returns `SpaClient.stepWords()`'s shape
   */
  stepWords(): Json {
    const english = super.stepWords();
    const t = this.t;
    const out: Json = {};
    Object.keys(english).forEach(function (name: string) {
      const key = 'consoleRuntime.step.' + name;
      out[name] = t && t.has(key) ? t.text(key) : english[name];
    });
    return out;
  }

  /**
   * Draws the bar that says the session ended, over the page and leaving it
   * as it is.
   *
   * @param message - what the last attempt came to, or ''
   * @returns nothing
   */
  drawReauthBar(message: string): void {
    const r = this.reauth;
    const doc = this.env.document;
    if (!r || !doc || typeof doc.createElement !== 'function' ||
        !doc.body) {
      return;
    }
    r.message = message;
    let bar = doc.getElementById ? doc.getElementById('reauth-bar') : null;
    if (!bar) {
      bar = doc.createElement('div');
      bar.id = 'reauth-bar';
      bar.className = 'reauth';
      bar.setAttribute('role', 'alertdialog');
      bar.setAttribute('aria-labelledby', 'reauth-title');
      doc.body.appendChild(bar);
    }
    // THE WORDS ARE THE READER'S LANGUAGE WHERE A CATALOG HAS THEM (#539
    // phase 5), and the English they always were where none has yet: a
    // sign-in again, or the popup's own page, can be drawn before
    // `GET /admin-api/console` has answered with any catalog.
    const t = this.t;
    WebSafeDom.render(bar,
      '<strong id="reauth-title">' +
      (t.has('consoleRuntime.reauth.title')
        ? t.html('consoleRuntime.reauth.title') : 'Your session has ended.') +
      '</strong> <span>' +
      (t.has('consoleRuntime.reauth.text')
        ? t.html('consoleRuntime.reauth.text')
        : 'Sign in again to carry on. This page and what you typed stay as ' +
          'they are, and what you pressed is sent once you are back.') +
      '</span> ' +
      (r.channel && r.url
        ? '<button type="button" data-reauth="popup">' +
          (t.has('consoleRuntime.reauth.again')
            ? t.html('consoleRuntime.reauth.again') : 'Sign in again') +
          '</button> '
        : '') +
      '<button type="button" data-reauth="page">' +
      (r.channel
        ? (t.has('consoleRuntime.reauth.hereInstead')
            ? t.html('consoleRuntime.reauth.hereInstead')
            : 'Sign in on this page instead')
        : (t.has('consoleRuntime.reauth.here')
            ? t.html('consoleRuntime.reauth.here')
            : 'Sign in on this page')) + '</button>' +
      (message ? ' <span class="reauth-note">' + kit.esc(message) +
                 '</span>' : ''));
    WebAnnouncements.place(doc);
  }

  /**
   * Takes the bar away.
   *
   * @returns nothing
   */
  removeReauthBar(): void {
    const doc = this.env.document;
    const bar = doc && doc.getElementById
      ? doc.getElementById('reauth-bar') : null;
    if (bar && bar.parentNode) {
      bar.parentNode.removeChild(bar);
      WebAnnouncements.place(doc);
    }
  }

  // CALLED FROM THE CLICK ITSELF, with nothing awaited before `open()`: a
  // browser lets a window open only in the task of the press that asked.
  /**
   * Opens the sign-in in a window of its own.
   *
   * @returns nothing
   */
  openReauthPopup(): void {
    const r = this.reauth;
    if (!r || !r.url) {
      return;
    }
    const popup = this.env.window.open(r.url, POPUP_CHANNEL,
                                       'popup,width=560,height=760');
    if (!popup) {
      // In English where no catalog has it yet (drawReauthBar()).
      const said = this.t;
      this.drawReauthBar(said.has('consoleRuntime.reauth.popupBlocked')
        ? said.text('consoleRuntime.reauth.popupBlocked')
        : 'The sign-in window was blocked. Allow pop-ups for this site, or ' +
          'sign in on this page.');
      return;
    }
    r.popup = popup;
    // In English where no catalog has it yet (drawReauthBar()).
    const t = this.t;
    this.drawReauthBar(t.has('consoleRuntime.reauth.finish')
      ? t.text('consoleRuntime.reauth.finish')
      : 'Finish signing in in the window that opened.');
  }

  /**
   * Redeems the code a popup's callback handed back, and lets the waiting
   * requests go — or not, for a different person.
   *
   * @param data - `{ state, code, error, error_description }`
   * @returns nothing
   */
  async onPopupAnswer(data: Json): Promise<void> {
    const r = this.reauth;
    if (!r || !data || String(data.state || '') !== r.state || !r.state) {
      return;
    }
    // ONE ANSWER PER STATE: a second message for it is somebody else's.
    r.state = '';
    if (data.error) {
      await this.prepareReauth();
      this.drawReauthBar('Signing in was refused: ' +
        String(data.error_description || data.error) + '. Try again.');
      return;
    }
    const answer = await this.tokenRequest({
      grant_type: 'authorization_code', code: String(data.code || ''),
      redirect_uri: this.issuerUrl('/admin/callback'), client_id: CLIENT_ID,
      code_verifier: r.verifier, resource: this.resource()
    });
    if (answer.status !== HttpStatus.OK || !answer.json.access_token) {
      await this.prepareReauth();
      this.drawReauthBar('Signing in failed: ' +
        String(answer.json.error_description || answer.json.error ||
               'the token endpoint answered ' + answer.status) +
        '. Try again.');
      return;
    }
    if (!await this.nonceMatches(answer.json.id_token, r.verifier)) {
      await this.prepareReauth();
      this.drawReauthBar('Signing in failed: the ID Token does not carry ' +
        'the nonce this sign-in sent. Try again.');
      return;
    }
    const before = this.subject;
    const after = ConsoleRuntime.subjectOf(answer.json.id_token);
    const same = ConsoleRuntime.answerIsFor(before, answer.json.id_token);
    // WITH SEVERAL ACCOUNTS IN THE BROWSER (#561) the popup asked for this
    // tab's account by its hint, and an answer for another is refused as a
    // switch's is: this tab stays its account, and the menu switches.
    if (!same && this.accounts.enabled && this.storedAccount()) {
      await this.prepareReauth();
      const t = this.t;
      const kept = this.storedAccount() || {};
      this.drawReauthBar(t.has('consoleRuntime.accounts.otherAccount')
        ? t.text('consoleRuntime.accounts.otherAccount',
                 { user: String(kept.username || '') })
        : 'That sign-in was another account, so this tab did not take it. ' +
          'Sign in again as ' + String(kept.username || '') + ', or switch ' +
          'account from the account menu.');
      return;
    }
    this.keepTokens(answer.json);
    // A WRITE TOKEN BELONGED TO THE SESSION THAT ENDED (#2168).
    this.dropWriteToken();
    this.reauth = null;
    if (r.channel) {
      r.channel.close();
    }
    this.removeReauthBar();
    r.waiting.forEach(function (resolve) {
      resolve(same);
    });
    if (!same) {
      // A DIFFERENT PERSON: nothing waiting is sent for them, and the page
      // is drawn again with what they may see.
      this.subject = after;
      this.shell = null;
      this.me = null;
      await this.route();
      // In English where no catalog has it yet (drawReauthBar()).
      const t = this.t;
      this.noteOnPage(kit.warn(t.has('consoleRuntime.otherPerson.waiting')
        ? t.html('consoleRuntime.otherPerson.waiting')
        : 'A different person signed in, so what was waiting on this page ' +
          'was not sent.'));
    }
  }

  /**
   * At the callback in a popup: hands the answer to the page that opened
   * it and closes.
   *
   * @param query - the callback's query
   * @returns nothing
   */
  handBackFromPopup(query: Json): void {
    const BC = this.env.window && this.env.window.BroadcastChannel;
    if (this.env.history) {
      // The code leaves the address bar at once.
      this.env.history.replaceState(null, '', this.prefix + '/admin/callback');
    }
    if (typeof BC !== 'function') {
      this.drawProblem('This sign-in cannot be handed back',
        'Close this window and choose Sign in on this page in the console.');
      return;
    }
    const channel = new BC(POPUP_CHANNEL);
    channel.postMessage({ state: String(query.state || ''),
                          code: String(query.code || ''),
                          error: String(query.error || ''),
                          error_description:
                            String(query.error_description || '') });
    channel.close();
    // THE POPUP'S OWN PAGE has fetched no catalog, so this is the English
    // it always was unless one is in hand (drawReauthBar()).
    const t = this.t;
    this.drawProblem(t.has('consoleRuntime.signedInAgain')
                       ? t.text('consoleRuntime.signedInAgain')
                       : 'Signed in again',
      t.has('consoleRuntime.signedInAgain.text')
        ? t.text('consoleRuntime.signedInAgain.text')
        : 'The console carries on where you were. This window can be ' +
          'closed.');
    if (this.env.window && typeof this.env.window.close === 'function') {
      this.env.window.close();
    }
  }

  /**
   * Puts a message at the head of the page drawn.
   *
   * @param html - the message
   * @returns nothing
   */
  noteOnPage(html: string): void {
    const doc = this.env.document;
    const main = doc && doc.querySelector ? doc.querySelector('.main') : null;
    if (main && typeof main.insertAdjacentHTML === 'function') {
      WebSafeDom.insert(main, 'afterbegin', kit.flash(html));
    }
  }

  // --- what the page held, across a redirect (#508) ------------------------

  // `common/web_page_state.ts` since #3028, sentences and all, as the portal
  // and the reports application have it.
  /**
   * Keeps the choices the page holds, and that an act was not sent, for
   * after a redirect.
   *
   * @returns whether anything was kept
   */
  async savePageState(): Promise<boolean> {
    const act = this.submitting;
    return !!this.view && WebPageState.save(this.env, RESTORE_KEY, {
      prefix: this.prefix, path: this.here(), subject: this.subject,
      notSent: !!(act && act.unsent), act: act && act.label });
  }

  /**
   * After a sign-in that left the page: puts its choices back for the same
   * realm, page and person, and says once that nothing was sent.
   *
   * @returns nothing
   */
  async restorePageState(): Promise<void> {
    const done = await WebPageState.take(this.env, RESTORE_KEY, {
      prefix: this.prefix, path: this.here(), subject: this.subject });
    ReasonField.names(this.env.document);
    const key = WebPageState.keyOf(done);
    if (key && this.t.has(key)) {
      this.noteOnPage('<div class="' +
        (done.state === 'restored' ? 'ok' : 'err') + '"' +
        (done.state === 'notSent' ? ' id="not-sent"' : '') + '>' +
        this.t.html(key, { act: done.act || '' }) + '</div>');
    }
  }

  // --- the management API --------------------------------------------------

  // Bearer is never sent: a token issued to this client is DPoP-bound and
  // `/admin-api` refuses one presented as Bearer (STS-OAUTH-0944). A 401
  // asking for a nonce is retried with it, an expired token is refreshed
  // and retried, and anything else unauthenticated starts a sign-in.
  /**
   * Calls the management API.
   *
   * @param method - GET or POST
   * @param path - the path under the realm, `/admin-api/...` with its query
   * @param body - for a POST: an object (sent as JSON) or a FormData
   * @returns the response
   */
  async api(method: string, path: string, body?: Json): Promise<Json> {
    return this.send(method, this.url(path), body);
  }

  /**
   * Calls the management API at an absolute URL — `api()`'s work, and what
   * the explorer element's `stsConsoleFetch` reaches.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - an object (sent as JSON), a JSON string, a FormData, or
   *   nothing
   * @returns the response, or null when a sign-in began
   */
  async send(method: string, target: string, body?: Json): Promise<Json> {
    // THE ACT IS NOT SENT UNTIL ITS WRITE IS ANSWERED (#3028): a read of the
    // page's own, before the write or beside it, changes nothing here, and a
    // read after it is not the act.
    const act = method === 'GET' ? null : this.submitting;
    if (act) {
      act.unsent = true;
    }
    const answer = await this.sendSignedIn(method, target, body);
    if (act && answer) {
      act.unsent = false;
    }
    return answer;
  }

  /**
   * `send()`'s request, waiting for the sign-in it may need.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - as `send()` takes it
   * @returns the response, or null when a sign-in began
   */
  private async sendSignedIn(method: string, target: string,
                             body?: Json): Promise<Json> {
    // A REQUEST THAT NEEDS A SIGN-IN WAITS FOR ONE (#508) and is then sent,
    // once: the sign-in again (`signInAgain()`) leaves the page as it is,
    // and the act the reader pressed completes when they are back. A false
    // answer is a sign-in that left the page, or a different person.
    const first = await this.writeStep(method, target, body,
      await this.sendOnce(method, target, body));
    if (first === ABORTED) {
      return null;
    }
    if (first !== NEEDS_SIGN_IN) {
      return first;
    }
    if (!await this.signInAgain()) {
      return null;
    }
    const second = await this.writeStep(method, target, body,
      await this.sendOnce(method, target, body));
    if (second === ABORTED) {
      return null;
    }
    if (second !== NEEDS_SIGN_IN) {
      return second;
    }
    this.accessToken = '';
    await this.leaveToSignIn();
    return null;
  }

  // ---------------------------------------------------------------------------
  // A WRITE THE READ TOKEN CANNOT MAKE (#2168). The API's refusal names the
  // scope (`insufficient_scope`, which `/admin-api` sends since #2168), the
  // second authorization gets a write token carrying it, and the write is
  // sent once more with that token — the same closure, so what was pressed
  // never leaves memory. A step that does not end with the scope in hand
  // answers the refusal itself, drawn as it always was. A write token that
  // met RFC 9470 (#1538) is stepped again with a fresh sign-in.
  // ---------------------------------------------------------------------------
  /**
   * Answers what `sendOnce()` answered, after the second authorization a
   * refused write asked for.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - as `send()` takes it
   * @param answered - `sendOnce()`'s answer
   * @returns the answer to use
   */
  async writeStep(method: string, target: string, body: Json,
                  answered: Json): Promise<Json> {
    if (answered === NEEDS_FRESH_STEP) {
      const held = this.writeScopesHeld(this.resource())
        .filter(function (one: string): boolean {
          return WRITE_SCOPES.indexOf(one) >= 0;
        });
      this.dropWriteToken(this.resource());
      if (!await this.stepUp(this.resource(),
                             held.length ? held : ['admin:write'], true)) {
        return ABORTED;
      }
      return this.sendOnce(method, target, body);
    }
    const named = ConsoleRuntime.insufficientScopeOf(answered);
    if (!named.length || answered === ABORTED ||
        answered === NEEDS_SIGN_IN) {
      return answered;
    }
    if (!await this.stepUp(this.resource(), named)) {
      return answered;
    }
    const again = await this.sendOnce(method, target, body);
    return again === NEEDS_FRESH_STEP
      ? this.writeStep(method, target, body, again) : again;
  }

  /**
   * Sends one request with the tokens in hand, refreshing them where they
   * have run out.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - as `send()` takes it
   * @param opts - `protect: false` sends the call as it is. The default
   *   asks for an identifier when the operations index says this
   *   operation redeems one (#2447). Until that index is loaded, and for
   *   every operation it does not mark, the call is unchanged.
   * @returns the response, NEEDS_SIGN_IN when no token will do, or
   *   NEEDS_FRESH_STEP when the write token needs a fresh sign-in
   */
  async sendOnce(method: string, target: string, body?: Json,
                 opts?: Json): Promise<Json> {
    const protect = !opts || opts.protect !== false;
    if (protect && this.transactionSpec(method, target)) {
      return this.sendProtected(method, target, body);
    }
    return this.dispatch(method, target, body);
  }

  /**
   * Sends one request with the tokens in hand. A transaction identifier,
   * when one is passed, goes on every attempt, including a nonce retry.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - as `send()` takes it
   * @param transactionId - the identifier, or nothing
   * @returns the response, NEEDS_SIGN_IN, NEEDS_FRESH_STEP or ABORTED
   */
  async dispatch(method: string, target: string, body?: Json,
                 transactionId?: string): Promise<Json> {
    // THE IDENTITY IT IS SENT FOR (#561): a switch aborts it, and whatever
    // comes back after one is ABORTED, never drawn.
    const identity = this.identity;
    const now = this.env.now ? this.env.now() : Date.now();
    if (this.accessToken && now > this.expiresAt - REFRESH_EARLY * 1000) {
      await this.refresh();
    }
    if (identity !== this.identity) {
      return ABORTED;
    }
    if (!this.accessToken) {
      return NEEDS_SIGN_IN;
    }
    for (let attempt = 0; attempt < 3; attempt++) {
      // THE READ TOKEN FOR A GET, AND A WRITE TOKEN FOR ANYTHING ELSE WHILE
      // ONE IS HELD (#2168).
      const token = this.tokenFor(method, this.resource());
      const writing = token !== this.accessToken;
      const headers: Json = {
        'Authorization': 'DPoP ' + token,
        'DPoP': await this.proof(method, target, token),
        'Accept': 'application/json'
      };
      // THE LANGUAGE THE CONSOLE NEGOTIATED, NAMED TO THE API (#543), which
      // translates the prose it writes into a view only when a request
      // names one. Not on the two calls that NEGOTIATE it — the shell and
      // the language chooser's — which must see the browser's own
      // preference, or "follow the browser" would follow the old answer.
      if (this.t && this.t.lang && !LANGUAGE_CALLS.test(target)) {
        headers['Accept-Language'] = this.t.lang;
      }
      // The same identifier on a nonce or refresh retry (#2447). A call
      // with none sends exactly the headers it sent before.
      if (transactionId) {
        headers['Iya-Transaction-ID'] = transactionId;
      }
      let payload = undefined;
      if (body !== undefined && body !== null) {
        if (typeof FormData !== 'undefined' && body instanceof FormData) {
          payload = body;
        } else if (body.rawUpload) {
          // A FILE AS THE BODY, for an operation that takes bytes rather
          // than JSON (`multipartBody()`).
          headers['Content-Type'] = body.contentType;
          payload = body.rawUpload;
        } else if (typeof body === 'string') {
          headers['Content-Type'] = 'application/json';
          payload = body;
        } else {
          headers['Content-Type'] = 'application/json';
          payload = JSON.stringify(body);
        }
      }
      let res: Json = null;
      try {
        res = await this.fetchAgain(target, { method: method,
                                              headers: headers,
                                              body: payload,
                                              signal: this.identitySignal() },
          async () => {
            headers.DPoP = await this.proof(method, target, token);
          });
      } catch (e) {
        if (identity !== this.identity) {
          return ABORTED;
        }
        throw e;
      }
      if (identity !== this.identity) {
        return ABORTED;
      }
      this.keepNonce(res);
      if (res.status !== HttpStatus.UNAUTHORIZED) {
        return res;
      }
      const challenge = String((res.headers && res.headers.get &&
                                res.headers.get('WWW-Authenticate')) || '');
      if (/use_dpop_nonce/.test(challenge) && attempt === 0) {
        continue;
      }
      // A WRITE TOKEN IS NEVER REFRESHED (#2168): one refused is dropped,
      // and the write goes again on the read token — whose refusal for the
      // scope then asks for a new one — or, for RFC 9470's answer, the
      // write token is asked for again with a fresh sign-in.
      if (writing) {
        this.dropWriteToken(this.resource());
        if (/insufficient_user_authentication/.test(challenge)) {
          return NEEDS_FRESH_STEP;
        }
        continue;
      }
      if (/invalid_token/.test(challenge) && await this.refresh()) {
        continue;
      }
      // RFC 9470: this change needs a recent sign-in, so the one that comes
      // next must really ask (#1538).
      if (/insufficient_user_authentication/.test(challenge)) {
        this.freshSignIn = true;
      }
      break;
    }
    this.accessToken = '';
    return NEEDS_SIGN_IN;
  }

  /**
   * The management path of an absolute URL: no scheme, host, query or
   * hash, and without this realm's prefix.
   *
   * @param target - the absolute URL `sendOnce` was given
   * @returns the path, or ''
   */
  adminPath(target: string): string {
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
   * What the operations index says this call redeems, or null. A read
   * never does, and neither does a call made before the index has been
   * read. An empty map means the index was read and nothing is protected.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @returns `{ operationId, type }`, or null
   */
  transactionSpec(method: string, target: string): Json {
    const verb = String(method || '').toUpperCase();
    if (verb === 'GET' || verb === 'HEAD' || verb === 'OPTIONS') {
      return null;
    }
    if (!this.transactionByCall) {
      return null;
    }
    return this.transactionByCall[verb + ' ' + this.adminPath(target)] ||
      null;
  }

  /**
   * Asks what became of an identifier whose call did not come back as a
   * body the page can use. A failure here is null.
   *
   * @param handle - the status handle
   * @returns the status view, or null
   */
  async askStatus(handle: string): Promise<Json> {
    let res: Json = null;
    try {
      res = await this.dispatch('POST',
        this.url('/admin-api/transactions/status'),
        { statusHandle: handle });
    } catch {
      // The status ask is how a lost call is described. Its own failure
      // is unknown, never another throw the page did not make.
      return null;
    }
    if (!res || typeof res.status !== 'number' || res
      .status !== HttpStatus.OK) {
      return null;
    }
    let json: Json = null;
    try {
      json = await res.json();
    } catch {
      // A status answer that is not JSON is the same as none.
      return null;
    }
    return json && json.ok === true ? json : null;
  }

  /**
   * One protected management call (#2447). Creates an identifier, sends
   * it on every attempt of that one call, and hands the page a body it
   * can read when the call settled or never came back. Create's own
   * insufficient-scope refusal is returned unread, so `writeStep` can
   * step up and send the write again.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - the operation's body, or nothing
   * @returns the response, a replay, NEEDS_SIGN_IN or ABORTED
   */
  async sendProtected(method: string, target: string,
                      body?: Json): Promise<Json> {
    const spec = this.transactionSpec(method, target);
    if (!spec) {
      return this.dispatch(method, target, body);
    }
    const created = await this.dispatch('POST',
      this.url('/admin-api/transactions'), {
        operation: spec.operationId, type: spec.type
      });
    if (!created || typeof created.status !== 'number') {
      return created;
    }
    if (created.status === HttpStatus.FORBIDDEN &&
        SpaClient.insufficientScopeOf(created).length) {
      return created;
    }
    let issued: Json = null;
    try {
      issued = await created.json();
    } catch {
      // Not JSON: replay an empty body so a later read does not throw.
      return WebTransactions.replay(created.status, null, created.headers);
    }
    if (!issued || !issued.transactionId || !issued.statusHandle) {
      return WebTransactions.replay(created.status, issued,
        created.headers);
    }
    const transactionId = String(issued.transactionId);
    const handle = String(issued.statusHandle);
    const identity = this.identity;
    for (let attempt = 0; attempt < 2; attempt++) {
      let res: Json = null;
      try {
        res = await this.dispatch(method, target, body, transactionId);
      } catch {
        // The call never came back. Say what the registry still holds,
        // and do not throw the network error past a held handle.
        if (identity !== this.identity) {
          return ABORTED;
        }
        return WebTransactions.lost(await this.askStatus(handle));
      }
      if (!res || typeof res.status !== 'number') {
        return res;
      }
      if (res.status >= HttpStatus.OK && res
        .status < HttpStatus.MULTIPLE_CHOICES) {
        return res;
      }
      if (res.status === HttpStatus.FORBIDDEN &&
          SpaClient.insufficientScopeOf(res).length) {
        return res;
      }
      let json: Json = null;
      try {
        json = await res.json();
      } catch {
        // A refusal that is not JSON is still the answer the page reads.
        return WebTransactions.replay(res.status, null, res.headers);
      }
      const err = json && json.error ? String(json.error) : '';
      if (err === 'transaction_unavailable' && attempt < 1) {
        continue;
      }
      if (err === 'transaction_unavailable' ||
          WebTransactions.settled(err)) {
        await this.askStatus(handle);
      }
      return WebTransactions.replay(res.status, json, res.headers);
    }
    return NEEDS_SIGN_IN;
  }

  /**
   * Calls the management API and reads its JSON.
   *
   * @param method - GET or POST
   * @param path - the path under the realm
   * @param body - for a POST, the body
   * @returns the status and the JSON, or null when a sign-in began
   */
  async apiJson(method: string, path: string, body?: Json): Promise<Json> {
    const res = await this.api(method, path, body);
    if (!res) {
      return null;
    }
    const json = await res.json().catch(function () {
      return null;
    });
    return { status: res.status, json: json, res: res };
  }

  // --- language (#539 phase 5) ---------------------------------------------

  /**
   * Builds the console's translator from the shell's `locale` member, and
   * marks the document's language and direction.
   *
   * @param locale - `GET /admin-api/console`'s `locale`
   * @returns nothing
   */
  applyLocale(locale: Json): void {
    this.t = WebMessages.WebTranslator.fromData(locale);
    // AND IT IS THE DEFAULT a helper given no translator falls back to, so
    // a call that forgot `ctx.t` still draws in the reader's language here.
    // `tests/console_web_bundle.js` runs the bundle without this runtime,
    // where such a call draws keys and differs from node: a forgotten `t`
    // is found there rather than hidden here.
    const self = this;
    WebMessages.WebTranslator.setDefault(function () {
      return self.t;
    });
    const root = this.env.document && this.env.document.documentElement;
    if (root && typeof root.setAttribute === 'function') {
      root.setAttribute('lang', this.t.lang);
      root.setAttribute('dir', this.t.dir);
    }
  }

  /**
   * Sets the signed-in administrator's language and draws the page again in
   * it; an empty tag follows the browser. A refusal is said on the page.
   *
   * @param lang - a tag, or ''
   * @returns nothing
   */
  async setLanguage(lang: string): Promise<void> {
    // THE CATALOGS AS FILES, as `ensureShell()` has them: an answer that
    // carries them is several megabytes that cannot be compressed, and on a
    // busy machine it was not read to its end. The page stayed as it was.
    const answer = await this.apiJson('POST',
      '/admin-api/console/language?catalogs=files', { lang: lang });
    if (!answer || answer.status !== HttpStatus.OK || !answer.json) {
      const why = answer && answer.json && answer.json.errors
        ? answer.json.errors.join(' ') : 'The language could not be set.';
      this.noteOnPage('<div class="err">' + kit.esc(why) + '</div>');
      return;
    }
    this.shell.locale = await this.withCatalogs(answer.json.locale);
    this.applyLocale(this.shell.locale);
    await this.route();
  }

  // --- drawing -------------------------------------------------------------

  /**
   * The path and query being shown, without the realm prefix.
   *
   * @returns `/admin/...?...`
   */
  here(): string {
    const path = this.consolePath(this.env.location.pathname) || '/admin';
    return path + (this.env.location.search || '');
  }

  /**
   * The names an operation declares, for `WebPages.operationQuery()`.
   *
   * @param operation - the operation's path
   * @returns its names, or undefined when the table is not in hand
   */
  private declaredQueryOf(operation: string): string[] | undefined {
    const known = this.declaredQueries && this.declaredQueries[operation];
    return known || undefined;
  }

  /**
   * Says the page is loading, where the document still says somebody is
   * signing in: the sign-in is done once there is a token. In English, as
   * the document's own line is; the language comes with the first answer.
   *
   * @returns nothing
   */
  private sayLoading(): void {
    const doc = this.env.document;
    const line = !this.drawnAt && doc.querySelector
      ? doc.querySelector('p.lede') : null;
    if (line) {
      line.textContent = 'Loading…';
    }
  }

  // The shell answer belongs to a realm (its sections, its chooser, its
  // banners), so it is fetched again when the realm changes; and the
  // operation table, which is the same everywhere, once.
  /**
   * Fetches what every page needs once: the shell and the form table.
   *
   * @returns whether they are in hand
   */
  async ensureShell(): Promise<boolean> {
    // THE STARTUP'S REQUESTS GO TOGETHER (#1333): one after another they were
    // the larger part of a sign-in, each waiting out the round trips of the
    // last. Only what truly needs an earlier answer waits for it.
    const wantsShell = !this.shell || this.shellPrefix !== this.prefix;
    const pendingIndex = this.formTable ? null : this.apiJson('GET',
      '/admin-api/console/operations');
    if (pendingIndex) {
      // Read below, after the shell: a rejection that comes first is still
      // that read's, and not one nobody waits for.
      pendingIndex.catch(function () { return null; });
    }
    if (wantsShell) {
      const answers = await Promise.all([
        this.apiJson('GET', '/admin-api/console?catalogs=files'),
        this.apiJson('GET', '/admin-api/me')]);
      const shell = answers[0];
      this.shellRefusal = null;
      if (!shell || shell.status !== HttpStatus.OK) {
        // REFUSED, NOT A SIGN-IN BEGUN (#751): an account switched to that
        // the console will not open for — product mode before the bootstrap
        // administrator's claim (STS-ADMIN-0797), or a policy's refusal —
        // is told so with the browser's other accounts beside it, so the
        // way back is on the page. The list is read as the shell would.
        if (shell) {
          this.shellRefusal = { status: shell.status, json: shell.json };
          await this.readAccounts('');
        }
        return false;
      }
      this.shell = shell.json;
      this.shell.locale = await this.withCatalogs(this.shell.locale);
      this.applyLocale(this.shell.locale);
      this.shellPrefix = this.prefix;
      const me = answers[1];
      this.me = me && me.status === HttpStatus.OK ? me.json : {};
      // WHICH VALUES ARE DRAWN MASKED (ASVS 5.0.0 14.2.6), in this realm:
      // every renderer asks `common/web_mask.ts`, which reads this.
      WebMask.setPolicy((this.me || {}).masking);
      // The account menu's photo (#719), which the frame reads off the gate.
      if (this.shell.gate) {
        this.shell.gate.photo = String((this.me || {}).photo || '');
      }
      // AN ADMINISTRATOR'S ANNOUNCEMENT (#1086): this tab collects what the
      // console's receiver took in, from now on, for the realm the shell is.
      this.startAnnouncements();
      // THE BROWSER'S ACCOUNTS (#561), for the account menu, and the tab's
      // own kept from them; off, nothing is kept and the menu is today's.
      const gate = (this.shell && this.shell.gate) || {};
      await this.readAccounts(String(gate.username || ''));
      const self = this;
      this.listenForAccounts(function () {
        self.redrawAccountMenu();
      });
    }
    if (pendingIndex) {
      // THE OPERATIONS OF BOTH KINDS (#454): the index, `GET /admin-api`,
      // lists the management operations alone, and a form here may post to
      // one of the console's own form helpers.
      const index = await pendingIndex;
      if (!index || index.status !== HttpStatus.OK) {
        if (index) {
          // SAID, as a refused shell is: nothing here left the page on
          // "Signing in…" for as long as somebody looked at it.
          this.shellRefusal = { status: index.status, json: index.json };
        }
        return false;
      }
      this.formTable = WebForms.table(index.json.operations || []);
      // What each GET declares (#1476): a page's own address holds names
      // its operation would refuse, and asking only these is what keeps
      // `notice`, `error` and the like on the address alone.
      this.declaredQueries = {};
      // Empty, not null: the index was read. A later non-GET whose row
      // has no `transaction` stays the call it was (#2447).
      const txns: Json = {};
      (index.json.operations || []).forEach((op: Json) => {
        if (op.method === 'GET' && Array.isArray(op.query)) {
          this.declaredQueries[op.path] = op.query;
        }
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
    return true;
  }

  /**
   * Reads the static catalog files the shell named into the shape the
   * translator takes. A file that cannot be had falls back to the one request
   * that carries them all, so a page is never drawn in bare keys.
   *
   * @param locale - the shell's `locale`
   * @returns the locale with its catalogs
   */
  async withCatalogs(locale: Json): Promise<Json> {
    const files = (locale && locale.catalogFiles) || null;
    if (!files) {
      return locale;
    }
    const self = this;
    const tags = Object.keys(files);
    const read = await Promise.all(tags.map(async function (tag) {
      try {
        const res = await self.fetchAgain(self.env.location.origin +
          files[tag]);
        return res && res.ok ? await res.json() : null;
      } catch {
        return null;
      }
    }));
    if (read.indexOf(null) < 0) {
      const catalogs: Json = {};
      tags.forEach(function (tag, i) {
        catalogs[tag] = read[i];
      });
      return Object.assign({}, locale, { catalogs: catalogs });
    }
    const whole = await this.apiJson('GET', '/admin-api/console');
    return whole && whole.status === HttpStatus.OK && whole.json && whole.json
      .locale
      ? whole.json.locale : locale;
  }

  // The page's frame from the shell, its body from the renderer, and the
  // notice or refusal a just-finished act left in the query on top, as the
  // server's `messagesOf()` drew it.
  /**
   * Draws a body inside the console's frame.
   *
   * @param title - the page's title
   * @param active - the console path that marks the nav
   * @param inner - the body
   * @param up - a drill-down's way up, or null
   * @returns nothing
   */
  draw(title: string, active: string, inner: string, up: Json,
       banner?: string): void {
    const query = ConsoleRuntime.queryOf(this.env.location.search);
    const notice = String(query.notice || '').slice(0, 500);
    const error = String(query.error || '').slice(0, 500);
    // A PAGE DRAWN IN PLACE from an act's answer says what the act did
    // itself, and the location's notice belongs to an earlier one.
    const messages = banner !== undefined ? banner
      : kit.flash((notice ? '<div class="ok">' + kit.esc(notice) + '</div>'
                          : '') +
                  (error ? '<div class="err">' + kit.esc(error) + '</div>'
                         : ''));
    const shell = this.shell || { gate: null, sections: [], realm: { id: '',
      name: '' }, navLabels: {}, version: {}, persistence: {} };
    // A RELOAD HAS NO REMEMBERED SECTION. The choice starts unset, so the
    // first drawing opens the section that holds this page — a reader who
    // reloaded Directory → Applications is shown Directory open. A toggle
    // after that records what they opened, or '' when they closed it, and
    // that is what later drawings use. With no sections in hand yet the
    // choice waits for a drawing that has them.
    if (Array.isArray(shell.sections) && shell.sections.length) {
      this.openSection = WebNavSections.initial(this.openSection,
        WebShell.sectionKeyOf(shell.sections, active));
    }
    this.env.document.title = title + ' — Iya-STS admin';
    // THE PAGE FOOTER the shell drew (`common/web_footer.ts`), below the
    // frame and so below the runtime facts at the foot of the card: one
    // footer element, in the console's language. With the version the shell
    // ANSWER gave (#2142): in product the shell document, which anybody can
    // fetch, carries none, and an administrator still sees the build.
    const footer = WebFooter.drawnIn(this.env.document, this.t,
                                     shell.version);
    // THE TRAIL NAMES THE OPEN TAB (rcbj 2026-11-15): the body's tab tree,
    // read from the string drawn, and the tabs the fragment opens in it.
    this.trailOf = { title: title, active: active, up: up,
                     tree: WebShell.tabTreeOf(inner) };
    // SETTINGS CHANGED AND NOT SAVED (#3256) are taken off the page that is
    // about to go, where the same page is drawn again for the same person.
    const doc = this.env.document;
    const dataOf = (form: Json): Json => this.formDataOf(form);
    const settingsOf = this.env.location.pathname + ' ' + this.subject;
    const kept = this.settingsOf === settingsOf
      ? SettingChanges.keep(doc, dataOf, this.settledSettings) : null;
    this.settingsOf = settingsOf;
    this.settledSettings = [];
    WebAnnouncements.across(this.env.document, () => WebSafeDom.render(
      this.env.document.body,
      ConsoleRuntime.realmLinks(
      WebShell.frame(shell, {
        title: title, active: active, up: up, inner: messages + inner,
        path: this.here(), t: this.t, openSection: this.openSection,
        accounts: this.accounts, subject: this.subject,
        tabs: this.openTabsNow(), self: this.here() }), this.prefix) +
      footer));
    // A page just drawn holds nothing typed (#561's unsaved-changes test),
    // but for the settings kept.
    SettingChanges.note(doc, dataOf);
    this.dirty = !!kept && kept.size > 0 && SettingChanges.restore(doc, kept);
    // EVERY DRAWING replaces the panels a tab's `:target` named — a page
    // routed to, a round trip, an act's answer — so the fragment is made
    // the target again (targetFragment()), and what was drawn is recorded
    // so the `popstate` that causes is known for a fragment's.
    this.drawnAt = this.env.location.pathname + this.env.location.search;
    // A SIGN-IN AGAIN IN PROGRESS (#508) keeps its bar over whatever is
    // drawn while it waits.
    if (this.reauth) {
      this.drawReauthBar(this.reauth.message || '');
    }
    this.targetFragment();
    this.markOpenTabs();
    this.wireCopyButtons();
    this.wireViewDownloads();
    this.wireFileLoads();
    this.wireOrderedChoices();
    this.wireCheckAll();
    this.wireChoicePanels();
    this.wireConditionalRequirements();
    this.wirePolicyNames();
    ReasonField.wire(doc);
    void this.nameFields(doc);
    SettingEntries.wire(doc, this.t, (): void => {
      this.dirty = true;
      this.markSettings();
    });
    if (active === '/admin/config' && this.view) {
      ConfigPage.wireFinder(doc, this.view.json, this.t, this.prefix);
    }
    this.markSettings();
    // THE WS-TRUST MESSAGE PROTECTION BOXES AND XPATH BUILDER (#1917), on an
    // application's WS-Trust sub-tab: a change they make to the form is a
    // change typed, for the unsaved-changes question (#561).
    const self = this;
    WebWsTrustProtection.wire(this.env, this.t, function () {
      self.dirty = true;
    });
    // CERTIFICATE SIGN-IN'S EDITORS (#2080): the structured settings drawn
    // as form fields over the box that carries each value, and a person's
    // certificate binding editor. What a certificate says is read by the
    // console's inspection helper, through this runtime's own API calls.
    // THE WORKBENCH'S ALGORITHM MENUS (#3091): the approach, the key, the
    // issuer and the profile narrow the Key Algorithm and Signature
    // Algorithm menus as they change, from the view the form carries.
    PkiPage.wire(this.env, this.t, function () {
      self.dirty = true;
    });
    WebCertSignIn.wire(this.env, this.t, function () {
      self.dirty = true;
    }, function (method: string, path: string, body?: Json) {
      return self.apiJson(method, path, body);
    }, this.prefix);
    this.loadPageScripts();
    this.revealActiveNav();
  }

  /**
   * Marks the settings changed and not saved, and their tabs (#3256).
   *
   * @returns nothing
   */
  markSettings(): void {
    SettingChanges.mark(this.env.document, (form: Json): Json => {
      return this.formDataOf(form);
    }, this.t.text('consoleSettings.unsaved'));
  }

  // THE OPEN TAB PATH FOR THE ADDRESS AS IT IS NOW: the tabs of the page
  // last drawn that its fragment opens (`WebShell.openTabs()`).
  /**
   * The tabs the current fragment opens on the page last drawn.
   *
   * @returns `{ label, href }` per open tab, outermost first
   */
  openTabsNow(): Json[] {
    const hash = String((this.env.location && this.env.location.hash) || '');
    return this.trailOf
      ? WebShell.openTabs(this.trailOf.tree, hash) : [];
  }

  // THE TRAIL DRAWN AGAIN WHEN ONLY THE FRAGMENT CHANGED (rcbj 2026-11-15):
  // a tab press, a tab crumb, Back over a fragment. The page is not drawn
  // again — that would lose the `:target` — so the trail alone is replaced,
  // from what the page was drawn with and the fragment now. Its tail is
  // the tab tree's, so it cannot name a tab the bar does not have.
  /**
   * Draws the breadcrumb trail again for the current fragment.
   *
   * @returns nothing
   */
  redrawTrail(): void {
    const doc = this.env.document;
    if (!this.trailOf || !doc || typeof doc.querySelector !== 'function') {
      return;
    }
    const element = doc.querySelector('.card p.crumb');
    if (!element) {
      return;
    }
    const shell = this.shell || { navLabels: {} };
    WebSafeDom.replace(element, ConsoleRuntime.realmLinks(
      WebShell.trailBar(this.trailOf.active, this.trailOf.up,
                        this.trailOf.title, shell.navLabels, this.t,
                        this.openTabsNow(), this.here()), this.prefix));
  }

  // THE TAB BEING READ, ON THE LINK (2026-10-25).
  //
  // The stylesheet names every tab id it knew when it was written and paints
  // that link while its panel is the `:target`. A tab it does not name — a
  // custom listener's, whose id is the operator's — shows its panel and
  // leaves every link looking alike, which is how the Service account
  // sub-tab read until its id was added (#602). After each draw, and
  // whenever the fragment changes without a draw, the link whose panel is
  // the target (or the first, when none in that bar is) gets `tab-current`,
  // the same fill the stylesheet's own rule uses.
  /**
   * Marks the open tab of every tab bar on the page just drawn.
   *
   * @returns nothing
   */
  markOpenTabs(): void {
    const doc = this.env.document;
    if (!doc || typeof doc.querySelectorAll !== 'function' ||
        typeof doc.querySelector !== 'function' ||
        typeof doc.getElementById !== 'function') {
      return;
    }
    const target = doc.querySelector(':target');
    const roots = doc.querySelectorAll('.tabs, .subtabs');
    const count = roots && typeof roots.length === 'number' ? roots.length
      : 0;
    for (let r = 0; r < count; r++) {
      const kids = roots[r] && roots[r].children;
      const nKids = kids && typeof kids.length === 'number' ? kids.length
        : 0;
      let bar = null;
      for (let k = 0; k < nKids; k++) {
        const el = kids[k];
        if (el && el.classList && el.classList.contains('tabbar')) {
          bar = el;
          break;
        }
      }
      if (!bar || !bar.children) {
        continue;
      }
      const links = [];
      for (let c = 0; c < bar.children.length; c++) {
        const el = bar.children[c];
        if (el && String(el.tagName).toUpperCase() === 'A') {
          links.push(el);
        }
      }
      let current = null;
      for (let a = 0; a < links.length; a++) {
        const link = links[a];
        if (link.classList) {
          link.classList.remove('tab-current');
        }
        if (typeof link.removeAttribute === 'function') {
          link.removeAttribute('aria-current');
        }
        const href = String(typeof link.getAttribute === 'function'
          ? (link.getAttribute('href') || '') : '');
        const id = href.charAt(0) === '#' ? href.slice(1) : '';
        const panel = id ? doc.getElementById(id) : null;
        if (panel && target && (target === panel ||
            (typeof panel.contains === 'function' &&
             panel.contains(target)))) {
          current = link;
        }
      }
      if (!current) {
        for (let a = 0; a < links.length; a++) {
          if (!current || (links[a].classList &&
                           links[a].classList.contains('first'))) {
            current = links[a];
            if (links[a].classList &&
                links[a].classList.contains('first')) {
              break;
            }
          }
        }
      }
      if (current && current.classList) {
        current.classList.add('tab-current');
        if (typeof current.setAttribute === 'function') {
          current.setAttribute('aria-current', 'true');
        }
      }
    }
  }

  // THE ACTIVE TAB IS BROUGHT INTO VIEW IN THE SIDEBAR (2026-10-08). The
  // server-drawn console marked it `autofocus` (WebShell.ACTIVE_NAV_FOCUS)
  // and the browser scrolled to it when the page loaded. A page drawn in
  // place by `innerHTML` replaces the nav, whose own scroll starts again at
  // the top, and a browser honours `autofocus` once per document — so a tab
  // far down the list was highlighted out of sight after every click.
  // Only the nav's own scroll is moved, centring the tab where it can be;
  // `scrollIntoView()` would move the page under it too. Where the nav does
  // not scroll (the narrow layout), setting `scrollTop` changes nothing.
  /**
   * Scrolls the sidebar so the page's active tab is in its middle.
   *
   * @returns nothing
   */
  revealActiveNav(): void {
    const doc = this.env.document;
    if (!doc || typeof doc.querySelector !== 'function') {
      return;
    }
    const nav = doc.querySelector('aside.side nav');
    // A CLOSED SECTION HIDES ITS ACTIVE TAB (#750): the tab has no box to
    // centre, so what is brought into view is the section the reader has
    // open, by its heading — and with none open, nothing is moved.
    let here = nav ? nav.querySelector('.here') : null;
    if (here && typeof here.closest === 'function' &&
        here.closest('details:not([open])')) {
      here = nav.querySelector('details[open] > summary');
    }
    if (!nav || !here) {
      return;
    }
    const navBox = nav.getBoundingClientRect();
    const hereBox = here.getBoundingClientRect();
    const offset = (hereBox.top - navBox.top) -
      (nav.clientHeight - hereBox.height) / 2;
    nav.scrollTop = Math.max(0, nav.scrollTop + offset);
  }

  // A SIDEBAR SECTION OPENED OR CLOSED (#750). `toggle` does not bubble, so
  // `start()` listens for it in the capture phase and hands every one here;
  // only a section of the sidebar's nav is acted on. Opening one records it
  // and closes any other; closing the one recorded forgets it. The rule is
  // `common/web_nav_sections.ts`'s `toggled()`, which the portal's runtime
  // shares (#1229).
  /**
   * Records the sidebar section opened, and closes the others.
   *
   * @param target - the element a `toggle` event was fired at
   * @returns nothing
   */
  onNavToggle(target: Json): void {
    this.openSection = WebNavSections.toggled(this.env.document,
      'aside.side details.navsec[open]', target, this.openSection);
  }

  // A SCRIPT A PAGE NAMES (`data-script`): markup drawn by `innerHTML` runs
  // none, so the explorer names its script and it is loaded here, from this
  // origin, after the page is in place, carrying the shell's nonce, which
  // is what the policy admits it by (#2402).
  /**
   * Loads the scripts the page drawn names.
   *
   * @returns nothing
   */
  loadPageScripts(): void {
    const doc = this.env.document;
    const named = doc.querySelectorAll('[data-script]');
    for (let i = 0; i < named.length; i++) {
      const src = named[i].getAttribute('data-script');
      if (!src || !/^\/admin\//.test(src)) {
        continue;
      }
      const holder = named[i];
      if (holder.hasAttribute &&
          holder.hasAttribute('data-console-fetch')) {
        const runtime = this;
        Object.defineProperty(holder, 'stsConsoleFetch', {
          value: function (method: string, called: string, body: Json) {
            return runtime.send(String(method || 'GET'),
              runtime.apiOrigin() + String(called), body);
          },
          writable: false,
          configurable: false,
          enumerable: false
        });
      }
      const script = doc.createElement('script');
      script.src = this.prefix + src;
      // THE SHELL'S NONCE, so the page's own script loads under a policy
      // that names its scripts by hash and nonce rather than 'self' (ASVS
      // 5.0.0 3.4.3, #2402). A browser hides the attribute's value; the
      // property keeps it.
      const nonced = doc.querySelector ? doc.querySelector('script[nonce]')
                                       : null;
      const nonce = nonced ? String(nonced.nonce || '') : '';
      if (nonce) {
        script.nonce = nonce;
      }
      doc.body.appendChild(script);
    }
  }

  // A PAGE UNDER A REALM'S PREFIX LINKS INTO THAT REALM: the static console
  // draws root-relative addresses and prefixes them itself, as the
  // server-rendered console's `withRealmLinks()` did —
  // `ConsoleRuntime.realmLinks()` is `WebPage`'s (#570), inherited.

  /**
   * Draws a page that says something went wrong, with no frame.
   *
   * @param title - what went wrong
   * @param detail - the detail
   * @param more - optional; markup drawn after the detail (#2220: the link
   *   to what this service needs from a browser)
   * @returns nothing
   */
  drawProblem(title: string, detail: string, more?: string): void {
    // No tabbed page is drawn, so a fragment change has no trail to redraw.
    this.trailOf = null;
    this.env.document.title = title + ' — Iya-STS admin';
    const footer = WebFooter.drawnIn(this.env.document, this.t);
    WebSafeDom.render(this.env.document.body,
      '<div class="shell"><div ' +
      'class="main"><div class="card"><h1>' + kit.esc(title) + '</h1>' +
      kit.note(kit.esc(detail)) + (more || '') + '<p><a href="' +
      kit.esc(this.prefix + '/admin') + '">' +
      // In English where no catalog has it yet (drawReauthBar()).
      (this.t.has('consoleRuntime.openConsole')
        ? this.t.html('consoleRuntime.openConsole') : 'Open the console') +
      '</a></p>' +
      '</div></div></div>' + footer);
  }

  // A PERSON THE CONSOLE WILL NOT OPEN FOR (#751). A person holding no
  // console role is answered the frame with nothing in it (#454) and gets
  // the gate's banner and the menu as any reader does; this is the other
  // case, `GET /admin-api/console` itself refused, which until #751 left
  // the tab blank — and a tab just switched to such an account, with no
  // menu to switch back from, was a dead end. The page says what the API
  // answered, and with several accounts on it carries the Switch user group
  // (`WebShell.accountItems()`, in `#sts-account-switch` so a change in
  // another tab redraws it) and Sign out; off, Sign out alone. Nothing here
  // is a boundary: the API refused, and still refuses.
  /**
   * Draws the page for an account the console's shell answer refused.
   *
   * @param refusal - `{ status, json }`, what the shell answer was
   * @returns nothing
   */
  drawShellRefused(refusal: Json): void {
    // No tabbed page is drawn, so a fragment change has no trail to redraw.
    this.trailOf = null;
    const t = this.t;
    const json = (refusal && refusal.json) || {};
    const why = String(json.error_description || json.error || '');
    const title = t.has('consoleRuntime.accounts.refused.title')
      ? t.text('consoleRuntime.accounts.refused.title')
      : 'The console will not open for this account';
    const text = (t.has('consoleRuntime.accounts.refused.text')
      ? t.text('consoleRuntime.accounts.refused.text',
               { status: String(refusal.status) })
      : 'The management API answered ' + String(refusal.status) +
        ' for the account this tab is signed in as.') +
      (why ? ' ' + why : '');
    const menu = this.accounts.enabled
      ? '<div id="' + WebShell.ACCOUNTS_ID + '" class="usermenuaccounts">' +
        WebShell.accountItems(this.accounts, this.subject, t) + '</div>'
      : '';
    this.env.document.title = title + ' — Iya-STS admin';
    const footer = WebFooter.drawnIn(this.env.document, t);
    WebSafeDom.render(this.env.document.body,
      ConsoleRuntime.realmLinks(
      '<div class="shell"><div class="main"><div class="card"><h1>' +
      kit.esc(title) + '</h1>' + kit.note(kit.esc(text)) + menu +
      WebShell.signOutControl({ session: true }, t) +
      '</div></div></div>', this.prefix) + footer);
  }

  // The page row by its path; a drill-down is the same row with its
  // parameter set, drawn by the row's own `drill`. A drill-down's way up is
  // what `AdminConsole.upTo()` gave: the section, with the list's own state.
  /**
   * Draws the page the location names.
   *
   * @returns nothing
   */
  async route(): Promise<void> {
    // A name can have changed since the last page.
    this.names.clear();
    const path = this.consolePath(this.env.location.pathname);
    if (path === '/admin/callback') {
      await this.finishSignIn();
      return;
    }
    // AN ADDRESS WHOSE CONTENT MOVED (#752) — the Credential status tab of
    // `/admin/vc`, now Monitoring → Verifiable Credentials — is replaced in
    // place by the page's, before a sign-in keeps it to come back to or
    // anything is fetched, so a bookmark lands on the content. Its query
    // goes with it; its fragment named the tab that is gone.
    const moved = path
      ? WebPages.movedTo(path, this.env.location.hash) : null;
    if (moved) {
      this.env.history.replaceState(null, '', this.prefix +
        WebPages.movedAddress(moved, this.env.location.search));
      await this.route();
      return;
    }
    if (!this.accessToken) {
      await this.beginSignIn(this.hereWithFragment());
      return;
    }
    this.sayLoading();
    // THE IDENTITY THIS PAGE IS DRAWN FOR (#561): a switch while it is being
    // fetched leaves it undrawn.
    const identity = this.identity;
    if (!await this.ensureShell() || identity !== this.identity) {
      if (identity === this.identity && this.shellRefusal) {
        this.drawShellRefused(this.shellRefusal);
      }
      return;
    }
    const query = ConsoleRuntime.queryOf(this.env.location.search);
    const page = WebPages.PAGES.filter(function (row) {
      return row.path === path;
    })[0];
    if (!page) {
      this.draw('Not a console page', path || '/admin',
        kit.note('<code>' + kit.esc(path || '') + '</code> is not a page of ' +
                 'this console.'), null);
      return;
    }
    const opQuery = WebPages.operationQuery(page.path, query,
      this.declaredQueryOf(page.operation));
    const qs = new URLSearchParams(opQuery).toString();
    const answer = await this.apiJson('GET', page.operation +
                                      (qs ? '?' + qs : ''));
    if (!answer) {
      return;
    }
    if (answer.status !== HttpStatus.OK || !answer.json) {
      this.draw(WebPages.titleOf(page, this.t), page.path,
        kit.warn('The management API ' +
        'answered ' + answer.status + ' for <code>' +
        kit.esc(page.operation) + '</code>.' +
        (answer.json && answer.json.error
          ? ' ' + kit.esc(answer.json.error_description ||
                          answer.json.error) : ''), 'It could not be drawn'),
        null);
      return;
    }
    let json = answer.json;
    if (page.compose) {
      const self = this;
      const asked = WebPages.composeRequests(page, query);
      const answers = await Promise.all(asked.map(async function (one) {
        const search = new URLSearchParams(one.params).toString();
        return { member: one.member, operation: one.operation,
          answer: await self.apiJson('GET', one.operation +
            (search ? '?' + search : '')) };
      }));
      if (identity !== this.identity) {
        return;
      }
      const failed = answers.filter(function (one) {
        return !WebPages.composeKept(page, one.member, one.answer);
      })[0];
      if (failed) {
        const status = failed.answer ? failed.answer.status : 'unavailable';
        const detail = failed.answer && failed.answer.json &&
          failed.answer.json.error
          ? ' ' + kit.esc(failed.answer.json.error_description ||
                          failed.answer.json.error) : '';
        this.draw(WebPages.titleOf(page, this.t), page.path,
          kit.warn('The management API answered ' + status + ' for <code>' +
          kit.esc(failed.operation) + '</code>.' + detail,
          'It could not be drawn'), null);
        return;
      }
      json = Object.assign({}, json);
      answers.forEach(function (one) {
        json[one.member] = one.answer.json;
      });
    }
    if (page.assets) {
      json = Object.assign({}, json);
      const members = Object.keys(page.assets);
      for (let i = 0; i < members.length; i++) {
        const held = await this.asset(page.assets[members[i]]);
        if (held !== null) {
          json[members[i]] = held;
        }
      }
      if (identity !== this.identity) {
        return;
      }
    }
    this.view = { page: page, json: json, query: query };
    this.drawView(null);
  }

  // A STATIC FILE A PAGE IS DRAWN OVER (#444 phase 2b), fetched once per
  // load of the console and kept: Geolocation's country outlines are 1.3 MB
  // the same for every realm, so they are not in any answer. Public, on
  // this origin under the realm's prefix, with no token. A failure is not
  // kept, so the next page asks again.
  /**
   * Fetches a static JSON file the console draws over, once.
   *
   * @param path - the console path, `/admin/geo-outlines.json`
   * @returns the parsed file, or null when it could not be read
   */
  async asset(path: string): Promise<Json> {
    if (Object.prototype.hasOwnProperty.call(this.assets, path)) {
      return this.assets[path];
    }
    let held: Json = null;
    try {
      const res = await this.fetchAgain(this.env.location.origin +
        this.prefix + path);
      held = res && res.ok ? await res.json() : null;
    } catch {
      // The page says what it could not draw; nothing else is owed.
      held = null;
    }
    if (held !== null) {
      this.assets[path] = held;
    }
    return held;
  }

  // A TAB IS A FRAGMENT (`#tab-config`), and a panel is shown by CSS's
  // `:target` — which the browser sets during a fragment NAVIGATION and never
  // for an element drawn after it. So after a page is drawn whose address
  // carries a fragment (a deep link, a reload, a link to another page's
  // tab), the fragment is navigated to again — replacing the history entry
  // rather than adding one — so `:target` matches the element now in the
  // page. The `popstate` that follows changes neither path nor query, and is
  // left alone (`start()`).
  // `targetFragment()` is `WebPage`'s (#570), inherited.

  // A PRESS THAT WRITES NOTHING LEAVES THE READER WHERE THEY ARE: a field's
  // Find, Use and Add, a "+", a bin. `draw()` navigates to the address's
  // fragment again (`targetFragment()`), and on a page whose sections are
  // tabs that is the top of the tab, screens above the field in use. The
  // browser scrolls to a fragment after the drawing as well as during it,
  // so the place is put back again once that has settled.
  /**
   * Draws the page in hand again and keeps the reader's place on it.
   *
   * @param banner - the banner to draw, '' for none
   * @returns nothing
   */
  redrawInPlace(banner: string): void {
    const win = this.env.window;
    const known = !!win && typeof win.scrollTo === 'function';
    const x = known ? Number(win.scrollX) || 0 : 0;
    const y = known ? Number(win.scrollY) || 0 : 0;
    this.drawView(null, banner);
    if (!known) {
      return;
    }
    const back = function () {
      win.scrollTo(x, y);
    };
    back();
    if (win.requestAnimationFrame) {
      win.requestAnimationFrame(back);
    }
  }

  /**
   * Draws the page in hand again, with what a just-finished act left.
   *
   * @param state - for the page's view: what the act answered, or null
   * @returns nothing
   */
  drawView(state: Json, banner?: string): void {
    const page = this.view.page;
    const query = this.view.query;
    const json = state
      ? Object.assign({}, this.view.json, { state: state })
      : this.view.json;
    // WHAT THE READER MAY DO, NOT WHAT THIS TOKEN CARRIES (#2168): the
    // console signs in with read scopes, so a form is drawn for whoever
    // holds the role (`holds`, `GET /admin-api/me`) and its write is the
    // first to ask for the write scope.
    const holds = (this.me && Array.isArray(this.me.holds))
      ? this.me.holds : [];
    const write = !!(this.me && this.me.write) ||
      holds.indexOf('ADMIN_WRITE') >= 0;
    // #645: the Security Administrator's role, which a policy page asks.
    const security = !!(this.me && this.me.security) ||
      holds.indexOf('SECURITY_ADMIN') >= 0;
    const ctx = kit.context(query, write, this.t, security);
    // At no realm's prefix an act can reach every realm, and its button says
    // so (`logout/web_sessions.ts`).
    ctx.everyRealm = !this.prefix;
    const drilled = page.drill && query[page.drill.param];
    // A drill-down whose list is a tab of another page (`upTo`, #1760)
    // leads back to that tab, and marks that page in the nav.
    const listPath = page.upTo ? page.upTo.path : page.path;
    // The title in the reader's language (#539 phase 5).
    const title = WebPages.titleOf(page, this.t);
    const up = drilled
      ? { href: listPath + kit.queryWith(kit.listViewOf(listPath, query),
                                         {}) +
                (page.upTo && page.upTo.fragment
                  ? '#' + page.upTo.fragment : ''),
          label: (this.shell.navLabels || {})[listPath] || page.title,
          leaf: String(query[page.drill.param]),
          filtered: Object.keys(kit.listViewOf(listPath, query)).length > 0,
          // CRUMBS BETWEEN THE SECTION AND THE LEAF (#1760): the tab the
          // drill-down was opened from, and on a route's page its PEP and
          // that PEP's Reverse proxy tab.
          via: page.upVia ? page.upVia(query, this.t) : undefined }
      // A tab of another page (`within`, #3272) leads back to that page.
      : page.within
        ? { href: page.within,
            label: (this.shell.navLabels || {})[page.within] || title,
            leaf: title }
        : null;
    this.draw(drilled ? title + ' ' + query[page.drill.param] : title,
              drilled ? listPath : page.within || page.path,
              WebPages.render(page.path, json, ctx), up, banner);
  }

  /**
   * Goes to a console path, adding it to the history.
   *
   * @param to - the path and query under the realm, `/admin/...`
   * @returns nothing
   */
  async go(to: string): Promise<void> {
    this.env.history.pushState(null, '', this.prefix + to);
    await this.open();
  }

  // --- forms and links -----------------------------------------------------

  /**
   * A form's FormData — through `env.formDataOf` where a test hands one in.
   *
   * @param form - the form element
   * @returns its FormData
   */
  formDataOf(form: Json): Json {
    return this.env.formDataOf ? this.env.formDataOf(form)
                               : new FormData(form);
  }

  // A JOINED FIELD (#219): ONE drop-down whose name is `a|b` and whose
  // values are `x|y` stands for two fields, `a=x` and `b=y`. It is how a
  // form offers only the PAIRS that go together — Monitoring → Risk's
  // dataset and its format — where two drop-downs would offer every
  // combination and leave the server to refuse most of them. The operation
  // is sent the two fields it has always taken; nothing in the API changes.
  // A value with fewer parts than the name leaves the rest empty, which the
  // operation refuses as it would an empty field.
  /**
   * Splits every joined field (`a|b` = `x|y`) of a form into its parts
   * (`a` = `x`, `b` = `y`), in place.
   *
   * @param data - the form's FormData
   */
  static splitJoinedFields(data: Json): void {
    const joined: Json[] = [];
    data.forEach(function (value, name) {
      if (String(name).indexOf('|') > 0 && typeof value === 'string') {
        joined.push({ name: String(name), value: value });
      }
    });
    const seen = {};
    joined.forEach(function (one) {
      if (!seen[one.name]) {
        seen[one.name] = true;
        data.delete(one.name);
      }
      const parts = String(one.value).split('|');
      one.name.split('|').forEach(function (part, i) {
        data.append(part, parts[i] === undefined ? '' : parts[i]);
      });
    });
  }

  /**
   * A form's fields as an object: a name that repeats is an array, as the
   * console's own body parser reads it.
   *
   * @param data - the form's FormData
   * @returns the fields
   */
  static fieldsOf(data: Json): Json {
    const out = {};
    data.forEach(function (value, name) {
      if (Object.prototype.hasOwnProperty.call(out, name)) {
        out[name] = [].concat(out[name], [value]);
      } else {
        out[name] = value;
      }
    });
    return out;
  }

  // WHAT AN OPERATION TAKES. A form carries fields only the server-rendered
  // console read — `back` and `from` (where to send the browser after),
  // `csrf_token` — and every field as a string, and the management API
  // refuses a member its schema does not name and checks each one's type.
  // So a form's fields are shaped by the operation's own request schema,
  // read from the OpenAPI document (fetched once): only the members it
  // declares, a lone value given where it takes a list, a checkbox's value
  // where it takes a boolean, a number where it takes only a number.
  /**
   * The request schema of a POST operation, from the OpenAPI document.
   *
   * @param operation - the operation's path, `/admin-api/groups/create`
   * @returns the schema with its `$ref` resolved, or null
   */
  async requestSchema(operation: string): Promise<Json> {
    if (!this.spec) {
      // BOTH DOCUMENTS, ONE TABLE OF PATHS (#454): a form posts to a
      // management operation or to one of the console's own form helpers,
      // and each is described by its own document. The components are the
      // same in both.
      const answer = await this.apiJson('GET', '/admin-api/openapi.json');
      const own = await this.apiJson('GET', '/admin-api/console/openapi.json');
      const management = answer && answer.status === HttpStatus.OK && answer
        .json
        ? answer.json : {};
      const consoleDoc = own && own.status === HttpStatus.OK && own.json ? own
        .json
                                                               : {};
      this.spec = Object.assign({}, management, {
        paths: Object.assign({}, consoleDoc.paths || {},
                             management.paths || {}) });
    }
    const op = ((this.spec.paths || {})[operation] || {}).post;
    const schema = op && op.requestBody && op.requestBody.content &&
      op.requestBody.content['application/json'] &&
      op.requestBody.content['application/json'].schema;
    return schema ? this.deref(schema) : null;
  }

  // A FORM THAT CARRIES A FILE (#446): the server-rendered console read its
  // multipart body in the page's own handler, and no operation takes
  // multipart. So it is sent as its operation takes it: an operation whose
  // only bodies are bytes (the risk dataset upload) is sent the FILE as the
  // body, typed by its name, with the form's other fields as query
  // parameters; a JSON operation is sent the fields, each file as
  // `{ name, text }` under its input's name (the RFC 9728 document).
  /**
   * The operation and body a multipart form is sent as.
   *
   * @param operation - the operation's path
   * @param data - the form's FormData, the submitter's value in it
   * @returns `{ operation, body }` for `api()`
   */
  async multipartBody(operation: string, data: Json): Promise<Json> {
    if (!this.spec) {
      await this.requestSchema(operation);
    }
    const op = ((this.spec.paths || {})[operation] || {}).post || {};
    const content = (op.requestBody && op.requestBody.content) || {};
    const fields: Json = {};
    const files: Json[] = [];
    data.forEach(function (value, name) {
      if (value && typeof value === 'object' && 'size' in value &&
          'name' in value) {
        if (value.size > 0) {
          files.push({ name: name, file: value });
        }
        return;
      }
      fields[name] = name in fields
        ? ([] as any[]).concat(fields[name], value) : value;
    });
    if (!content['application/json'] && Object.keys(content).length) {
      const types = Object.keys(content);
      const file = files.length ? files[0].file : null;
      const fileName = file ? String(file.name || '') : '';
      const type = /\.gz$/i.test(fileName) &&
                   types.indexOf('application/gzip') >= 0
        ? 'application/gzip'
        : (/\.zip$/i.test(fileName) && types.indexOf('application/zip') >= 0
          ? 'application/zip'
          : (types.indexOf('application/octet-stream') >= 0
            ? 'application/octet-stream' : types[0]));
      const query = new URLSearchParams();
      Object.keys(fields).forEach(function (name) {
        if (name === 'action') {
          return;
        }
        [].concat(fields[name]).forEach(function (value) {
          if (String(value) !== '') {
            query.append(name, String(value));
          }
        });
      });
      const qs = query.toString();
      return { operation: operation + (qs ? '?' + qs : ''),
               body: file ? { rawUpload: file, contentType: type } : '' };
    }
    for (let i = 0; i < files.length; i++) {
      fields[files[i].name] = { name: String(files[i].file.name || ''),
                                text: await files[i].file.text() };
    }
    return { operation: operation,
             body: this.shapeFields(fields,
                                    await this.requestSchema(operation)) };
  }

  /**
   * Resolves a `$ref` into the OpenAPI document's components.
   *
   * @param schema - a schema, or a `{ $ref }`
   * @returns the schema it names
   */
  deref(schema: Json): Json {
    let one = schema;
    for (let i = 0; i < 5 && one && one.$ref; i++) {
      const parts = String(one.$ref).replace(/^#\//, '').split('/');
      let at = this.spec;
      parts.forEach(function (part) {
        at = at ? at[part] : null;
      });
      one = at;
    }
    return one || null;
  }

  // AN UNTICKED CHECKBOX POSTS NOTHING, which the server-drawn console's
  // handlers read as "no" (a policy save was told `via: 'console'`). An
  // operation that takes the whole of a thing — Directory → Policies'
  // profiles, where a save REPLACES the profile and every field is
  // required — refused a save with any box unticked (rcbj, 2026-10-12:
  // unticking "Allow a passkey sign-in with no username"). So the names
  // of the form's unticked boxes are handed to `shapeFields()`, which
  // sends `false` for each one the operation takes as a boolean.
  /**
   * The names of a form's checkboxes that are not ticked, where no box of
   * that name is.
   *
   * @param form - the form element
   * @returns the names
   */
  static uncheckedBoxes(form: Json): string[] {
    if (!form || typeof form.querySelectorAll !== 'function') {
      return [];
    }
    const boxes = form.querySelectorAll('input[type="checkbox"][name]');
    const ticked: Json = {};
    const names: string[] = [];
    for (let i = 0; i < boxes.length; i++) {
      // A DISABLED BOX COUNTS TOO: a form leaves it out whether ticked or
      // not, and Directory → Policies disables a field that cannot be
      // turned on here (an emailed factor with no mail), whose save still
      // needs its value — off.
      const box = boxes[i];
      if (box.checked) {
        ticked[box.name] = true;
      } else if (names.indexOf(box.name) < 0) {
        names.push(box.name);
      }
    }
    return names.filter(function (name: string) {
      return !ticked[name];
    });
  }

  // A POLICY'S ORDERED LIST, PICKED (2026-12-08, rcbj: nobody should have
  // to know an algorithm's identifier). Directory → Policies draws a list
  // field from a closed set as a box and an order number per value
  // (`PoliciesPage.chosenListControl()`): `<key>.choose.<value>` for each
  // ticked box, `<key>.order.<value>` for each number, and `<key>.chosen`
  // carrying the row's empty word. They are folded here, before anything
  // reads the form, into the one comma-separated value the policy's save
  // takes, so the operation, its model and a refused save's kept draft
  // all see the shape they always did. Nothing ticked is the empty word
  // (`none`, or `realm`). The settings pages' ordered choices are folded
  // on the server instead (`AdminActions.foldOrderedChoices()`), which
  // refuses an empty one; a policy's empty list is a legal value.
  /**
   * Folds a form's picked lists into one value each.
   *
   * @param fields - the form's fields, changed in place
   * @returns the same fields
   */
  static foldChosenLists(fields: Json): Json {
    Object.keys(fields).filter(function (name: string) {
      return /\.chosen$/.test(name);
    }).forEach(function (marker: string) {
      const key = marker.slice(0, -'.chosen'.length);
      const empty = String([].concat(fields[marker])[0] || 'none');
      const picks: Json[] = [];
      Object.keys(fields).forEach(function (name: string, n: number) {
        if (name.indexOf(key + '.choose.') === 0) {
          const value = name.slice((key + '.choose.').length);
          const rank = Number([].concat(fields[key + '.order.' + value])[0]);
          picks.push({ value: value, n: n,
                       rank: isFinite(rank) ? rank : Infinity });
        }
      });
      Object.keys(fields).forEach(function (name: string) {
        if (name === marker || name.indexOf(key + '.choose.') === 0 ||
            name.indexOf(key + '.order.') === 0) {
          delete fields[name];
        }
      });
      picks.sort(function (a: Json, b: Json) {
        return a.rank - b.rank || a.n - b.n;
      });
      fields[key] = picks.length
        ? picks.map(function (one: Json) {
          return one.value;
        }).join(',')
        : empty;
    });
    return fields;
  }

  /**
   * Shapes a form's fields to an operation's request schema.
   *
   * @param fields - the form's fields
   * @param schema - the operation's request schema, or null for none
   * @param unchecked - optional; the form's unticked checkboxes' names, sent
   *   as `false` where the schema takes that member as a boolean
   * @returns the body to send
   */
  shapeFields(fields: Json, schema: Json, unchecked?: string[]): Json {
    const self = this;
    if (!schema || !schema.properties) {
      return fields;
    }
    const out = {};
    const has = function (name) {
      return Object.prototype.hasOwnProperty.call(schema.properties, name);
    };
    // A MEMBER A PATTERN NAMES (`patternProperties`): the field grid's
    // `field.<attribute>.<n>` boxes, which no list of properties could
    // name one by one.
    const patterned = function (name) {
      const patterns = schema.patternProperties || {};
      const key = Object.keys(patterns).filter(function (one) {
        return new RegExp(one).test(name);
      })[0];
      return key ? patterns[key] : null;
    };
    // A REPEATED CHECKBOX IS THE LIST MEMBER: a column of boxes named
    // `attribute` (or `claim`, or `protocol`) posts one value per ticked
    // box, and the operation takes them as `attributes`. Left out, an
    // operation that REPLACES a selection would be sent none and empty it.
    const fieldsIn = {};
    Object.keys(fields).forEach(function (name) {
      const plural = name + 's';
      if (!has(name) && has(plural) && !patterned(name)) {
        const prop = self.deref(schema.properties[plural]) || {};
        if ([].concat(prop.type || []).indexOf('array') >= 0) {
          fieldsIn[plural] = ([] as any[]).concat(fieldsIn[plural] || [],
                                                  fields[name]);
          return;
        }
      }
      fieldsIn[name] = name in fieldsIn
        ? ([] as any[]).concat(fieldsIn[name], fields[name])
        : fields[name];
    });
    Object.keys(fieldsIn).forEach(function (name) {
      const pattern = has(name) ? null : patterned(name);
      if (!has(name) && !pattern) {
        if (schema.additionalProperties !== false) {
          out[name] = fieldsIn[name];
        }
        return;
      }
      const prop = self.deref(pattern || schema.properties[name]) || {};
      const types = [].concat(prop.type || []);
      let value = fieldsIn[name];
      // AN EMPTY BOX IS AN ABSENT VALUE where the schema could not take an
      // empty string — a pattern, a format, a minimum length, a type that is
      // not a string — as the server-rendered console's form parser read it.
      // It is kept where a string is all the schema asks, so a field can
      // still be cleared.
      if (value === '' && (prop.pattern || prop.format || prop.minLength > 0 ||
                           (types.length && types.indexOf('string') < 0))) {
        return;
      }
      // JSON IN A TEXT AREA where the schema takes an object, or a list of
      // objects: what the form calls a document is a value.
      const items = prop.items ? self.deref(prop.items) || {} : {};
      const wantsObject = types.indexOf('object') >= 0 &&
                          types.indexOf('string') < 0;
      const wantsObjects = types.indexOf('array') >= 0 &&
                           [].concat(items.type || []).indexOf('object') >= 0;
      if (typeof value === 'string' && (wantsObject || wantsObjects)) {
        try {
          const parsed = JSON.parse(value);
          if (parsed && typeof parsed === 'object') {
            value = parsed;
          }
        } catch {
          // Not JSON: sent as typed, and the operation names what it is.
          value = fieldsIn[name];
        }
      }
      // A COLUMN OF BOXES WHOSE VALUES ARE JSON, where the schema takes a
      // list of objects: Directory → Policies' selection posts each policy
      // as `{ kind, name }` (rcbj 2026-11-14). Each is a value; one that is
      // not JSON is sent as typed, and the operation names what it is.
      if (Array.isArray(value) && wantsObjects) {
        value = value.map(function (one: Json) {
          if (typeof one !== 'string') {
            return one;
          }
          try {
            const parsed = JSON.parse(one);
            return parsed && typeof parsed === 'object' ? parsed : one;
          } catch {
            // Not JSON: sent as typed.
            return one;
          }
        });
      }
      if (types.indexOf('array') >= 0 && types.indexOf('string') < 0 &&
          !Array.isArray(value)) {
        value = value === '' ? [] : [value];
      } else if (Array.isArray(value) && types.length &&
                 types.indexOf('array') < 0) {
        value = value[value.length - 1];
      }
      if (typeof value === 'string' && types.length &&
          types.indexOf('string') < 0) {
        if (types.indexOf('boolean') >= 0 &&
            /^(true|false|on|off|1|0|yes|no)$/i.test(value)) {
          value = /^(true|on|1|yes)$/i.test(value);
        } else if ((types.indexOf('integer') >= 0 ||
                    types.indexOf('number') >= 0) && value !== '' &&
                   isFinite(Number(value))) {
          value = Number(value);
        }
      }
      out[name] = value;
    });
    (unchecked || []).forEach(function (name: string) {
      if (name in out || !has(name)) {
        return;
      }
      // ANY MEMBER THAT TAKES A BOOLEAN, whether its `type` says so or a
      // branch of `oneOf`/`anyOf` does: the policy kinds declare each
      // yes/no field as a boolean OR a string (`TRUE`/`FALSE` from a form),
      // and those are exactly the fields the passkey profile refused.
      const prop = self.deref(schema.properties[name]) || {};
      const branches = [prop].concat(prop.oneOf || [], prop.anyOf || [])
        .map(function (one: Json) {
          return self.deref(one) || {};
        });
      const takesBoolean = branches.some(function (one: Json) {
        return [].concat(one.type || []).indexOf('boolean') >= 0;
      });
      if (takesBoolean) {
        out[name] = false;
      }
    });
    return out;
  }

  // WHAT AN ACT'S ANSWER DRAWS, as `respondToAction()` drew it: the page the
  // form was on, again, with `notice` or `error` in the strip — and, for
  // the two kinds of answer that page would otherwise lose, the credential
  // a reveal handed back (drawn on the page that asked, never in a URL)
  // and a file (saved, never drawn).
  /**
   * Sends a POST form to the operation that mirrors it and draws the answer.
   *
   * @param form - the form element
   * @param submitter - the button that submitted it, if any
   * @returns nothing
   */
  async submit(form: Json, submitter: Json): Promise<void> {
    // A BUTTON MAY POST ELSEWHERE (`formaction`), and a section's Reset
    // does: its own address names the setting in its query, which is
    // carried into the fields the operation is sent.
    const formaction = submitter && submitter.getAttribute &&
                       submitter.getAttribute('formaction');
    // AN ORDERED CHOICE WITH NOTHING TICKED (#1130) is not sent: its row
    // already says so (`wireOrderedChoices()`), and the server would refuse
    // it (STS-ADMIN-0840). A Reset, which posts elsewhere, still goes.
    // Only a row that refuses an empty list draws `data-ordered-none`; a
    // row where empty is a value is sent with nothing ticked (2026-12-09).
    //
    // NOT SENDING IS SAID, not left silent (2026-12-09): the note is the
    // message — "Choose at least one before saving" in the reader's
    // language — so it is brought into view, announced (`role="alert"`,
    // which a screen reader speaks when it is set) and the picker's first
    // box takes the focus, where the operator has to act. Before, the page
    // only scrolled, and an operator whose Save was held by a note out of
    // sight could believe the save had happened.
    const empty = form && form.querySelector
      ? form.querySelector('[data-ordered-none]:not([hidden])') : null;
    if (empty && !formaction) {
      empty.setAttribute('role', 'alert');
      if (empty.scrollIntoView) {
        empty.scrollIntoView({ block: 'center' });
      }
      const prefix = String(empty.getAttribute('data-ordered-none') || '') +
        '.pick.';
      const boxes = form.querySelectorAll('input[type="checkbox"]');
      for (let i = 0; i < boxes.length; i++) {
        if (String(boxes[i].name || '').indexOf(prefix) === 0) {
          if (boxes[i].focus) {
            boxes[i].focus({ preventScroll: true });
          }
          break;
        }
      }
      return;
    }
    const posted = formaction || form.getAttribute('action') || this.here();
    const target = new URL(posted, this.env.location.href);
    const page = this.consolePath(target.pathname);
    const data = this.formDataOf(form);
    // THE PRESSED BUTTON'S VALUE WINS over a field of the same name: a
    // create form's Generate secret is `action=generate-secret` beside the
    // form's hidden `action=create`, and the server-rendered console read
    // the last of the two. Taking the first would create the application.
    if (submitter && submitter.name) {
      data.delete(submitter.name);
      data.append(submitter.name, submitter.value);
    }
    // A `formaction`'s query TAKES THE PLACE of the form's field of the same
    // name — the PKI workbench's Generate names `action=generate-keys` over
    // the form's hidden `issue-certificate` — rather than joining it.
    const named = {};
    target.searchParams.forEach(function (value, name) {
      if (!named[name]) {
        named[name] = true;
        data.delete(name);
      }
      data.append(name, value);
    });
    // A FIELD THAT CARRIES TWO (#219): `dataset|format` is sent as the
    // operation takes it, `dataset` and `format`.
    ConsoleRuntime.splitJoinedFields(data);
    const fields = ConsoleRuntime.foldChosenLists(
      ConsoleRuntime.fieldsOf(data));
    XacmlFields.foldRoles(fields);
    const action = Array.isArray(fields.action) ? fields.action[0]
                                                : String(fields.action || '');
    if (form && form.getAttribute &&
        (form.getAttribute('data-admin-passkey-upgrade') === 'true' ||
         form.getAttribute('data-admin-passkey-enrolment') === 'true')) {
      if (form.getAttribute('data-admin-passkey-upgrade') === 'true') {
      await this.adminPasskeyUpgrade(fields);
      } else {
      await this.adminPasskeyEnrolment(fields);
      }
      return;
    }
    // ENTER IN A FIELD'S SEARCH BOX SEARCHES (#459). Enter presses the
    // form's first submit button — the hidden default, which is Save — and
    // somebody who typed a name to look for has not asked to save the tab.
    const typedIn = this.env.document && this.env.document.activeElement;
    const findIn = typedIn && typedIn.getAttribute
      ? String(typedIn.getAttribute('data-fg-find') || '') : '';
    if (findIn && (!submitter || /\bdefault-submit\b/.test(
      String(submitter.className || '')))) {
      fields.fgsearch = findIn;
    }
    // A PRESS IN ANOTHER FIELD IS MOVING TO IT (#462): a "+" or a bin
    // elsewhere closes an open search even in a browser that does not
    // focus a button on click, where no `focusin` came. The press's own
    // place decides — the search box for Enter, else the button.
    if (submitter || findIn) {
      this.closeOtherSearches(findIn ? typedIn : submitter);
    }
    // A FIELD'S SEARCH (#459) is a round trip that needs data: the list
    // operation's page of five, drawn under the box. It writes nothing.
    const live = this.liveCell(findIn && fields.fgsearch === findIn ? typedIn
      : submitter);
    if (live && WebAnswers.isLiveSearch(fields)) {
      await this.searchInPlace(live, fields, target.pathname);
      return;
    }
    if (page && this.view && WebAnswers.isFieldSearch(page, fields)) {
      if (WebAnswers.isXacmlSearch(page, fields)) {
        await this.agentPeopleSearch(fields);
        return;
      }
      if (page === WebAnswers.SERVICE_ACCOUNT_PAGE) {
        await this.ownerSearch(fields);
        return;
      }
      if (page === WebAnswers.GROUP_OWNERS_PAGE) {
        await this.groupOwnerSearch(fields);
        return;
      }
      if (page === WebAnswers.ROLE_OWNERS_PAGE) {
        await this.groupOwnerSearch(fields, 'role', 'roleOwners');
        return;
      }
      if (page === WebAnswers.APPLICATION_OWNERS_PAGE) {
        await this.groupOwnerSearch(fields, 'page', 'applicationOwners');
        return;
      }
      if (page === WebAnswers.PEP_ROUTES_PAGE) {
        await this.pepRouteSearch(fields);
        return;
      }
      if (WebAnswers.isAgentPage(page)) {
        await this.agentPeopleSearch(fields);
        return;
      }
      await this.fieldSearch(fields);
      return;
    }
    // A ROUND TRIP WRITES NOTHING: "+", a bin, a view switch. Drawn again
    // here from what the form holds, and never sent — each of those forms'
    // hidden `action` is the write (`web_answers.ts`).
    if (page && this.view && WebAnswers.isRoundTrip(page, fields)) {
      this.view.json = WebAnswers.roundTrip(page, fields, this.view.json);
      this.redrawInPlace('');
      return;
    }
    // FILL asks for the invented person and writes nothing either.
    if (page === '/admin/users/new' && this.view &&
        fields.fill !== undefined) {
      const invent = await this.apiJson('GET', '/admin-api/users/new?' +
        new URLSearchParams({ invent: String(fields.username || '') })
          .toString());
      if (!invent) {
        return;
      }
      const drawn = WebAnswers.filled(fields, invent.json, this.view.json,
                                      this.t);
      this.view.json = drawn.json;
      this.redrawInPlace(drawn.banner);
      return;
    }
    const operation = page ? WebForms.resolve(
      this.formTable, page + target.hash, action)
                           : null;
    const back = this.here().replace(/([?&])(notice|error)=[^&]*/g, '$1')
                            .replace(/[?&]+$/, '');
    if (!operation) {
      await this.go(back + (back.indexOf('?') < 0 ? '?' : '&') +
        'error=' + encodeURIComponent('This control has no /admin-api ' +
        'operation (' + (page || target.pathname) + ' ' + action + '), so ' +
        'the static console refuses it rather than guess.'));
      return;
    }
    if (page === '/admin/agents' && !await this.tokensAccepted(fields)) {
      return;
    }
    // ONLY THE SETTINGS THAT WERE CHANGED ARE SENT (#3256).
    const reset = page === '/admin/config' && fields.reset
      ? String([].concat(fields.reset)[0]) : '';
    const changed = page === '/admin/config' && action === 'set-many' && !reset
      ? SettingChanges.changed(form, this.formDataOf(form)) : null;
    if (changed && !changed.length) {
      await this.go(back + (back.indexOf('?') < 0 ? '?' : '&') + 'notice=' +
        encodeURIComponent(this.t.text('consoleSettings.nothingChanged')) +
        String(this.env.location.hash || ''));
      return;
    }
    if (changed) {
      SettingChanges.drop(form, fields, changed);
    }
    if (this.submitting) {
      // The operation's schema is read first, and that read may be what
      // meets the ended session.
      this.submitting.unsent = true;
    }
    const multipart = /multipart\/form-data/i.test(
      String(form.getAttribute('enctype') || ''));
    const sent = multipart
      ? await this.multipartBody(operation, data)
      : { operation: operation,
          body: this.shapeFields(WebAnswers.withoutSearch(fields),
                                 await this.requestSchema(operation),
                                 ConsoleRuntime.uncheckedBoxes(form)) };
    const res = await this.api('POST', sent.operation, sent.body);
    if (!res) {
      return;
    }
    const disposition = String((res.headers && res.headers.get &&
                                res.headers.get('Content-Disposition')) || '');
    if (/attachment/i.test(disposition)) {
      await this.save(res, disposition);
      return;
    }
    let json = await res.json().catch(function () {
      return { ok: res.status < HttpStatus.BAD_REQUEST };
    });
    // What was saved or reset is drawn as the server has it now; every other
    // setting typed in stays (`draw()`).
    this.settledSettings = json && json.ok ? changed || [reset] : [];
    // AN ACT THAT RUNS AFTER ITS ANSWER (#1651) is followed here, and what
    // it answered in the end is drawn as an act's answer always is.
    if (page === '/admin/pki' && json && json.ok && json.accepted &&
        json.runId) {
      json = await this.followRun(String(json.runId), form);
      if (!json) {
        return;
      }
    }
    // FILES IN THE ANSWER (the key exports): what the server-rendered
    // console answered with an attachment, the operation answers as named
    // base64, and each is saved as the attachment was.
    if (json && json.ok && Array.isArray(json.files) && json.files.length &&
        json.files.every(function (one) {
          return one && typeof one.base64 === 'string' && one.name;
        })) {
      for (let i = 0; i < json.files.length; i++) {
        this.saveBase64(String(json.files[i].name),
                        String(json.files[i].mime ||
                               'application/octet-stream'),
                        json.files[i].base64);
      }
      return;
    }
    if (json && json.ok && action === 'reveal-secret' && this.view) {
      this.drawView({ revealed: { secret: fields.secret,
                                  value: json.value } });
      return;
    }
    // A REALM MADE OR REMOVED changes the shell's realm switcher, so the
    // shell is asked again — NOW, not on the next draw (#2995): the page
    // drawn next may be this answer's own (a new realm's administrator,
    // shown once), and `draw()` reads the shell it finds. With none it drew
    // no sidebar, no footer facts, and — the gate unread, so not enforced —
    // "This console is not protected" in product mode. A shell that cannot
    // be had now is asked again on the next draw, as before.
    if (json && json.ok && page === '/admin/realms') {
      this.shell = null;
      await this.ensureShell();
    }
    // A SECRET SHOWN ONCE is drawn in place — never on a URL, never in the
    // history — and is gone when the reader moves on.
    // Its way back is to the tab the form was on, as an act's return is.
    const once = WebAnswers.once(page, action, fields, json, {
      back: back + String(this.env.location.hash || ''),
      base: this.env.location.origin + this.prefix,
      realmRoot: (this.shell && this.shell.realmRoot) ||
                 this.env.location.origin }, this.t);
    if (once) {
      this.view = null;
      // ITS TRAIL LEADS BACK (#1068). With no `up` the section was the last
      // crumb, which is never a link, so the page had no way back to the
      // section it was reached from. The section is a link now, and a page
      // about a person names that person too (`WebAnswers.personTrail()`).
      this.draw(once.title, once.active, once.html,
                once.up || { href: once.active, leaf: once.title }, '');
      return;
    }
    // A REDRAW FROM THE ANSWER: a refused create or edit with every box as
    // it was, a generated secret or a loaded document in its form, the
    // workbench's next draft, a resolution under the form that asked.
    const again = this.view
      ? WebAnswers.redraw(page, action, fields, json, this.view.json, this.t)
      : null;
    if (again) {
      this.view.json = again.json;
      this.drawView(null, again.banner);
      return;
    }
    // AN ACT THAT LANDS ELSEWHERE — a new application on its entry, a
    // group acted on on that group (`WebAnswers.landing()`) — with its
    // notice there.
    // WHAT AN ANSWER SAYS: `message`, or — where a handler describes a
    // success in `why`, as the PKI page's upload does — that, as the
    // server-rendered console's strip read it.
    const said = String((json && (json.message || json.why)) || 'Done.');
    const landing = page ? WebAnswers.landing(page, action, json, back,
                                              fields)
                         : null;
    if (landing) {
      // The notice goes in the query, before a landing's fragment (#1760).
      const hashAt = landing.indexOf('#');
      const path = hashAt < 0 ? landing : landing.slice(0, hashAt);
      await this.go(path + (path.indexOf('?') < 0 ? '?' : '&') +
                    'notice=' + encodeURIComponent(said) +
                    (hashAt < 0 ? '' : landing.slice(hashAt)));
      return;
    }
    // An Agent Card that was read and does not verify (#3721) is an answer,
    // `ok`, and is not good news: it is drawn as an error is.
    const bad = action === 'verifyCard' && !!json && json.verified === false;
    const key = json && json.ok && !bad ? 'notice' : 'error';
    const message = json && json.ok
      ? said
      : ((json && json.errors) || []).join(' ') ||
        String((json && (json.why || json.error_description ||
                         json.error)) || 'Refused.');
    // BACK TO THE TAB THE FORM WAS ON: the notice goes in the query and the
    // fragment stays, so the answer is shown where the control was.
    await this.go(back + (back.indexOf('?') < 0 ? '?' : '&') + key + '=' +
                  encodeURIComponent(message) +
                  String(this.env.location.hash || ''));
  }

  // ---------------------------------------------------------------------------
  // FOLLOWING A HIERARCHY ACT (#1651). The act is a run of the scheduler's and
  // goes on whatever this page does: a reader who leaves (the line is no
  // longer in the document) stops the asking and nothing else. A poll that
  // fails is asked again, five in a row being the end of it, since a rebuild
  // that replaces certificates is when one is likeliest to fail.
  // ---------------------------------------------------------------------------
  /**
   * Asks for a run until it is over, saying how it stands under its form.
   *
   * @param runId - the run
   * @param form - the form that asked, whose buttons wait
   * @returns what the act answered, or null when the reader has moved on
   */
  async followRun(runId: string, form: Json): Promise<Json> {
    const doc = this.env.document;
    const t = this.t;
    const line = doc && doc.createElement ? doc.createElement('p') : null;
    if (line && form && form.appendChild) {
      line.setAttribute('role', 'status');
      line.setAttribute('data-pki-run', runId);
      form.appendChild(line);
    }
    const buttons = form && form.querySelectorAll
      ? form.querySelectorAll('button') : [];
    for (let i = 0; i < buttons.length; i++) {
      buttons[i].disabled = true;
    }
    const path = '/admin-api/pki/run?run=' + encodeURIComponent(runId);
    let said = '';
    let failures = 0;
    for (let polls = 0; polls < RUN_POLLS_MAX; polls++) {
      const asked = await this.apiJson('GET', path);
      if (line && line.isConnected === false) {
        return null;
      }
      if (!asked) {
        // A sign-in began, or the identity changed: nothing is drawn, so the
        // form is given back as it was.
        for (let i = 0; i < buttons.length; i++) {
          buttons[i].disabled = false;
        }
        if (line && line.remove) {
          line.remove();
        }
        return null;
      }
      const run = asked.json;
      if (asked.status === HttpStatus.OK && run && run.ok) {
        failures = 0;
        if (run.answer) {
          return run.answer;
        }
        const key = run.state === 'queued' ? 'consolePki.runQueued'
                                           : 'consolePki.runRunning';
        // Written when it changes, so a screen reader is not told the same
        // thing at every poll.
        if (line && t && key !== said) {
          said = key;
          WebSafeDom.text(line, t.text(key));
        }
      } else {
        failures += 1;
        if (asked.status === HttpStatus.NOT_FOUND || failures >= 5) {
          return run && run.errors ? run
            : { ok: false, errors: ['The state of run ' + runId +
                                    ' could not be read.'] };
        }
      }
      await this.pause(RUN_POLL_MS);
      if (line && line.isConnected === false) {
        return null;
      }
    }
    return { ok: false, errors: ['Run ' + runId + ' is not over yet, and ' +
      'this page has stopped asking. Monitoring → Scheduler shows how it ' +
      'ends.'] };
  }

  // Waits, in the page or in a test's window.
  private pause(ms: number): Promise<void> {
    const win = this.env.window;
    return new Promise(function (resolve) {
      if (win && win.setTimeout) {
        win.setTimeout(resolve, ms);
      } else {
        setTimeout(resolve, ms);
      }
    });
  }

  // The administrator's browser performs both ceremonies; the API validates
  // each against the pending upgrade, and keeps the classical key until the
  // ML-DSA registration is verified.
  /**
   * Proves and upgrades a person's passkey from the admin console.
   *
   * @param fields - the person and classical credential id
   * @returns nothing
   */
  async adminPasskeyUpgrade(fields: Json): Promise<void> {
    const who = String(fields.user || '');
    const base = this.here().replace(/([?&])(notice|error)=[^&]*/g, '$1')
      .replace(/[?&]+$/, '');
    const report = async (kind: string, message: string) => {
      await this.go(base + (base.indexOf('?') < 0 ? '?' : '&') + kind + '=' +
                    encodeURIComponent(message));
    };
    // NO WEBAUTHN HERE (#2220): both ceremonies need it, so it is asked
    // before anything is begun, and said in the reader's language rather
    // than as the `TypeError` of a missing `navigator.credentials`.
    if (WebWebAuthn.missing(this.env.navigator, this.env.window)) {
      await report('error', WebWebAuthn.missingText(this.t));
      return;
    }
    let upgradeId = '';
    try {
      const begun = await this.apiJson('POST',
        '/admin-api/users/begin-passkey-upgrade', {
          user: who, credentialId: String(fields.credentialId || '') });
      if (!begun) { return; }
      if (begun.status >= HttpStatus.BAD_REQUEST || !begun.json || !begun.json
        .ok) {
        throw new Error(((begun.json && begun.json.errors) || []).join(' ') ||
                        'The upgrade could not be started.');
      }
      upgradeId = String(begun.json.upgradeId || '');
      const proof = begun.json.ceremony;
      const asserted = await this.env.navigator.credentials.get({ publicKey: {
        challenge: WebWebAuthn.bytes(proof.challenge), rpId: proof.rpId,
        allowCredentials: [{ type: 'public-key',
          id: WebWebAuthn.bytes(proof.allow) }],
        userVerification: (proof.options && proof.options.userVerification) ||
                          'preferred',
        // The legacy U2F appid (#1955 P7), where the server asks it.
        extensions: WebWebAuthn.requestExtensions(proof.options) } });
      if (!asserted) { throw new Error('The passkey did not answer.'); }
      const proved = await this.apiJson('POST',
        '/admin-api/users/prove-passkey-upgrade', {
          user: who, upgradeId: upgradeId,
          credential: JSON.stringify(WebWebAuthn.asserted(asserted)) });
      if (!proved) { return; }
      if (proved.status >= HttpStatus.BAD_REQUEST || !proved.json || !proved
        .json.ok) {
        throw new Error(((proved.json && proved.json.errors) || []).join(' ') ||
                        'The passkey proof was refused.');
      }
      const registration = proved.json.ceremony;
      const options: Json = Object.assign({}, registration.options || {});
      options.challenge = WebWebAuthn.bytes(registration.challenge);
      options.user = Object.assign({}, registration.user, {
        id: WebWebAuthn.bytes(registration.user.id) });
      options.pubKeyCredParams = (options.algorithms || []).map(function (alg) {
        return { type: 'public-key', alg: alg };
      });
      delete options.algorithms;
      options.excludeCredentials = (registration.exclude || []).map(
        function (id) { return { type: 'public-key',
          id: WebWebAuthn.bytes(id) }; });
      // The extensions the server asks for (#1955 P7: one copy).
      options.extensions = WebWebAuthn.creationExtensions(options);
      WebWebAuthn.dropFlatExtensions(options);
      const made = await this.env.navigator.credentials.create({
        publicKey: options });
      if (!made) { throw new Error('The authenticator refused registration.'); }
      const finished = await this.apiJson('POST',
        '/admin-api/users/finish-passkey-upgrade', { user: who,
          upgradeId: upgradeId,
          credential: JSON.stringify(WebWebAuthn.created(made)) });
      if (!finished) { return; }
      if (finished.status >= HttpStatus.BAD_REQUEST || !finished.json ||
          !finished.json.ok) {
        throw new Error(((finished.json && finished.json.errors) || [])
          .join(' ') || 'The passkey could not be upgraded.');
      }
      await report('notice', finished.json.message ||
        'The passkey was upgraded.');
    } catch (e) {
      if (upgradeId) {
        await this.apiJson('POST', '/admin-api/users/cancel-passkey-upgrade',
                           { user: who }).catch(function () { return null; });
      }
      await report('error', String((e && e.message) || e));
    }
  }
  // AN ADMINISTRATOR'S PASSKEY ENROLMENT (#945) runs the WebAuthn ceremony
  // in this browser while every API call still goes through the console's
  // DPoP client. The server binds the one-use challenge to this administrator
  // and the named person; a browser refusal is sent to finish to spend it.
  /**
   * Runs the begin, browser registration and finish steps for a person.
   *
   * @param fields - the submitted user and role
   * @returns nothing
   */
  async adminPasskeyEnrolment(fields: Json): Promise<void> {
    const who = String(fields.user || fields.username || '');
    const back = this.here().replace(/([?&])(notice|error)=[^&]*/g, '$1')
      .replace(/[?&]+$/, '');
    const report = async function (self, kind, message) {
      const join = back.indexOf('?') < 0 ? '?' : '&';
      await self.go(back + join + kind + '=' + encodeURIComponent(message));
    };
    const begun = await this.apiJson('POST',
      '/admin-api/users/begin-passkey-enrolment',
      { user: who, lane: String(fields.lane || ''),
        kind: String(fields.kind || '') });
    if (!begun) {
      return;
    }
    const ceremony = begun.json && begun.json.ceremony;
    if (begun.status >= HttpStatus.BAD_REQUEST || !begun.json || !begun.json
      .ok || !ceremony) {
      const errors = begun.json && begun.json.errors;
      await report(this, 'error', errors && errors[0]
        ? errors[0] : 'The passkey enrolment could not be started.');
      return;
    }
    let credential: Json;
    try {
      if (!this.env.navigator || !this.env.navigator.credentials ||
          typeof this.env.navigator.credentials.create !== 'function') {
        throw new Error('This browser cannot create a WebAuthn credential.');
      }
      const publicKey: Json = Object.assign({}, ceremony.options || {});
      publicKey.challenge = WebWebAuthn.bytes(ceremony.challenge);
      publicKey.rp = publicKey.rp || { id: ceremony.rpId, name: 'Iya-STS' };
      publicKey.user = Object.assign({}, ceremony.user, {
        id: WebWebAuthn.bytes(ceremony.user.id) });
      publicKey.pubKeyCredParams = (publicKey.algorithms || []).map(
        function (alg) { return { type: 'public-key', alg: alg }; });
      delete publicKey.algorithms;
      publicKey.excludeCredentials = (ceremony.exclude || []).map(function (id) {
        return { type: 'public-key', id: WebWebAuthn.bytes(id) };
      });
      // The extensions the server asks for (#1955 P7: one copy).
      publicKey.extensions = WebWebAuthn.creationExtensions(publicKey);
      WebWebAuthn.dropFlatExtensions(publicKey);
      const made = await this.env.navigator.credentials.create({
        publicKey: publicKey });
      if (!made) {
        throw new Error('The authenticator did not create a credential.');
      }
      credential = WebWebAuthn.created(made);
    } catch (e) {
      credential = { error: String((e && e.name) || 'NotAllowedError'),
        message: String((e && e.message) || 'The authenticator refused.') };
    }
    const finished = await this.apiJson('POST',
      '/admin-api/users/finish-passkey-enrolment', {
        user: who, enrolmentId: begun.json.enrolmentId,
        credential: JSON.stringify(credential) });
    if (!finished) {
      return;
    }
    if (finished.status >= HttpStatus.BAD_REQUEST || !finished.json || !finished
      .json.ok) {
      const errors = finished.json && finished.json.errors;
      await report(this, 'error', errors && errors[0]
        ? errors[0] : 'The passkey could not be registered. Start again.');
      return;
    }
    await report(this, 'notice', 'Passkey enrolled for ' + who + '.');
  }

  // A FIELD'S SEARCH (#459): `WebAnswers` reads the press and builds the
  // address; here the list operation is asked and the page drawn again with
  // every box as it was (and, for an Add, one more), the results in the
  // cell's state, and the focus put back in the search box — the cell is
  // open while focus is inside it (`:focus-within`), and a redraw replaces
  // the element that had it.
  /**
   * Runs a field search's Find, Previous, Next or Add and draws the result.
   *
   * @param fields - the form's fields, the pressed button's among them
   * @returns nothing
   */
  async fieldSearch(fields: Json): Promise<void> {
    const asked = WebAnswers.fieldSearchOf(fields);
    const config = (this.view.json && this.view.json.page &&
                    this.view.json.page.config) || {};
    const kind = String((config.fieldSearches || {})[asked.attribute] || '');
    if (!kind) {
      return;
    }
    const drafted = asked.add
      ? WebAnswers.withValueAdded(fields, asked.attribute, asked.add)
      : fields;
    const held = kit.gridValuesFromDraft(drafted)[asked.attribute] || [];
    // AN APPLICATION SEARCH LEAVES OUT THE APPLICATION ITSELF, which neither
    // list may name (STS-REG-0335); both leave out what the list holds.
    // A `parties` search (#461) replaces ONE value, so it leaves out only
    // the application itself, and only from the applications it finds.
    const exclude = kind === 'parties'
      ? [String(fields.application || '')]
      : (kind === 'applications'
        ? [String(fields.application || '')] : []).concat(held);
    const answer = await this.apiJson('GET',
      WebAnswers.fieldSearchPath(kind, asked, exclude));
    const found = WebAnswers.fieldSearchFound(kind, asked,
      answer && answer.status === HttpStatus.OK ? answer.json : null);
    const before = (this.view.json && this.view.json.state) || {};
    const finds = Object.assign({}, before.finds || {});
    finds[asked.attribute] = found;
    this.view.json = Object.assign({}, this.view.json, {
      state: { draft: drafted, finds: finds } });
    this.redrawInPlace('');
    // THE CELL STAYS OPEN BY ITS CLASS (`fg-search-open`, #462), drawn from
    // `finds`; focus in its box is a convenience on top, so typing can go
    // on. Put back after the drawing has settled: `draw()` re-navigates to
    // the fragment (`targetFragment()`), and a focus given before that is
    // lost to it, which is what closed the cell under #459.
    const doc = this.env.document;
    const attribute = asked.attribute;
    const refocus = function () {
      const box = doc.getElementById('fgq-' + attribute);
      if (box && box.focus) {
        box.focus({ preventScroll: true });
      }
    };
    refocus();
    if (this.env.window && this.env.window.setTimeout) {
      this.env.window.setTimeout(refocus, 0);
    }
  }

  // A REMOTE PEP'S ROUTE FORM'S APPLICATION CHOOSER (#1760): the field
  // search's Find, Previous, Next and Use, and Clear, for Create a New Route
  // and the route's own page. A Find asks the Applications page's own list
  // (`GET /admin-api/applications`, rule 7) for a page of FIND_PER_PAGE; a
  // Use or a Clear asks nothing and fills the form's `application`. The
  // form is drawn again from its draft (`WebAnswers.pepRouteState()`), so
  // nothing typed is lost, and nothing is written until the form's button.
  /**
   * Runs a route form's Application search or choice and draws the result.
   *
   * @param fields - the form's fields, the pressed button's among them
   * @returns nothing
   */
  async pepRouteSearch(fields: Json): Promise<void> {
    const before = (this.view.json && this.view.json.state) || {};
    let found = null;
    const pressed = WebAnswers.fieldSearchOf(fields);
    // WHICH LIST (#1760): the Application chooser asks the Applications
    // page's, the authorization's policy chooser the repository's search
    // and its role choosers the Roles page's.
    const kind = WebAnswers.pepRouteKindOf(String(pressed.attribute || ''));
    if (!WebAnswers.has(fields, 'fgadd')) {
      const answer = await this.apiJson('GET',
        WebAnswers.fieldSearchPath(kind, pressed, []));
      found = WebAnswers.fieldSearchFound(kind, pressed,
        answer && answer.status === HttpStatus.OK ? answer.json : null);
    }
    this.view.json = Object.assign({}, this.view.json, {
      state: Object.assign({}, before, {
        pepRoute: WebAnswers.pepRouteState(fields, before.pepRoute || null,
                                           found) }) });
    this.redrawInPlace('');
    if (!found) {
      return;
    }
    const doc = this.env.document;
    const refocus = function () {
      const box = doc.getElementById('fgq-' + String(pressed.attribute ||
                                                     'application'));
      if (box && box.focus) {
        box.focus({ preventScroll: true });
      }
    };
    refocus();
    if (this.env.window && this.env.window.setTimeout) {
      this.env.window.setTimeout(refocus, 0);
    }
  }

  // A SERVICE ACCOUNT'S OWNER SEARCH (#600): the field search's Find,
  // Previous, Next and Add, for the person page's service account form. The
  // Users or the Groups list is asked for a page of five, and the form drawn
  // again from its draft (`state.serviceAccount`) — an Add puts the owner in
  // the table — with the focus back in the search box. Nothing is written
  // until the form's Save.
  /**
   * Runs an owner search's Find, Previous, Next or Add and draws the result.
   *
   * @param fields - the form's fields, the pressed button's among them
   * @returns nothing
   */
  async ownerSearch(fields: Json): Promise<void> {
    const asked = WebAnswers.fieldSearchOf(fields);
    const before = (this.view.json && this.view.json.state) || {};
    // THE PUSH DESTINATION'S SEARCH (#602) is the same press on the other
    // list; each keeps the other's results.
    const kind = asked.attribute === 'destinations' ? 'destinations'
                                                     : 'owners';
    let draft = WebAnswers.serviceAccountDraftOf(fields,
                                                 before.serviceAccount);
    if (asked.add && kind === 'owners') {
      draft = WebAnswers.withOwnerAdded(draft, asked.add);
    }
    if (asked.add && kind === 'destinations') {
      draft = WebAnswers.withDestinationUsed(draft, asked.add);
    }
    // ON A SERVICE ACCOUNT the table is the account's, written at once
    // (#602), and the form carries no `owner` rows: what to leave out of a
    // groups search is what the account holds.
    const account = this.view.json && this.view.json.serviceAccount;
    const held = account
      ? (account.owners || []).map(function (one: Json) {
        return String(one.dn);
      })
      : draft.owners;
    const answer = await this.apiJson('GET',
      WebAnswers.fieldSearchPath(kind, asked, held));
    const found = WebAnswers.fieldSearchFound(kind, asked,
      answer && answer.status === HttpStatus.OK ? answer.json : null);
    if (kind === 'destinations') {
      draft.destFind = found;
    } else {
      draft.find = found;
    }
    draft.at = kind === 'destinations' ? 'destination' : 'owners';
    this.view.json = Object.assign({}, this.view.json, {
      state: Object.assign({}, before, { serviceAccount: draft }) });
    this.redrawInPlace('');
    const doc = this.env.document;
    const refocus = function () {
      const box = doc.getElementById('fgq-' + kind);
      if (box && box.focus) {
        box.focus({ preventScroll: true });
      }
    };
    refocus();
    if (this.env.window && this.env.window.setTimeout) {
      this.env.window.setTimeout(refocus, 0);
    }
  }

  // A GROUP'S OWNER SEARCH (#603): the service account's people-or-groups
  // search on a group's Owners tab. The Users or the Groups list is asked for
  // a page of five — a groups search leaving out the group's owners and the
  // group itself — and the tab drawn again with the results, the focus back
  // in the box. Nothing is written: the results' Add writes, as an act.
  /**
   * Runs a group owner search's Find, Previous or Next and draws the result.
   *
   * @param fields - the form's fields, the pressed button's among them
   * @param holder - optional; the view member holding the owners (`group`,
   *   or `role` since #604)
   * @param stateKey - optional; the page state member (`groupOwners`)
   * @returns nothing
   */
  async groupOwnerSearch(fields: Json, holder?: string,
                         stateKey?: string): Promise<void> {
    // A ROLE'S (#604) is the same search: the role's view in `role`, its
    // state in `roleOwners`; a role's DN names nothing a search finds.
    const asked = WebAnswers.fieldSearchOf(fields);
    const before = (this.view.json && this.view.json.state) || {};
    const group = (this.view.json && this.view.json[holder || 'group']) || {};
    const held = (group.owners || []).map(function (one: Json) {
      return String(one.dn);
    }).concat(group.dn ? [String(group.dn)] : []);
    const answer = await this.apiJson('GET',
      WebAnswers.fieldSearchPath('owners', asked, held));
    const found = WebAnswers.fieldSearchFound('owners', asked,
      answer && answer.status === HttpStatus.OK ? answer.json : null);
    this.view.json = Object.assign({}, this.view.json, {
      state: Object.assign({}, before, {
        [stateKey || 'groupOwners']: { find: found, notice: '',
                                       error: [] } }) });
    this.redrawInPlace('');
    const doc = this.env.document;
    const refocus = function () {
      const box = doc.getElementById('fgq-owners');
      if (box && box.focus) {
        box.focus({ preventScroll: true });
      }
    };
    refocus();
    if (this.env.window && this.env.window.setTimeout) {
      this.env.window.setTimeout(refocus, 0);
    }
  }

  // AN AGENT'S PEOPLE (#3256): the field search's Find, Previous, Next, Use
  // and Add for its owner, sponsor, deputy and operators, on its page and on
  // the create page. A Use replaces the one value and closes the results; an
  // Add puts one more in the list. The form is drawn again from its draft,
  // and nothing is written until its button.
  /**
   * Runs a search of an agent's people, or a choice, and draws the result.
   *
   * @param fields - the form's fields, the pressed button's among them
   * @returns nothing
   */
  async agentPeopleSearch(fields: Json): Promise<void> {
    const asked = WebAnswers.fieldSearchOf(fields);
    const token = String(asked.attribute || '');
    if (!AgentPeople.accepts(token)) {
      return;
    }
    const found = await this.findFor(asked, fields, '');
    this.view.json = Object.assign({}, this.view.json, {
      state: AgentPeople.stateAfter((this.view.json || {}).state, fields,
                                    asked, found) });
    this.redrawInPlace('');
    const doc = this.env.document;
    const refocus = function () {
      const box = doc.getElementById(found ? 'fgq-' + token
        : 'fgv-' + token) || doc.getElementById('new-' + token);
      if (box && box.focus) {
        box.focus({ preventScroll: true });
      }
    };
    refocus();
    if (this.env.window && this.env.window.setTimeout) {
      this.env.window.setTimeout(refocus, 0);
    }
  }

  /**
   * What a press of one of these searches finds.
   *
   * @param asked - `WebAnswers.fieldSearchOf()`'s answer. The `add` of a
   *   person who is compared by their subject becomes that subject, and ''
   *   where it could not be had
   * @param fields - the form's fields
   * @param issuer - who issues the subject, for an event's
   * @returns the results, or null for a choice that closes them
   */
  private async findFor(asked: Json, fields: Json,
                        issuer: string): Promise<Json> {
    const token = String(asked.attribute || '');
    const person = XacmlFields.subjectPath(asked);
    if (person) {
      const one = await this.apiJson('GET', person);
      asked.add = XacmlFields.subjectValue(token,
        one && one.status === HttpStatus.OK ? one.json : null, issuer);
      if (!asked.add) {
        return Object.assign(AgentFinds.found('', asked, null),
                             { which: asked.which, failed: true });
      }
    }
    let found = null;
    if (!asked.add || AgentPeople.many(token)) {
      const kind = AgentPeople.kindOf(token, fields);
      const people = kind === 'principals' && asked.which !== 'agents';
      // A credential of a kind with no list, a certificate, finds nothing.
      const answer = people || AgentFinds.of(kind)
        || kind === 'principals' ? await this.apiJson('GET', people
          ? WebAnswers.fieldSearchPath(kind, asked, AgentPeople.many(token)
            ? AgentPeople.held(fields, token) : [])
          : AgentFinds.path(kind === 'principals' ? 'agents' : kind, asked))
        : null;
      const json = answer && answer.status === HttpStatus.OK ? answer.json
        : null;
      found = people ? WebAnswers.fieldSearchFound(kind, asked, json)
        : kind === 'principals' ? Object.assign(
          AgentFinds.found('agents', asked, json), { which: 'agents' })
          : AgentFinds.found(kind, asked, json);
      found.rows = XacmlFields.rows(token, asked.which, json) || found.rows;
    }
    if (found && AgentFinds.named(found.kind)) {
      found.rows.forEach((row: Json) => this.names.set(
        this.nameKey(found.kind, row.value), row.label));
    }
    return found;
  }

  /**
   * The cell of a search that is run where it stands (`AgentPeople.live()`).
   *
   * @param at - the button pressed, or the box Enter was pressed in
   * @returns the cell, or null for anything else
   */
  private liveCell(at: Json): Json {
    return at && typeof at.closest === 'function' ? at.closest('.fg-live')
                                                  : null;
  }

  // A SEARCH IN A PAGE THAT KEEPS NO DRAFT (#3028): a settings form, a
  // filter, a form of Shared Signals. The results are drawn in the cell and
  // a choice is put in its box; nothing else on the page is touched, so
  // whatever was typed elsewhere stays. Nothing is written.
  /**
   * Runs the search of a cell, or a choice in it.
   *
   * @param cell - the cell
   * @param fields - the form's fields, the pressed button's among them
   * @param post - where the form posts
   * @returns nothing
   */
  private async searchInPlace(cell: Json, fields: Json,
                              post: string): Promise<void> {
    const asked = WebAnswers.fieldSearchOf(fields);
    const token = String(asked.attribute || '');
    const box = cell.querySelector('input[type=text]');
    if (!XacmlFields.accepts(token) || !box) {
      return;
    }
    const found = await this.findFor(asked, fields,
      String(cell.getAttribute('data-issuer') || ''));
    const old = cell.querySelector('.fg-find');
    if (!old || cell.isConnected === false) {
      // The page was drawn again while this was asked.
      return;
    }
    if (asked.add) {
      box.value = String(AgentPeople.withChosen(token, fields,
                                                 asked.add));
      this.dirty = true;
      this.markSettings();
      void this.nameFields(null, box);
    }
    WebSafeDom.replace(old, AgentPeople.search(this.t, token, found, post,
      String(cell.getAttribute('data-called') || '')));
    cell.classList.toggle('fg-search-open', !!found);
    const next = found ? cell.querySelector('input[data-fg-find]') : box;
    if (next && next.focus) {
      next.focus({ preventScroll: true });
    }
  }

  /**
   * A NAME FOR SOMETHING NEW IS TYPED, and the names that are already there
   * are shown under it while it is (#3028), so that nobody registers a thing
   * twice. The box says what it names in `data-existing`. Asked once the
   * typing rests, and an answer that is not about what the box holds any more
   * is dropped. What the box held when it was drawn is its own thing's name.
   *
   * @param box - the element typed in
   * @returns nothing
   */
  showExisting(box: Json): void {
    const kind = box.getAttribute
      ? String(box.getAttribute('data-existing') || '') : '';
    const win = this.env.window;
    if (!kind || !AgentFinds.of(kind) || !win || !win.setTimeout) {
      return;
    }
    const text = String(box.value || '').trim();
    const same = () => String(box.value || '').trim() === text;
    win.setTimeout(async () => {
      if (!same()) {
        return;
      }
      const answer = text.length < EXISTING_MIN ? null : await this.apiJson(
        'GET', AgentFinds.path(kind, { query: text, page: 1 }));
      if (!same()) {
        return;
      }
      const names = AgentFinds.found(kind, { query: text }, answer &&
        answer.status === HttpStatus.OK ? answer.json : null).rows
        .map((row: Json) => String(row.label))
        .filter((name: string) => name && name !== box.defaultValue);
      let line = box.nextElementSibling;
      if (!line || !line.classList.contains('fg-existing')) {
        line = this.env.document.createElement('span');
        line.className = 'state-none fg-hint fg-existing';
        line.setAttribute('aria-live', 'polite');
        box.insertAdjacentElement('afterend', line);
      }
      line.textContent = names.length ? this.t.text('consoleKit.find.existing',
        { names: names.join(', ') }) : '';
    }, EXISTING_WAIT_MS);
  }

  /**
   * What a name is remembered under.
   *
   * @param kind - the kind, of `web_agent_finds.ts`
   * @param value - the id
   * @returns the key
   */
  private nameKey(kind: string, value: string): string {
    return this.prefix + ' ' + kind + ' ' + value;
  }

  /**
   * The line beside a box that holds an id.
   *
   * @param box - the element
   * @returns the line, or null for a box that has none
   */
  private nameLine(box: Json): Json {
    const line = box && box.getAttribute && box.getAttribute('data-named')
      ? box.nextElementSibling : null;
    return line && line.classList.contains('fg-named') ? line : null;
  }

  /**
   * Takes the name from beside a box that is typed in: it is not of what the
   * box holds any more.
   *
   * @param box - the element typed in
   * @returns nothing
   */
  forgetName(box: Json): void {
    const line = this.nameLine(box);
    if (line) {
      line.textContent = '';
    }
  }

  /**
   * AN ID IS SHOWN WITH THE NAME OF WHAT IT IS (#3028): after Use, on a page
   * opened with a filter or drawn again with a refusal, and for what was
   * typed. Every drawing asks here, so no page has to. One that names nothing
   * says so, and one that could not be looked up says that.
   *
   * @param root - what to name the boxes of, or null
   * @param box - optional; one box besides
   * @returns nothing
   */
  async nameFields(root: Json, box?: Json): Promise<void> {
    const boxes: Json[] = (root && root.querySelectorAll
      ? Array.from(root.querySelectorAll('input[data-named]')) : [])
      .concat(box || []);
    let asked = 0;
    for (const one of boxes) {
      const line = this.nameLine(one);
      const value = String(one.value || '').trim();
      const kinds = one.form && one.form.elements && one.form.elements.kind;
      const token = line ? one.getAttribute('data-named') : '';
      const kind = line ? AgentPeople.kindOf(token,
        { kind: kinds ? kinds.value : '' }) : '';
      const lookups = line && value ? XacmlFields.namesOf(token, value) : null;
      if (!line || !value || !(lookups || AgentFinds.named(kind))) {
        if (line) {
          line.textContent = '';
        }
        continue;
      }
      const key = this.nameKey(lookups ? AgentPeople.nameOf(token) + ' ' +
        lookups.map((ask) => ask.path).join(' ') : kind, value);
      let name = this.names.get(key);
      if (name === undefined && asked < NAMES_MAX) {
        asked += 1;
        const read = (answer: Json): Json => answer &&
          answer.status === HttpStatus.OK ? answer.json : null;
        if (lookups) {
          name = await XacmlFields.firstName(lookups,
            async (path) => read(await this.apiJson('GET', path)));
        } else {
          name = AgentFinds.nameIn(kind, value, read(await this.apiJson('GET',
            AgentFinds.namingPath(kind, value))));
        }
        if (name !== undefined) {
          this.names.set(key, name);
        }
        if (one.isConnected === false) {
          // The page was drawn again, which asked for its own.
          return;
        }
        if (String(one.value || '').trim() !== value) {
          continue;
        }
      }
      line.className = 'fg-named' + (name ? '' : ' state-none');
      line.textContent = name === null ? this.t.text('consoleKit.find.unnamed')
        // A FAILURE, and failures stay English (#539).
        : name === undefined ? 'Its name could not be looked up.' : name;
    }
  }

  // A FIELD'S SEARCH CLOSES WHEN THE READER MOVES TO ANOTHER FIELD (#462,
  // rcbj: "if they move to another field, minimize it back"). On `focusin`
  // anywhere, every open search cell that does not contain the newly
  // focused element loses `fg-search-open` — and its results leave the
  // page's state, so the next redraw (a "+" in another cell) does not open
  // it again. `focusin` rather than `focusout` or `blur`: those fire when a
  // result's Add or Next is clicked in a browser that focuses buttons, and
  // in one that does not, nothing moves at all, which is right.
  /**
   * Closes every open field search but the one focus moved into.
   *
   * @param target - the element that received focus
   * @returns nothing
   */
  closeOtherSearches(target: Json): void {
    const doc = this.env.document;
    const open = doc.querySelectorAll ? doc.querySelectorAll('.fg-search-open')
                                      : [];
    const state = this.view && this.view.json && this.view.json.state;
    const finds = Object.assign({}, (state && state.finds) || {});
    let closed = false;
    for (let i = 0; i < open.length; i++) {
      const cell = open[i];
      if (target && cell.contains && cell.contains(target)) {
        continue;
      }
      cell.classList.remove('fg-search-open');
      delete finds[String(cell.id || '').replace(/^fgc-(new-)?/, '')];
      closed = true;
    }
    if (closed && state) {
      this.view.json = Object.assign({}, this.view.json, {
        state: Object.assign({}, state, { finds: finds }) });
    }
  }

  // A SEARCH STAYS OPEN WHILE THE POINTER IS DOWN (#3443, #3028). Pressing a
  // button moves the focus to it, and a search that folded away at that
  // moment moved the button up from under the pointer: the release landed
  // below it, and the first press of Save after a search did nothing.
  //
  // THE END OF A PRESS MAY NEVER COME: a context menu takes the release, or
  // the window loses the focus. So a key, the menu and the blur end one too,
  // and a press that begins settles the one before it. A touch moves the
  // focus only after the pointer is up, with the mouse events the browser
  // makes of it, so those begin and end a press as well.
  /**
   * The pointer went down: the search in use is held open.
   *
   * @param target - what is under the pointer
   * @returns nothing
   */
  pressStarts(target: Json): void {
    this.pressSettles(this.press);
    const active = this.env.document.activeElement;
    const cell = active && active.closest ? active.closest('.fg-search')
                                          : null;
    const held = cell && !cell.contains(target) &&
      !cell.classList.contains('fg-search-open') ? cell : null;
    if (held) {
      held.classList.add('fg-search-open');
    }
    this.press = { held: held, focused: null };
  }

  /**
   * The press is over: after the click it makes, the search folds away as
   * the focus says.
   *
   * @returns nothing
   */
  pressEnds(): void {
    const press = this.press;
    const win = this.env.window;
    this.press = null;
    if (!press) {
      return;
    }
    if (!win || !win.setTimeout) {
      this.pressSettles(press);
      return;
    }
    win.setTimeout(() => this.pressSettles(press), 0);
  }

  /**
   * Lets go of the search a press held open.
   *
   * @param press - the press, or null
   * @returns nothing
   */
  pressSettles(press: Json): void {
    if (!press) {
      return;
    }
    if (press.held) {
      press.held.classList.remove('fg-search-open');
    }
    if (press.focused) {
      this.closeOtherSearches(press.focused);
    }
  }

  /**
   * Listens for what begins a press and for all that may end one.
   *
   * @returns nothing
   */
  watchPresses(): void {
    const self = this;
    const doc = this.env.document;
    // The first finger's press is the page's; another beside it is not.
    doc.addEventListener('pointerdown', function (event) {
      if (event && event.isPrimary !== false) {
        self.pressStarts(event.target);
      }
    }, true);
    doc.addEventListener('mousedown', function (event) {
      if (!self.press) {
        self.pressStarts(event && event.target);
      }
    }, true);
    ['pointerup', 'pointercancel'].forEach(function (name) {
      doc.addEventListener(name, function (event) {
        if (event && event.isPrimary !== false) {
          self.pressEnds();
        }
      }, true);
    });
    ['mouseup', 'contextmenu', 'keydown'].forEach(function (name) {
      doc.addEventListener(name, function () {
        self.pressEnds();
      }, true);
    });
    if (this.env.window && this.env.window.addEventListener) {
      this.env.window.addEventListener('blur', function () {
        self.pressEnds();
      });
    }
  }

  // `saveBase64()` is `WebPage`'s (#570), inherited.

  /**
   * Saves a response the server said is a file.
   *
   * @param res - the response
   * @param disposition - its Content-Disposition
   * @returns nothing
   */
  /**
   * Saves text drawn here as a file, as `save()` saves a response.
   *
   * @param text - the file's content
   * @param type - its media type
   * @param name - the file name
   * @returns nothing
   */
  saveText(text: string, type: string, name: string): void {
    const blob = new Blob([text], { type: type });
    const href = URL.createObjectURL(blob);
    const a = this.env.document.createElement('a');
    a.href = href;
    a.download = name;
    this.env.document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(href);
  }

  async save(res: Json, disposition: string): Promise<void> {
    const name = (/filename="?([^";]+)"?/i.exec(disposition) || [])[1] ||
      'download';
    const blob = await res.blob();
    const href = URL.createObjectURL(blob);
    const a = this.env.document.createElement('a');
    a.href = href;
    a.download = name;
    this.env.document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(href);
  }

  // A REALM ADMINISTRATOR CANNOT SWITCH IN PLACE. Their token is accepted
  // only by their own realm's admin API, and the sign-in a refusal starts
  // goes back to the realm that issued it (`issuerPrefix`, #2200). Choosing
  // another realm from that console used to do nothing they could see. A
  // full load of `/admin?realm=` drops the token, remembers the realm and
  // opens that realm's console, which signs in there.
  /**
   * Leaves for another realm's console as a new page.
   *
   * @param realmId - the realm, one of the shell's
   * @returns nothing
   */
  leaveToRealm(realmId: string): void {
    const realm = (this.shell && this.shell.realms || []).filter(
      function (one) {
        return one.id === realmId;
      })[0];
    if (!realm) {
      return;
    }
    const root = String((this.shell && this.shell.realmRoot) ||
      this.env.location.origin);
    this.env.location.assign(root + '/admin?realm=' +
      encodeURIComponent(String(realm.id)));
  }

  // THE REALM SWITCHER, in place: the server's `/admin/realm-switch` moved
  // the browser to the realm's prefix; here the prefix changes and the page
  // is drawn again, with the token in hand. A service administrator's token
  // is accepted by every realm, which is what makes this a switch rather
  // than another sign-in. A realm administrator takes `leaveToRealm()`.
  /**
   * Switches to another realm's copy of a console path.
   *
   * @param realmId - the realm
   * @param to - the console path and query to show there
   * @returns nothing
   */
  async switchRealm(realmId: string, to: string): Promise<void> {
    const realm = (this.shell && this.shell.realms || []).filter(
      function (one) {
        return one.id === realmId;
      })[0];
    if (!realm) {
      return;
    }
    this.prefix = String(realm.prefix || '');
    await this.go(String(to || '/admin'));
  }

  /**
   * Follows a link in place when it is a console page of this origin.
   *
   * @param event - the click
   * @returns nothing
   */
  onClick(event: Json): void {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey ||
        event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    // THE SESSION-ENDED BAR'S TWO BUTTONS (#508). The popup is opened here,
    // in the click's own task, or a browser blocks it.
    const pressed = event.target && event.target.getAttribute
      ? event.target.getAttribute('data-reauth') : null;
    if (pressed && this.reauth) {
      event.preventDefault();
      if (pressed === 'popup') {
        this.openReauthPopup();
      } else {
        this.leaveToSignIn();
      }
      return;
    }
    // THE ACCOUNT MENU'S CONTROLS (#561), drawn only with several accounts
    // on.
    const asked = this.accounts.enabled
      ? WebAccounts.actionOf(event.target) : null;
    if (asked && (asked.action === 'switch' || asked.action === 'another')) {
      event.preventDefault();
      if (asked.action === 'switch') {
        this.switchAccount(asked.key);
      } else {
        this.signInAnother();
      }
      return;
    }
    // AN SVG LINK IS `a`, NOT `A`: an element in the SVG namespace keeps
    // its case, so a picture's boxes (the PEP picture's routes and
    // listeners, the delegation and federation pictures' parties, the
    // geolocation map's places) were full page loads that dropped the
    // token held in memory.
    let el = event.target;
    while (el && String(el.tagName || '').toUpperCase() !== 'A') {
      el = el.parentElement;
    }
    if (!el) {
      return;
    }
    const url = new URL(el.getAttribute('href') || '', this.env.location.href);
    if (url.origin !== this.env.location.origin) {
      return;
    }
    // A RESOURCE OF THE API — a certificate, a page's document — needs this
    // console's token, which a navigation cannot carry: it is fetched with
    // the token and a proof, and saved.
    const apiPath = url.pathname.indexOf(this.prefix + '/admin-api') === 0
      ? url.pathname.slice(this.prefix.length) : null;
    const page = this.consolePath(url.pathname);
    const format = url.searchParams.get('format');
    // A PICTURE'S DOCUMENT IS DRAWN HERE (#444 phase 2b), from the answer
    // the page was drawn from, as the picture on the page is: the link's
    // query is the page's own with `format=svg` added. A page that draws
    // none, or a link to another page's, still asks the API.
    const drawn = !apiPath && page && format === 'svg' && this.view &&
      this.view.page.path === page
      ? WebPages.documentOf(page, this.view.json) : null;
    if (drawn !== null) {
      event.preventDefault();
      this.saveText(drawn, 'image/svg+xml', (el.getAttribute('download') ||
        (this.view.page.operation.split('/').pop() || 'drawing') + '.svg'));
      return;
    }
    if (apiPath || (page && format)) {
      event.preventDefault();
      this.fetchAndSave(apiPath ? apiPath + url.search
                                : this.documentOf(page, url, format),
                        el.getAttribute('download') || '');
      return;
    }
    if (el.target === '_blank' || el.hasAttribute('download') || !page) {
      return;
    }
    event.preventDefault();
    // A LINK TO AN ADDRESS WHOSE CONTENT MOVED (#752) goes to the page —
    // checked first, because a link to a gone tab of the page being read
    // would otherwise only change the fragment.
    const moved = WebPages.movedTo(page, url.hash);
    if (moved) {
      this.go(WebPages.movedAddress(moved, url.search));
      return;
    }
    if (url.pathname === this.env.location.pathname &&
        url.search === this.env.location.search && url.hash) {
      this.env.location.hash = url.hash;
      return;
    }
    // The fragment goes with the address, and targetFragment() makes it
    // the drawn page's `:target` (another page's tab, a section to land on).
    this.go(page + url.search + url.hash);
  }

  // A PAGE'S OTHER FORMS — `?format=json`, `?format=svg` — were the
  // server-rendered page answered in another shape. The same is the page's
  // operation asked with that format: the answer as JSON, or the drawing.
  /**
   * The operation path a page's `?format=` link names.
   *
   * @param page - the console path
   * @param url - the link
   * @param format - `json` or `svg`
   * @returns the operation's path and query
   */
  documentOf(page: string, url: Json, format: string): string {
    const row = WebPages.PAGES.filter(function (one) {
      return one.path === page;
    })[0];
    if (!row) {
      return '/admin-api';
    }
    const query = ConsoleRuntime.queryOf(url.search);
    delete query.format;
    const mapped = WebPages.operationQuery(row.path, query,
      this.declaredQueryOf(row.operation));
    // What the page asks so as to be sent less (#3398) is not asked for a
    // file: a saved answer is the whole one.
    Object.keys(row.fixed || {}).forEach(function (name) {
      delete mapped[name];
    });
    if (format === 'svg') {
      mapped.format = 'svg';
    }
    const qs = new URLSearchParams(mapped).toString();
    return row.operation + (qs ? '?' + qs : '');
  }

  /**
   * Fetches an API resource with this console's token and saves it.
   *
   * @param path - the path and query under the realm, `/admin-api/...`
   * @param name - the file name a `download` attribute gave, or ''
   * @returns nothing
   */
  async fetchAndSave(path: string, name: string): Promise<void> {
    const res = await this.api('GET', path);
    if (!res) {
      return;
    }
    const disposition = String((res.headers && res.headers.get &&
                                res.headers.get('Content-Disposition')) || '');
    const type = String((res.headers && res.headers.get &&
                         res.headers.get('Content-Type')) || '');
    const fallback = name ||
      (path.split('?')[0].split('/').pop() || 'download') +
      (/svg/.test(type) ? '.svg' : (/json/.test(type) ? '.json' : ''));
    await this.save(res, disposition ||
                    'attachment; filename="' + fallback + '"');
  }

  // A GET form navigates to its query (the realm switcher is one, and is
  // answered in place); a POST form is an act. A form whose action is not a
  // console page — the sign-in screen, the portal — is left to the browser.
  /**
   * Handles a submitted form.
   *
   * @param event - the submit event
   * @returns nothing
   */
  onSubmit(event: Json): void {
    const form = event.target;
    const target = new URL(form.getAttribute('action') || this.here(),
                           this.env.location.href);
    // THE REALM SWITCHER POSTS AT THE SERVICE'S ROOT, whatever realm the
    // page is in — it moves between realms — so it is claimed by its path
    // alone, before the realm's own prefix is asked.
    const page = target.pathname === WebShell.REALM_SWITCH_PATH
      ? WebShell.REALM_SWITCH_PATH : this.consolePath(target.pathname);
    if (!page || target.origin !== this.env.location.origin) {
      return;
    }
    event.preventDefault();
    const method = String(form.getAttribute('method') || 'get').toLowerCase();
    if (page === WebShell.SIGNOUT_PATH) {
      this.signOut();
      return;
    }
    if (method !== 'post') {
      const fields = ConsoleRuntime.fieldsOf(this.formDataOf(form));
      if (page === WebShell.REALM_SWITCH_PATH) {
        const realmId = String(fields.realm || '');
        if (this.shell && this.shell.navAuthority === 'realm') {
          this.leaveToRealm(realmId);
          return;
        }
        this.switchRealm(realmId, String(fields.to || ''));
        return;
      }
      // A SEARCH IN A FILTER (#3028) looks for a person and lists nothing
      // yet, so it is not the filter being applied.
      if (!this.searchPressed(form, page, event.submitter)) {
        const qs = new URLSearchParams(
          WebAnswers.withoutSearch(fields)).toString();
        this.go(page + (qs ? '?' + qs : '') + target.hash);
        return;
      }
    }
    // WHAT WAS PRESSED, for a sign-in that has to leave the page while it is
    // being sent (#508, #3028).
    const self = this;
    const act = { label: WebPageState.labelOf(event.submitter),
                  unsent: false };
    this.submitting = act;
    const done = function () {
      if (self.submitting === act) {
        self.submitting = null;
      }
    };
    this.submit(form, event.submitter || null).then(done, function (e) {
      done();
      throw e;
    });
  }

  /**
   * Whether a filter was submitted by a field's search: one of its buttons,
   * or Enter in its box.
   *
   * @param form - the form element
   * @param page - the console path the form asks for
   * @param submitter - the button that submitted it, if any
   * @returns true for a search, which `submit()` runs and never sends
   */
  searchPressed(form: Json, page: string, submitter: Json): boolean {
    const box = this.env.document && this.env.document.activeElement;
    if (!this.view || !(WebAnswers.isAgentPage(page) ||
                        XacmlFields.isPage(page) ||
                        this.liveCell(submitter) || this.liveCell(box))) {
      return false;
    }
    if (submitter && /^fg(search|add)$/.test(String(submitter.name || ''))) {
      return true;
    }
    return !!box && !!box.getAttribute && box.form === form &&
      !!box.getAttribute('data-fg-find') && (!submitter ||
      /\bdefault-submit\b/.test(String(submitter.className || '')));
  }

  /**
   * Whether an agent's form may be sent (#3028). Recording an OAuth client
   * revokes the tokens it holds, so the administrator is told how many and
   * may turn back; declining leaves the page as it is.
   *
   * @param fields - the form's fields
   * @returns a promise of whether it is sent
   */
  async tokensAccepted(fields: Json): Promise<boolean> {
    const asked = AgentsPage.asksFirst(fields);
    if (!asked) {
      return true;
    }
    let status = 0;
    let counted: Json = null;
    try {
      const res = await this.api('POST', '/admin-api/agents/clientTokens',
                                 asked);
      if (!res) {
        return false;
      }
      status = res.status;
      counted = await res.json();
    } catch {
      // No answer, or one that is no JSON: `tokensQuestion()` says the
      // tokens could not be counted.
      counted = null;
    }
    const question = AgentsPage.tokensQuestion(this.t, status, counted);
    const win = this.env.window;
    return !question || !win || typeof win.confirm !== 'function' ||
      !!win.confirm(question);
  }

  // SIGNING OUT ends the tokens here and the sign-on session they came from:
  // the protocol-independent sign-out page ends the session, and with it the
  // tokens issued on it (`AdminApi`'s session check refuses them).
  /**
   * Signs out.
   *
   * @returns nothing
   */
  // THE ANNOUNCEMENT BANNER (#1086), `common/web_announcements.ts` as the
  // portal and reports run it: started when the shell is fetched, so again
  // in a realm switched to, which has announcements of its own.
  /**
   * Starts collecting announcements for the realm the shell is in.
   *
   * @returns nothing
   */
  startAnnouncements(): void {
    if (this.announcements) {
      this.announcements.stop();
    }
    const self = this;
    this.announcements = new WebAnnouncements(this.env, {
      // THROUGH `sendOnce()`, NEVER `api()`: a poll in the background must
      // not begin a sign-in. A token the next page needs renewed is renewed
      // there; until then the poll answers nothing.
      ask: function (since: number): Promise<Json> {
        return self.sendOnce('GET', self.url('/admin-api/announcements' +
          (since ? '?since=' + encodeURIComponent(String(since)) : '')))
          .then(function (res: Json) {
            return res && typeof res.json === 'function' &&
                   res.status === HttpStatus.OK ? res.json() : null;
          });
      },
      heading: this.t.text('consoleBroadcast.banner.heading'),
      closeLabel: this.t.text('consoleBroadcast.banner.close')
    });
    this.announcements.start();
  }

  signOut(): void {
    if (this.announcements) {
      this.announcements.stop();
    }
    // WHICH ACCOUNT (#561): with several in the browser, the sign-out is
    // told the tab's, which it preselects; with the setting off the address
    // is the one it always was.
    const kept = this.accounts.enabled ? this.storedAccount() : null;
    this.accessToken = '';
    this.refreshToken = '';
    // THE TAB'S OWN STORAGE GOES FIRST (#1440, ASVS 5.0.0 14.3.1), so a
    // sign-out that never answers still leaves nothing behind.
    try {
      this.env.sessionStorage.clear();
    } catch {
      // Storage refused (a private window): there is nothing held in it.
    }
    // EXCEPT WHOSE TAB IT WAS (#561): a name and no credential. Without it
    // the next visit sends no login_hint and, with one other account still
    // signed in, the tab silently becomes that account's.
    this.keepAccount(kept);
    this.env.location.assign(this.url('/logout') +
      (kept && kept.username
        ? '?login_hint=' + encodeURIComponent(kept.username) : ''));
  }

  // ---------------------------------------------------------------------------
  // SWITCHING ACCOUNTS IN THIS TAB (#561, the plan's section 6).
  //
  // The account menu (`WebShell.accountItems()`) offers each other signed-in
  // account of the browser, Sign in with another account and Sign out…, and
  // only with `authn.multipleAccounts` on. A switch is a security-relevant
  // change of context (IR-6), so before the window leaves to sign in:
  //
  //   1. A FORM TYPED IN asks first (`confirmLeave()`), and declining leaves
  //      the page as it is.
  //   2. EVERY REQUEST IN FLIGHT IS ABORTED (`endIdentity()`): the identity
  //      they were sent for has ended, and an answer that arrives anyway is
  //      ABORTED in `sendOnce()` and in `tokenRequest()`, never drawn.
  //   3. EVERY VIEW THIS TAB HOLDS IS DISCARDED (`discardViews()`): the shell,
  //      who it was, the form table, the request schemas, the page, a sign-in
  //      again in progress, the page kept for after a redirect, and the
  //      client's tokens, key and metadata.
  //   4. THE SIGN-IN NAMES THE ACCOUNT (`login_hint`) and the subject the
  //      answer must be for (`expect`), which `finishSignIn()` holds it to.
  //
  // The server decides; none of this is a boundary. `/admin-api` answers from
  // the token's own subject and session, so a tab that kept a view would
  // still be refused anything the new account may not do.
  // ---------------------------------------------------------------------------
  /**
   * Asks before leaving a page whose forms were typed in.
   *
   * @returns whether to go on
   */
  confirmLeave(): boolean {
    const win = this.env.window;
    if (!this.dirty || !win || typeof win.confirm !== 'function') {
      return true;
    }
    const t = this.t;
    return !!win.confirm(t.has('consoleRuntime.accounts.unsaved')
      ? t.text('consoleRuntime.accounts.unsaved')
      : 'This page has changes that have not been saved. Switch account ' +
        'anyway? They will be lost.');
  }

  /**
   * Discards every view this tab holds for the account it was.
   *
   * @returns nothing
   */
  discardViews(): void {
    const r = this.reauth;
    this.reauth = null;
    if (r) {
      if (r.channel) {
        r.channel.close();
      }
      r.waiting.forEach(function (resolve: Json) {
        resolve(false);
      });
      this.removeReauthBar();
    }
    this.shell = null;
    this.shellPrefix = '';
    this.shellRefusal = null;
    this.me = null;
    this.formTable = null;
    this.transactionByCall = null;
    this.spec = null;
    this.view = null;
    this.submitting = null;
    try {
      this.env.sessionStorage.removeItem(RESTORE_KEY);
    } catch {
      // Storage refused: nothing was kept that could be put back.
      this.dirty = false;
    }
    this.discardClient();
  }

  /**
   * Switches this tab to another signed-in account of the browser.
   *
   * @param key - the account's key, from the menu
   * @returns nothing
   */
  async switchAccount(key: string): Promise<void> {
    const account = WebAccounts.byKey(this.accounts, key);
    if (!account) {
      this.redrawAccountMenu();
      return;
    }
    if (!this.confirmLeave()) {
      return;
    }
    const back = this.hereWithFragment();
    this.endIdentity();
    this.discardViews();
    try {
      await this.beginSignIn(back, {
        login_hint: String(account.username || account.sub || ''),
        expect: String(account.sub || '') });
    } catch (e) {
      // THE SIGN-IN COULD NOT BE STARTED (#731): a pushed authorization
      // request the network refused. The views are already gone, so the
      // tab says so rather than staying blank with the rejection unhandled;
      // the account it keeps is still the one it was, so a reload resumes
      // that one, by its hint.
      this.drawProblem('Switching accounts failed',
        'The sign-in as the other account could not be started: ' +
        String((e && e.message) || e) + '. Reload the page to carry on as ' +
        'the account this tab was.');
    }
  }

  /**
   * Signs this tab in as another account: a fresh sign-in (`prompt=login`)
   * with no hint, whose account the tab then is.
   *
   * @returns nothing
   */
  async signInAnother(): Promise<void> {
    if (!this.confirmLeave()) {
      return;
    }
    const back = this.hereWithFragment();
    this.endIdentity();
    this.discardViews();
    await this.beginSignIn(back, { login_hint: '', prompt: 'login',
                                   another: true });
  }

  /**
   * Draws the account menu's items again from the list in hand, leaving the
   * page as it is.
   *
   * @returns nothing
   */
  redrawAccountMenu(): void {
    const doc = this.env.document;
    const el = doc && doc.getElementById
      ? doc.getElementById(WebShell.ACCOUNTS_ID) : null;
    if (el) {
      WebSafeDom.render(el,
        ConsoleRuntime.realmLinks(
        WebShell.accountItems(this.accounts, this.subject, this.t),
        this.prefix));
    }
  }

  // A NEW POLICY'S NAME (#1132 notes). The box is `required`, so the
  // browser blocks the submit before ConsoleRuntime.onSubmit and the
  // bubble would otherwise be the browser's own fill-in prompt. The
  // sentence the save returns is what the bubble says. Only a form that
  // posts `newProfile` (the create); a stored editor posts a hidden
  // profile and is left alone. Blank after trim is empty, so a pattern
  // mismatch keeps the pattern's own message.
  /**
   * Sets the new-policy name box's validity to "A name is required."
   *
   * @returns nothing
   */
  wirePolicyNames(): void {
    const doc = this.env.document;
    const forms = doc && doc.querySelectorAll
      ? doc.querySelectorAll('form') : [];
    // In the reader's language (#539), from the console's catalog; the
    // English is the save's own sentence, for a translator not loaded yet.
    const t = this.t;
    const sentence = t && t.has('consoleRuntime.policyName.required')
      ? t.text('consoleRuntime.policyName.required') : 'A name is required.';
    for (let i = 0; i < forms.length; i++) {
      const form = forms[i];
      if (!form.elements || !form.elements.namedItem ||
          !form.elements.namedItem('newProfile')) {
        continue;
      }
      const inputs = form.querySelectorAll
        ? form.querySelectorAll('input') : [];
      for (let j = 0; j < inputs.length; j++) {
        const input = inputs[j];
        const field = String(input.name || '');
        const type = String(input.type || '').toLowerCase();
        if ((field !== 'profile' && field !== 'name') ||
            type === 'hidden') {
          continue;
        }
        const sync = function (): void {
          const value = String(input.value || '').trim();
          input.setCustomValidity(value === '' ? sentence : '');
        };
        input.addEventListener('input', sync);
        input.addEventListener('invalid', sync);
        sync();
      }
    }
  }

  /**
   * Marks fields required only for a selected choice, the way an always
   * required field is marked: the outline, the word "required", the
   * browser's `required`, and the note above the form. While the choice
   * does not need the field, the cell says which choices do.
   *
   * @returns nothing
   */
  wireConditionalRequirements(): void {
    const doc = this.env.document;
    const forms = doc && doc.querySelectorAll
      ? doc.querySelectorAll('form') : [];
    // An empty select shows its first option. The mark follows that
    // option, which is what the page drew, rather than treating "nothing
    // chosen" as a choice that requires nothing.
    const choiceOf = function (controller: Json): string {
      // A SINGLE CHECKBOX holds its value only while it is ticked (#1132's
      // follow-ups: New user's service-account box); unticked it holds
      // nothing, as a form posts it.
      if (controller && String(controller.type || '').toLowerCase() ===
          'checkbox') {
        return controller.checked ? String(controller.value || 'on') : '';
      }
      const value = controller ? String(controller.value || '') : '';
      const options = controller && controller.options;
      if (!options || !options.length) {
        return value;
      }
      let known = false;
      for (let n = 0; n < options.length; n++) {
        if (String(options[n].value) === value) {
          known = true;
          break;
        }
      }
      if (value !== '' && known) {
        return value;
      }
      const first = String(options[0].value || '');
      return first !== '' ? first : value;
    };
    const markSpan = function (node: Json, word: boolean,
                               required: boolean): void {
      if (!node || !node.classList ||
          typeof node.classList.contains !== 'function') {
        return;
      }
      const want = word ? 'fg-req-word' : 'fg-req-when';
      if (node.classList.contains(want)) {
        node.hidden = word ? !required : required;
      }
    };
    for (let i = 0; i < forms.length; i++) {
      const form = forms[i];
      const cells = form.querySelectorAll(
        '[data-required-when-field]');
      if (!cells.length) {
        continue;
      }
      const controllers: Json[] = [];
      const refresh = function (): void {
        for (let j = 0; j < cells.length; j++) {
          const cell = cells[j];
          const name = String(cell.getAttribute(
            'data-required-when-field') || '');
          const controller = form.elements.namedItem(name);
          const value = choiceOf(controller);
          const values = String(cell.getAttribute(
            'data-required-when-values') || '').split(/\s+/);
          const controls = cell.querySelectorAll('input,select,textarea');
          const checkboxesOnly = controls.length > 0 &&
            Array.prototype.every.call(controls, function (control) {
              return String(control.type || '').toLowerCase() === 'checkbox';
            });
          // `*` is any value at all: two fields that go together.
          const met = values.indexOf('*') >= 0 ? value.trim() !== ''
                                               : values.indexOf(value) >= 0;
          const required = met && !checkboxesOnly;
          if (required) {
            cell.classList.add('fg-required');
          } else {
            cell.classList.remove('fg-required');
          }
          const words = cell.querySelectorAll('.fg-req-word');
          for (let w = 0; w < words.length; w++) {
            markSpan(words[w], true, required);
          }
          const whens = cell.querySelectorAll('.fg-req-when');
          for (let w = 0; w < whens.length; w++) {
            markSpan(whens[w], false, required);
          }
          for (let k = 0; k < controls.length; k++) {
            if (String(controls[k].type || '').toLowerCase() ===
                'checkbox') {
              continue;
            }
            controls[k].required = required;
            if (typeof controls[k].setAttribute !== 'function') {
              continue;
            }
            if (required) {
              controls[k].setAttribute('aria-required', 'true');
            } else if (typeof controls[k].removeAttribute === 'function') {
              controls[k].removeAttribute('aria-required');
            }
          }
        }
        if (typeof form.querySelector !== 'function') {
          return;
        }
        const list = form.querySelector('[data-required-list]');
        if (!list || typeof form.querySelectorAll !== 'function') {
          return;
        }
        const marked = form.querySelectorAll('.fg-cell.fg-required');
        const labels: string[] = [];
        for (let n = 0; n < marked.length; n++) {
          const label = marked[n].getAttribute
            ? marked[n].getAttribute('data-label') : '';
          if (label) {
            labels.push(String(label));
          }
        }
        list.textContent = labels.join(', ');
      };
      for (let j = 0; j < cells.length; j++) {
        const name = String(cells[j].getAttribute(
          'data-required-when-field') || '');
        const controller = form.elements.namedItem(name);
        if (controller && controllers.indexOf(controller) < 0 &&
            typeof controller.addEventListener === 'function') {
          controllers.push(controller);
          controller.addEventListener('change', refresh);
          // A text box that another names with `*` moves the mark as it
          // is typed in, not only when it loses focus.
          controller.addEventListener('input', refresh);
        }
      }
      refresh();
    }
  }

  // A SELECT THAT SHOWS ONE PANEL OF ITS FORM (#1760, the route forms'
  // Authorization choice): `select[data-panels="<group>"]`, and in the same
  // form every `[data-panel-of="<group>"]` is shown when its `data-panel`
  // holds the select's value (a space-separated list) and hidden
  // otherwise. The page is drawn with the stored choice's panels shown, so
  // it reads right before this runs. A hidden panel's fields are still
  // posted; the save reads only the chosen kind's, and nothing in a panel
  // is `required`, so a hidden one cannot hold a submit back.
  /**
   * Shows each choice select's panels for its value, now and on change.
   *
   * @returns nothing
   */
  wireChoicePanels(): void {
    const doc = this.env.document;
    const selects = doc && doc.querySelectorAll
      ? doc.querySelectorAll('select[data-panels]') : [];
    for (let i = 0; i < selects.length; i++) {
      const select = selects[i];
      const form = select.form;
      const group = String(select.getAttribute('data-panels') || '');
      if (!form || !group) {
        continue;
      }
      const show = function (): void {
        const panels = form.querySelectorAll('[data-panel-of]');
        for (let j = 0; j < panels.length; j++) {
          if (panels[j].getAttribute('data-panel-of') !== group) {
            continue;
          }
          const values = String(panels[j].getAttribute('data-panel') || '')
            .split(/\s+/);
          panels[j].hidden = values.indexOf(String(select.value)) < 0;
        }
      };
      select.addEventListener('change', show);
      show();
    }
  }

  // A SELECT ALL BOX (rcbj 2026-11-14): `data-check-all="<name>"` ticks or
  // unticks every checkbox of that name in its form, and is itself ticked
  // exactly when every one of them is. It carries no name, so it posts
  // nothing. Directory → Policies' export and import checklists are the
  // first; the boxes work without it.
  //
  // AND A NONE BOX (#1760, rcbj 2026-11-15, a remote PEP route's Methods:
  // "Clicking None deselects everything else. Clicking All deselects None
  // and selects all other options"): `data-check-none="<name>"` unticks
  // every box of that name and the group's All. Both switches of a form and
  // name share ONE refresh, run after every change, so each shows the state
  // rather than the last click: All is ticked when every box is, None when
  // none is — a method ticked by hand unticks None, the last one ticked
  // ticks All, and unticking None with nothing ticked leaves it ticked,
  // because nothing ticked is what None means. Ticking a box by script
  // fires no `change`, which is why the refresh is called, not awaited.
  /**
   * Wires every Select all and None box on the page drawn.
   *
   * @returns nothing
   */
  wireCheckAll(): void {
    const doc = this.env.document;
    const switches = doc && doc.querySelectorAll
      ? doc.querySelectorAll('input[data-check-all], input[data-check-none]')
      : [];
    const groups: Json[] = [];
    for (let i = 0; i < switches.length; i++) {
      const sw = switches[i];
      const form = sw.form;
      if (!form) {
        continue;
      }
      const allName = sw.getAttribute('data-check-all');
      const name = String(allName || sw.getAttribute('data-check-none') ||
        '');
      if (name === '') {
        continue;
      }
      let group = groups.filter(function (one) {
        return one.form === form && one.name === name;
      })[0];
      if (!group) {
        const boxes: Json[] = [];
        const inputs = form.querySelectorAll('input[type="checkbox"]');
        for (let j = 0; j < inputs.length; j++) {
          if (String(inputs[j].name || '') === name) {
            boxes.push(inputs[j]);
          }
        }
        group = { form: form, name: name, boxes: boxes, alls: [],
                  nones: [] };
        groups.push(group);
      }
      (allName ? group.alls : group.nones).push(sw);
    }
    groups.forEach(function (group) {
      const boxes: Json[] = group.boxes;
      const refresh = function (): void {
        group.alls.forEach(function (sw: Json) {
          sw.checked = boxes.length > 0 && boxes.every(function (box) {
            return !!box.checked;
          });
        });
        group.nones.forEach(function (sw: Json) {
          sw.checked = boxes.every(function (box) {
            return !box.checked;
          });
        });
      };
      group.alls.forEach(function (sw: Json) {
        sw.addEventListener('change', function () {
          boxes.forEach(function (box) {
            box.checked = !!sw.checked;
          });
          refresh();
        });
      });
      group.nones.forEach(function (sw: Json) {
        sw.addEventListener('change', function () {
          if (sw.checked) {
            boxes.forEach(function (box) {
              box.checked = false;
            });
          }
          refresh();
        });
      });
      boxes.forEach(function (box) {
        box.addEventListener('change', refresh);
      });
      refresh();
    });
  }

  // AN ORDERED CHOICE'S SELECT ALL / NONE SWITCH (#1130), drawn by
  // `SettingsForms.orderedChoiceControl()`. On ticks what
  // `SettingsForms.selectAllValues()` allows, reading the switches the
  // row's rules follow from the page as it stands — an unsaved change to
  // webauthn.pqcOnly or webauthn.insecureAlgorithms is obeyed — and off
  // unticks every value. With nothing ticked the form's Save buttons are
  // disabled and the row says why — where the row refuses an empty list
  // (`SettingsForms.emptyAllowed()`); a Reset (a `formaction`) still posts.
  /**
   * Wires every ordered choice's Select all switch on the page drawn.
   *
   * @returns nothing
   */
  wireOrderedChoices(): void {
    const self = this;
    const doc = this.env.document;
    const switches = doc.querySelectorAll('input[data-ordered-all]');
    for (let i = 0; i < switches.length; i++) {
      const sw = switches[i];
      const form = sw.form;
      if (!form) {
        continue;
      }
      const key = String(sw.getAttribute('data-ordered-all') || '');
      const prefix = key + '.pick.';
      let rules: Json = {};
      try {
        rules = JSON.parse(String(sw.getAttribute('data-select-all') ||
                                  '{}'));
      } catch {
        // A rule set that does not parse narrows nothing: Select all then
        // ticks every value, and the server still refuses what it refuses.
        rules = {};
      }
      const boxes: Json[] = [];
      const inputs = form.querySelectorAll('input[type="checkbox"]');
      for (let j = 0; j < inputs.length; j++) {
        if (String(inputs[j].name || '').indexOf(prefix) === 0) {
          boxes.push(inputs[j]);
        }
      }
      const valueOf = function (box: Json): string {
        return String(box.name).slice(prefix.length);
      };
      // The switch a rule follows, as the page holds it now; the value the
      // page was drawn with where its control is absent or locked.
      const controlOf = function (setting: string): Json {
        const named = doc.getElementsByName
          ? doc.getElementsByName(setting) : [];
        return named && named.length ? named[0] : null;
      };
      const isOn = function (rule: Json): boolean {
        const control = controlOf(String(rule.setting));
        return control && !control.disabled
          ? String(control.value) === 'true' : !!rule.on;
      };
      const eligible = function (): string[] {
        return SettingsForms.selectAllValues(
          { csvValues: boxes.map(valueOf), selectAll: rules }, isOn);
      };
      // THIS PICKER'S OWN NOTES, found by their key (2026-12-09). It was
      // `form.querySelector('[data-ordered-none]')`, the FORM'S first note:
      // in a section holding two pickers (Key material:
      // `keys.signingAlgorithms` and `keys.encryptionKemAlgs`) the second
      // picker's ticks showed and hid the first one's note, its own stayed
      // up, and `submit()` then found a visible note and sent nothing. The
      // key is compared as a string rather than built into a selector, so
      // no key can need escaping. A row where empty is a value draws
      // `data-ordered-empty` and no `data-ordered-none`, and holds nothing.
      const ownNote = function (attribute: string): Json {
        const all = form.querySelectorAll('[' + attribute + ']');
        for (let j = 0; j < all.length; j++) {
          if (String(all[j].getAttribute(attribute) || '') === key) {
            return all[j];
          }
        }
        return null;
      };
      const none = ownNote('data-ordered-none');
      const emptyNote = ownNote('data-ordered-empty');
      const refresh = function (): void {
        const picked = boxes.filter(function (box) {
          return !!box.checked;
        });
        // ON EXACTLY WHEN THE TICKED SET IS WHAT SELECT ALL WOULD TICK: a
        // classical algorithm still ticked after post-quantum only was
        // switched on is not "all", and the switch says so.
        const all = eligible();
        sw.checked = all.length > 0 && picked.length === all.length &&
          picked.every(function (box) {
            return all.indexOf(valueOf(box)) >= 0;
          });
        if (none) {
          none.hidden = picked.length > 0;
        }
        if (emptyNote) {
          emptyNote.hidden = picked.length > 0;
        }
        // THE SAVE BUTTONS, not a Reset: a Reset posts elsewhere and an
        // empty list is no reason to refuse it. Only a picker that refuses
        // an empty list (it drew `data-ordered-none`) holds one.
        //
        // `data-ordered-held` IS THE SET OF PICKERS HOLDING THE BUTTON,
        // space-separated (2026-12-09). It held one key, and only a button
        // not yet disabled was taken: with two empty pickers in one form the
        // second never joined the hold, so ticking the first released a
        // Save the second still refused. A button is enabled again only when
        // the last picker holding it lets go, and a button disabled by
        // something else (no hold on it) is never taken or released here.
        const holding = !!none && !picked.length;
        const buttons = form.querySelectorAll('button');
        for (let k = 0; k < buttons.length; k++) {
          const button = buttons[k];
          if (button.getAttribute('formaction')) {
            continue;
          }
          const held = String(button.getAttribute('data-ordered-held') || '')
            .split(' ').filter(function (one: string) {
              return one !== '';
            });
          const mine = held.indexOf(key) >= 0;
          if (holding && !mine && (!button.disabled || held.length)) {
            held.push(key);
            button.disabled = true;
            button.setAttribute('data-ordered-held', held.join(' '));
          } else if (!holding && mine) {
            held.splice(held.indexOf(key), 1);
            if (held.length) {
              button.setAttribute('data-ordered-held', held.join(' '));
            } else {
              button.disabled = false;
              button.removeAttribute('data-ordered-held');
            }
          }
        }
      };
      sw.addEventListener('change', function () {
        const wanted = sw.checked ? eligible() : [];
        boxes.forEach(function (box) {
          box.checked = wanted.indexOf(valueOf(box)) >= 0;
        });
        self.dirty = true;
        refresh();
      });
      boxes.forEach(function (box) {
        box.addEventListener('change', refresh);
      });
      ['onlyWhileOn', 'aloneWhileOn'].forEach(function (kind) {
        (rules[kind] || []).forEach(function (rule: Json) {
          const control = controlOf(String(rule.setting));
          if (control) {
            control.addEventListener('change', refresh);
          }
        });
      });
      refresh();
    }
  }

  // A FILE READ INTO A FORM'S BOX (#1760, rcbj 2026-11-15: a remote PEP's
  // proxy configuration "easy to save and transfer between remote PEPs").
  // A `button[data-load-file]` opens the hidden file input it names, and
  // that input's `data-load-into` names the box the chosen file's text is
  // put in — the Manifest's editor. Nothing is sent: the form's own Save
  // does that, through its operation's validator. A file that cannot be
  // read says so on the button, in English (failures stay English, #539).
  /**
   * Wires the buttons that read a chosen file into a box of the page.
   *
   * @returns nothing
   */
  wireFileLoads(): void {
    const self = this;
    const doc = this.env.document;
    const buttons = doc.querySelectorAll('button[data-load-file]');
    for (let i = 0; i < buttons.length; i++) {
      const button = buttons[i];
      const input = doc.getElementById(
        button.getAttribute('data-load-file') || '');
      const box = input ? doc.getElementById(
        input.getAttribute('data-load-into') || '') : null;
      if (!input || !box) {
        continue;
      }
      button.addEventListener('click', function () {
        input.click();
      });
      input.addEventListener('change', function () {
        const file = input.files && input.files[0];
        if (!file) {
          return;
        }
        return Promise.resolve(file.text()).then(function (text: string) {
          box.value = String(text);
          self.dirty = true;
          input.value = '';
        }, function (e: Json) {
          // The reason is the browser's; the button says the read failed.
          button.textContent = 'Could not read ' + String(file.name || '') +
            ': ' + String((e && e.message) || e);
        });
      });
    }
  }

  // THE COPY BUTTONS, which `/admin/copy.js` revealed and served: drawn
  // hidden so that without script the page is the page it was, revealed
  // here, and a click writes the text to the clipboard.
  /**
   * Wires the buttons that save the page's own view as a JSON file.
   *
   * @returns nothing
   */
  wireViewDownloads(): void {
    const self = this;
    const buttons = this.env.document
      .querySelectorAll('button[data-download-view]');
    for (let i = 0; i < buttons.length; i++) {
      const button = buttons[i];
      button.addEventListener('click', function () {
        self.saveText(button.getAttribute('data-download-view') || 'view.json',
                      'application/json',
                      JSON.stringify(self.view.json, null, 2));
      });
    }
  }

  /**
   * Reveals and wires the copy buttons on the page drawn.
   *
   * @returns nothing
   */
  wireCopyButtons(): void {
    const self = this;
    const doc = this.env.document;
    const buttons = doc.querySelectorAll('button.copybtn[data-copy]');
    const nav = this.env.navigator;
    // OUTSIDE A SECURE CONTEXT `navigator.clipboard` is undefined — a console
    // reached over plain http — so a selected, hidden text area and
    // `execCommand('copy')` stand in, as the parent project's `copyField()`
    // and the deleted `/admin/copy.js` did. ONE COPY OF IT SINCE #2220,
    // `common/web_clipboard.ts`, shared with the portal, and "Copy failed"
    // is said in the reader's language with what to do instead.
    for (let i = 0; i < buttons.length; i++) {
      const button = buttons[i];
      button.hidden = false;
      button.addEventListener('click', function () {
        WebClipboard.copyFrom(doc, nav, self.t, button,
                              button.getAttribute('data-copy') || '')
          .then(function (ok: boolean): void {
            // A REFUSED COPY SELECTS THE FIELD a button names in
            // `data-copy-select`, so the reader can copy it by hand.
            const id = ok ? '' : button.getAttribute('data-copy-select');
            const field = id ? doc.getElementById(id) : null;
            if (field && typeof field.select === 'function') {
              field.focus();
              field.select();
            }
          });
      });
    }
  }

  /**
   * Starts the console: wires the document and draws the first page.
   *
   * @returns nothing
   */
  async start(): Promise<void> {
    // NO WEBCRYPTO, NO SIGN-IN (#2143): one sentence, and nothing else.
    if (SpaClient.webCryptoMissing(this.env)) {
      const words = await this.noWebCryptoWords('consoleRuntime');
      this.t = words.t;
      this.drawProblem(words.title, words.text,
                       SpaClient.browserSupportHtml(words.t));
      return;
    }
    // NO SESSION STORAGE, NO SIGN-IN (#2220): the same, in its words.
    if (SpaClient.sessionStorageMissing(this.env)) {
      const words = await this.noStorageWords('consoleRuntime');
      this.t = words.t;
      this.drawProblem(words.title, words.text,
                       SpaClient.browserSupportHtml(words.t));
      return;
    }
    const self = this;
    // THE LEAVING NOTICE (ASVS 5.0.0 3.7.3): a link to a site outside this
    // service asks first (`common/web_leaving.ts`).
    WebLeaving.install(this.env, function () {
      return self.t;
    }, function (): string {
      // WHOSE "DON'T ASK AGAIN" IT READS AND KEEPS (#2982): the ID Token's
      // `sub` this page signed in with, '' before it has.
      return self.subject;
    });
    // A MASKED VALUE'S SHOW (ASVS 5.0.0 14.2.6): shown only once the
    // console has recorded that this administrator asked to see it — the
    // audit row names who, which entry and which attribute, never the value
    // (`common/sensitive_values.ts`). A refusal keeps the value hidden.
    WebMask.install(this.env, function () {
      return self.t;
    }, function (entry: string, attribute: string): Promise<boolean> {
      // A value on no entry yet (a create form drawn again with what was
      // typed) is the administrator's own typing: nothing to record.
      if (!entry) {
        return Promise.resolve(true);
      }
      return self.apiJson('POST', '/admin-api/console/directory/reveal-value',
                          { entry: entry, attribute: attribute })
        .then(function (answer: Json): boolean {
          return !!(answer && answer.status === HttpStatus.OK && answer.json &&
                    answer.json.ok);
        });
    });
    this.env.document.addEventListener('click', function (event) {
      self.onClick(event);
    });
    this.env.document.addEventListener('submit', function (event) {
      self.onSubmit(event);
    });
    // A SIDEBAR SECTION OPENED OR CLOSED (#750): `toggle` does not bubble,
    // so it is caught on the way down.
    this.env.document.addEventListener('toggle', function (event) {
      self.onNavToggle(event && event.target);
    }, true);
    this.env.document.addEventListener('focusin', function (event) {
      if (self.press) {
        self.press.focused = event && event.target;
        return;
      }
      self.closeOtherSearches(event && event.target);
    });
    this.watchPresses();
    // A FORM TYPED IN (#561): a switch asks before it is lost.
    this.env.document.addEventListener('input', function (event) {
      if (event && event.target && event.target.form) {
        self.dirty = true;
        self.markSettings();
        self.showExisting(event.target);
        self.forgetName(event.target);
      }
    });
    // THE LANGUAGE CHOOSER (#539 phase 5): a `<select>` with no form, so a
    // change is the event.
    this.env.document.addEventListener('change', function (event) {
      const target = event && event.target;
      if (target && target.id === 'console-language') {
        self.setLanguage(String(target.value || ''));
        return;
      }
      if (target && target.form) {
        self.dirty = true;
        self.markSettings();
        // What a reference is depends on the kind beside it.
        void self.nameFields(target.name === 'kind' ? target.form : null,
                             target);
      }
    });
    if (this.env.window) {
      this.env.window.addEventListener('hashchange', function () {
        self.markOpenTabs();
        self.redrawTrail();
      });
      this.env.window.addEventListener('popstate', function () {
        // A FRAGMENT'S OWN NAVIGATION — a tab pressed, or targetFragment() —
        // changes neither the path nor the query, and the browser has
        // already shown its target. Drawing the page again would draw the
        // panel after the navigation and lose `:target`: the tab would flash
        // and fall back to the first.
        if (self.env.location.pathname + self.env.location.search ===
            self.drawnAt) {
          self.markOpenTabs();
          self.redrawTrail();
          return;
        }
        self.prefix = ConsoleRuntime.prefixOf(self.env.location.pathname);
        self.open();
      });
    }
    await this.open();
  }
}

export = ConsoleRuntime;
