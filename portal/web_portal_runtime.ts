// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_portal_runtime.ts
//
// ---------------------------------------------------------------------------
// THE USER PORTAL'S RUNTIME (#568).
//
// The portal in the browser, on the admin console's pattern (#446) and with
// its OAuth half shared (`common/web_spa_client.ts`): it signs in as the
// public client `sts-user-portal`, holds its tokens in memory bound to a
// non-extractable DPoP key, draws every page from its `/account-api` answer
// with the renderers `web_portal_pages.ts` lists, and sends every form to the
// operation that mirrors it. rcbj's decisions on #568: the console's pattern
// (a public client with DPoP, reversing #444's D9 for the portal too),
// `/account-api`, and the pages nobody is signed in to drawn here as well.
//
// What it does, in the order a page load meets it:
//
//   * A PAGE FOR NOBODY — an activation or reset link, the forgot-password
//     form, an address verification — is drawn from an operation that takes
//     no token, with no column (`PortalShell.bare()`), and never sends the
//     browser to sign in.
//   * EVERY OTHER PAGE signs in first: the authorization code flow with PKCE
//     at the authorization server of the realm the portal was opened in,
//     `resource` that realm's `/account-api`, back at `/portal/callback`. A
//     reload signs in again, silently while the sign-on session lasts.
//   * ROUTING on the portal's own paths and queries, so a deep link — the
//     device page's `?user_code=`, a CIBA request, a link in a mail — and the
//     browser's history work as they did.
//   * FORMS: a GET form navigates; a POST form goes to the operation whose
//     `mirrors` names it (`GET /account-api` lists them), as JSON, and is
//     refused rather than guessed where none does. What it answers decides
//     what is drawn (`answered()`): the page again with a message, the page
//     drawn from a view the answer carries (a secret shown once), a step-up
//     sign-in, another address, a file.
//   * STEP-UP: an answer carrying `stepUp` sends the browser to sign in
//     again with `prompt=login` and the `acr_values` it names, and back to
//     the page — the CIBA and GNAP approvals' re-sign-in.
//
// A SESSION THAT ENDS sends the window to sign in again, back to the page it
// was on. The console's popup and form restore (#508) are not carried over;
// the portal's forms are short.
//
// ONE ACCOUNT PER TAB (#561, with `authn.multipleAccounts` on), on the
// console's pattern: the tab's account in sessionStorage sent as
// `login_hint` on every sign-in; the account menu's Switch, Sign in with
// another account and Sign out…; a switch that asks first over unsaved
// changes, aborts what is in flight, discards every view and token this tab
// holds and refuses an answer for another subject; and `?accounts=another`,
// which a public page's *Sign in with another account* links here with, as
// this portal's own authorization request with `prompt=login`. With the
// setting off none of it is drawn or sent.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// Everything it touches in the browser arrives through the constructor.
// ---------------------------------------------------------------------------

import SpaClient = require('../common/web_spa_client');
import WebSafeDom = require('../common/web_safe_dom');
import WebMessages = require('../common/web_messages');
// An answer's refusal in the page's language where it names a catalog
// message (#2006; the write budget's, #2167), its English otherwise.
import WebSaid = require('../common/web_said');
import kit = require('./web_portal_kit');
import PortalShell = require('./web_portal_shell');
import AgentTabs = require('./web_agent_tabs');
import Typed = require('./web_typed');
import PortalPages = require('./web_portal_pages');
import PortalWebAuthn = require('./web_portal_webauthn');
import DelegatePages = require('./web_delegate');
import PeopleField = require('./web_people_field');
import GroupField = require('./web_group_field');
import AddsField = require('./web_adds_field');
import ReasonField = require('../common/web_reason_field');
import PhotoPicker = require('./web_photo');
import PemFile = require('./web_pem_file');
import PivCertificateDialog = require('./web_piv_certificate');
import SshCertificateDialog = require('./web_ssh_certificate');
import WebAccounts = require('../common/web_accounts');
import WebClipboard = require('../common/web_clipboard');
import WebPageState = require('../common/web_page_state');
import DocLinks = require('../common/web_doc_links');
import WebNavSections = require('../common/web_nav_sections');
import WebAnnouncements = require('../common/web_announcements');
// The realm's brand header and its facts (#717): the one copy the public
// surfaces draw, read off the shell's `<html>` here as there.
import WebSurface = require('../common/web_surface');
import WebFooter = require('../common/web_footer');
import WebLeaving = require('../common/web_leaving');
import WebMask = require('../common/web_mask');
import WebTransactions = require('../common/web_transactions');
import HttpStatus = require('../common/http_status');

type Json = any;

// The portal's client: public, DPoP-bound (`sender_constraints.js`).
const CLIENT_ID = 'sts-user-portal';
// An ID Token for who signed in, the account API's read scope, and an
// owner's read scope on the management API (#607) — issued only to a person
// who owns something, so a token without it is the ordinary case. READ
// SCOPES ONLY SINCE #2168 (ASVS 5.0.0 10.2.3, rcbj's decision): the first
// write either API refuses for want of `account:manage` or `owner:write`
// asks for it by a second authorization (`SpaClient.stepUp()`), silently
// while the sign-on session holds; reads keep the read tokens.
const SCOPE = 'openid account:read owner:read';
// What a second authorization may add (#2168).
const WRITE_SCOPES = ['account:manage', 'owner:write'];
// The key the sign-in's one-use values cross the redirect under.
const SIGNIN_KEY = 'sts-portal-signin';
// What a page held when a step had to leave it (#2220,
// `common/web_page_state.ts`), the console's #508 arrangement.
const RESTORE_KEY = 'sts-portal-restore';
// How long before an access token's expiry it is refreshed, in seconds.
const REFRESH_EARLY = 30;
// The account API's base.
const API = '/account-api';
// THE MANAGEMENT API'S (#607): what a person administers what they own
// through, with a token of its own — the same grant, refreshed with this as
// its `resource` (RFC 8707), so one sign-in serves both.
const ADMIN_API = '/admin-api';
// What `sendOnce()` answers when the request needs a sign-in first.
const NEEDS_SIGN_IN = { needsSignIn: true };
// What it answers for a request the tab's account changed under (#561):
// aborted, or answered after the switch — either way not believed.
const ABORTED = { aborted: true };
// Where the tab's account is kept (#561), beside the sign-in's record.
const ACCOUNT_KEY = 'sts-portal-account';
// What a sign-in's extra parameters carry that is this runtime's and not
// the authorization request's.
const OWN_EXTRAS = ['expect', 'another', 'login_hint', 'kept'];

/**
 * The user portal's runtime: sign-in, routing and forms.
 */
class PortalRuntime extends SpaClient {
  /**
   * Addresses that used to be pages (#2308). A bookmark and a mail still
   * name them; the column does not. Each value is the Tokens and keys
   * tab that draws the same cards.
   */
  static readonly MOVED: Record<string, string> = {
    [kit.BASE + '/tokens']:
      kit.BASE + '/tokens-and-keys#tk-hardware-tokens',
    [kit.BASE + '/openpgp']:
      kit.BASE + '/tokens-and-keys#tk-openpgp'
  };

  private me: Json;
  // `GET /account-api/locale`'s answer, for a page drawn for nobody: its
  // language data and the build.
  private nobody: Json;
  private t: Json;
  private formTable: Json;
  // Which non-GET account operation redeems a transaction identifier
  // (#2447), keyed `METHOD /account-api/...`. Null until the index has
  // been read; an empty object means the index was read and none do.
  private transactionByCall: Json;
  // Each GET operation's declared query names (#1483), read with the table
  // above: a page's address holds names only it means, and this API refuses
  // a query name its operation does not declare.
  private queryNames: Json;
  private view: Json;
  // What a post on a page of tabs answered once, for the page asked again
  // (#2053): `{ member, json }`, or null.
  private keptAnswer: Json = null;
  // The announcement banner's poller (#1086), once the person is known.
  private announcements: WebAnnouncements | null = null;
  // What an act left to say on the next page drawn: `{ message, error }`.
  private flash: Json;
  // The words on the button of the act under way ('' where they are not
  // known), or null with none.
  private pressedAct: string | null = null;
  // The form it is of.
  private pressedForm: Json = null;
  // The path and query of the page last drawn: a `popstate` that changes
  // neither is a fragment's, which the browser has already answered.
  private drawnAt: string;
  // THE OWNER TOKEN (#607): an access token for `/admin-api`, when it runs
  // out, and the scopes it was issued — owner:read and owner:write only for
  // a person who owns something.
  private ownerToken: string;
  private ownerExpiresAt: number;
  private ownerScopes: string[];
  // WHETHER A FORM ON THE PAGE DRAWN HAS BEEN TYPED IN (#561): a switch asks
  // first while one has.
  private dirty: boolean;
  // What was typed in a tab of Agents that is not the one drawn, by the
  // tab's address (`web_typed.ts`).
  private typed: Record<string, Json> = {};
  // THE NAVIGATION SECTION THE READER HAS OPEN (#1229, the console's #750):
  // null until the first page is drawn, which opens the section holding
  // it; then the key they opened, or '' when they closed it. Held here and
  // not in storage, so a new load derives it from the page again.
  private openSection: string | null;

  /**
   * Makes the runtime.
   *
   * @param env - the browser's objects (`SpaClient`'s), and for a test
   *   `formDataOf`
   */
  constructor(env: Json) {
    super(env, PortalRuntime.prefixOf(env.location.pathname), {
      clientId: CLIENT_ID, scope: SCOPE,
      elsewhere: { '/oauth2': 'data-sts-oauth', '/admin-api': 'data-sts-api',
                   '/logout': 'data-sts-authn' },
      accountKey: ACCOUNT_KEY,
      writeScopes: WRITE_SCOPES
    });
    this.dirty = false;
    this.openSection = null;
    this.ownerToken = '';
    this.ownerExpiresAt = 0;
    this.ownerScopes = [];
    this.me = null;
    this.nobody = null;
    this.t = WebMessages.WebTranslator.fromData(null);
    this.formTable = null;
    this.queryNames = null;
    this.transactionByCall = null;
    this.view = null;
    this.flash = null;
    this.drawnAt = '';
  }

  // --- paths ---------------------------------------------------------------

  /**
   * Splits a path at the portal: the realm prefix before `/portal`.
   *
   * @param pathname - a path
   * @returns the prefix, '' in the default realm
   */
  static prefixOf(pathname: string): string {
    return PortalRuntime.prefixAt(pathname, '/portal');
  }

  /**
   * The portal path of a full path under this realm, or null.
   *
   * @param pathname - the path
   * @returns `/portal...` without the prefix, or null
   */
  portalPath(pathname: string): string | null {
    const path = String(pathname || '');
    if (path.indexOf(this.prefix + kit.BASE) !== 0) {
      return null;
    }
    const rest = path.slice(this.prefix.length);
    return /^\/portal(\/|$)/.test(rest) ? rest.replace(/\/+$/, '') ||
      kit.BASE : null;
  }

  /**
   * The path and query being shown, without the realm prefix.
   *
   * @returns `/portal/...?...`
   */
  here(): string {
    const path = this.portalPath(this.env.location.pathname) || kit.BASE;
    return path + (this.env.location.search || '');
  }

  /**
   * The account API this portal's tokens are audienced to.
   *
   * @returns the resource indicator
   */
  resource(): string {
    return this.url(API);
  }

  /**
   * The management API, the second resource the portal's sign-in names
   * (#607).
   *
   * @returns the resource indicator
   */
  ownerResource(): string {
    return this.url(ADMIN_API);
  }

  // --- signing in ----------------------------------------------------------

  /**
   * The realm's authorization request for this client.
   *
   * @param state - the state
   * @param verifier - the PKCE verifier
   * @param extra - `prompt` and `acr_values` for a step-up, or nothing
   * @returns the URL
   */
  async authorizeUrl(state: string, verifier: string,
                     extra?: Json): Promise<string> {
    const params: Json = {
      response_type: 'code', client_id: CLIENT_ID,
      // The read scopes; a second authorization's replace them below
      // (#2168), as `extra` replaces anything it names.
      redirect_uri: this.url(kit.BASE + '/callback'), scope: SCOPE,
      state: state, code_challenge: await this.sha256(verifier),
      // BOTH RESOURCES (#607, RFC 8707): the account API's token is redeemed
      // from the code, and the management API's is refreshed from the same
      // grant when an owner's page asks for it.
      code_challenge_method: 'S256',
      resource: [this.resource(), this.ownerResource()],
      // OpenID Connect's nonce, which FAPI 1.0 requires (`SpaClient`).
      nonce: await this.nonceFor(verifier)
    };
    Object.keys(extra || {}).forEach(function (name) {
      if (extra[name] && OWN_EXTRAS.indexOf(name) < 0) {
        params[name] = String(extra[name]);
      }
    });
    // THE TAB'S ACCOUNT (#561), on every sign-in — a step-up's and a
    // reload's among them — so the authorization server answers for this
    // tab's session and no other; none where the tab keeps none, which is
    // every tab with the setting off.
    const hint = this.hintFor(extra);
    if (hint) {
      params.login_hint = hint;
    }
    // Pushed first where the realm requires it (RFC 9126, `SpaClient`).
    return this.authorizationRequestUrl(params);
  }

  /**
   * Sends the browser to sign in, remembering where to come back to.
   *
   * @param returnTo - the path and query to land on after
   * @param extra - `prompt` and `acr_values` for a step-up; for a switch
   *   (#561) `login_hint` ('' for none), `expect` (the subject the answer
   *   must be for) and `another`; `kept` where the page has just kept what
   *   it held for this sign-in; or nothing
   * @returns nothing
   */
  async beginSignIn(returnTo: string, extra?: Json): Promise<void> {
    const verifier = this.random(32);
    const state = this.random(16);
    const asked = extra || {};
    // WHAT A PAGE KEPT IS FOR THE SIGN-IN IT LEFT FOR (#3028). One that was
    // given up leaves its record behind, and the next sign-in, made for
    // another reason, must not say that something was not sent.
    if (!asked.kept) {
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
    this.env.location.assign(await this.authorizeUrl(state, verifier, extra));
  }

  /**
   * Finishes a sign-in on the callback.
   *
   * @returns nothing
   */
  async finishSignIn(): Promise<void> {
    // A JARM answer is opened and checked first (`SpaClient`).
    const query = await this.openAuthorizationResponse(
      this.callbackParameters());
    // A SECOND AUTHORIZATION'S WINDOW (#2168) hands its answer back to the
    // page whose write is waiting on it, and redeems nothing.
    if (this.handBackStepUp(query, this.prefix + kit.BASE + '/callback')) {
      return;
    }
    let saved: Json = null;
    try {
      saved = JSON.parse(this.env.sessionStorage.getItem(SIGNIN_KEY) ||
                         'null');
    } catch {
      // Not JSON: no sign-in this page started, which the check below says.
      saved = null;
    }
    this.env.sessionStorage.removeItem(SIGNIN_KEY);
    if (query.error) {
      this.drawProblem('Signing in was refused',
                       String(query.error_description || query.error));
      return;
    }
    if (!saved || !query.code || query.state !== saved.state ||
        !await this.issuerMatches(query)) {
      // THE RETURN TAB of a same-device wallet holds no PKCE record. The
      // tab that opened the portal still does, and it redeems the code.
      if (query.code && query.state &&
          await this.handCallbackToStarter(query)) {
        this.env.history.replaceState(null, '',
          this.prefix + kit.BASE + '/callback');
        this.drawProblem('Continue in your other tab',
          'This sign-in is finishing in the tab where you opened the ' +
          'portal. You can close this one.');
        return;
      }
      // THE SESSION IS ALREADY THERE. The wallet and the passkey finished
      // in this tab, so the authorization server holds a session. This tab
      // has no matching PKCE record, and no waiting tab took the callback.
      // The Sign in link under the old refusal started a fresh request,
      // which that session accepts. Start it, rather than call a finished
      // sign-in an error.
      this.env.history.replaceState(null, '', this.prefix + kit.BASE);
      await this.beginSignIn(kit.BASE);
      return;
    }
    const answer = await this.tokenRequest({
      grant_type: 'authorization_code', code: query.code,
      redirect_uri: this.url(kit.BASE + '/callback'), client_id: CLIENT_ID,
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
        'portal again to sign in.');
      return;
    }
    // A SWITCH IS FOR ONE ACCOUNT (#561), the console's check: an answer for
    // another subject is refused and its tokens are not kept, so the tab
    // stays the account it was — a reload resumes that one, by its hint.
    if (saved.expect &&
        !PortalRuntime.answerIsFor(String(saved.expect),
                                   answer.json.id_token)) {
      this.drawProblem('Switching accounts was refused',
        'The sign-in came back as another account than the one chosen, so ' +
        'this tab did not take it. Open the portal again to carry on as the ' +
        'account it was.');
      return;
    }
    const before = this.storedAccount();
    this.keepTokens(answer.json);
    this.me = null;
    this.env.history.replaceState(null, '',
      this.prefix + String(saved.returnTo || kit.BASE));
    await this.route();
    // What the page held when a step had to leave it (#2220).
    await this.restorePageState();
    // AN ACCOUNT THIS TAB ADDED TO THE BROWSER is announced, so the other
    // tabs' menus are read again (#561); a reload as the same account is
    // not a change.
    if (saved.another || (before && before.sub !== this.subject)) {
      this.announceAccounts('added');
    }
  }

  /**
   * Swaps the refresh token for a new pair.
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
  // THE OWNER TOKEN (#607): the management API's access token, refreshed from
  // the one grant with `/admin-api` as its resource. The refresh token it
  // answers replaces the one in hand — rotation is one chain, whichever
  // resource a refresh names — and the account API's token is untouched.
  // ---------------------------------------------------------------------------
  /**
   * The owner token, refreshed when it is missing or running out.
   *
   * @returns `{ token, signIn }`: the token ('' where none is to be had), and
   *   whether the grant itself is gone, so signing in again is the way
   */
  async ownerAccess(): Promise<Json> {
    const now = this.env.now ? this.env.now() : Date.now();
    if (this.ownerToken && now < this.ownerExpiresAt - REFRESH_EARLY * 1000) {
      return { token: this.ownerToken, signIn: false };
    }
    if (!this.refreshToken) {
      return { token: '', signIn: true };
    }
    const answer = await this.tokenRequest({
      grant_type: 'refresh_token', refresh_token: this.refreshToken,
      client_id: CLIENT_ID, resource: this.ownerResource()
    });
    if (answer.status !== HttpStatus.OK || !answer.json.access_token) {
      this.ownerToken = '';
      this.ownerScopes = [];
      // A REFUSED REFRESH spent nothing, unless the grant is gone — an
      // `invalid_grant` — and then the account API's refresh will fail too.
      return { token: '', signIn: answer.json.error === 'invalid_grant' };
    }
    if (answer.json.refresh_token) {
      this.refreshToken = String(answer.json.refresh_token);
    }
    this.ownerToken = String(answer.json.access_token);
    this.ownerExpiresAt = now + (Number(answer.json.expires_in) || 300) * 1000;
    this.ownerScopes = String(answer.json.scope || '').split(/\s+/)
      .filter(Boolean);
    return { token: this.ownerToken, signIn: false };
  }

  /**
   * Calls the management API with the owner token (#607) and reads its JSON.
   * A token the authorization server would not issue — the person owns
   * nothing now — answers 403 with the reason, drawn on the page; a grant
   * that is gone sends the window to sign in again.
   *
   * @param method - GET or POST
   * @param path - `/admin-api/...` with its query
   * @param body - for a POST, an object
   * @returns `{ status, json }`, or null when a sign-in began
   */
  async ownerJson(method: string, path: string, body?: Json): Promise<Json> {
    const target = this.url(path);
    // THE IDENTITY IT IS SENT FOR (#561): a switch aborts it, and whatever
    // comes back after one is null, as a sign-in that began is.
    const identity = this.identity;
    let stepped = false;
    for (let attempt = 0; attempt < 3; attempt++) {
      const access = await this.ownerAccess();
      if (identity !== this.identity) {
        return null;
      }
      if (!access.token) {
        if (access.signIn) {
          await (method === 'GET' ? this.beginSignIn(this.here())
                                  : this.leaveInAct(this.here()));
          return null;
        }
        return { status: HttpStatus.FORBIDDEN, json: { ok: false, errors: [
          this.t.text('portalOwned.edit.noToken')] } };
      }
      // THE OWNER'S WRITE TOKEN FOR ANYTHING BUT A GET, while one is held
      // (#2168); the owner token, refreshed from the read grant, otherwise.
      const written = method !== 'GET'
        ? this.writeTokenFor(this.ownerResource()) : '';
      const token = written || access.token;
      const headers: Json = {
        'Authorization': 'DPoP ' + token,
        'DPoP': await this.proof(method, target, token),
        'Accept': 'application/json',
        'Accept-Language': this.t.lang
      };
      if (body !== undefined && body !== null) {
        headers['Content-Type'] = 'application/json';
      }
      let res: Json = null;
      try {
        res = await this.fetchAgain(target, { method: method,
          headers: headers,
          body: body !== undefined && body !== null ? JSON.stringify(body)
                                                    : undefined,
          signal: this.identitySignal() }, async () => {
          headers.DPoP = await this.proof(method, target, token);
        });
      } catch (e) {
        if (identity !== this.identity) {
          return null;
        }
        throw e;
      }
      if (identity !== this.identity) {
        return null;
      }
      this.keepNonce(res);
      if (res.status === HttpStatus.UNAUTHORIZED) {
        const challenge = String((res.headers && res.headers.get &&
                                  res.headers.get('WWW-Authenticate')) || '');
        if (/use_dpop_nonce/.test(challenge) && attempt === 0) {
          continue;
        }
        // A token that stopped being one: drop it, and refresh once. A
        // write token is never refreshed (#2168): it is dropped, and the
        // write goes again on the owner token.
        if (written) {
          this.dropWriteToken(this.ownerResource());
        } else {
          this.ownerToken = '';
        }
        if (attempt < 2) {
          continue;
        }
      }
      // A WRITE THE OWNER'S READ TOKEN CANNOT MAKE (#2168): the API names
      // `owner:write`, the second authorization gets it, and the write goes
      // once more, from memory.
      if (!stepped && SpaClient.insufficientScopeOf(res).length) {
        stepped = true;
        if (await this.stepUp(this.ownerResource(),
                              SpaClient.insufficientScopeOf(res))) {
          if (identity !== this.identity) {
            return null;
          }
          continue;
        }
      }
      const json = await res.json().catch(function () {
        return null;
      });
      if (identity !== this.identity) {
        return null;
      }
      return { status: res.status, json: json };
    }
    return { status: HttpStatus.UNAUTHORIZED, json: { ok: false, errors: [
      this.t.text('portalOwned.edit.noToken')] } };
  }

  /**
   * Tells whether the owner token carries a scope.
   *
   * @param scope - `owner:read` or `owner:write`
   * @returns whether it does
   */
  ownerMay(scope: string): boolean {
    return this.ownerScopes.indexOf(scope) >= 0;
  }

  // --- the account API -----------------------------------------------------

  /**
   * Sends one request with the tokens in hand, refreshing them where they
   * have run out.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - an object, sent as JSON, or nothing
   * @param opts - `protect: false` sends the call as it is. The default
   *   asks for an identifier when the index says this operation redeems
   *   one (#2447). Until that index is loaded, and for every operation it
   *   does not mark, the call is unchanged. `headers` go with the call.
   * @returns the response, or NEEDS_SIGN_IN
   */
  async sendOnce(method: string, target: string, body?: Json,
                 opts?: Json): Promise<Json> {
    const protect = !opts || opts.protect !== false;
    if (protect && this.transactionSpec(method, target)) {
      return this.sendProtected(method, target, body);
    }
    return this.dispatch(method, target, body, undefined,
                         opts && opts.headers);
  }

  /**
   * Sends one request with the tokens in hand. A transaction identifier,
   * when one is passed, goes on every attempt, including a nonce retry.
   *
   * @param method - the method
   * @param target - the absolute URL
   * @param body - an object, sent as JSON, or nothing
   * @param transactionId - the identifier, or nothing
   * @param more - further headers, or nothing
   * @returns the response, NEEDS_SIGN_IN or ABORTED
   */
  async dispatch(method: string, target: string, body?: Json,
                 transactionId?: string, more?: Json): Promise<Json> {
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
      const headers: Json = Object.assign({}, more, {
        'Authorization': 'DPoP ' + token,
        'DPoP': await this.proof(method, target, token),
        'Accept': 'application/json'
      });
      if (body !== undefined && body !== null) {
        headers['Content-Type'] = 'application/json';
      }
      // The same identifier on a nonce or refresh retry (#2447). A call
      // with none sends exactly the headers it sent before.
      if (transactionId) {
        headers['Iya-Transaction-ID'] = transactionId;
      }
      let res: Json = null;
      try {
        res = await this.fetchAgain(target, { method: method,
          headers: headers,
          body: body !== undefined && body !== null ? JSON.stringify(body)
                                                    : undefined,
          signal: this.identitySignal() }, async () => {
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
      // and the write goes again on the read token.
      if (writing) {
        this.dropWriteToken(this.resource());
        continue;
      }
      if (/invalid_token/.test(challenge) && await this.refresh()) {
        continue;
      }
      break;
    }
    this.accessToken = '';
    return NEEDS_SIGN_IN;
  }

  /**
   * The account path of an absolute URL: no scheme, host, query or hash,
   * and without this realm's prefix.
   *
   * @param target - the absolute URL `sendOnce` was given
   * @returns the path, or ''
   */
  accountPath(target: string): string {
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
   * What the index says this call redeems, or null. A read never does, and
   * neither does a call made before the index has been read. An empty map
   * means the index was read and nothing is protected.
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
    return this.transactionByCall[verb + ' ' + this.accountPath(target)] ||
      null;
  }

  /**
   * Asks what became of an identifier whose call did not come back as a
   * body the page can use. A failure here is null: the caller says the
   * outcome is unknown.
   *
   * @param handle - the status handle
   * @returns the status view, or null
   */
  async askStatus(handle: string): Promise<Json> {
    let res: Json = null;
    try {
      res = await this.dispatch('POST',
        this.url(API + '/transactions/status'),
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
   * One protected account call (#2447). Creates an identifier, sends it
   * on every attempt of that one call, and hands the page a body it can
   * read when the call settled or never came back. Create's own
   * insufficient-scope refusal is returned unread, so `apiJson` can step
   * up and send the write again. The status view is never the operation's
   * body.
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
      this.url(API + '/transactions'), {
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
      // A step-up refusal is returned unread. Redeem has not run, and
      // the issued identifier waits out its expiry. It is not revoked.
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
        // The same identifier is not sent again. Status is asked; the
        // page still sees this refusal, never a synthetic success.
        await this.askStatus(handle);
      }
      return WebTransactions.replay(res.status, json, res.headers);
    }
    return NEEDS_SIGN_IN;
  }

  // THE PORTAL'S HALF OF A SECOND AUTHORIZATION (#2168, `SpaClient`'s
  // `stepUp()`): its callback, where it goes when no window can be opened,
  // and the bar's words in the person's language.
  /**
   * The portal's callback, a second authorization's `redirect_uri`.
   *
   * @returns the URL
   */
  callbackUrl(): string {
    return this.url(kit.BASE + '/callback');
  }

  /**
   * Signs in on this page for a write scope. The change waiting is not
   * sent: the person makes it again when the page is back, with the page's
   * choices put back.
   *
   * @param scope - the scope to sign in with
   * @param prompt - `login`, or '' for none
   * @returns nothing
   */
  async leaveForStepUp(scope: string, prompt: string): Promise<void> {
    // THE PAGE'S CHOICES GO FIRST (#2220), as the console's do (#508).
    const kept = await this.savePageState();
    await this.beginSignIn(this.here() + String(this.env.location.hash || ''),
      prompt ? { scope: scope, prompt: prompt, max_age: '0', kept: kept }
             : { scope: scope, kept: kept });
  }

  /**
   * Keeps the page's choices across a sign-in that leaves it (#2220,
   * `common/web_page_state.ts`).
   *
   * @returns whether anything was kept
   */
  savePageState(): Promise<boolean> {
    return WebPageState.save(this.env, RESTORE_KEY, {
      prefix: this.prefix, path: this.here(), subject: this.subject,
      notSent: typeof this.pressedAct === 'string', act: this.pressedAct,
      form: this.pressedForm });
  }

  /**
   * Leaves the page to sign in, in the middle of an act or not (#3028): a
   * fresher or stronger sign-in an act was answered with, or a session that
   * ended under it. The act is not sent again, and the page says so when it
   * is back.
   *
   * @param returnTo - the path and query to land on after
   * @param extra - `beginSignIn()`'s
   * @returns nothing
   */
  async leaveInAct(returnTo: string, extra?: Json): Promise<void> {
    const kept = typeof this.pressedAct === 'string' &&
      await this.savePageState();
    await this.beginSignIn(returnTo,
                           Object.assign({}, extra, { kept: kept }));
  }

  /**
   * After a sign-in that left the page: puts its choices back for the same
   * realm, page and person, and says nothing was sent. It says it once, and
   * sends nothing itself. Where the form that was pressed is on the page, the
   * words are above its button and have the focus. The button does not: a key
   * still held from the sign-in would press it.
   *
   * @returns nothing
   */
  async restorePageState(): Promise<void> {
    const done = await WebPageState.take(this.env, RESTORE_KEY, {
      prefix: this.prefix, path: this.here(), subject: this.subject });
    const key = WebPageState.keyOf(done);
    if (!key) {
      return;
    }
    const t = this.t;
    const doc = this.env.document;
    AddsField.names(doc);
    ReasonField.names(doc);
    const main = doc && doc.querySelector ? doc.querySelector('.main') : null;
    if (main && t && t.has(key)) {
      WebSafeDom.insert(done.form || main,
        done.form ? 'beforebegin' : 'afterbegin', '<div class="' +
        (done.state === 'restored' ? 'ok' : 'err') + '" role="status"' +
        (done.state === 'notSent' ? ' id="not-sent"' : '') +
        (done.form ? ' tabindex="-1"' : '') + '>' +
        t.html(key, { act: done.act || '' }) + '</div>');
      const said = done.form && done.form.previousElementSibling;
      if (said && typeof said.focus === 'function') {
        said.focus({ preventScroll: true });
        said.scrollIntoView({ block: 'center' });
      }
    }
  }

  /**
   * The step's bar's words, from the portal's catalog where it has them.
   *
   * @returns `SpaClient.stepWords()`'s shape
   */
  stepWords(): Json {
    const english = super.stepWords();
    const t = this.t;
    const out: Json = {};
    Object.keys(english).forEach(function (name: string) {
      const key = 'portal.step.' + name;
      out[name] = t && t.has(key) ? t.text(key) : english[name];
    });
    return out;
  }

  /**
   * Calls the account API with the person's token and reads its JSON; a
   * request that needs a sign-in sends the window to one, back to this page.
   *
   * @param method - GET or POST
   * @param path - the path under the realm, `/account-api/...` with its
   *   query
   * @param body - for a POST, an object
   * @param headers - further headers, or nothing
   * @returns `{ status, json, res }`, or null when a sign-in began
   */
  async apiJson(method: string, path: string, body?: Json,
                headers?: Json): Promise<Json> {
    const identity = this.identity;
    const opts = headers ? { headers: headers } : undefined;
    let res = await this.sendOnce(method, this.url(path), body, opts);
    // A WRITE THE READ TOKEN CANNOT MAKE (#2168): the account API names
    // `account:manage`, the second authorization gets it, and the write is
    // sent once more — the same closure, so it never leaves memory. A step
    // that does not end with the scope answers the refusal as it was.
    const named = res && res !== ABORTED && res !== NEEDS_SIGN_IN
      ? SpaClient.insufficientScopeOf(res) : [];
    if (named.length && await this.stepUp(this.resource(), named)) {
      if (identity !== this.identity) {
        return null;
      }
      res = await this.sendOnce(method, this.url(path), body, opts);
    }
    if (res === ABORTED) {
      return null;
    }
    if (res === NEEDS_SIGN_IN) {
      // A PAGE READ AGAIN AFTER AN ACT WAS DONE lost nothing.
      const back = this.here() + String(this.env.location.hash || '');
      await (method === 'GET' ? this.beginSignIn(back)
                              : this.leaveInAct(back));
      return null;
    }
    const json = await res.json().catch(function () {
      return null;
    });
    if (identity !== this.identity) {
      return null;
    }
    return { status: res.status, json: json, res: res };
  }

  /**
   * Sends an act whose stronger sign-in may be asked for in a window of its
   * own (#3028): a form marked `data-step="window"`. The person pressed the
   * button on what the page shows, the page stays as it is under the window,
   * and the same act goes once more when the sign-in is done. One given up
   * sends nothing and leaves the refusal on the page. Where no window can be
   * had the page leaves, as for any other act, and the act is not sent.
   *
   * @param path - the operation's path under the realm
   * @param body - the act
   * @returns `apiJson()`'s answer
   */
  async sendInWindow(path: string, body: Json): Promise<Json> {
    const identity = this.identity;
    const first = await this.apiJson('POST', path, body);
    const need = first && first.json && first.json.stepUp;
    if (!need || !this.hasStepWindow()) {
      return first;
    }
    const t = this.t;
    const stepped = await this.stepUp(this.resource(), ['account:manage'],
      true, { acrValues: need.acrValues || '',
              message: need.acrValues && t && t.has('portal.step.passkey')
                ? t.text('portal.step.passkey') : '' });
    if (identity !== this.identity) {
      return null;
    }
    const last = stepped ? await this.apiJson('POST', path, body) : first;
    if (last && last.json && last.json.stepUp) {
      // Said on the page, which is not left for a second sign-in.
      last.json = Object.assign({}, last.json, { stepUp: undefined });
    }
    return last;
  }

  // An operation that takes no token is `publicJson()`, `WebPage`'s (#570).

  /**
   * The operation table, once: which operation each form goes to.
   *
   * @returns whether it is in hand
   */
  // A FIELD THE OPERATION TAKES AS A LIST OR A NUMBER (#2053): a form
  // field is text, and the account API refuses a string where its model
  // has an array or an integer. A form names such fields in `data-array`
  // (a list typed separated by commas or spaces) and `data-integer`; an
  // empty number is left out, as an unset optional member.
  //
  // THREE MORE FOR `/portal/self-service` (#1395): `data-lines` is a list
  // typed one value a line (a postal address holds commas, so the
  // separators of `data-array` would cut it), `data-boolean` is a box the
  // operation takes as `true` or `false`, and `data-object="attributes"`
  // moves every field named `attributes.<name>` into one member,
  // `attributes: { <name>: … }`, after the other two have typed it.
  /**
   * Turns a form's list and number fields into the types the operation
   * takes, in place.
   *
   * @param form - the form
   * @param fields - its fields, as `formFields()` read them
   * @returns nothing
   */
  static typedFields(form: Json, fields: Json): void {
    const names = function (attribute: string): string[] {
      return String((form && form.getAttribute &&
                     form.getAttribute(attribute)) || '')
        .split(/\s+/).filter(Boolean);
    };
    names('data-array').forEach(function (name: string) {
      if (fields[name] !== undefined) {
        fields[name] = [].concat(fields[name]).join(',').split(/[\s,]+/)
          .filter(Boolean);
      }
    });
    names('data-integer').forEach(function (name: string) {
      if (fields[name] === undefined) {
        return;
      }
      const text = String(fields[name]).trim();
      if (!text) {
        delete fields[name];
      } else if (/^-?\d+$/.test(text)) {
        fields[name] = Number(text);
      }
    });
    names('data-lines').forEach(function (name: string) {
      if (fields[name] !== undefined) {
        fields[name] = [].concat(fields[name]).join('\n').split(/\r?\n/)
          .map(function (one: string): string {
            return one.trim();
          }).filter(Boolean);
      }
    });
    names('data-boolean').forEach(function (name: string) {
      const value = fields[name];
      fields[name] = value === true || value === 'true' || value === 'on';
    });
    names('data-object').forEach(function (prefix: string) {
      const lead = prefix + '.';
      const member: Json = {};
      Object.keys(fields).forEach(function (name: string) {
        if (name.indexOf(lead) === 0 && name.length > lead.length) {
          member[name.slice(lead.length)] = fields[name];
          delete fields[name];
        }
      });
      fields[prefix] = member;
    });
  }

  async ensureFormTable(): Promise<boolean> {
    if (this.formTable) {
      return true;
    }
    const index = await this.publicJson('GET', API);
    if (index.status !== HttpStatus.OK || !index.json) {
      return false;
    }
    const table: Json = {};
    const queries: Json = {};
    // Empty, not null: the index was read. A later non-GET whose row has
    // no `transaction` stays the call it was (#2447).
    const txns: Json = {};
    (index.json.operations || []).forEach(function (op: Json) {
      if (op.mirrors) {
        table[op.mirrors] = op;
      }
      if (op.method === 'GET' && Array.isArray(op.query)) {
        queries[op.path] = op.query;
      }
      const kind = op.transaction && op.transaction.type;
      if (kind === 'api' || kind === 'navigation') {
        txns[String(op.method || '').toUpperCase() + ' ' +
          String(op.path || '')] = {
            operationId: op.operationId, type: kind
          };
      }
    });
    this.formTable = table;
    this.queryNames = queries;
    this.transactionByCall = txns;
    return true;
  }

  /**
   * The part of a page's query its operation takes (#1483): the operation
   * refuses a name it does not declare, and an address holds others. With
   * no table in hand, everything: the API says what it will not take.
   *
   * @param operation - the GET operation's path
   * @param query - the page's query
   * @returns the query to send
   */
  async operationQuery(operation: string, query: Json): Promise<Json> {
    if (!Object.keys(query || {}).length) {
      return query;
    }
    await this.ensureFormTable();
    const declared = this.queryNames && this.queryNames[operation];
    if (!declared) {
      return query;
    }
    const kept: Json = {};
    Object.keys(query).forEach(function (name) {
      if (declared.indexOf(name) >= 0) {
        kept[name] = query[name];
      }
    });
    return kept;
  }

  // --- drawing -------------------------------------------------------------

  /**
   * Builds the translator from language data, and marks the document's
   * language and direction.
   *
   * @param locale - `{ negotiated, catalogs }`
   * @returns nothing
   */
  applyLocale(locale: Json): void {
    this.t = WebMessages.WebTranslator.fromData(locale);
    const root = this.env.document && this.env.document.documentElement;
    if (root && typeof root.setAttribute === 'function') {
      root.setAttribute('lang', this.t.lang);
      root.setAttribute('dir', this.t.dir);
    }
  }

  // A PAGE UNDER A REALM'S PREFIX LINKS INTO THAT REALM:
  // `PortalRuntime.realmLinks()` is `WebPage`'s (#570), inherited.

  /**
   * Puts a page in the document and wires what it carries.
   *
   * @param title - the document's title
   * @param html - the page
   * @returns nothing
   */
  put(title: string, html: string): void {
    const doc = this.env.document;
    // THE REALM'S BRAND (#717, `common/branding.ts`): its name ends the
    // title in place of the service's, and its header — the logo and the
    // name — goes above the page, drawn on every page because the body is
    // replaced on each. Nothing where the shell carries no brand, which is
    // every shell of a realm that set nothing.
    const brand = WebSurface.brandOf(doc.documentElement);
    doc.title = title + ' — ' + (brand.name || 'Iya-STS');
    // THE PAGE FOOTER the shell drew, below every page, framed or bare, in
    // the person's language (`common/web_footer.ts`).
    const footer = WebFooter.drawnIn(doc, this.t);
    WebAnnouncements.across(doc, () => WebSafeDom.render(doc.body,
      PortalRuntime.realmLinks(
      WebSurface.brandHeader(brand) + html, this.prefix) + footer));
    // A page just drawn holds nothing typed (#561's unsaved-changes test).
    this.dirty = false;
    this.drawnAt = this.env.location.pathname + this.env.location.search;
    this.wire();
    this.targetFragment();
  }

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
    this.put(title, PortalShell.bare('<div class="card"><h1>' +
      kit.esc(title) + '</h1><div class="err">' + kit.esc(detail) +
      '</div>' + (more || '') + '<p><a href="' + kit.BASE + '">' +
      (this.t.has('portal.signIn') ? this.t.html('portal.signIn')
                                   : 'Sign in') +
      '</a></p></div>'));
  }

  // A TAB OR A SECTION IS A FRAGMENT: `targetFragment()` is `WebPage`'s
  // (#570), inherited.

  /**
   * Draws the page in hand from its view.
   *
   * @returns nothing
   */
  drawView(): void {
    const v = this.view;
    const nobody = this.nobody || {};
    const ctx = { t: this.t, query: v.query, prefix: this.prefix,
                  origin: this.env.location.origin, me: this.me,
                  locale: this.me ? this.me.locale : nobody.locale,
                  here: this.prefix + this.here(),
                  // The browser's accounts (#561), for a page that acts for
                  // this tab's account and must say which; OFF with the
                  // setting off, when no page draws anything from it.
                  accounts: this.accounts };
    const flash = this.flash || {};
    this.flash = null;
    const body = v.page.render(v.json, ctx);
    if ((v.page.access || 'person') !== 'person') {
      const title = v.page.title ? v.page.title(v.json, ctx) : 'Iya-STS';
      // `bare()` stays path-agnostic: a problem page and "not a page" use
      // it too, and neither is a portal page with documentation (#895).
      this.put(title, PortalShell.bare(
        DocLinks.portalHtml(DocLinks.forPortalPage(v.page.path), this.t) +
        (flash.error ? '<div class="err">' + kit.esc(flash.error) + '</div>'
                     : '') +
        (flash.message ? '<div class="ok">' + kit.esc(flash.message) +
                         '</div>' : '') + body));
      return;
    }
    this.openSection = WebNavSections.initial(this.openSection,
      PortalShell.sectionKeyOf(v.page.path));
    this.put(PortalShell.headingFor(v.page.path, this.t),
      PortalShell.frame(this.me, { active: v.page.path, query: v.query,
        message: flash.message || '', error: flash.error || '',
        cards: body, prefix: this.prefix, t: this.t,
        accounts: this.accounts, subject: this.subject,
        openSection: this.openSection }));
    const typed = this.typed[this.drawnAt];
    delete this.typed[this.drawnAt];
    this.dirty = Typed.put(this.env.document, typed);
    AddsField.names(this.env.document);
    ReasonField.names(this.env.document);
  }

  /**
   * Draws the shell with the note that this page is turned off, and none
   * of the page's controls.
   *
   * @param page - the page the address names
   * @returns nothing
   */
  drawTurnedOff(page: Json): void {
    this.view = null;
    this.openSection = WebNavSections.initial(this.openSection,
      PortalShell.sectionKeyOf(page.path));
    this.put(PortalShell.headingFor(page.path, this.t),
      PortalShell.frame(this.me, { active: page.path, query: {},
        message: '', error: '',
        cards: PortalShell.turnedOff(this.t), prefix: this.prefix, t: this.t,
        accounts: this.accounts, subject: this.subject,
        openSection: this.openSection }));
  }

  /**
   * Draws the page the location names.
   *
   * @returns nothing
   */
  async route(): Promise<void> {
    const path = this.portalPath(this.env.location.pathname) || kit.BASE;
    // THE TWO PAGES TOKENS AND KEYS REPEATED (#2308). The column no
    // longer lists them. The shell answers every `/portal/*` path, so a
    // bookmark would otherwise be "not a page". This runs before
    // sign-in, so the return is the tab that is drawn. `replaceState`,
    // so Back does not land on the old address. The destinations are
    // not keys of `MOVED`. A `replaceState` that did not move the
    // address must not call `route()` again.
    const moved = PortalRuntime.MOVED[path];
    if (moved) {
      const next = this.prefix + moved;
      this.env.history.replaceState(null, '', next);
      const shown = String(this.env.location.pathname || '') +
        String(this.env.location.hash || '');
      if (shown === next) {
        await this.route();
      }
      return;
    }
    if (path === kit.BASE + '/callback') {
      await this.finishSignIn();
      return;
    }
    this.keepTyped(path);
    const query = SpaClient.queryOf(this.env.location.search);
    const page = PortalPages.find(path);
    // Approval tasks, notifications and agent hosts are drawn by
    // this same account-api GET, as CIBA is. A host id is the
    // query. There is no second router.
    const forNobody = page && (page.access || 'person') !== 'person';
    // SIGN IN WITH ANOTHER ACCOUNT, ASKED FROM ANOTHER PAGE (#561): a public
    // page's control links here with `accounts=another`, and the portal's
    // own authorization request asks with `prompt=login`. The marker leaves
    // the address either way; with the setting off it is dropped and the
    // page is today's.
    if (!forNobody && query[WebAccounts.ANOTHER_PARAM] ===
        WebAccounts.ANOTHER_VALUE) {
      delete query[WebAccounts.ANOTHER_PARAM];
      const back = path + kit.queryOf(query) +
        String(this.env.location.hash || '');
      this.env.history.replaceState(null, '', this.prefix + back);
      const list = await WebAccounts.fetchList(this.env, this.prefix);
      if (list.enabled) {
        this.accounts = list;
        await this.signInAnother(back);
        return;
      }
    }
    // THE IDENTITY THIS PAGE IS DRAWN FOR (#561): a switch while it is
    // being fetched leaves it undrawn.
    const identity = this.identity;
    if (!forNobody && !this.accessToken) {
      // THE CONSOLE'S ACCOUNT. The account menu names the person that
      // console is showing as `login_hint`. It wins over this tab's
      // `sts-portal-account`, which can name an account with no live
      // session (STS-AUTHN-0341) while the sign-on cookie is still this
      // person's. An empty value means no hint. The marker leaves the
      // address, the way `accounts=another` does.
      let back = this.here() + String(this.env.location.hash || '');
      if (Object.prototype.hasOwnProperty.call(query, 'login_hint')) {
        const hinted = String(query.login_hint);
        delete query.login_hint;
        back = path + kit.queryOf(query) +
          String(this.env.location.hash || '');
        this.env.history.replaceState(null, '', this.prefix + back);
        await this.beginSignIn(back, { login_hint: hinted });
        return;
      }
      await this.beginSignIn(back);
      return;
    }
    if (forNobody && !this.me) {
      const locale = await this.publicJson('GET', API + '/locale');
      if (locale.status === HttpStatus.OK && locale.json) {
        this.nobody = locale.json;
        this.applyLocale(locale.json.locale);
      }
    }
    if (!forNobody && !this.me) {
      const me = await this.apiJson('GET', API + '/me');
      if (!me) {
        return;
      }
      if (me.status !== HttpStatus.OK || !me.json) {
        this.drawProblem('The portal could not be drawn',
          (me.json && me.json.errors && me.json.errors.join(' ')) ||
          'The account API answered ' + me.status + '.');
        return;
      }
      this.me = me.json;
      this.applyLocale(this.me.locale);
      // WHICH VALUES ARE DRAWN MASKED (ASVS 5.0.0 14.2.6), in this realm:
      // the renderers ask `common/web_mask.ts`, which reads this.
      WebMask.setPolicy(this.me.masking);
      // AN ADMINISTRATOR'S ANNOUNCEMENT (#1086): from now on, in this realm.
      this.startAnnouncements();
      // THE BROWSER'S ACCOUNTS (#561), for the account menu, and the tab's
      // own kept from them; off, nothing is kept and the frame is today's.
      await this.readAccounts(String((this.me.user || {}).username || ''));
      const self = this;
      this.listenForAccounts(function () {
        self.redrawAccountMenu();
      });
      if (identity !== this.identity) {
        return;
      }
    }
    // THE COLUMN'S AGENTS IS THE FIRST TAB THE PERSON HAS (#3272). The
    // address becomes the tab's, so Back does not land here again.
    if (path === AgentTabs.HOME) {
      const first = PortalShell.pageHidden(path, this.me && this.me.offers)
        ? '' : AgentTabs.first(this.me && this.me.offers);
      if (!first) {
        this.drawTurnedOff({ path: path });
        return;
      }
      this.env.history.replaceState(null, '', this.prefix + first);
      if (this.portalPath(this.env.location.pathname) === first) {
        await this.route();
      }
      return;
    }
    if (!page) {
      this.view = null;
      this.put('Not a page', PortalShell.bare('<div class="card"><p>' +
        '<code>' + kit.esc(path) + '</code> is not a page of this portal.' +
        '</p><p><a href="' + kit.BASE + '">' + kit.BASE + '</a></p></div>'));
      return;
    }
    // AN ADMINISTRATOR HID THE PAGE (#2452). The shell stays, and the
    // account API is not asked. A page outside the column is never hidden.
    // `answered()` keeps a posted view from drawing the controls either.
    if (!forNobody && PortalShell.pageHidden(path,
        this.me && this.me.offers)) {
      this.drawTurnedOff(page);
      return;
    }
    // A PAGE DRAWN FROM THE MANAGEMENT API (#607): one object a person
    // owns, read with the owner token.
    const adminPath = page.admin ? page.admin(query) : null;
    if (adminPath) {
      const loaded = await this.ownerJson('GET', adminPath);
      if (!loaded) {
        return;
      }
      this.view = { page: page, query: query, json: { owned: {
        status: loaded.status, answer: loaded.json || {},
        // OWNER_WRITE is held on OWNER_READ's condition (`roles.js`), so an
        // owner's read token says the write scope is one second
        // authorization away (#2168); the write asks for it.
        canWrite: this.ownerMay('owner:write') ||
          this.ownerMay('owner:read'), query: query } } };
      this.drawView();
      return;
    }
    const qs = new URLSearchParams(await this.operationQuery(page.operation,
                                                             query)).toString();
    const target = page.operation + (qs ? '?' + qs : '');
    // AN EMAILED LINK'S TOKEN IS IN THE FRAGMENT (#1454, ASVS 5.0.0 14.2.1), so
    // it is in no address a server or a log sees: it goes in a header.
    const linkToken = new URLSearchParams(
      String(this.env.location.hash || '').replace(/^#/, '')).get('token');
    const linkHeader = linkToken ? { 'X-Link-Token': linkToken } : {};
    const answer = forNobody
      ? await this.publicJson('GET', target, undefined, linkHeader)
      : await this.apiJson('GET', target, undefined,
                           page.linkToken ? linkHeader : undefined);
    if (!answer) {
      return;
    }
    const json = answer.json || {};
    // A STEP-UP the page asked for (`?stepup=`): sign in again with what the
    // answer names, and back to the page without the marker.
    if (json.stepUp) {
      const back = Object.assign({}, query);
      delete back.stepup;
      delete back.gnapstepup;
      await this.beginSignIn(path + kit.queryOf(back), {
        prompt: json.stepUp.prompt || 'login',
        acr_values: json.stepUp.acrValues || '',
        max_age: json.stepUp.maxAge });
      return;
    }
    // A REFUSAL IS SAID whether or not it carries a view to draw the page
    // from (an unknown device code, a lockout) — unless that view draws it
    // itself (`answered()`'s rule).
    const own = json.view && (json.view.refused || json.view.notOffered ||
                              json.view.tooMany);
    if ((answer.status !== HttpStatus.OK || json.ok === false) && !own) {
      this.flash = { error: WebSaid.saidWith(this.t, json) ||
                            'The account API answered ' + answer.status + '.' };
    }
    let drawn = json.view || json;
    // A PAGE OF TABS OVER OTHER PAGES' OPERATIONS (#2053): each composed
    // member is that operation's view, asked with the same token; one that
    // refuses is its refusal, which its tab draws.
    if (page.compose) {
      drawn = Object.assign({}, drawn);
      const members = Object.keys(page.compose);
      for (let i = 0; i < members.length; i++) {
        // A composed list is paged on a parameter of its own (`sshPage`).
        // operationQuery keeps a name only when that GET declares it, so
        // paging one tab does not move another, and a member that takes
        // no page is asked exactly as it was.
        const memberPath = page.compose[members[i]];
        const memberQuery = await this.operationQuery(memberPath, query);
        const memberQs = new URLSearchParams(memberQuery).toString();
        const got = await this.apiJson('GET', memberPath +
          (memberQs ? '?' + memberQs : ''));
        const body = (got && got.json) || {};
        drawn[members[i]] = got && got.status === HttpStatus.OK
          ? (body.view || body) : { ok: false, refused: true };
      }
      if (identity !== this.identity) {
        return;
      }
      // What a post on one tab answered once (an issued SSH certificate),
      // kept across the page being asked again.
      if (this.keptAnswer) {
        drawn[this.keptAnswer.member] = this.keptAnswer.json;
        this.keptAnswer = null;
      }
    }
    this.view = { page: page, query: query, json: drawn };
    this.drawView();
  }

  /**
   * Before another page is drawn: keeps what was typed in a tab of Agents
   * where the next page is one of them too, and forgets all of it where the
   * reader leaves them.
   *
   * @param next - the path of the page to draw
   * @returns nothing
   */
  private keepTyped(next: string): void {
    const from = this.view && this.view.page && this.view.page.path;
    if (next !== AgentTabs.HOME && !AgentTabs.of(next)) {
      this.typed = {};
    } else if (this.dirty && AgentTabs.of(from) && this.drawnAt !==
        this.env.location.pathname + this.env.location.search) {
      this.typed[this.drawnAt] = Typed.keep(this.env.document);
    }
  }

  /**
   * Goes to a portal path, adding it to the history.
   *
   * @param to - the path and query under the realm, `/portal/...`
   * @returns nothing
   */
  async go(to: string): Promise<void> {
    this.env.history.pushState(null, '', this.prefix + to);
    await this.open();
  }

  // --- forms and links -----------------------------------------------------

  // A form's fields as an object is `formFields()`, `WebPage`'s (#570).

  /**
   * Sends a POST form to the operation that mirrors it, and draws what it
   * answered.
   *
   * @param form - the form
   * @param submitter - the button pressed, if any
   * @returns nothing
   */
  async submit(form: Json, submitter: Json): Promise<void> {
    // The act under way, for a sign-in that interrupts it (`leaveInAct()`).
    this.pressedAct = WebPageState.labelOf(submitter);
    this.pressedForm = form;
    try {
      await this.sendForm(form, submitter);
    } finally {
      this.pressedAct = null;
      this.pressedForm = null;
    }
  }

  /**
   * Sends a form to its operation and draws what it answered, `submit()`'s
   * work.
   *
   * @param form - the form
   * @param submitter - the button that was pressed, if any
   * @returns nothing
   */
  async sendForm(form: Json, submitter: Json): Promise<void> {
    // A FORM ON AN OWNER'S PAGE (#607) goes to the management API operation
    // it names, with the owner token, and the page is drawn again with what
    // it answered.
    const adminOp = form.getAttribute && form.getAttribute('data-admin');
    if (adminOp) {
      await this.submitOwned(String(adminOp), this.formFields(form,
                                                              submitter));
      return;
    }
    const posted = (submitter && submitter.getAttribute &&
                    submitter.getAttribute('formaction')) ||
                   form.getAttribute('action') || this.here();
    const target = new URL(posted, this.env.location.href);
    const path = this.portalPath(target.pathname);
    const fields = this.formFields(form, submitter);
    target.searchParams.forEach(function (value: string, name: string) {
      fields[name] = value;
    });
    PortalRuntime.typedFields(form, fields);
    if (!await this.ensureFormTable()) {
      this.flash = { error: 'The account API could not be reached.' };
      this.drawView();
      return;
    }
    const op = path ? this.formTable['POST ' + path] : null;
    if (!op) {
      this.flash = { error: 'This control has no /account-api operation (' +
        (path || target.pathname) + '), so the portal refuses it rather ' +
        'than guess.' };
      if (this.view) {
        this.drawView();
      }
      return;
    }
    const forNobody = op.access !== 'person';
    const windowed = !forNobody && form.getAttribute('data-step') ===
      'window';
    const answer = forNobody ? await this.publicJson('POST', op.path, fields)
      : (windowed ? await this.sendInWindow(op.path, fields)
        : await this.apiJson('POST', op.path, fields));
    if (!answer) {
      return;
    }
    // THE FRAME'S PHOTO (#719). `me` is read once per sign-in, so a photo saved
    // or removed would not show beside the name until a reload; the operation
    // says what it now is. Reading `me` again would start its listeners again.
    if (answer.json && typeof answer.json.photo === 'string' && this.me &&
        this.me.user) {
      this.me.user.photo = answer.json.photo;
    }
    await this.answered(path, answer);
  }

  // THE GUIDANCE'S REPORT (#961). The same post `submit()` would make — the
  // operation that mirrors the form, the form's own fields, the DPoP proof
  // `apiJson()` adds — and then nothing is drawn. `submit()` always calls
  // `answered()`, which replaces the document when the body carries a view
  // and asks for the page again when it does not; either one erases the
  // guidance `offerFallback()` has just shown in place. A missing table or
  // operation is not said either: a flash and a redraw would take the
  // guidance away, which is the failure this exists to stop. A `web_` module
  // logs nothing, so a fetch that throws is held the same way.
  /**
   * Posts a form's finish and does not draw what it answered.
   *
   * @param form - the ceremony's form
   * @param body - the fields that replace the form's, the credential
   * @returns nothing
   */
  async reportForm(form: Json, body: Json): Promise<void> {
    if (!form || !form.getAttribute) {
      return;
    }
    const posted = form.getAttribute('action') || this.here();
    let target: Json = null;
    try {
      target = new URL(posted, this.env.location.href);
    } catch {
      // A web_ module logs nothing. Drawing the bad address would replace
      // the guidance the ceremony has just shown (#961).
      return;
    }
    const path = this.portalPath(target.pathname);
    const fields = this.formFields(form, null);
    target.searchParams.forEach(function (value: string, name: string): void {
      fields[name] = value;
    });
    const over = body && typeof body === 'object' ? body : {};
    Object.keys(over).forEach(function (name: string): void {
      fields[name] = over[name];
    });
    let ready = false;
    try {
      ready = await this.ensureFormTable();
    } catch {
      // The guidance stays. Saying that the table could not be read would
      // redraw the page, and this bundle has no logger.
      return;
    }
    if (!ready) {
      return;
    }
    const table = this.formTable;
    const op = path && table ? table['POST ' + path] : null;
    if (!op) {
      return;
    }
    const forNobody = op.access !== 'person';
    try {
      const answer = forNobody
        ? await this.publicJson('POST', op.path, fields)
        : await this.apiJson('POST', op.path, fields);
      if (!answer) {
        return;
      }
      // Not `answered()` (#961). The finish recorded the refusal. Drawing
      // it, or asking for the page again, replaces the classical retry.
    } catch {
      // The post failed. The guidance is the page the person is looking at;
      // a web_ module cannot log, and must not draw over it.
      return;
    }
  }

  /**
   * Sends an owner's form to the management API (#607) and draws the page
   * again, with the answer's message — and a secret it answered once, said
   * once — or its errors.
   *
   * @param path - `/admin-api/<kind>/<action>`
   * @param fields - the form's fields
   * @returns nothing
   */
  async submitOwned(path: string, fields: Json): Promise<void> {
    // A field named `fields.<attribute>` is one of an update's attributes,
    // and `lines.<attribute>` one whose values are a box's lines.
    const body: Json = {};
    Object.keys(fields).forEach(function (name: string) {
      const value = fields[name];
      const each = /^(fields|lines)\.(.+)$/.exec(name);
      if (!each) {
        body[name] = value;
        return;
      }
      body.fields = body.fields || {};
      body.fields[each[2]] = each[1] === 'lines'
        ? String(value || '').split(/\r?\n/).map(function (line: string) {
          return line.trim();
        }).filter(Boolean)
        : value;
    });
    const answer = await this.ownerJson('POST', path, body);
    if (!answer) {
      return;
    }
    const json = answer.json || {};
    const secret = json.clientSecret || json.client_secret ||
                   (json.secret && json.secret.value) || '';
    this.flash = json.ok === false || answer.status >= HttpStatus.BAD_REQUEST
      ? { error: (json.errors || []).join(' ') ||
                 this.t.text('portalOwned.edit.refused',
                             { status: answer.status }) }
      : { message: String(json.message ||
                          this.t.text('portalOwned.edit.saved')) +
                   (secret ? ' ' + this.t.text('portalOwned.edit.secretOnce',
                                               { secret: String(secret) })
                           : '') };
    await this.route();
  }

  // WHAT AN ACT ANSWERED, AND WHAT IS DRAWN FOR IT — the conventions every
  // operation of `/account-api` keeps (`account-api/CLAUDE.md`):
  //   * `files`: each saved, as the page's download did.
  //   * `location`: another site (a claim source's sign-in) — the window goes,
  //     or, with `leaving`, the leaving notice asks first (#2588).
  //   * `stepUp`: sign in again with what it names, back to this page.
  //   * `view`: the page drawn from it, in place — a secret shown once never
  //     reaches a URL or the history.
  //   * `go`: another portal page, with the message.
  //   * otherwise the page asked again, with `message` or the `errors`.
  /**
   * Draws what an act answered.
   *
   * @param path - the portal path the form was on
   * @param answer - `{ status, json }`
   * @returns nothing
   */
  async answered(path: string | null, answer: Json): Promise<void> {
    const json = answer.json || { ok: answer.status < HttpStatus.BAD_REQUEST };
    // A PAGE AN ADMINISTRATOR HAS HIDDEN (#2452) does not draw the view a
    // post just answered. The shell says the page is turned off.
    const hiddenPage = path ? PortalPages.find(path) : null;
    const nobody = hiddenPage && (hiddenPage.access || 'person') !==
      'person';
    if (!nobody && path && PortalShell.pageHidden(path,
        this.me && this.me.offers)) {
      if (hiddenPage) {
        this.drawTurnedOff(hiddenPage);
      }
      return;
    }
    // A VIEW THAT DRAWS ITS OWN REFUSAL — a link page's one sentence, the
    // forgotten-password form when reset is not offered or the rate limit
    // was met — says so (`refused`, `notOffered`, `tooMany`), and the
    // refusal is not drawn a second time above it.
    const v = json.view || {};
    const ownRefusal = !!(v.refused || v.notOffered || v.tooMany);
    const said = json.ok === false
      ? (ownRefusal ? {} : { error: WebSaid.saidWith(this.t, json) ||
                                    'Refused (' + answer.status + ').' })
      : { message: String(json.message || '') };
    if (Array.isArray(json.files) && json.files.length) {
      const self = this;
      json.files.forEach(function (one: Json) {
        self.saveBase64(String(one.name), String(one.mime ||
                        'application/octet-stream'), String(one.base64));
      });
    }
    // A HOP THAT LEAVES, WHERE THE REALM ASKS FIRST (#2588, ASVS 5.0.0
    // 3.7.3): a connected account's or a claim source's provider is
    // outside this service, so the server marks the answer `leaving`
    // while `security.protocolLeavingNotice` is on, and the page asks in
    // the dialog its own outside links use instead of going. GNAP's page
    // does the same (`common/web_surface.ts`, #2518).
    if (json.location && json.leaving === true) {
      WebLeaving.show(this.env, this.t, String(json.location), '');
      return;
    }
    if (json.location) {
      this.env.location.assign(String(json.location));
      return;
    }
    if (json.stepUp) {
      await this.leaveInAct(this.here() +
                            String(this.env.location.hash || ''), {
        prompt: json.stepUp.prompt || 'login',
        acr_values: json.stepUp.acrValues || '',
        max_age: json.stepUp.maxAge });
      return;
    }
    if (json.signedOut) {
      this.signOut();
      return;
    }
    // A FORM ON A PAGE OF TABS (#2053) posts to the page whose operation
    // its tab is drawn from, and its answer goes back into that tab's
    // member: the page, its address and its fragment stay.
    const holder = this.view && this.view.page && this.view.page.members;
    if (holder && path && Object.prototype.hasOwnProperty.call(holder,
                                                               path)) {
      const member = holder[path];
      this.flash = said;
      if (json.view) {
        this.view = { page: this.view.page, query: this.view.query,
          json: member === ''
            ? Object.assign({}, this.view.json, json.view)
            : Object.assign({}, this.view.json, { [member]: json.view }) };
        this.drawView();
        this.showFresh();
        return;
      }
      this.keptAnswer = json.ok === false ? null
        : { member: member + 'Answer', json: json };
      await this.route();
      return;
    }
    if (json.view) {
      const page = path ? PortalPages.find(path) : null;
      const row = page || (this.view && this.view.page);
      if (row) {
        this.view = { page: row, query: this.view && this.view.page === row
          ? this.view.query : {}, json: json.view };
        this.flash = said;
        this.drawView();
        this.showFresh();
        return;
      }
    }
    this.flash = said;
    if (json.go) {
      // What was typed was sent.
      this.dirty = this.dirty && json.ok === false;
      await this.go(String(json.go));
      return;
    }
    // A refused form of the Agents tabs is drawn again with what it held.
    if (json.ok === false && AgentTabs.of(this.view && this.view.page &&
                                          this.view.page.path)) {
      this.typed[this.drawnAt] = Typed.keep(this.env.document);
    }
    await this.route();
  }

  // WHAT AN ACT ANSWERED ONCE IS BROUGHT INTO VIEW (#671). A page drawn
  // again keeps the window where it was, which is right for everything but
  // what a Generate just answered: the person is looking at the button, and
  // the files are the one thing on the page that will not come back. Their
  // downloads sit in the certificate's row (`tr.fresh-row`), so the TABLE
  // holding that row is scrolled to the top of the window — its header says
  // what the row is — and a `.fresh` block alone is scrolled to where there
  // is no row. A page with neither is left where it was.
  /**
   * Scrolls what an act answered once into view, if anything was drawn.
   *
   * @returns nothing
   */
  showFresh(): void {
    const doc = this.env.document;
    if (!doc || !doc.querySelector) {
      return;
    }
    const row = doc.querySelector('tr.fresh-row');
    const target = (row && row.closest ? row.closest('table') : row) ||
                   doc.querySelector('.fresh');
    if (target && target.scrollIntoView) {
      target.scrollIntoView({ block: 'start' });
    }
  }

  // `saveBase64()` is `WebPage`'s (#570), inherited.

  /**
   * Follows a link in place when it is a portal page of this origin.
   *
   * @param event - the click
   * @returns nothing
   */
  onClick(event: Json): void {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey ||
        event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    // THE MENU BUTTON (#2466): shown only on a phone, and it is not a link.
    if (PortalShell.toggleMenu(event.target)) {
      event.preventDefault();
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
    let el = event.target;
    while (el && el.tagName !== 'A') {
      el = el.parentElement;
    }
    if (!el || el.target === '_blank' || el.hasAttribute('download')) {
      return;
    }
    const url = new URL(el.getAttribute('href') || '', this.env.location.href);
    const path = url.origin === this.env.location.origin
      ? this.portalPath(url.pathname) : null;
    if (!path || path === kit.BASE + '/callback') {
      return;
    }
    event.preventDefault();
    if (url.pathname === this.env.location.pathname &&
        url.search === this.env.location.search && url.hash) {
      this.env.location.hash = url.hash;
      return;
    }
    this.go(path + url.search + url.hash);
  }

  /**
   * Handles a submitted form: the sign-out, a GET form's navigation, or an
   * act.
   *
   * @param event - the submit event
   * @returns nothing
   */
  onSubmit(event: Json): void {
    const form = event.target;
    const target = new URL(form.getAttribute('action') || this.here(),
                           this.env.location.href);
    const path = target.origin === this.env.location.origin
      ? this.portalPath(target.pathname) : null;
    // A FORM THAT IS NOT THE PORTAL'S — the language chooser at
    // `/authn/language`, the wider sign-out at `/logout` — is the browser's.
    if (!path) {
      return;
    }
    event.preventDefault();
    if (path === PortalShell.SIGNOUT_PATH) {
      this.signOut();
      return;
    }
    const method = String(form.getAttribute('method') || 'get').toLowerCase();
    if (method !== 'post') {
      const fields = this.formFields(form, null);
      this.go(path + kit.queryOf(fields) + target.hash);
      return;
    }
    this.submit(form, event.submitter || null);
  }

  // SIGNING OUT ends the tokens here and the sign-on session they came from:
  // the protocol-independent sign-out ends the session, and every token
  // issued on it stops working (`account_api.ts`'s session check).
  /**
   * Signs out.
   *
   * @returns nothing
   */
  // THE ANNOUNCEMENT BANNER (#1086), `common/web_announcements.ts` as the
  // console and reports run it. Through `sendOnce()`, never `apiJson()`: a
  // poll in the background must not begin a sign-in.
  /**
   * Starts collecting announcements for the person's realm.
   *
   * @returns nothing
   */
  startAnnouncements(): void {
    if (this.announcements) {
      this.announcements.stop();
    }
    const self = this;
    this.announcements = new WebAnnouncements(this.env, {
      ask: function (since: number): Promise<Json> {
        return self.sendOnce('GET', self.url(API + '/announcements' +
          (since ? '?since=' + encodeURIComponent(String(since)) : '')))
          .then(function (res: Json) {
            return res && typeof res.json === 'function' &&
                   res.status === HttpStatus.OK ? res.json() : null;
          });
      },
      heading: this.t.text('portal.announcement.heading'),
      closeLabel: this.t.text('portal.announcement.close'),
      attention: function (one: Json): void {
        self.attend(one);
      }
    });
    this.announcements.start();
  }

  /**
   * Something waits for the person, or was answered (#3322). The page it is
   * on is drawn again if they are looking at it and have typed nothing;
   * anywhere else a banner says so and links to it.
   *
   * @param one - `{ kind, state, path }`
   */
  attend(one: Json): void {
    const banner = this.announcements;
    const kind = String((one && one.kind) || '');
    const path = this.prefix + kit.BASE + String((one && one.path) || '');
    if (!banner) {
      return;
    }
    banner.clear(kind);
    const here = String(this.drawnAt || '').split('?')[0];
    if (here === path && !this.dirty) {
      this.route().catch(function (): null {
        // The page stays as it was; its own Refresh still works.
        return null;
      });
      return;
    }
    if (one.state === 'waiting') {
      banner.show(this.t.text('portal.attention.message', { value: kind }), {
        name: kind, heading: this.t.text('portal.attention.heading'),
        href: path, label: this.t.text('portal.attention.open') });
    }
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
    this.ownerToken = '';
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
  // SWITCHING ACCOUNTS IN THIS TAB (#561), the console's arrangement
  // (`admin-ui/web_runtime.ts`, *Switching accounts in this tab*): ask first
  // over a form typed in, abort what is in flight (`endIdentity()`), discard
  // every view and token (`discardViews()`), and sign in naming the account
  // and the subject the answer must be for. `/account-api` and the owner's
  // `/admin-api` still decide from the token's own subject; nothing here is
  // a boundary.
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
    return !!win.confirm(this.t.has('portal.accounts.unsaved')
      ? this.t.text('portal.accounts.unsaved')
      : 'This page has changes that have not been saved. Switch account ' +
        'anyway? They will be lost.');
  }

  /**
   * Discards every view and token this tab holds for the account it was.
   *
   * @returns nothing
   */
  discardViews(): void {
    if (this.announcements) {
      this.announcements.stop();
      this.announcements = null;
    }
    this.me = null;
    this.nobody = null;
    this.formTable = null;
    this.queryNames = null;
    this.transactionByCall = null;
    this.view = null;
    this.typed = {};
    this.flash = null;
    this.ownerToken = '';
    this.ownerExpiresAt = 0;
    this.ownerScopes = [];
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
    const back = this.here() + String(this.env.location.hash || '');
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
   * @param returnTo - where to land after; this page where left out
   * @returns nothing
   */
  async signInAnother(returnTo?: string): Promise<void> {
    if (!this.confirmLeave()) {
      return;
    }
    const back = returnTo || this.here() + String(this.env.location.hash ||
                                                  '');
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
      ? doc.getElementById(PortalShell.ACCOUNTS_ID) : null;
    if (el) {
      WebSafeDom.render(el,
        PortalRuntime.realmLinks(
        PortalShell.accountItems(this.accounts, this.subject, this.t),
        this.prefix));
    }
  }

  // THE COPY BUTTONS (`/portal/copy.js` until #568): drawn hidden, so the
  // box beside them is the mechanism where they cannot work; revealed here,
  // and a click writes the text to the clipboard.
  /**
   * Wires the page drawn: the copy buttons and the WebAuthn ceremony.
   *
   * @returns nothing
   */
  wire(): void {
    const doc = this.env.document;
    const self = this;
    const nav = this.env.navigator;
    const buttons = doc.querySelectorAll
      ? doc.querySelectorAll('button[data-copy], button[data-copy-from]') : [];
    for (let i = 0; i < buttons.length; i++) {
      const button = buttons[i];
      button.hidden = false;
      button.addEventListener('click', function (event: Json) {
        if (event && event.preventDefault) {
          event.preventDefault();
        }
        const from = button.getAttribute('data-copy-from');
        const source = from ? doc.getElementById(from) : null;
        const text = source ? String(source.value || source.textContent || '')
                            : String(button.getAttribute('data-copy') || '');
        // THE CONSOLE'S FALLBACK, AND THEN WORDS (#2220): without
        // `navigator.clipboard`, or refused by it, a selected text area and
        // `execCommand('copy')`; the button says in the page's language
        // whether it copied, so a failure is not silent.
        WebClipboard.copyFrom(doc, nav, self.t, button, text);
      });
    }
    PortalWebAuthn.wire(doc, this.env.window || {}, function (form: Json) {
      self.submit(form, null);
    }, function (form: Json, body: Json): void {
      // Not submit() (#961). submit() draws the answer, and the guidance
      // shown in place would be replaced by the page the finish returns.
      const posted = self.reportForm(form, body);
      if (posted && typeof posted.then === 'function') {
        posted.then(function (): void {
          return undefined;
        }, function (): void {
          // reportForm holds its own failures. Still not drawn.
          return undefined;
        });
      }
    }, this.t);
    PortalRuntime.wireDependentSelects(doc);
    // The Overview's profile photo (#719): choosing a file draws the preview.
    PhotoPicker.wire(doc, this.env.window || {}, this.t);
    // The PIV enrolment's PEM boxes (#2294): a chosen file is checked in
    // the browser and put in its box only when it is the PEM it takes.
    PemFile.wire(doc, this.t);
    // The PIV tab's certificates (#2302) open the console's details dialog,
    // asked through this runtime's own token.
    PivCertificateDialog.wire(doc, function (path: string) {
      return self.apiJson('GET', path);
    }, this.t, String((this.env.location && this.env.location.pathname) ||
                      '/portal/tokens-and-keys'));
    // An SSH user certificate is not X.509. Its dialog reads the row.
    SshCertificateDialog.wire(doc, this.t);
    // `/portal/delegate`'s search (2026-10-20): asked through this
    // runtime's own token, its answers drawn in place.
    const find = function (path: string): Promise<Json> {
      return self.apiJson('GET', path);
    };
    DelegatePages.wire(doc, this.env.window || {}, find, this.t);
    PeopleField.wire(doc, this.env.window || {}, find, this.t);
    GroupField.wire(doc, this.env.window || {}, find, this.t);
    AddsField.wire(doc);
    ReasonField.wire(doc);
  }

  // A LIST WHOSE OPTIONS FOLLOW A CHOICE (2026-10-16, `/portal/wallet`'s
  // signing algorithm): a `<select data-depends-on="NAME">` shows only the
  // options whose `data-for` names the checked value of the radios called
  // NAME, and selects the one whose `data-default-for` names it. A hidden
  // option is disabled too, so it is never sent; the page draws the first
  // choice's already, so a browser without this script sends a right value.
  /**
   * Wires every `select[data-depends-on]` in the document to its radios.
   *
   * @param doc - the document
   * @returns nothing
   */
  static wireDependentSelects(doc: Json): void {
    const selects = doc && doc.querySelectorAll
      ? doc.querySelectorAll('select[data-depends-on]') : [];
    for (let i = 0; i < selects.length; i++) {
      const select = selects[i];
      const name = String(select.getAttribute('data-depends-on') || '');
      const radios = doc.querySelectorAll('input[type="radio"][name="' +
                                          name.replace(/"/g, '') + '"]');
      const follow = function (value: string): void {
        const options = select.options || [];
        for (let j = 0; j < options.length; j++) {
          const option = options[j];
          const listed = String(option.getAttribute('data-for') || '')
            .split(' ').indexOf(value) >= 0;
          option.hidden = !listed;
          option.disabled = !listed;
          if (listed && String(option.getAttribute('data-default-for') || '')
            .split(' ').indexOf(value) >= 0) {
            select.value = option.value;
          }
        }
      };
      for (let k = 0; k < radios.length; k++) {
        const radio = radios[k];
        radio.addEventListener('change', function () {
          if (radio.checked) {
            follow(String(radio.value));
          }
        });
      }
    }
  }

  // A NAVIGATION SECTION OPENED OR CLOSED (#1229): the console's rule
  // (`common/web_nav_sections.ts`'s `toggled()`). Opening one records it and
  // closes any other; closing the one recorded forgets it; a `toggle` from
  // anything but a section of the column changes nothing.
  /**
   * Records the navigation section opened, and closes the others.
   *
   * @param target - the element a `toggle` event was fired at
   * @returns nothing
   */
  onNavToggle(target: Json): void {
    this.openSection = WebNavSections.toggled(this.env.document,
      PortalShell.OPEN_SECTIONS, target, this.openSection);
  }

  /**
   * Starts the portal: wires the document and draws the first page.
   *
   * @returns nothing
   */
  async start(): Promise<void> {
    // NO WEBCRYPTO, NO SIGN-IN (#2143): one sentence, and nothing else.
    if (SpaClient.webCryptoMissing(this.env)) {
      const words = await this.noWebCryptoWords('portal');
      this.t = words.t;
      this.drawProblem(words.title, words.text,
                       SpaClient.browserSupportHtml(words.t));
      return;
    }
    // NO SESSION STORAGE, NO SIGN-IN (#2220): the same, in its words.
    if (SpaClient.sessionStorageMissing(this.env)) {
      const words = await this.noStorageWords('portal');
      this.t = words.t;
      this.drawProblem(words.title, words.text,
                       SpaClient.browserSupportHtml(words.t));
      return;
    }
    const self = this;
    // THE LEAVING NOTICE (ASVS 5.0.0 3.7.3): a link to a site outside this
    // service asks first (`common/web_leaving.ts`).
    WebLeaving.install(this.env, function (): Json {
      return self.t;
    }, function (): string {
      // WHOSE "DON'T ASK AGAIN" IT READS AND KEEPS (#2982): the ID Token's
      // `sub` this page signed in with, '' before it has.
      return self.subject;
    });
    // A MASKED VALUE'S SHOW (ASVS 5.0.0 14.2.6): the person's own data, so
    // it is shown at once and nothing is recorded.
    WebMask.install(this.env, function (): Json {
      return self.t;
    });
    this.env.document.addEventListener('click', function (event: Json) {
      self.onClick(event);
    });
    this.env.document.addEventListener('submit', function (event: Json) {
      self.onSubmit(event);
    });
    // A NAVIGATION SECTION OPENED OR CLOSED (#1229): `toggle` does not
    // bubble, so it is caught on the way down.
    this.env.document.addEventListener('toggle', function (event: Json) {
      self.onNavToggle(event && event.target);
    }, true);
    // A FORM TYPED IN (#561): a switch asks before it is lost.
    const typed = function (event: Json) {
      if (event && event.target && event.target.form) {
        self.dirty = true;
      }
    };
    this.env.document.addEventListener('input', typed);
    this.env.document.addEventListener('change', typed);
    if (this.env.window) {
      this.env.window.addEventListener('popstate', function () {
        // A FRAGMENT'S OWN NAVIGATION changes neither path nor query, and
        // the browser has already shown its target.
        if (self.env.location.pathname + self.env.location.search ===
            self.drawnAt) {
          return;
        }
        self.prefix = PortalRuntime.prefixOf(self.env.location.pathname);
        self.open();
      });
    }
    await this.open();
  }
}

export = PortalRuntime;
