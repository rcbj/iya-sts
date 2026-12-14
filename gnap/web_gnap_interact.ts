// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_gnap_interact.ts
//
// ---------------------------------------------------------------------------
// THE GNAP INTERACTION SURFACE'S RUNTIME (#578, 2026-10-12).
//
// `gnap/gnap-interaction-spa.js`, served at `/gnap/interaction.js`, is built
// from this. It is the public surfaces' runtime (`common/web_surface.ts`)
// over GNAP's page table (`web_gnap_interact_pages.ts`), with what these
// pages need beyond it:
//
//   * PAGES ADDRESSED BY A HANDLE: the approval page is
//     `/gnap/approve/{id}`, the id an RFC 9635 section 4 interaction handle;
//     its view is asked of `/gnap-api/approve/{id}`.
//   * PAGES THE SHELL CARRIES: a refused start link, a decision made on the
//     approval page's GET (a cancelled sign-in, a remembered approval) and
//     a request sent to the person it names are the shell with the page's
//     state in `data-sts-state` (`gnap_interact.ts`, `sendShell()`), drawn
//     from it and never fetched — the state exists only on that response.
//   * BACK TO THE PAGE: where a view or an act answers `next: page`, the
//     approval page's GET has a redirect to answer first (the sign-in
//     screen, a step-up, a remembered approval's finish), and the browser
//     loads it.
//   * THE CSRF BINDING (#571's three, `gnap_interact.ts`'s `bound()`): every
//     act carries `X-CSRF-Token` — the `csrf` the page's view answered, the
//     token of the browser's `sts_session` cookie — and `Content-Type:
//     application/json`; the browser adds the `Origin`.
//   * THE ANSWER of an act: `location` — the client's finish URI with
//     `hash` and `interact_ref`, or the page again — is followed; a `view`
//     (`done`, or a refusal that ends the page) is drawn in place; anything
//     else draws the page again with the sentence over it.
//   * A TRANSACTION IDENTIFIER (#2447), only when `GET /gnap-api` marks
//     the call. The user-code and approval acts are not marked, so they
//     stay today's request. The page does not pass the cookie session id
//     and does not invent a `jti`.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// Its browser objects arrive in `env`.
// ---------------------------------------------------------------------------

import WebSurface = require('../common/web_surface');
import WebPage = require('../common/web_page');
import WebTransactions = require('../common/web_transactions');
import GnapInteractPages = require('./web_gnap_interact_pages');
import HttpStatus = require('../common/http_status');

type Json = any;

/**
 * The GNAP interaction surface's runtime.
 */
class GnapInteractSurface extends WebSurface {
  // The person's own language, where an answer or the shell carried it.
  protected own: Json;

  /**
   * Makes the runtime.
   *
   * @param env - the browser's objects
   */
  constructor(env: Json) {
    super(env, { base: '/gnap', api: '/gnap-api',
                 pages: GnapInteractPages.PAGES as Json,
                 namespaces: ['gnap'],
                 frame: GnapInteractPages.frame, brand: '' });
    this.own = undefined;
  }

  /**
   * The page row for a path, a handle in it or not.
   *
   * @param path - the surface's path
   * @returns the row, or null
   */
  find(path: string): Json {
    const found = GnapInteractPages.match(path);
    return found ? found.row : null;
  }

  /**
   * The state the shell carried, or null where it carried none or it does
   * not read.
   *
   * @param env - the browser's objects
   * @returns `{ view, preferredLanguage? }`, or null
   */
  static embeddedState(env: Json): Json {
    const text = WebPage.attribute(env, 'data-sts-state');
    if (!text) {
      return null;
    }
    try {
      const state = JSON.parse(text);
      return state && typeof state === 'object' && state.view ? state : null;
    } catch (e) {
      // Not JSON: the page says it could not be drawn.
      return null;
    }
  }

  /**
   * Draws the page the location names: from the shell's state where it
   * carried one, otherwise from its operation's answer.
   *
   * @returns nothing
   */
  async route(): Promise<void> {
    const path = this.surfacePath(this.env.location.pathname) ||
      this.options.base;
    const query = WebPage.queryOf(this.env.location.search);
    const found = GnapInteractPages.match(path);
    const state = GnapInteractSurface.embeddedState(this.env);
    if (state) {
      this.own = state.preferredLanguage;
      this.t = await this.i18n.load({ uiLocales: query.ui_locales || '',
                                      own: this.own });
      this.lastAnswer = state;
      this.view = { page: found ? found.row : this.options.pages[0],
                    query: query, json: state.view };
      this.drawView();
      return;
    }
    this.t = await this.i18n.load({ uiLocales: query.ui_locales || '' });
    if (!found || found.row.embedded) {
      this.view = null;
      this.drawProblem(found
        ? this.refusal('refusals.web.notDrawnTitle', {},
                       'This page could not be drawn')
        : this.refusal('refusals.web.notAPageTitle', {}, 'Not a page'),
        found ? this.refusal('refusals.web.noState', {},
                             'The service sent no state for it.')
              : this.refusal('refusals.web.notAPage', { path: path },
                             path + ' is not a page here.'));
      return;
    }
    const answer = await this.publicJson('GET',
                                         found.row.operation(query, found.id));
    const json = answer.json;
    if (!json) {
      this.view = null;
      this.drawProblem(this.refusal('refusals.web.notDrawnTitle', {},
                                    'This page could not be drawn'),
        this.refusal('refusals.web.answeredNoJson',
                     { status: String(answer.status) },
                     'The service answered ' + answer.status +
                     ' with no JSON.'));
      return;
    }
    // THE PAGE'S GET HAS SOMETHING TO ANSWER FIRST: the browser loads it.
    if (json.location) {
      this.env.location.assign(String(json.location));
      return;
    }
    if ((answer.status !== HttpStatus.OK || json.ok === false) && !json.view) {
      this.view = null;
      this.drawProblem(this.refusal('refusals.web.notDrawnTitle', {},
                                    'This page could not be drawn'),
        this.said(json) || this.answeredStatus(answer.status));
      return;
    }
    if (json.preferredLanguage && json.preferredLanguage.value) {
      this.own = json.preferredLanguage;
      this.t = await this.i18n.load({ uiLocales: query.ui_locales || '',
                                      own: this.own });
    }
    this.lastAnswer = json;
    this.view = { page: found.row, query: query, json: json.view };
    this.drawView();
  }

  /**
   * Draws the page in hand; a refusal's view says its own sentence, so an
   * act's is not said over it a second time.
   *
   * @returns nothing
   */
  drawView(): void {
    if (this.view && this.view.json && this.view.json.kind === 'problem') {
      this.flash = null;
    }
    super.drawView();
  }

  /**
   * Draws the page in hand again in the language just chosen — from the
   * view in hand, which a decision drawn in place has no operation to
   * fetch again from.
   *
   * @returns nothing
   */
  redraw(): void {
    if (!this.view) {
      this.route();
      return;
    }
    const self = this;
    const query = WebPage.queryOf(this.env.location.search);
    this.i18n.load({ uiLocales: query.ui_locales || '', own: this.own })
      .then(function (t: Json) {
        self.t = t;
        self.drawView();
        return t;
      }, function () {
        // The catalogs could not be read: the page stays as it is.
        self.drawView();
      });
  }

  // The index's operations, once `GET /gnap-api` has been read.
  indexRows: Json[] | null = null;
  // Which calls redeem an identifier (#2447). Null until the index has
  // been read; an empty object means it was read and nothing is protected.
  transactionByCall: Json = null;

  /**
   * The operation table, and which calls redeem an identifier, from one
   * read of `GET /gnap-api`. A failed read leaves both unset. A fetch
   * that throws is still thrown, as the parent table's read is.
   *
   * @returns whether the table is in hand
   */
  async ensureFormTable(): Promise<boolean> {
    if (this.formTable) {
      return true;
    }
    let rows = this.indexRows;
    if (!rows) {
      const index = await this.publicJson('GET', this.options.api);
      if (index.status !== HttpStatus.OK || !index.json) {
        return false;
      }
      rows = index.json.operations || [];
      this.indexRows = rows;
    }
    const table: Json = {};
    (rows || []).forEach(function (op: Json) {
      if (op.mirrors) {
        table[op.mirrors] = op;
      }
    });
    this.formTable = table;
    if (!this.transactionByCall) {
      this.noteTransactions(rows);
    }
    return true;
  }

  /**
   * Sends an act: JSON, with the page's CSRF token. A call the index
   * marks as redeeming an identifier asks for one first (#2447). Until
   * that index is loaded, and for every operation it does not mark, the
   * call is today's request, and a fetch that throws still rejects.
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
    const headers: Json = {
      'Accept': 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf
    };
    if (transactionId) {
      headers['Iya-Transaction-ID'] = transactionId;
    }
    const res = await this.env.fetch(this.url(path), {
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
   * The API path: no scheme, host, query or hash, and without this
   * realm's prefix. Index paths keep `{id}`; a call has already filled it.
   *
   * @param target - the path or absolute URL
   * @returns the path
   */
  apiPath(target: string): string {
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
    const clean = this.apiPath(path);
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
   * Records which operations redeem an identifier.
   *
   * @param rows - the index's operations
   * @returns nothing
   */
  noteTransactions(rows: Json): void {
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
        index = await this.publicJson('GET', this.options.api);
      } catch (e) {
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
    this.noteTransactions(rows);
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
      const answer = await this.dispatch('/gnap-api/transactions/status',
        { statusHandle: handle });
      return answer && answer.status === HttpStatus.OK && answer.json &&
        answer.json.ok === true ? answer.json : null;
    } catch (e) {
      // The status ask is how a lost call is described. Its own failure
      // is unknown, never another throw the page did not make.
      return null;
    }
  }

  /**
   * One protected interaction call (#2447). Creates an identifier, sends
   * it on that one call, and returns `{ status, json }` as `send` always
   * has. The pages do not call a protected operation.
   *
   * @param path - the operation's path
   * @param body - the act's fields
   * @param spec - `{ operationId, type }`
   * @returns `{ status, json }`
   */
  async sendProtected(path: string, body: Json, spec: Json): Promise<Json> {
    const created = await this.dispatch('/gnap-api/transactions', {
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
      } catch (e) {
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
   * Sends a form of this surface to the operation the API's index says
   * mirrors it — the user code, or the approval's answer — and draws what
   * it answered.
   *
   * @param form - the form
   * @param submitter - the button pressed, if any
   * @returns nothing
   */
  async submit(form: Json, submitter: Json): Promise<void> {
    const target = new URL(form.getAttribute('action') || this.here(),
                           this.env.location.href);
    const path = this.surfacePath(target.pathname) || '';
    const found = GnapInteractPages.match(path);
    const mirrors = found ? 'POST ' + found.row.path.replace(':id', '{id}')
                          : '';
    if (!await this.ensureFormTable()) {
      this.flash = { error: this.refusal('refusals.web.unreachable', {},
        'The service\'s API could not be reached.') };
      this.redraw();
      return;
    }
    const op = mirrors ? this.formTable[mirrors] : null;
    if (!op || found.row.embedded) {
      this.flash = { error: this.refusal('refusals.web.noOperation',
        { control: path }, 'This control has no API operation (' + path +
        '), so the page refuses it rather than guess.') };
      this.redraw();
      return;
    }
    const fields = this.formFields(form, submitter);
    const body = found.row.path === '/gnap/code'
      ? { code: fields.code } : fields;
    const answer = await this.send(String(op.path)
      .replace('{id}', encodeURIComponent(found.id)), body);
    // A refusal that leaves the page standing (a stale token, a raised
    // limit) draws it again from a fresh view, with the sentence over it.
    await this.answered(path, answer);
  }
}

declare const window: any;
declare const document: any;

// NOT WHERE THE BROWSER CHECK SAID THIS BROWSER FALLS SHORT (#2220): its
// notice is the page.
if (typeof window !== 'undefined' && typeof document !== 'undefined' &&
    !GnapInteractSurface.browserFellShort(document)) {
  new GnapInteractSurface({
    fetch: window.fetch.bind(window), location: window.location,
    history: window.history, document: document,
    navigator: window.navigator, window: window
  }).start();
}

export = GnapInteractSurface;
