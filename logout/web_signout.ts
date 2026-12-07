// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_signout.ts
//
// ---------------------------------------------------------------------------
// THE SIGN-OUT'S RUNTIME (#577, 2026-10-12).
//
// `logout/signout-spa.js`, served at `/logout/signout.js`, is built from
// this: the public surfaces' runtime (`common/web_surface.ts`) over the
// sign-out's page table (`web_signout_pages.ts`), with what a sign-out needs
// beyond a form sent as JSON:
//
//   * THE CSRF BINDING (rcbj's decision 2 on #571): the act carries
//     `X-CSRF-Token` — the `csrf` the page's view answered, the token of the
//     browser's `sts_session` cookie — and `Content-Type: application/json`;
//     the browser adds the `Origin` (`authn/authn_api.ts` checks all three).
//   * WHICH OPERATION THE FORMS ARE: the one the API's index says mirrors
//     `POST /logout`, and a page with none refuses rather than guess.
//   * NOTHING TICKED ENDS NOTHING, as the page says under the button: the
//     ticked-items button with no box ticked sends nothing. (An act with an
//     empty selection is a GLOBAL sign-out — the JSON door's documented
//     default — so the page keeps its own promise here.)
//   * THE RESULT: where the act answers the signed-out document's `form`,
//     it is POSTED AS A NAVIGATION, so that document — the Front-Channel
//     Logout iframes, the cleanup images, the LogoutRequest links and the
//     partner sign-outs, under its own policy — is the browser's page, as it
//     was; where it answers a `view`, the result is drawn in place.
//   * A TRANSACTION IDENTIFIER (#2447), only when `GET /authn-api` marks
//     the call. No sign-out operation is marked, so the act is today's
//     request. The page does not pass the cookie session id and does not
//     invent a `jti`.
//
// `signout-spa.js` and never `signout.js` on disk, the name a compiled
// server module beside it would have.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// Its browser objects arrive in `env`.
// ---------------------------------------------------------------------------

import WebSurface = require('../common/web_surface');
import SignoutPages = require('./web_signout_pages');
import WebTransactions = require('../common/web_transactions');

type Json = any;

declare const HTMLFormElement: any;

/**
 * The sign-out's runtime.
 */
class SignoutSurface extends WebSurface {
  /**
   * Makes the runtime.
   *
   * @param env - the browser's objects
   */
  constructor(env: Json) {
    super(env, { base: '/logout', api: '/authn-api',
                 pages: SignoutPages.PAGES, namespaces: ['logout'],
                 brand: '' });
  }

  // The index's operations, once `GET /authn-api` has been read.
  indexRows: Json[] | null = null;
  // Which calls redeem an identifier (#2447). Null until the index has
  // been read; an empty object means it was read and nothing is protected.
  transactionByCall: Json = null;

  /**
   * The operation table, and which calls redeem an identifier, from one
   * read of `GET /authn-api`. A failed read leaves both unset.
   *
   * @returns whether the table is in hand
   */
  async ensureFormTable(): Promise<boolean> {
    if (this.formTable) {
      return true;
    }
    let rows = this.indexRows;
    if (!rows) {
      const index = await this.publicJson('GET', '/authn-api');
      if (index.status !== 200 || !index.json) {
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
   * Sends the act: JSON, with the page's CSRF token. A call the index
   * marks as redeeming an identifier asks for one first (#2447). No
   * sign-out operation is marked, so the act stays today's request,
   * including when the service cannot be reached.
   *
   * @param path - the operation's path
   * @param body - the act's fields
   * @returns `{ status, json }`
   */
  async send(path: string, body: Json): Promise<Json> {
    await this.ensureTransactions();
    const spec = this.transactionSpec(path);
    if (spec) {
      return this.sendProtected(path, body, spec);
    }
    try {
      return await this.dispatch(path, body);
    } catch (e) {
      // THE SERVICE COULD NOT BE REACHED (#731): the act was never answered,
      // so nothing is known to have been signed out — and a page that said
      // nothing, the act's rejection unhandled, left the person to assume
      // it had been. It is a refusal drawn over the page, in the page's
      // language (#2006), and the page and the account control are left as
      // they were (nothing changed, so nothing is announced).
      return { status: 0, json: { ok: false, errors: [
        'The service could not be reached, so nothing was signed out. ' +
        'Check the connection and try again.'],
        messages: [{ key: 'refusals.logout.unreachable' }] } };
    }
  }

  /**
   * One POST, JSON, with the page's CSRF token. A transaction identifier,
   * when one is passed, is sent with it. Create and status are unmarked,
   * so they come through here and do not ask for another identifier.
   *
   * @param path - the operation's path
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
        index = await this.publicJson('GET', '/authn-api');
      } catch (e) {
        // The index did not come back. The act goes on unmarked, and
        // the next act tries again.
        return;
      }
      if (!index || index.status !== 200 || !index.json) {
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
      const answer = await this.dispatch('/authn-api/transactions/status',
        { statusHandle: handle });
      return answer && answer.status === 200 && answer.json &&
        answer.json.ok === true ? answer.json : null;
    } catch (e) {
      // The status ask is how a lost call is described. Its own failure
      // is unknown, never another throw the page did not make.
      return null;
    }
  }

  /**
   * One protected sign-out call (#2447). Creates an identifier, sends it
   * on that one call, and returns `{ status, json }` as `send` always
   * has. No sign-out operation is marked, so this is unused until one is.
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
   * Sends one of the page's two forms to the operation that mirrors
   * `POST /logout`, and draws what it answered.
   *
   * @param form - the form
   * @param submitter - the button pressed, if any
   * @returns nothing
   */
  async submit(form: Json, submitter: Json): Promise<void> {
    const fields = this.formFields(form, submitter);
    // THE ACCOUNT STEP (#561): which account to sign out, or every one.
    if (form.getAttribute && form.getAttribute('data-sts-step') ===
        'accounts') {
      await this.chooseAccount(fields);
      return;
    }
    const select = fields.select === undefined ? []
      : [].concat(fields.select);
    if (fields.scope === 'selected' && !select.length) {
      this.flash = { error: this.refusal('refusals.logout.nothingTicked', {},
        'Nothing is ticked, so nothing was ended.') };
      this.redraw();
      return;
    }
    if (!await this.ensureFormTable()) {
      this.flash = { error: this.refusal('refusals.web.unreachable', {},
        'The service\'s API could not be reached.') };
      this.redraw();
      return;
    }
    const op = this.formTable['POST /logout'];
    if (!op) {
      this.flash = { error: this.refusal('refusals.web.noOperation',
        { control: '/logout' }, 'This control has no API operation ' +
        '(/logout), so the page refuses it rather than guess.') };
      this.redraw();
      return;
    }
    const body: Json = { scope: fields.scope === 'global' ? 'global'
                                                          : 'selected' };
    if (body.scope === 'selected') {
      body.select = select;
    }
    if (fields.username) {
      body.username = String(fields.username);
    }
    if (fields.account) {
      body.account = String(fields.account);
    }
    await this.signedOut(await this.send(String(op.path), body));
  }

  /**
   * Sends the account step's choice (#561): one account goes to that
   * person's inventory, drawn in place; every account is signed out, and
   * its result followed as the act's is.
   *
   * @param fields - the step's fields
   * @returns nothing
   */
  async chooseAccount(fields: Json): Promise<void> {
    if (!fields.account) {
      this.flash = { error: this.refusal('refusals.logout.chooseAccount', {},
        'Choose an account, or every account.') };
      this.redraw();
      return;
    }
    if (!await this.ensureFormTable()) {
      this.flash = { error: this.refusal('refusals.web.unreachable', {},
        'The service\'s API could not be reached.') };
      this.redraw();
      return;
    }
    const op = this.formTable['POST /logout/accounts'];
    if (!op) {
      this.flash = { error: this.refusal('refusals.web.noOperation',
        { control: '/logout/accounts' }, 'This control has no API ' +
        'operation (/logout/accounts), so the page refuses it rather than ' +
        'guess.') };
      this.redraw();
      return;
    }
    const answer = await this.send(String(op.path),
                                   { account: String(fields.account) });
    const json = answer.json;
    if (json && json.ok && json.next === 'inventory' && json.location) {
      await this.go(String(json.location));
      return;
    }
    if (json && !json.ok && json.view) {
      this.flash = { error: this.said(json) };
      this.view = { page: (this.view && this.view.page) ||
                          this.find('/logout'),
                    query: {}, json: json.view };
      this.drawView();
      return;
    }
    await this.signedOut(answer);
  }

  /**
   * Follows the act's answer: the signed-out document as a navigation, the
   * result drawn in place, or the refusal over the page.
   *
   * @param answer - `{ status, json }`
   * @returns nothing
   */
  async signedOut(answer: Json): Promise<void> {
    const json = answer.json;
    if (json && json.ok && json.form) {
      this.sendForm(json.form);
      return;
    }
    if (json && json.ok && json.view) {
      const page = (this.view && this.view.page) || this.find('/logout');
      this.view = { page: page, query: {}, json: json.view };
      this.drawView();
      return;
    }
    // A REFUSAL WITH A VIEW (#1577): ending another session needs a recent
    // sign-in, and the view says where to sign in again, so the page draws
    // that rather than leaving the person a sentence over the old page. Every
    // other refusal is still drawn over the page it came from.
    if (json && !json.ok && json.view &&
        json.view.state === 'reauthenticate') {
      this.flash = { error: this.said(json) };
      this.view = { page: (this.view && this.view.page) ||
                          this.find('/logout'),
                    query: {}, json: json.view };
      this.drawView();
      return;
    }
    this.flash = { error: (json && this.said(json)) ||
                          this.answeredStatus(answer.status) };
    this.redraw();
  }

  /**
   * Posts the signed-out document's form as a navigation: its method, its
   * address and its fields, natively — the document is the browser's page,
   * not this surface's to draw.
   *
   * @param form - `{ method, action, fields }`
   * @returns nothing
   */
  sendForm(form: Json): void {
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
    HTMLFormElement.prototype.submit.call(el);
  }

  /**
   * Follows a link in place, except one marked `data-sts-navigate`: the way
   * back from a page with nobody on it, which the server answers by sending
   * the browser to sign in first.
   *
   * @param event - the click
   * @returns nothing
   */
  onClick(event: Json): void {
    let el = event.target;
    while (el && el.tagName !== 'A') {
      el = el.parentElement;
    }
    if (el && el.getAttribute && el.getAttribute('data-sts-navigate')) {
      return;
    }
    super.onClick(event);
  }
}

declare const window: any;
declare const document: any;

// NOT WHERE THE BROWSER CHECK SAID THIS BROWSER FALLS SHORT (#2220): its
// notice is the page.
if (typeof window !== 'undefined' && typeof document !== 'undefined' &&
    !SignoutSurface.browserFellShort(document)) {
  new SignoutSurface({
    fetch: window.fetch.bind(window), location: window.location,
    history: window.history, document: document,
    navigator: window.navigator, window: window
  }).start();
}

export = SignoutSurface;
