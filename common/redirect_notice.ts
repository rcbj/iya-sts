// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: redirect_notice.ts
//
// ---------------------------------------------------------------------------
// A PROTOCOL REDIRECT THAT LEAVES THIS SERVICE ASKS FIRST (ASVS 5.0.0
// 3.7.3, #2518).
//
// A link on the portal, the console, the reports application and the front
// page already asks (`common/web_leaving.ts`). A hop a protocol requires
// did not: the browser was sent, or a form posted itself, to a registered
// relying party or a federation partner with no notice and no cancel. The
// requirement is a notification and a way to cancel when the person is
// taken to an address this service does not control.
//
// THE NOTICE IS THIS RESPONSE. The redirect or the form already holds the
// registered destination, so the page shows that address and Continue is a
// link or the form's own button. Nothing is delivered until Continue.
// There is no route that takes an address and points at it: that would be
// an open redirector one parameter away, which is the reason the link
// notice has none either.
//
// WHEN IT HOLDS. `security.protocolLeavingNotice` is on (product's default,
// development's is off, so a suite that follows a 302 keeps following it,
// and an operator can turn it off for a product conformance run) AND the
// request is a browser's top-level navigation (`Sec-Fetch-Dest: document`,
// or `Sec-Fetch-Mode: navigate` with no destination) AND the address is
// outside this service. A relative path (`/` but not `//`) and an origin
// of this response's own base or of `LeavingNotice.ownOrigins()` leave at
// once. A program that sends no `Sec-Fetch-*` — the test client, curl, a
// conformance runner that is not a browser — is sent on either way. An
// iframe, including a front-channel logout frame, is not the person's
// navigation and is not held.
//
// It does NOT reuse the link notice's trusted-host switch. That list is
// the outbound gate, and a protocol hop is a registered party, not a host
// the realm dials. The default is that every outside address asks.
//
// Continue's href is the address as it was built, query and fragment
// included, except `javascript:`, `data:` and `vbscript:` (leading
// controls stripped before the scheme check, and the parsed URL rejected
// again). One of those is shown as text, with Cancel only. Cancel is a
// link on this service, the home page unless the caller names another
// (federation's index). The full address is not logged at info: it carries
// the code. This is not a failure, so it has no error code.
//
// WHO ASKS (#2588 swept the tree for the rest): OAuth's redirects, form
// post and post-logout return, SAML 2.0 and 1.1, WS-Federation, the
// federation hand-offs and sign-out, `/launch`, GNAP's finish, the
// OpenID4VP / SIOPv2 verifier's `form_post` completion page and UMA's
// claims redirect. A hop a static page's script follows from a JSON
// answer cannot be held here, because the request is a fetch: the answer
// carries `leaving: true` when `enabled()` and `leaves()` say so, and the
// page shows the link notice's dialog (GNAP's `/gnap-api`, and the
// portal's connected accounts and claim sources through `/account-api`).
// A new hop to an outside address is routed through one of the two.
//
// A CONTINUE CAN BE REMEMBERED (#2982, rcbj 2026-12-19: "Remember this
// decision for each user / session"). While `security.leavingNoticeRemember`
// is on (the default in both modes) and the request belongs to a signed-in
// sign-on session, the notice offers to keep the destination's ORIGIN —
// scheme, host and port, never a path and never a wildcard — so a later
// hop of this session to that origin is not held. Only a Continue is kept;
// Cancel is a link and records nothing, because a remembered Cancel would
// make the next hop silently dead.
//
//   * WHERE IT IS KEPT: on the sign-on session record, `leavingRemembered`,
//     at most `CommonProperties.LEAVING_REMEMBER_CAP` origins, the oldest
//     dropped. The session is the realm's and the person's, so the list is
//     per realm, per person and per session with no store of its own: it
//     goes when the session ends or is signed out, and a second person in
//     the same browser has a session of their own. Two nodes' copies are
//     merged as a union (`mergeRemembered()`, called by
//     `Authn.mergeSessionRows()`), so two remembers at once both stay. No
//     visitor without a session is offered the box: there is nothing to
//     keep it on, and nothing is kept in a cookie instead.
//   * HOW A PAGE WITH NO SCRIPT LEARNS THE BOX WAS TICKED: Continue posts to
//     `POST /authn/leaving` (`answerContinue()`, registered by `authn.ts`)
//     with a TICKET: the destination and its kind, MACed under the CSRF key
//     (`cluster_secrets`'s `csrf`, under its own purpose string) over the
//     realm, the session id and an expiry
//     (`CommonProperties.LEAVING_TICKET_TTL_S`). It is not an open
//     redirector: only this process can mint a ticket, for this session,
//     for an address it was about to send the browser to anyway; a post
//     from another site is refused before the ticket is read.
//   * A REDIRECT HOP (`send()`) draws the box beside Continue in one form;
//     the route records the origin when it is ticked and answers 303 to the
//     address, ticked or not.
//   * A PARTNER'S FORM (a SAML or WS-Federation response, `form_post`, a
//     federation hand-off) cannot carry the box: a box inside the form
//     would be posted to the partner, and with no script nothing can move
//     it out at submit time. Those pages get a second button instead,
//     "Continue, and do not ask again for <origin>", whose `formaction`
//     names the route with the ticket in its query; the route records and
//     answers 307, so the browser posts the partner exactly the fields the
//     form always held. `rememberControl()` draws it, given the form's id.
//   * THE EXCEPTIONS STAY. A remembered origin only stops `holds()` from
//     holding; what the hop is, and whether it is allowed at all, is still
//     the protocol's decision. Turning the setting off asks again at once,
//     because nothing kept is read while it is off.
//
// A LIBRARY (rule 3). It registers nothing. `helpers`, `config` and
// `leaving_notice` at load; `app`, `page_locale`, `realms`, `crypto`,
// `cors` and the cluster's secrets inside the methods that use them, so a
// protocol module required early does not pull the page stack into its
// own load; and `authn` is never required at all (`sessionModule()`).
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');
import LeavingNotice = require('./leaving_notice');
import Html = require('./html');
import HttpStatus = require('./http_status');
import CommonProperties = require('./properties');
import errorCodes = require('./error_codes');

const { log } = helpers;

/**
 * One held navigation: the address, and where Cancel stays.
 */
interface NoticeOpts {
  url: string;
  cancel?: string;
}

/**
 * A verified Continue ticket: where it goes, and how the route sends the
 * browser there (`go`, a 303; `post`, a 307 that re-posts the form).
 */
interface ContinueTicket {
  ok: boolean;
  url?: string;
  kind?: string;
  code?: string;
}

/**
 * The page a protocol hop stops on before it leaves this service.
 */
class RedirectNotice {
  static readonly SETTING = 'security.protocolLeavingNotice';
  static readonly REMEMBER_SETTING = 'security.leavingNoticeRemember';
  static readonly REMEMBERED_FIELD = 'leavingRemembered';
  static readonly CONTINUE_PATH = '/authn/leaving';
  static readonly TICKET_FIELD = 't';
  static readonly REMEMBER_FIELD = 'remember';
  static readonly TICKET_PURPOSE = 'sts-leaving-continue';
  static readonly KINDS = ['go', 'post'];
  static readonly UNSAFE = /^(javascript|data|vbscript)$/i;
  static readonly STYLE = 'body{font-family:system-ui,sans-serif;' +
    'margin:2rem;max-width:40rem;color:#222}code{font-family:' +
    'ui-monospace,Menlo,monospace;font-size:.85rem;background:#f4f4f8;' +
    'padding:.1rem .25rem;border-radius:3px;word-break:break-all}' +
    'a{margin-right:1rem}button{font:inherit;padding:.4rem .9rem;' +
    'margin-right:1rem}';

  /**
   * Whether the setting is on in the ambient realm.
   *
   * @returns true when a qualifying navigation should stop
   */
  static enabled(): boolean {
    log.debug("Entering RedirectNotice.enabled().");
    const out = config.value(RedirectNotice.SETTING) === true;
    log.debug("Leaving RedirectNotice.enabled(). " + out);
    return out;
  }

  /**
   * Whether the request is a browser's top-level document navigation.
   * An iframe, an image and a client that sends no `Sec-Fetch-*` are not.
   *
   * @param req - the request
   * @returns true for a document navigation
   */
  static browserDocument(req: any): boolean {
    log.debug("Entering RedirectNotice.browserDocument().");
    const headers = (req && req.headers) || {};
    const dest = String(headers['sec-fetch-dest'] || '').toLowerCase();
    const mode = String(headers['sec-fetch-mode'] || '').toLowerCase();
    let out = false;
    if (dest === 'document') {
      out = true;
    } else if (mode === 'navigate' && dest === '') {
      out = true;
    }
    log.debug("Leaving RedirectNotice.browserDocument(). " + out);
    return out;
  }

  /**
   * Whether an address is outside this service. A relative path is not.
   * A scheme other than http(s), and an http(s) origin that is not this
   * response's own base and not one of this service's origins, is.
   *
   * @param req - the request, for its own base
   * @param url - the address
   * @returns true when the address is outside
   */
  static leaves(req: any, url: unknown): boolean {
    log.debug("Entering RedirectNotice.leaves().");
    const raw = String(url == null ? '' : url).trim();
    let out = false;
    // A PATH IS `/` AND THEN NEITHER SLASH. A browser reads `/\host` as
    // `//host`, another origin, and so does `/` followed by a tab or a
    // newline and a slash, which it strips. Either is judged as an address.
    const second = raw.replace(/^\/[\t\n\r]*/, '').charAt(0);
    const path = raw.charAt(0) === '/' && second !== '/' && second !== '\\';
    if (raw && !path) {
      try {
        const parsed = new URL(raw);
        const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
        if (scheme === 'http' || scheme === 'https') {
          out = !RedirectNotice.here(req, parsed.origin.toLowerCase());
        } else {
          out = true;
        }
      } catch (e) {
        // Not a URL this process can place. A browser is asked, and
        // Continue is withheld when the href would not be safe.
        log.debug("Caught in RedirectNotice.leaves(): " +
                  ((e && e.message) || e));
        out = true;
      }
    }
    log.debug("Leaving RedirectNotice.leaves(). " + out);
    return out;
  }

  /**
   * Whether an origin is this response's own base or one of this
   * service's other origins.
   *
   * @param req - the request
   * @param origin - a lower-case origin
   * @returns true when the origin is this service's
   */
  static here(req: any, origin: string): boolean {
    log.debug("Entering RedirectNotice.here().");
    let page = '';
    try {
      page = LeavingNotice.originOf(helpers.baseUrlOf(req));
    } catch (e) {
      // A request a test built by hand has no listener. The configured
      // bases below are then the whole of "here".
      log.debug("Caught in RedirectNotice.here(): " +
                ((e && e.message) || e));
      page = '';
    }
    let out = false;
    if (page && page === origin) {
      out = true;
    } else if (LeavingNotice.ownOrigins().indexOf(origin) >= 0) {
      out = true;
    }
    log.debug("Leaving RedirectNotice.here(). " + out);
    return out;
  }

  /**
   * Whether this response should stop instead of leaving.
   *
   * @param req - the request
   * @param url - the address the hop would go to
   * @returns true when the notice is sent
   */
  static holds(req: any, url: unknown): boolean {
    log.debug("Entering RedirectNotice.holds().");
    // The session is read last: only a hop that would be held asks it.
    const out = RedirectNotice.enabled() &&
      RedirectNotice.browserDocument(req) &&
      RedirectNotice.leaves(req, url) &&
      !RedirectNotice.remembered(req, url);
    log.debug("Leaving RedirectNotice.holds(). " + out);
    return out;
  }

  /**
   * The scheme of an address, before a slash or a query, or ''.
   *
   * @param raw - the address, leading controls already removed
   * @returns the scheme, or ''
   */
  static schemeOf(raw: string): string {
    log.debug("Entering RedirectNotice.schemeOf().");
    const colon = raw.indexOf(':');
    const slash = raw.search(/[/?#]/);
    let out = '';
    if (colon > 0 && (slash < 0 || colon < slash)) {
      out = raw.slice(0, colon);
    }
    log.debug("Leaving RedirectNotice.schemeOf().");
    return out;
  }

  /**
   * The href Continue may use. The address as it was built, except a
   * `javascript:`, `data:` or `vbscript:` URL, which is not a link.
   *
   * @param url - the address
   * @returns the href, or '' when it must be shown as text only
   */
  static continueHref(url: string): string {
    log.debug("Entering RedirectNotice.continueHref().");
    const raw = String(url || '').replace(/^[\u0000-\u0020]+/, '');
    if (!raw || RedirectNotice.UNSAFE.test(RedirectNotice.schemeOf(raw))) {
      log.debug("Leaving RedirectNotice.continueHref(). Unsafe.");
      return '';
    }
    try {
      const parsed = new URL(raw);
      const scheme = parsed.protocol.replace(/:$/, '');
      if (RedirectNotice.UNSAFE.test(scheme)) {
        log.debug("Leaving RedirectNotice.continueHref(). Parsed unsafe.");
        return '';
      }
    } catch (e) {
      // A relative address needs no parse. An absolute one that does
      // not parse is not offered as a link.
      log.debug("Caught in RedirectNotice.continueHref(): " +
                ((e && e.message) || e));
      if (RedirectNotice.schemeOf(raw)) {
        log.debug("Leaving RedirectNotice.continueHref(). Unparsed.");
        return '';
      }
    }
    log.debug("Leaving RedirectNotice.continueHref(). A link.");
    return raw;
  }

  /**
   * The host of an address, for a debug line. Never the whole URL.
   *
   * @param url - the address
   * @returns the host, or ''
   */
  static hostOf(url: string): string {
    log.debug("Entering RedirectNotice.hostOf().");
    let out = '';
    try {
      out = new URL(String(url || '')).host;
    } catch (e) {
      log.debug("Caught in RedirectNotice.hostOf(): " +
                ((e && e.message) || e));
      out = '';
    }
    log.debug("Leaving RedirectNotice.hostOf().");
    return out;
  }

  /**
   * Where Cancel stays when a caller does not name a page: this realm's
   * front door.
   *
   * @returns the path
   */
  static home(): string {
    log.debug("Entering RedirectNotice.home().");
    const realms = require('./realms');
    const out = String(realms.currentPrefix() || '') + '/';
    log.debug("Leaving RedirectNotice.home().");
    return out;
  }

  /**
   * A Cancel link, outside any form, for a page that already waits.
   *
   * @param t - the page's translator
   * @param cancel - where Cancel stays; the front door when omitted
   * @returns the markup
   */
  static cancelMarkup(t: any, cancel?: string): string {
    log.debug("Entering RedirectNotice.cancelMarkup().");
    const href = cancel || RedirectNotice.home();
    const out = '<p><a href="' + Html.esc(href) + '">' +
      t.html('handoff.common.leaving.cancel') + '</a></p>';
    log.debug("Leaving RedirectNotice.cancelMarkup().");
    return out;
  }

  /**
   * Whether a Continue may be remembered in the ambient realm.
   *
   * @returns true while `security.leavingNoticeRemember` is on
   */
  static rememberOn(): boolean {
    log.debug("Entering RedirectNotice.rememberOn().");
    const out = config.value(RedirectNotice.REMEMBER_SETTING) === true;
    log.debug("Leaving RedirectNotice.rememberOn(). " + out);
    return out;
  }

  // THE SESSION MODULE IS FOUND, NEVER LOADED. `authn/authn` is the
  // process's whole sign-in stack; every process that serves a request
  // has loaded it (`common/protocol_stack.ts`), and a protocol module
  // tested on its own has not, and must not start it to draw a notice.
  // So it is looked up in `require.cache` (`registration_gate.ts` finds
  // the directory the same way), and a process without it has no session
  // and offers no box.
  /**
   * The loaded session module, or null where this process has not loaded
   * it.
   *
   * @returns `authn/authn`'s exports, or null
   */
  static sessionModule(): any {
    log.debug("Entering RedirectNotice.sessionModule().");
    let out: any = null;
    try {
      const held = require.cache[require.resolve('../authn/authn')];
      out = held && held.loaded ? held.exports : null;
    } catch (e) {
      // Not resolvable here (a tree without the module): no sessions.
      log.debug("Caught in RedirectNotice.sessionModule(): " +
                ((e && e.message) || e));
      out = null;
    }
    log.debug("Leaving RedirectNotice.sessionModule(). " + !!out);
    return out;
  }

  /**
   * The signed-in sign-on session a request belongs to, or null: no
   * session, an arrival nobody signed in to, or no session module loaded.
   *
   * @param req - the request
   * @returns the session row, or null
   */
  static signedInSession(req: any): any {
    log.debug("Entering RedirectNotice.signedInSession().");
    let session: any = null;
    const authn = RedirectNotice.sessionModule();
    if (authn && req && req.headers) {
      try {
        session = authn.sessionOf(req);
      } catch (e) {
        // No session module here, or it could not answer: no session, so
        // nothing is remembered and every outside hop asks.
        log.debug("Caught in RedirectNotice.signedInSession(): " +
                  ((e && e.message) || e));
        session = null;
      }
    }
    const out = session && session.id && session.user &&
      session.authenticated !== false ? session : null;
    log.debug("Leaving RedirectNotice.signedInSession(). " + !!out);
    return out;
  }

  /**
   * An address's origin as it is remembered: an http(s) origin, lower
   * case, or '' for anything else.
   *
   * @param url - the address
   * @returns the origin, or ''
   */
  static originKey(url: unknown): string {
    log.debug("Entering RedirectNotice.originKey().");
    const origin = LeavingNotice.originOf(url);
    const out = /^https?:\/\//.test(origin) ? origin : '';
    log.debug("Leaving RedirectNotice.originKey().");
    return out;
  }

  /**
   * The origins a session keeps, as a clean list: strings that are http(s)
   * origins, each once, at most the cap, the newest last.
   *
   * @param list - what the row holds
   * @returns the origins
   */
  static cleanRemembered(list: unknown): string[] {
    log.debug("Entering RedirectNotice.cleanRemembered().");
    const out: string[] = [];
    (Array.isArray(list) ? list : []).forEach(function (one: unknown): void {
      const origin = RedirectNotice.originKey(one);
      if (origin && origin === String(one) && out.indexOf(origin) < 0) {
        out.push(origin);
      }
    });
    const capped = out.slice(-CommonProperties.LEAVING_REMEMBER_CAP);
    log.debug("Leaving RedirectNotice.cleanRemembered(). " + capped.length);
    return capped;
  }

  /**
   * Two nodes' copies of a session's remembered origins, merged: a union,
   * the base's order first, at most the cap. A Continue remembered at
   * either node stays remembered.
   *
   * @param base - the copy the merge keeps as its base
   * @param other - the other copy
   * @returns the merged list
   */
  static mergeRemembered(base: unknown, other: unknown): string[] {
    log.debug("Entering RedirectNotice.mergeRemembered().");
    const out = RedirectNotice.cleanRemembered(
      RedirectNotice.cleanRemembered(base).concat(
        RedirectNotice.cleanRemembered(other)));
    log.debug("Leaving RedirectNotice.mergeRemembered(). " + out.length);
    return out;
  }

  /**
   * Whether the request's session has remembered the address's origin,
   * while remembering is on.
   *
   * @param req - the request
   * @param url - the address the hop would go to
   * @returns true when the hop should not be held
   */
  static remembered(req: any, url: unknown): boolean {
    log.debug("Entering RedirectNotice.remembered().");
    let out = false;
    const origin = RedirectNotice.originKey(url);
    if (origin && RedirectNotice.rememberOn()) {
      const session = RedirectNotice.signedInSession(req);
      out = !!session && RedirectNotice.cleanRemembered(
        session[RedirectNotice.REMEMBERED_FIELD]).indexOf(origin) >= 0;
    }
    log.debug("Leaving RedirectNotice.remembered(). " + out);
    return out;
  }

  /**
   * Keeps an origin on a session, the newest last, the oldest dropped past
   * the cap, and writes the row back so every node sees it.
   *
   * @param session - the signed-in session
   * @param origin - the origin
   * @returns true when the row was written back
   */
  static remember(session: any, origin: string): boolean {
    log.debug("Entering RedirectNotice.remember().");
    const key = RedirectNotice.originKey(origin);
    if (!session || !key) {
      log.debug("Leaving RedirectNotice.remember(). Nothing to keep.");
      return false;
    }
    const list = RedirectNotice.cleanRemembered(
      session[RedirectNotice.REMEMBERED_FIELD]).filter(
      function (one: string): boolean {
        return one !== key;
      });
    list.push(key);
    session[RedirectNotice.REMEMBERED_FIELD] =
      RedirectNotice.cleanRemembered(list);
    let out = false;
    try {
      const authn = RedirectNotice.sessionModule();
      out = !!authn && authn.noteSessionChanged(session) === true;
    } catch (e) {
      // The row is changed in this process either way; another node sees
      // it once the session is next written, and until then asks.
      log.debug("Caught in RedirectNotice.remember(): " +
                ((e && e.message) || e));
      out = false;
    }
    log.debug("Leaving RedirectNotice.remember(). " + out);
    return out;
  }

  /**
   * A ticket's MAC under one key.
   *
   * @param key - the key
   * @param realm - the realm id
   * @param sid - the session id
   * @param payload - the ticket's payload, as sent
   * @returns the MAC, base64url
   */
  static ticketMac(key: unknown, realm: string, sid: string,
                   payload: string): string {
    log.debug("Entering RedirectNotice.ticketMac().");
    const stsCrypto = require('./crypto');
    const out = String(stsCrypto.hmac('sha256', key,
      RedirectNotice.TICKET_PURPOSE + '\n' + realm + '\n' + sid + '\n' +
      payload, 'base64url'));
    log.debug("Leaving RedirectNotice.ticketMac().");
    return out;
  }

  /**
   * A Continue ticket for this request's session, or '' when there is no
   * signed-in session or the address is not one Continue may follow.
   *
   * @param req - the request
   * @param url - the address
   * @param kind - `go` (a 303) or `post` (a 307 that re-posts a form)
   * @returns the ticket
   */
  static ticketFor(req: any, url: string, kind: string): string {
    log.debug("Entering RedirectNotice.ticketFor().");
    const session = RedirectNotice.signedInSession(req);
    const href = RedirectNotice.continueHref(url);
    if (!session || !href || !RedirectNotice.originKey(href) ||
        RedirectNotice.KINDS.indexOf(kind) < 0) {
      log.debug("Leaving RedirectNotice.ticketFor(). None.");
      return '';
    }
    const realms = require('./realms');
    const clusterSecrets = require('../cluster/cluster_secrets');
    const payload = Buffer.from(JSON.stringify({
      d: href, k: kind,
      e: Math.floor(Date.now() / 1000) +
        CommonProperties.LEAVING_TICKET_TTL_S
    }), 'utf8').toString('base64url');
    const out = payload + '.' + RedirectNotice.ticketMac(
      clusterSecrets.get('csrf'), String(realms.currentId() || ''),
      String(session.id), payload);
    log.debug("Leaving RedirectNotice.ticketFor().");
    return out;
  }

  /**
   * Reads a Continue ticket for this request's session: its MAC under any
   * key a verifier accepts, its expiry, and the address it names.
   *
   * @param session - the request's signed-in session
   * @param ticket - the ticket as posted
   * @returns the address and kind, or the code of the refusal
   */
  static readTicket(session: any, ticket: unknown): ContinueTicket {
    log.debug("Entering RedirectNotice.readTicket().");
    const refused = { ok: false, code: 'STS-AUTHN-0645' };
    const text = String(ticket == null ? '' : ticket);
    const dot = text.indexOf('.');
    if (!session || dot <= 0 || text.length > 65536) {
      log.debug("Leaving RedirectNotice.readTicket(). Malformed.");
      return refused;
    }
    const payload = text.slice(0, dot);
    const mac = text.slice(dot + 1);
    const realms = require('./realms');
    const stsCrypto = require('./crypto');
    const clusterSecrets = require('../cluster/cluster_secrets');
    // UNDER ANY KEY A VERIFIER ACCEPTS, `WebSecurity.checkCsrf()`'s rule:
    // a notice drawn just before a rotation still continues after it.
    const keys = typeof clusterSecrets.keys === 'function'
      ? clusterSecrets.keys('csrf') : [clusterSecrets.get('csrf')];
    const realm = String(realms.currentId() || '');
    const same = keys.some(function (key: unknown): boolean {
      return stsCrypto.constantTimeEquals(mac, RedirectNotice.ticketMac(
        key, realm, String(session.id), payload));
    });
    if (!same) {
      log.debug("Leaving RedirectNotice.readTicket(). Not this session's.");
      return refused;
    }
    let body: any = null;
    try {
      body = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    } catch (e) {
      // A MAC that verifies over a payload this process did not write
      // cannot happen; refused all the same.
      log.debug("Caught in RedirectNotice.readTicket(): " +
                ((e && e.message) || e));
      body = null;
    }
    const href = body ? RedirectNotice.continueHref(String(body.d || ''))
                      : '';
    if (!body || !href || !RedirectNotice.originKey(href) ||
        RedirectNotice.KINDS.indexOf(String(body.k)) < 0 ||
        !(Number(body.e) * 1000 > Date.now())) {
      log.debug("Leaving RedirectNotice.readTicket(). Expired or unusable.");
      return refused;
    }
    log.debug("Leaving RedirectNotice.readTicket(). " + body.k);
    return { ok: true, url: href, kind: String(body.k) };
  }

  /**
   * The route a Continue posts to, in the ambient realm.
   *
   * @returns the path
   */
  static continuePath(): string {
    log.debug("Entering RedirectNotice.continuePath().");
    const realms = require('./realms');
    const out = String(realms.currentPrefix() || '') +
      RedirectNotice.CONTINUE_PATH;
    log.debug("Leaving RedirectNotice.continuePath().");
    return out;
  }

  /**
   * The "do not ask again" control for a held hop, or '' where none is
   * offered (remembering off, no signed-in session, or an address
   * Continue may not follow). Given a form's id, a second submit button
   * for that partner's form, whose `formaction` is the route; without
   * one, a small form of its own posting to the route, for a page whose
   * Continue is a link.
   *
   * @param req - the request
   * @param t - the page's translator
   * @param url - the address the hop goes to
   * @param formId - the id of the partner's form, where there is one
   * @returns the markup
   */
  static rememberControl(req: any, t: any, url: string,
                         formId?: string): string {
    log.debug("Entering RedirectNotice.rememberControl().");
    if (!RedirectNotice.rememberOn()) {
      log.debug("Leaving RedirectNotice.rememberControl(). Off.");
      return '';
    }
    const kind = formId ? 'post' : 'go';
    const ticket = RedirectNotice.ticketFor(req, url, kind);
    if (!ticket) {
      log.debug("Leaving RedirectNotice.rememberControl(). No ticket.");
      return '';
    }
    const origin = RedirectNotice.originKey(RedirectNotice.continueHref(url));
    const label = t.html('handoff.common.leaving.continueRemember',
                         { origin: origin });
    const action = RedirectNotice.continuePath();
    let out = '';
    if (formId) {
      out = '<p><button type="submit" form="' + Html.esc(formId) +
        '" formmethod="post" formaction="' + Html.esc(action + '?' +
        RedirectNotice.TICKET_FIELD + '=' + encodeURIComponent(ticket) +
        '&' + RedirectNotice.REMEMBER_FIELD + '=1') + '">' + label +
        '</button></p>';
    } else {
      out = '<form method="post" action="' + Html.esc(action) + '">' +
        '<input type="hidden" name="' + RedirectNotice.TICKET_FIELD +
        '" value="' + Html.esc(ticket) + '"><input type="hidden" name="' +
        RedirectNotice.REMEMBER_FIELD + '" value="1"><p><button ' +
        'type="submit">' + label + '</button></p></form>';
    }
    log.debug("Leaving RedirectNotice.rememberControl(). " + kind);
    return out;
  }

  /**
   * `POST /authn/leaving`: a held hop's Continue. Refuses a post from
   * another site (STS-AUTHN-0643), a request with no signed-in session
   * (STS-AUTHN-0644) and a ticket that is not this session's, has expired
   * or names nothing Continue may follow (STS-AUTHN-0645). Otherwise keeps
   * the origin when the box was ticked and remembering is on, and sends
   * the browser on: 303 for a redirect, 307 for a partner's form, so the
   * form's own fields reach the partner unchanged.
   *
   * @param req - the request
   * @param res - the response
   * @param parseBody - the service's form parser
   * @returns nothing
   */
  static answerContinue(req: any, res: any,
                        parseBody: (req: any) => any): void {
    log.debug("Entering RedirectNotice.answerContinue().");
    res.set('Cache-Control', 'no-store')
       .set('Referrer-Policy', 'no-referrer');
    if (require('./cors').crossSiteBrowserRequest(req)) {
      errorCodes.mark(res, 'STS-AUTHN-0643');
      res.status(HttpStatus.FORBIDDEN).type('text/plain')
         .send('A Continue is posted from a page of this service.');
      log.debug("Leaving RedirectNotice.answerContinue(). Another site.");
      return;
    }
    const session = RedirectNotice.signedInSession(req);
    if (!session) {
      errorCodes.mark(res, 'STS-AUTHN-0644');
      res.status(HttpStatus.BAD_REQUEST).type('text/plain')
         .send('There is no sign-in session to continue from. Go back ' +
               'and start again.');
      log.debug("Leaving RedirectNotice.answerContinue(). No session.");
      return;
    }
    const query = req.query || {};
    // THE TICKET OF A PARTNER'S FORM IS IN THE QUERY, and its body is the
    // partner's, read for nothing: a partner field that happened to be
    // called `t` or `remember` must not be taken for ours. A redirect
    // hop's ticket and box are this route's own form.
    let ticket = query[RedirectNotice.TICKET_FIELD];
    let box = query[RedirectNotice.REMEMBER_FIELD];
    if (ticket === undefined) {
      const form = parseBody(req) || {};
      ticket = form[RedirectNotice.TICKET_FIELD];
      box = form[RedirectNotice.REMEMBER_FIELD];
    }
    const read = RedirectNotice.readTicket(session,
      Array.isArray(ticket) ? '' : ticket);
    if (!read.ok) {
      errorCodes.mark(res, String(read.code));
      res.status(HttpStatus.BAD_REQUEST).type('text/plain')
         .send('This Continue has expired or belongs to another sign-in. ' +
               'Go back and start again.');
      log.debug("Leaving RedirectNotice.answerContinue(). Ticket refused.");
      return;
    }
    if (String(box) === '1' && RedirectNotice.rememberOn()) {
      RedirectNotice.remember(session, String(read.url));
    }
    log.debug("RedirectNotice.answerContinue() continues. host=" +
              (RedirectNotice.hostOf(String(read.url)) || '(none)'));
    res.redirect(read.kind === 'post' ? HttpStatus.TEMPORARY_REDIRECT
                                      : HttpStatus.SEE_OTHER,
                 String(read.url));
    log.debug("Leaving RedirectNotice.answerContinue(). " + read.kind);
  }

  /**
   * Sends the notice. 200, no script, no refresh, not stored, and no
   * referrer. Returns false when the headers have already gone, so the
   * caller does not write a second response.
   *
   * @param res - the response
   * @param opts - the address and where Cancel stays
   * @returns true when the page was sent
   */
  static send(res: any, opts: NoticeOpts): boolean {
    log.debug("Entering RedirectNotice.send().");
    if (!res || res.headersSent) {
      log.debug("Leaving RedirectNotice.send(). Headers already sent.");
      return false;
    }
    const app = require('./app');
    const PageLocale = require('./page_locale');
    const url = String((opts && opts.url) || '');
    const t = PageLocale.translatorFor(res.req, {});
    const href = RedirectNotice.continueHref(url);
    const cancel = (opts && opts.cancel) || RedirectNotice.home();
    const host = RedirectNotice.hostOf(url);
    log.debug("RedirectNotice.send() asked. host=" + (host || '(none)'));
    const cancelLink = '<a href="' + Html.esc(cancel) + '">' +
      t.html('handoff.common.leaving.cancel') + '</a>';
    // THE BOX BESIDE CONTINUE (#2982), where a Continue can be remembered:
    // Continue is then this form's button, posting the ticket to the
    // route, which sends the browser on with a 303 whether or not the box
    // is ticked. Elsewhere Continue is the plain link it always was.
    const ticket = href && RedirectNotice.rememberOn()
      ? RedirectNotice.ticketFor(res.req, url, 'go') : '';
    let controls = '';
    if (ticket) {
      controls = '<form method="post" action="' +
        Html.esc(RedirectNotice.continuePath()) + '"><input type="hidden" ' +
        'name="' + RedirectNotice.TICKET_FIELD + '" value="' +
        Html.esc(ticket) + '"><p><label><input type="checkbox" name="' +
        RedirectNotice.REMEMBER_FIELD + '" value="1"> ' +
        t.html('handoff.common.leaving.remember',
               { origin: RedirectNotice.originKey(href) }) +
        '</label></p><p><button type="submit">' +
        t.html('handoff.common.leaving.continue') + '</button> ' +
        cancelLink + '</p></form>';
    } else {
      const cont = href
        ? '<a href="' + Html.esc(href) + '">' +
          t.html('handoff.common.leaving.continue') + '</a> '
        : '';
      controls = '<p>' + cont + cancelLink + '</p>';
    }
    const html = '<!doctype html><html' + PageLocale.htmlAttributes(t) +
      '><head><meta charset="utf-8"><title>' +
      Html.esc(t.text('handoff.common.leaving.title')) + '</title>' +
      '<style>' + RedirectNotice.STYLE + '</style></head><body><h1>' +
      t.html('handoff.common.leaving.heading') + '</h1><p>' +
      t.html('handoff.common.leaving.lead', { url: url }) + '</p><p>' +
      t.html('handoff.common.leaving.held') + '</p>' + controls +
      '</body></html>';
    res.status(HttpStatus.OK).type('text/html')
       .set('Cache-Control', 'no-store')
       .set('Referrer-Policy', 'no-referrer')
       .set('Content-Security-Policy', app.contentSecurityPolicy({}))
       .send(html);
    log.debug("Leaving RedirectNotice.send(). Held.");
    return true;
  }

  /**
   * Stops a redirect when `holds()` says so, and otherwise leaves the
   * caller to send the hop it already built. The status is the hop's
   * own; the notice answers 200.
   *
   * @param res - the response
   * @param status - the status the hop would have used
   * @param url - the address
   * @param cancel - where Cancel stays
   * @returns true when the caller must not also redirect
   */
  static redirect(res: any, status: number, url: string,
                  cancel?: string): boolean {
    log.debug("Entering RedirectNotice.redirect().");
    const req = res && res.req;
    if (!RedirectNotice.holds(req, url)) {
      log.debug("Leaving RedirectNotice.redirect(). Not held.");
      return false;
    }
    if (res.headersSent) {
      log.debug("Leaving RedirectNotice.redirect(). Headers already " +
                "sent, instead of " + status + ".");
      return true;
    }
    const sent = RedirectNotice.send(res, {
      url: String(url), cancel: cancel
    });
    log.debug("Leaving RedirectNotice.redirect(). " +
              (sent ? "Held, instead of " + status + "." : "Not sent."));
    return sent || !!(res && res.headersSent);
  }
}

export = RedirectNotice;
