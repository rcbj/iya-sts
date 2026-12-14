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
// A LIBRARY (rule 3). It registers nothing. `helpers`, `config` and
// `leaving_notice` at load; `app`, `page_locale` and `realms` inside the
// methods that draw, so a protocol module required early does not pull
// the page stack into its own load.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');
import LeavingNotice = require('./leaving_notice');
import Html = require('./html');
import HttpStatus = require('./http_status');

const { log } = helpers;

/**
 * One held navigation: the address, and where Cancel stays.
 */
interface NoticeOpts {
  url: string;
  cancel?: string;
}

/**
 * The page a protocol hop stops on before it leaves this service.
 */
class RedirectNotice {
  static readonly SETTING = 'security.protocolLeavingNotice';
  static readonly UNSAFE = /^(javascript|data|vbscript)$/i;
  static readonly STYLE = 'body{font-family:system-ui,sans-serif;' +
    'margin:2rem;max-width:40rem;color:#222}code{font-family:' +
    'ui-monospace,Menlo,monospace;font-size:.85rem;background:#f4f4f8;' +
    'padding:.1rem .25rem;border-radius:3px;word-break:break-all}' +
    'a{margin-right:1rem}';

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
    const out = RedirectNotice.enabled() &&
      RedirectNotice.browserDocument(req) &&
      RedirectNotice.leaves(req, url);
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
    const cont = href
      ? '<a href="' + Html.esc(href) + '">' +
        t.html('handoff.common.leaving.continue') + '</a> '
      : '';
    const html = '<!doctype html><html' + PageLocale.htmlAttributes(t) +
      '><head><meta charset="utf-8"><title>' +
      Html.esc(t.text('handoff.common.leaving.title')) + '</title>' +
      '<style>' + RedirectNotice.STYLE + '</style></head><body><h1>' +
      t.html('handoff.common.leaving.heading') + '</h1><p>' +
      t.html('handoff.common.leaving.lead', { url: url }) + '</p><p>' +
      t.html('handoff.common.leaving.held') + '</p><p>' + cont +
      '<a href="' + Html.esc(cancel) + '">' +
      t.html('handoff.common.leaving.cancel') + '</a></p></body></html>';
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
