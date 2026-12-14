// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// File: common/cookie_wire.ts
// ---------------------------------------------------------------------------
// WHAT ONLY THE PROCESS HOLDING THE SOCKET CAN KNOW (#1441, #1438).
//
// ASVS 5.0.0 3.3.1 wants every cookie named `__Host-` or `__Secure-`. This
// service writes sixteen cookies in some forty places and reads them in more,
// so the rule is applied once, on the wire: inside the service a cookie is
// still `sts_session`, and between the socket and the browser it is
// `__Host-sts_session`. A cookie added tomorrow is covered without anybody
// remembering.
//
// IT RUNS IN THE MAIN THREAD ONLY. A request worker sits behind a unix socket,
// so it cannot see whether the request arrived over TLS, and the front process
// reads the names itself to route (`common/request_pool.js`). The front
// translates a request before routing it and an answer as it leaves, so a
// worker only ever sees the inside names.
//
// `__Host-` needs Secure, Path=/ and no Domain. A cookie with a Domain
// (`authn.cookieDomain`, DBSC's site scope) can only be `__Secure-`.
//
// AN UNPREFIXED `sts_*` COOKIE IS DROPPED ON THE WAY IN: accepting it would
// undo the point of the prefix, since a sibling host or a cleartext response
// can set one. So is `__Secure-` where nothing here writes that form (`SCOPED`
// names the cookies that always are). The pool
// pins are spared: they select a worker and authorize nothing, and
// `common/oidc_rp.ts` sends them to this service itself by their inside name.
//
// HSTS is here for the same reason it is not in `common/app.js`: only this
// process can tell a TLS socket from the plain-HTTP revocation listener.
//
// A REQUEST ANOTHER CELL RELAYED HERE ALREADY CARRIES THE INSIDE NAMES (#98,
// GitHub Actions run 43642810770). The sending cell's front process held the
// browser's socket and translated the `Cookie` header before it routed, so
// `common/cell_channel.ts` forwards `sts_session=…`, never
// `__Host-sts_session=…`. Translating it again here dropped every `sts_*`
// cookie as unprefixed, and a traveller's password act at cell A, relayed to
// the person's home cell, was refused "This browser holds no session for
// this sign-in" (STS-AUTHN-0327). The peer is a cell of this service,
// verified over mutual TLS, and it has already applied the rule this file
// exists for, so its header is believed as it stands (`isRelayed()`).
// The answer's `Set-Cookie` lines are still wrapped here: the relaying cell
// copies them onto its response as they arrive, without translating them.
//
// A REQUEST A WORKER ANSWERS IS TRANSLATED BY THAT WORKER'S VIEW OF THE
// REALM'S MODE, NOT THIS PROCESS'S (GitHub Actions run 43884417831, mariadb
// mode). The names follow the realm's mode, and `config/set global.mode` is
// answered by a request worker; this process learns of it from the change
// log about a second later. Translating by its own view, it wrote a realm's
// cookie unprefixed just after the realm went to product and then, caught
// up, dropped that cookie as unprefixed on the next request: the EST nonce
// cookie ("The request carried no EST nonce cookie") and a session cookie
// (the sign-in screen again instead of a code), each within a second of the
// switch. The worker that answers has the realm's mode as the read barrier
// left it, and that barrier already makes a browser's request wait for an
// administrator's write (`common/request_pool.js`, SHARED_KEY). So:
//
//   * this process still translates the header for itself (it routes on the
//     session and pin cookies, and answers what it keeps), and keeps the
//     header as it arrived on `req.stsWireCookie`;
//   * the pool sends a worker that raw header and TLS_HEADER, which it strips
//     from what a client sent, and the worker translates it (inWorker());
//   * the worker says on PREFIX_HEADER whether its `Set-Cookie` lines are to
//     be prefixed, and this process wraps them, or not, as told.
//
// HSTS stays here: only this process sees the socket, and a header a second
// late on one answer costs nothing. A relayed request carries neither the
// raw header nor the flag, so the worker leaves it alone and this process
// wraps as before.
// ---------------------------------------------------------------------------

import workerThreads = require('worker_threads');
import helpers = require('./helpers');
import config = require('./config');
import mode = require('./mode');
import errorCodes = require('./error_codes');

const log = helpers.log;

const MANAGED = /^sts_/;
const PREFIXED = /^__(Host|Secure)-(sts_.*)$/;
const SPARED = ['sts_pool', 'sts_pool_surfaces'];
// The cookie this service writes as `__Secure-` whatever `authn.cookieDomain`
// says: DBSC's site-scoped one.
const SCOPED = /^sts_session_bound/;
// From the front process to a worker: this request arrived over TLS, and its
// `Cookie` header is as the browser sent it. Stripped from what a client sent
// by `common/request_pool.js` before it is written.
const TLS_HEADER = 'x-sts-wire-tls';
// From a worker back to the front process: `1` where this answer's `Set-Cookie`
// lines take the prefix, `0` where they do not. Never passed to the client.
const PREFIX_HEADER = 'x-sts-wire-prefix';
// The one max-age this service sends, and the least the HSTS preload list
// accepts (https://hstspreload.org/, "Submission Requirements"): a year.
import CommonProperties = require('./properties');
const HSTS_MAX_AGE = CommonProperties.HSTS_MAX_AGE;
// Whether the last header built withheld `preload` (#2165), so the warning is
// logged when that changes rather than on every response.
let preloadWithheld = false;

class CookieWire {
  // Hot path: every request and every Set-Cookie line. No Entering/Leaving
  // pair on this or the two below — one would drown the log.
  static prefixFor(attributes: string): string {
    const hasDomain = /;\s*domain=/i.test(attributes);
    const atRoot = /;\s*path=\/\s*(;|$)/i.test(attributes);
    return !hasDomain && atRoot ? '__Host-' : '__Secure-';
  }

  /**
   * Every name this service's cookies can carry, inside and on the wire, as
   * prefixes ending in `*` (2026-11-14). The remote PEP's reverse proxy is
   * handed them on its pull and never forwards one upstream: a browser sends
   * cookies by host, not port, so where the service and the proxy share a
   * host the sign-on session's cookie reached the application. Derived from
   * the two patterns above, so a cookie added tomorrow is covered.
   *
   * @returns the prefixes
   */
  static servicePrefixes(): string[] {
    log.debug("Entering CookieWire.servicePrefixes().");
    const inside = MANAGED.source.replace(/^\^/, '');
    log.debug("Leaving CookieWire.servicePrefixes().");
    return [inside + '*', '__Host-' + inside + '*',
            '__Secure-' + inside + '*'];
  }

  /**
   * Puts one `Set-Cookie` line into its wire form.
   *
   * @param line - the line as the service wrote it
   * @returns the line the browser receives
   */
  static wrapLine(line: string): string {
    const text = String(line);
    const equals = text.indexOf('=');
    const name = equals > 0 ? text.slice(0, equals).trim() : '';
    if (!MANAGED.test(name)) {
      return text;
    }
    const secure = /;\s*secure\s*(;|$)/i.test(text) ? text : text + '; Secure';
    return CookieWire.prefixFor(secure) + secure;
  }

  /**
   * Puts a `Cookie` header into the names the service reads.
   *
   * @param header - the header as the browser sent it
   * @param sharedDomain - whether `__Secure-` is a form this service writes
   * @returns the header with inside names, without what must not be believed
   */
  static unwrapHeader(header: string, sharedDomain: boolean): string {
    const kept: string[] = [];
    String(header).split(';').forEach(function (part) {
      const bit = part.trim();
      const equals = bit.indexOf('=');
      const name = equals > 0 ? bit.slice(0, equals) : bit;
      const value = equals > 0 ? bit.slice(equals) : '';
      const match = PREFIXED.exec(name);
      if (match) {
        if (match[1] === 'Host' || sharedDomain || SCOPED.test(match[2])) {
          kept.push(match[2] + value);
        }
      } else if (!MANAGED.test(name) || SPARED.indexOf(name) >= 0) {
        if (bit) {
          kept.push(bit);
        }
      }
    });
    return kept.join('; ');
  }

  /**
   * Whether a request was relayed here by another cell, whose front process
   * translated its `Cookie` header already. `stsCellRelay` is set by
   * `common/cell_channel.ts`'s `serveRelayed()` on the request object, after
   * the peer cell's certificate was checked; no header can set it.
   *
   * @param req - the request
   * @returns true for a relayed request
   */
  // Hot path: every request. No Entering/Leaving pair — one would drown the
  // log.
  static isRelayed(req: any): boolean {
    return !!(req && req.stsCellRelay);
  }

  /**
   * The name a browser will know a cookie by, for a document that must name it
   * (DBSC's session instructions). Asked in a worker, so it asks the settings.
   *
   * @param name - the inside name
   * @param attributes - the cookie's attributes
   * @returns the wire name
   */
  static wireName(name: string, attributes: string): string {
    log.debug("Entering CookieWire.wireName().");
    log.debug("Leaving CookieWire.wireName().");
    if (!mode.prefixesCookies() || !config.value('global.https')) {
      return name;
    }
    return CookieWire.prefixFor('; ' + attributes) + name;
  }

  /**
   * Puts a request's `Cookie` header into the inside names, in place, where
   * the realm's mode prefixes them.
   *
   * @param req - the request
   * @param prefixes - whether the realm's mode prefixes cookies
   */
  // Hot path: every request. No Entering/Leaving pair — one would drown the
  // log.
  static unwrapRequest(req: any, prefixes: boolean): void {
    if (!prefixes || !req.headers.cookie) {
      return;
    }
    const header = CookieWire.unwrapHeader(req.headers.cookie,
      !!config.value('authn.cookieDomain'));
    if (header) {
      req.headers.cookie = header;
    } else {
      delete req.headers.cookie;
    }
  }

  /**
   * The worker's half: a request the front process marked with TLS_HEADER is
   * translated here, by this process's view of the realm's mode, and the
   * answer tells the front on PREFIX_HEADER whether to prefix its cookies.
   * Anything else is left alone. A method of its own so that a test can drive
   * it from the main thread.
   *
   * @param req - the request
   * @param res - the response
   * @returns whether the request was marked
   */
  // Hot path: every dispatched request. No Entering/Leaving pair — one would
  // drown the log.
  static inWorker(req: any, res: any): boolean {
    const marked = req.headers[TLS_HEADER] === '1';
    delete req.headers[TLS_HEADER];
    if (!marked) {
      return false;
    }
    const prefixes = mode.prefixesCookies();
    CookieWire.unwrapRequest(req, prefixes);
    // AT THE FLUSH, for `common/app.js`'s reason: a framework's error handler
    // clears the headers set before it.
    const writeHead = res.writeHead;
    res.writeHead = function () {
      res.setHeader(PREFIX_HEADER, prefixes ? '1' : '0');
      return writeHead.apply(res, arguments);
    };
    return true;
  }

  /**
   * The Strict-Transport-Security value for a response over TLS (#1438,
   * #2165).
   *
   * `preload` (`security.hstsPreload`, off by default) asks to be put on the
   * browsers' built-in list. The list takes a host only when its header
   * carries `includeSubDomains` and a max-age of at least a year, and a
   * browser holding the list applies it to the whole registrable domain and
   * every subdomain. So where `includeSubDomains` is not in force the
   * directive is WITHHELD rather than the setting refused: the two settings
   * are in force together only at the moment a response is built, because
   * `security.hstsIncludeSubDomains` takes its default from the realm's mode
   * and either may come from an environment variable, an appconfig file or
   * a realm's override, none of which a write-time check sees. The header
   * then carries no promise the list would reject, `/admin/mode` says so on
   * the `strict-transport-security` row (`mode.js`, `hstsPreloadWaivers()`)
   * and the change is logged once (STS-CORE-0181).
   *
   * @returns the header value
   */
  // Hot path: every response over TLS. No Entering/Leaving pair — one would
  // drown the log.
  static strictTransportSecurity(): string {
    const subdomains = !!config.value('security.hstsIncludeSubDomains');
    const preload = !!config.value('security.hstsPreload');
    const withheld = preload && !subdomains;
    if (withheld !== preloadWithheld) {
      preloadWithheld = withheld;
      if (withheld) {
        log.warn(errorCodes.tag('STS-CORE-0181') + 'hsts: ' +
                 'security.hstsPreload is on and ' +
                 'security.hstsIncludeSubDomains is off, so ' +
                 'Strict-Transport-Security is sent without preload.');
      }
    }
    return 'max-age=' + HSTS_MAX_AGE +
      (subdomains ? '; includeSubDomains' : '') +
      (preload && subdomains ? '; preload' : '');
  }

  /**
   * The middleware. In a worker it translates only what the front process
   * marked (inWorker()).
   *
   * @returns an express middleware
   */
  static middleware() {
    log.debug("Entering CookieWire.middleware().");
    log.debug("Leaving CookieWire.middleware().");
    return function cookieWire(req, res, next) {
      if (!workerThreads.isMainThread) {
        CookieWire.inWorker(req, res);
        return next();
      }
      if (!(req.socket && req.socket.encrypted)) {
        return next();
      }
      const prefixes = mode.prefixesCookies();
      const hsts = !mode.omitsStrictTransportSecurity();
      if (!CookieWire.isRelayed(req)) {
        // For the pool, should a worker answer: see the header above.
        req.stsWireTls = true;
        req.stsWireCookie = req.headers.cookie;
        CookieWire.unwrapRequest(req, prefixes);
      }
      // AT THE FLUSH, for `common/app.js`'s reason: a framework's error
      // handler clears the headers set before it. Installed whatever this
      // process thinks of the mode, because a worker's answer may say
      // otherwise (`res.stsWirePrefix`, set by the pool).
      const writeHead = res.writeHead;
      res.writeHead = function () {
        if (hsts) {
          res.setHeader('Strict-Transport-Security',
                        CookieWire.strictTransportSecurity());
        }
        const wrap = typeof res.stsWirePrefix === 'boolean'
          ? res.stsWirePrefix : prefixes;
        const lines = wrap ? res.getHeader('Set-Cookie') : undefined;
        if (lines !== undefined) {
          res.setHeader('Set-Cookie',
                        ([] as any[]).concat(lines).map(CookieWire.wrapLine));
        }
        return writeHead.apply(res, arguments);
      };
      return next();
    };
  }

  static readonly TLS_HEADER = TLS_HEADER;

  static readonly HSTS_MAX_AGE = HSTS_MAX_AGE;

  static readonly PREFIX_HEADER = PREFIX_HEADER;
}

export = CookieWire;
