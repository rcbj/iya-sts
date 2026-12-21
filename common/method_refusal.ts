// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: method_refusal.ts
//
// ---------------------------------------------------------------------------
// A METHOD THE MATCHED ROUTE DOES NOT IMPLEMENT IS 405 (ASVS 5.0.0 4.1.4).
//
// RFC 9110 section 9.3.8 says TRACE is unsafe to implement on an origin that
// also reflects a request, and section 15.5.6 says a method the resource
// does not allow is 405 with an Allow header. Express answered both as its
// own 404 (`Cannot GET /path`, `Cannot TRACE /path`), which is the right
// answer only when NO route matches the path.
//
// This middleware is installed LAST, after every route and after the
// response-model error handler (`common/protocol_stack.ts`). A handler that
// already ended the response — PAR, EST, SCEP and ACME each send their own
// 405 — never reaches it. A path no route matches falls through, and
// Express's 404 body stays what `tests/protocol/sts_metadata.js` reads.
// CONNECT is left alone: node does not hand it to the application, and
// `connect_refusal.ts` answers 501 on the server.
//
// THE ALLOW LIST IS THE UNION of the methods of every route whose path
// matches, read off the router. `layer.match()` is not called: it writes
// `layer.params`. A `fast_star` route (`app.options('*')`) and a path of
// `*` or `/*` are skipped, or the CORS catch-all would turn every unknown
// path into 405 Allow: OPTIONS. HEAD is allowed wherever GET is, which is
// what Express's `Route._handles_method` already does. TRACE is never
// listed.
//
// THE BODY IS A FIXED SENTENCE. It does not echo the path (that echo is how
// a request line becomes HTML) and it does not carry the error code. The
// code is marked for the call log, which already writes the audit row from
// `res.end`; a second `audit.failure` here would double the barrier's
// commit. The answer is `text/plain`, so `app.js`'s flush keeps the
// not-a-page policy (`frame-ancestors 'none'`, no `report-uri`).
//
// `common/cors.js` asks `methodsFor()` for the same list, so a preflight
// allows what the route implements rather than every verb. A GNAP grant
// endpoint adds OPTIONS there, because that OPTIONS is the discovery
// request.
//
// THE DEBUGGER installs it on its own app, BEFORE the static fall-through.
// That handler answers any other method itself and does not call `next()`,
// so a refusal after it would never run. A path no route matches still
// reaches the static handler.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('./config');
import errorCodes = require('./error_codes');
import HttpStatus = require('./http_status');

const log = bunyan.createLogger({ name: 'sts-method-refusal' });
config.registerLogger(log);

const BODY = 'The method is not allowed for this resource.\n';
const CODE = 'STS-HTTP-0037';
import CommonProperties = require('./properties');
const LOG_EVERY_MS = CommonProperties.LOG_EVERY_MS;
const INSTALLED = Symbol.for('sts.methodRefusal');
const ORDER = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const FALLBACK_POLICY =
  "default-src 'none'; script-src 'none'; base-uri 'none'; " +
  "frame-ancestors 'none'; object-src 'none'";

let lastLoggedAt = 0;
let unlogged = 0;

/**
 * Answers 405 for TRACE and for a method no matched route implements.
 *
 * A static utility class. The per-request scan logs nothing: it runs for
 * every request that reached the end of the router.
 */
export = class MethodRefusal {
  /**
   * The error code a refused method is marked with.
   */
  static readonly CODE = CODE;

  /**
   * Installs the refusal once. Call it after the routes it should cover:
   * a middleware only sees what was registered before it, and a second
   * call on the same app does nothing.
   *
   * @param app - the express application
   */
  static install(app: any): void {
    log.debug("Entering MethodRefusal.install().");
    if (!app || app[INSTALLED]) {
      log.debug("Leaving MethodRefusal.install(). Already installed.");
      return;
    }
    app[INSTALLED] = true;
    app.use(function methodRefusal(req: any, res: any, next: any): void {
      MethodRefusal.handle(req, res, next);
    });
    log.debug("Leaving MethodRefusal.install().");
  }

  /**
   * The methods a preflight may allow for this request: the union of every
   * matching route, or an empty list when nothing matches.
   *
   * No Entering/Leaving pair. `common/cors.js` calls it for every OPTIONS
   * request, and `handle()` calls it for every request that fell through.
   *
   * @param req - the request
   * @returns the methods, TRACE and CONNECT never among them
   */
  static methodsFor(req: any): string[] {
    return MethodRefusal.decision(req).allow;
  }

  /**
   * `methodsFor()` joined the way a 405's Allow header is written, with a
   * comma and a space. An unmatched path is an empty string.
   *
   * @param req - the request
   * @returns the header value
   */
  static allowHeader(req: any): string {
    log.debug("Entering MethodRefusal.allowHeader().");
    const header = MethodRefusal.methodsFor(req).join(', ');
    log.debug("Leaving MethodRefusal.allowHeader().");
    return header;
  }

  /**
   * Refuses when a route matches and does not implement the method.
   * Anything else, including CONNECT and a path no route matches, calls
   * `next()`.
   *
   * No Entering/Leaving pair: this is the fall-through of every request
   * the router did not answer, and a debug line on each would drown the
   * log. `answer()` records the ones that are refused.
   *
   * @param req - the request
   * @param res - the response
   * @param next - Express's next
   */
  static handle(req: any, res: any, next: any): void {
    if (!res || res.headersSent || typeof next !== 'function') {
      if (typeof next === 'function') {
        next();
      }
      return;
    }
    const method = String((req && req.method) || '').toUpperCase();
    if (method === 'CONNECT' || method === '') {
      next();
      return;
    }
    const found = MethodRefusal.decision(req);
    if (!found.matched || found.handles) {
      next();
      return;
    }
    MethodRefusal.answer(req, res, found.allow, method);
  }

  /**
   * Writes the 405. The body is the fixed sentence; the code is marked
   * and logged, not sent.
   *
   * @param req - the request
   * @param res - the response
   * @param allow - the Allow list
   * @param method - the request method
   */
  static answer(req: any, res: any, allow: string[], method: string): void {
    log.debug("Entering MethodRefusal.answer().");
    MethodRefusal.record(req, method, allow);
    errorCodes.mark(res, CODE);
    res.statusCode = HttpStatus.METHOD_NOT_ALLOWED;
    res.setHeader('Allow', allow.join(', '));
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Length', String(Buffer.byteLength(BODY)));
    res.setHeader('Content-Security-Policy', MethodRefusal.policy());
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.end(BODY);
    log.debug("Leaving MethodRefusal.answer().");
  }

  /**
   * Whether one router layer is a route for this path.
   *
   * No Entering/Leaving pair: it is the inner loop of every fall-through.
   * A catch here is a regexp Express itself would have thrown on, and it
   * is logged rather than swallowed.
   *
   * @param layer - one entry of `app._router.stack`
   * @param path - `req.path`, the realm prefix already stripped
   * @returns true when the route matches and is not a catch-all
   */
  static pathMatches(layer: any, path: string): boolean {
    const route = layer && layer.route;
    const regexp = layer && layer.regexp;
    if (!route || !regexp || regexp.fast_star) {
      return false;
    }
    const declared = route.path;
    if (declared === '*' || declared === '/*') {
      return false;
    }
    if (Array.isArray(declared) && declared.length > 0 &&
        declared.every(function (one: any): boolean {
          return one === '*' || one === '/*';
        })) {
      return false;
    }
    const before = regexp.lastIndex;
    regexp.lastIndex = 0;
    let matched = false;
    try {
      matched = regexp.test(path);
    } catch (e) {
      log.debug("Caught in MethodRefusal.pathMatches(): " +
                ((e && (e as any).message) || e));
      matched = false;
    }
    regexp.lastIndex = before;
    return matched;
  }

  /**
   * Logs a refused method under its code: the first, then one line a
   * minute at most with the count since. A scanner sends these.
   *
   * @param req - the request
   * @param method - the request method
   * @param allow - the Allow list
   */
  static record(req: any, method: string, allow: string[]): void {
    log.debug("Entering MethodRefusal.record().");
    const now = Date.now();
    if (lastLoggedAt && now - lastLoggedAt < LOG_EVERY_MS) {
      unlogged += 1;
      log.debug("Leaving MethodRefusal.record(). Counted.");
      return;
    }
    const target = MethodRefusal.requestPath(req).slice(0, 200);
    log.info(errorCodes.tag(CODE) + 'http: ' + method + ' ' +
             JSON.stringify(target) + ' was answered 405; Allow: ' +
             allow.join(', ') +
             (unlogged ? ' (and ' + unlogged + ' more since the last ' +
                         'such line)' : '') + '.');
    lastLoggedAt = now;
    unlogged = 0;
    log.debug("Leaving MethodRefusal.record().");
  }

  /**
   * The not-a-page policy, taken from the app when that module is already
   * loaded. Required here, lazily: this file is installed from the stack
   * and from CORS, and a load-time require of `app.js` would close the
   * cycle through `cors.js`.
   *
   * @returns the Content-Security-Policy value
   */
  static policy(): string {
    log.debug("Entering MethodRefusal.policy().");
    let value = FALLBACK_POLICY;
    try {
      const app = require('./app');
      if (app && typeof app.contentSecurityPolicy === 'function') {
        value = app.contentSecurityPolicy({
          'style-src': null,
          'img-src': null
        });
      }
    } catch (e) {
      // The fallback still carries frame-ancestors. A cycle or a missing
      // app must not turn the 405 into a throw.
      log.debug("Caught in MethodRefusal.policy(): " +
                ((e && (e as any).message) || e));
      value = FALLBACK_POLICY;
    }
    log.debug("Leaving MethodRefusal.policy().");
    return value;
  }

  /**
   * One pass over the router: whether any route matches, whether one of
   * those implements the method, and the Allow list.
   *
   * No Entering/Leaving pair. See `handle()`.
   *
   * @param req - the request
   * @returns the three facts `handle()` and `methodsFor()` share
   */
  private static decision(req: any): { matched: boolean, handles: boolean,
                                      allow: string[] } {
    const path = MethodRefusal.requestPath(req);
    const method = String((req && req.method) || '').toUpperCase();
    const name = method.toLowerCase();
    const present: { [key: string]: boolean } = {};
    let matched = false;
    let handles = false;
    const stack = MethodRefusal.stackOf(req);
    for (let i = 0; i < stack.length; i++) {
      const layer = stack[i];
      if (!MethodRefusal.pathMatches(layer, path)) {
        continue;
      }
      matched = true;
      const methods = (layer.route && layer.route.methods) || {};
      if (methods._all || methods[name] ||
          (name === 'head' && methods.get)) {
        handles = true;
      }
      MethodRefusal.collect(methods, present);
    }
    const allow: string[] = [];
    ORDER.forEach(function (verb: string): void {
      if (present[verb]) {
        allow.push(verb);
      }
    });
    Object.keys(present).sort().forEach(function (verb: string): void {
      if (ORDER.indexOf(verb) < 0) {
        allow.push(verb);
      }
    });
    return { matched: matched, handles: handles, allow: allow };
  }

  /**
   * Adds one route's methods to the union. HEAD follows GET. TRACE and
   * CONNECT are never added. `_all` contributes the ordinary verbs and
   * still does not contribute TRACE.
   *
   * No Entering/Leaving pair. See `handle()`.
   *
   * @param methods - Express's `route.methods`
   * @param present - the union being built
   */
  private static collect(methods: any, present: { [key: string]: boolean }):
      void {
    if (methods._all) {
      ORDER.forEach(function (verb: string): void {
        present[verb] = true;
      });
      return;
    }
    ORDER.forEach(function (verb: string): void {
      if (methods[verb.toLowerCase()]) {
        present[verb] = true;
      }
    });
    if (methods.get) {
      present.HEAD = true;
    }
    Object.keys(methods).forEach(function (key: string): void {
      if (key === '_all' || key === 'get' || key === 'head' ||
          key === 'trace' || key === 'connect') {
        return;
      }
      const upper = key.toUpperCase();
      if (ORDER.indexOf(upper) < 0 && methods[key]) {
        present[upper] = true;
      }
    });
  }

  /**
   * The router stack, or an empty list when the app has no router yet.
   *
   * No Entering/Leaving pair. See `handle()`.
   *
   * @param req - the request
   * @returns the layers
   */
  private static stackOf(req: any): any[] {
    const app = req && req.app;
    const router = app && app._router;
    const stack = router && router.stack;
    if (!Array.isArray(stack)) {
      return [];
    }
    return stack;
  }

  /**
   * The path Express matched, query string removed. `req.path` is already
   * the realm-stripped path by the time this middleware runs.
   *
   * No Entering/Leaving pair. See `handle()`.
   *
   * @param req - the request
   * @returns the path
   */
  private static requestPath(req: any): string {
    if (req && typeof req.path === 'string') {
      return req.path;
    }
    const url = String((req && req.url) || '/');
    const query = url.indexOf('?');
    if (query < 0) {
      return url;
    }
    return url.slice(0, query);
  }
};
