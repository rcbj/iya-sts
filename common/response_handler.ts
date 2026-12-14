// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: response_handler.ts
//
// ---------------------------------------------------------------------------
// THE DOOR EVERY RESPONSE LEAVES THROUGH, AND THE PLUG-IN POINT FOR A
// HEADER OR AN ERROR HANDLER A LATER FEATURE ADDS.
//
// A response was leaving through whichever call wrote it: `res.send`,
// `res.end`, `res.writeHead`, a raw socket for a CONNECT or a request the
// parser refused. The security headers, the call log, the published-API
// model check and the body-parser refusal each wrap one of those, and a
// new header had nowhere to go except another wrap in `app.js`. This class
// is that place. It sends nothing of its own. With nothing registered, the
// bytes, the status and the error shape are the ones the existing doors
// already wrote.
//
// HEADERS. `bind()` wraps `writeHead` (which `end` and `send` call when the
// headers have not gone). `enterRealm()` is the first middleware, so the
// wrap is on before anything answers, including a refusal that middleware
// writes itself. The debugger's first middleware, the plain-HTTP revocation
// listener and the inter-cell listener bind the same way: a refusal they
// write never reaches that middleware. The security-header flush calls
// `prepare()` before its own checks, so a header a feature adds is
// visible to those checks and a header they own is still put back by
// them. `registerHeader(name, fn)`
// hands the function `set(name, value)`. `set` refuses a name the security
// doors own (the policy, the frame options, the content type options, the
// referrer and permissions policies, and the framing headers), refuses a
// value that would split a header line, and does not replace a header the
// response already has. A CONNECT on a raw socket and a parser refusal have
// no `writeHead` to wrap; they call `extraLines()` and splice the same
// headers in, and an empty list leaves the bytes identical.
//
// ERRORS. `offer(stage, err, req, res, builtin)` walks the handlers
// registered `before`, then calls `builtin`, then the handlers registered
// `after`. The built-in is the door's own answer, passed in rather than
// stored here, so a second instance (a test's `ResponseModels`) does not
// replace the service's. `before` is the default place: a plug-in may
// answer, and when it returns false the built-in runs exactly as it did.
// `parser` is the body-parser error middleware and a request the HTTP
// parser refused. `route` is an exception after the routes
// (`response_models.answerExceptions()`), and the worker's directory
// refusal when that exception was not already answered. A status the
// built-in declines, and a path it does not own, still reach `next(err)`
// and Express's own page, including `Cannot GET /path`.
//
// A plug-in that throws is contained. The original error continues to the
// built-in, which is what keeps a faulty plug-in from changing the answer
// a client already gets. A plug-in that has started to write is treated as
// having answered, so the built-in does not write a second body.
//
// WHAT THIS DOES NOT REPLACE. `FaultBoundary` still turns a rejected
// handler into the plain 500 it hands to `next`, and that 500 is what
// `offer` then sees. The call log, the model check and the security flush
// stay where they are; they run because the response still leaves through
// `send` and `writeHead`. A contributor adds a header and does not send
// the response. A handler that wrote the response returns true.
//
// A HOT PATH wherever a function runs per response or per refused request
// (`bind`, `prepare`, `extraLines`, `offer` and the helpers they call).
// Those have no Entering/Leaving pair. Registration does not: it runs when
// a feature is installed, not when a request arrives.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('./config');

const log = bunyan.createLogger({ name: 'sts-response-handler' });
config.registerLogger(log);

const BOUND = Symbol.for('sts.responseHandler.bound');
const PREPARED = Symbol.for('sts.responseHandler.prepared');

// Names a contributor must not set. The security flush in app.js owns
// them, and a second writer here is how frame-ancestors would disappear.
const BLOCKED: { [name: string]: boolean } = {
  'connection': true,
  'content-length': true,
  'content-security-policy': true,
  'content-security-policy-report-only': true,
  'host': true,
  'permissions-policy': true,
  'referrer-policy': true,
  'trailer': true,
  'transfer-encoding': true,
  'upgrade': true,
  'x-content-type-options': true,
  'x-frame-options': true
};

type Stage = 'parser' | 'route' | 'both';
type Place = 'before' | 'after';
type HeaderSet = (name: string, value: string) => void;
type HeaderHook = { name: string, contribute: (req: any, set: HeaderSet) =>
                    void };
type ErrorHook = {
  name: string,
  stage: Stage,
  place: Place,
  handle: (err: any, req: any, res: any) => boolean
};

/**
 * The plug-in point for a response header and for an error handler.
 *
 * A static utility class. It holds the two lists and sends nothing itself.
 */
export = class ResponseHandler {
  private static headerHooks: HeaderHook[] = [];
  private static errorHooks: ErrorHook[] = [];

  /**
   * Registers a header contributor. A second registration of the same name
   * replaces the first and keeps its place in the list.
   *
   * @param name - the contributor's name, unique among header contributors
   * @param contribute - called with the request and `set(name, value)`
   */
  static registerHeader(name: string,
                        contribute: (req: any, set: HeaderSet) => void): void {
    log.debug("Entering ResponseHandler.registerHeader().");
    if (!ResponseHandler.hookName(name) ||
        typeof contribute !== 'function') {
      log.debug("Leaving ResponseHandler.registerHeader(). Refused.");
      return;
    }
    const hook = { name: name, contribute: contribute };
    const at = ResponseHandler.headerIndex(name);
    if (at >= 0) {
      ResponseHandler.headerHooks[at] = hook;
    } else {
      ResponseHandler.headerHooks.push(hook);
    }
    log.debug("Leaving ResponseHandler.registerHeader(). " + name);
  }

  /**
   * Removes a header contributor. A name that was not registered is ignored.
   *
   * @param name - the name passed to `registerHeader`
   */
  static unregisterHeader(name: string): void {
    log.debug("Entering ResponseHandler.unregisterHeader().");
    const at = ResponseHandler.headerIndex(name);
    if (at >= 0) {
      ResponseHandler.headerHooks.splice(at, 1);
    }
    log.debug("Leaving ResponseHandler.unregisterHeader().");
  }

  /**
   * Registers an error handler. `place` defaults to `before` (it may answer
   * ahead of the built-in) and `stage` to `both`. A second registration of
   * the same name replaces the first.
   *
   * @param name - the handler's name, unique among error handlers
   * @param handle - returns true when it has answered
   * @param where - which stage, and whether it runs before or after the
   *   built-in
   */
  static registerErrorHandler(name: string,
                              handle: (err: any, req: any, res: any) =>
                              boolean,
                              where?: { stage?: Stage, place?: Place }): void {
    log.debug("Entering ResponseHandler.registerErrorHandler().");
    if (!ResponseHandler.hookName(name) || typeof handle !== 'function') {
      log.debug("Leaving ResponseHandler.registerErrorHandler(). Refused.");
      return;
    }
    const asked = where || {};
    const stage: Stage = asked.stage === 'parser' || asked.stage === 'route'
      ? asked.stage : 'both';
    const place: Place = asked.place === 'after' ? 'after' : 'before';
    const hook: ErrorHook = { name: name, stage: stage, place: place,
                              handle: handle };
    const at = ResponseHandler.errorIndex(name);
    if (at >= 0) {
      ResponseHandler.errorHooks[at] = hook;
    } else {
      ResponseHandler.errorHooks.push(hook);
    }
    log.debug("Leaving ResponseHandler.registerErrorHandler(). " + name);
  }

  /**
   * Removes an error handler. A name that was not registered is ignored.
   *
   * @param name - the name passed to `registerErrorHandler`
   */
  static unregisterErrorHandler(name: string): void {
    log.debug("Entering ResponseHandler.unregisterErrorHandler().");
    const at = ResponseHandler.errorIndex(name);
    if (at >= 0) {
      ResponseHandler.errorHooks.splice(at, 1);
    }
    log.debug("Leaving ResponseHandler.unregisterErrorHandler().");
  }

  /**
   * Wraps `writeHead` so the flush runs the header contributors once.
   * A second call on the same response does nothing. No Entering/Leaving
   * pair: `enterRealm` calls it for every request.
   *
   * @param req - the request
   * @param res - the response
   */
  static bind(req: any, res: any): void {
    if (!res || res[BOUND] || typeof res.writeHead !== 'function') {
      return;
    }
    res[BOUND] = true;
    const writeHead = res.writeHead;
    res.writeHead = function (this: any) {
      ResponseHandler.prepare(req, res);
      return writeHead.apply(res, arguments);
    };
  }

  /**
   * Runs the header contributors once, before the response is flushed.
   * No Entering/Leaving pair: the security flush calls it for every
   * response, and `bind`'s wrapper calls it again (the second call returns).
   *
   * @param req - the request
   * @param res - the response
   */
  static prepare(req: any, res: any): void {
    if (!res || res[PREPARED]) {
      return;
    }
    res[PREPARED] = true;
    if (res.headersSent || typeof res.setHeader !== 'function') {
      return;
    }
    ResponseHandler.apply(req, function (name: string, value: string) {
      ResponseHandler.assign(name, value, function (header: string) {
        return !!res.getHeader(header);
      }, function (header: string, clean: string) {
        res.setHeader(header, clean);
      });
    });
  }

  /**
   * The header lines a raw socket response splices in. Empty when nothing
   * is registered, which is what keeps a CONNECT and a parser refusal
   * byte-identical. No Entering/Leaving pair: a scanner sends both.
   *
   * @param req - the request, which may be sparse for a parser refusal
   * @returns the lines, each ending in CRLF, or `''`
   */
  static extraLines(req: any): string {
    const added: { [name: string]: boolean } = {};
    let lines = '';
    ResponseHandler.apply(req, function (name: string, value: string) {
      ResponseHandler.assign(name, value, function (header: string) {
        return !!added[header.toLowerCase()];
      }, function (header: string, clean: string) {
        added[header.toLowerCase()] = true;
        lines += header + ': ' + clean + '\r\n';
      });
    });
    return lines;
  }

  /**
   * Offers an error to the plug-ins and then to `builtin`. Returns true
   * when one of them answered. No Entering/Leaving pair: every refused
   * body and every uncaught handler reaches it.
   *
   * @param stage - `parser` or `route`
   * @param err - the error
   * @param req - the request
   * @param res - the response, or the socket for a parser refusal
   * @param builtin - the door's own answer; returns true when it answered
   * @returns true when the response has been answered
   */
  static offer(stage: 'parser' | 'route', err: any, req: any, res: any,
               builtin: (err: any, req: any, res: any) => boolean): boolean {
    if (ResponseHandler.runPlace('before', stage, err, req, res)) {
      return true;
    }
    let took = false;
    if (typeof builtin === 'function') {
      const sent = !!(res && res.headersSent);
      took = builtin(err, req, res) === true ||
        !!(res && res.headersSent && !sent);
    }
    if (took) {
      return true;
    }
    return ResponseHandler.runPlace('after', stage, err, req, res);
  }

  // The registration name: a short token, so a log line can carry it and
  // a caller cannot register under a blank or an inherited key. Called
  // from the registration methods, which log their own entry.
  private static hookName(name: string): boolean {
    return typeof name === 'string' && name.length > 0 &&
      name.length <= 64 && /^[A-Za-z][A-Za-z0-9._:-]*$/.test(name);
  }

  private static headerIndex(name: string): number {
    for (let i = 0; i < ResponseHandler.headerHooks.length; i++) {
      if (ResponseHandler.headerHooks[i].name === name) {
        return i;
      }
    }
    return -1;
  }

  private static errorIndex(name: string): number {
    for (let i = 0; i < ResponseHandler.errorHooks.length; i++) {
      if (ResponseHandler.errorHooks[i].name === name) {
        return i;
      }
    }
    return -1;
  }

  // One contributor's set(). A bad name, a blocked name and a header
  // already present are ignored. Called from prepare and extraLines.
  private static assign(name: string, value: string,
                        has: (name: string) => boolean,
                        write: (name: string, value: string) => void): void {
    if (!ResponseHandler.headerToken(name) ||
        ResponseHandler.blocked(name) || has(name)) {
      return;
    }
    const clean = String(value == null ? '' : value).replace(/[\r\n]/g, '');
    if (clean.length > 8192) {
      return;
    }
    try {
      write(name, clean);
    } catch (e) {
      // error-code: none — one contributor's header is dropped; the
      // response still leaves through the door that called prepare.
      log.debug("Caught in ResponseHandler.prepare(): " + name + ": " +
                ((e && (e as any).message) || e));
    }
  }

  private static headerToken(name: string): boolean {
    return typeof name === 'string' && name.length > 0 &&
      name.length <= 128 && /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name);
  }

  private static blocked(name: string): boolean {
    return !!BLOCKED[String(name).toLowerCase()];
  }

  // No Entering/Leaving pair: prepare and extraLines call it per response
  // once a contributor exists, and the empty list returns immediately.
  private static apply(req: any, set: HeaderSet): void {
    const list = ResponseHandler.headerHooks;
    for (let i = 0; i < list.length; i++) {
      const one = list[i];
      try {
        one.contribute(req, set);
      } catch (e) {
        // error-code: none — the contributor is contained so the response
        // and the later contributors still run.
        log.debug("Caught in ResponseHandler.prepare(): " + one.name +
                  ": " + ((e && (e as any).message) || e));
      }
    }
  }

  // No Entering/Leaving pair: offer calls it twice per error.
  private static runPlace(place: Place, stage: 'parser' | 'route', err: any,
                          req: any, res: any): boolean {
    const list = ResponseHandler.errorHooks;
    for (let i = 0; i < list.length; i++) {
      const one = list[i];
      if (one.place !== place) {
        continue;
      }
      if (one.stage !== 'both' && one.stage !== stage) {
        continue;
      }
      if (ResponseHandler.runOne(one, err, req, res)) {
        return true;
      }
    }
    return false;
  }

  private static runOne(one: ErrorHook, err: any, req: any,
                        res: any): boolean {
    const sent = !!(res && res.headersSent);
    try {
      if (one.handle(err, req, res) === true) {
        return true;
      }
      return !!(res && res.headersSent && !sent);
    } catch (e) {
      // error-code: none — the plug-in is contained and the built-in
      // answer still leaves, unless the plug-in already started writing.
      log.debug("Caught in ResponseHandler.offer(): " + one.name + ": " +
                ((e && (e as any).message) || e));
      return !!(res && res.headersSent && !sent);
    }
  }
};
