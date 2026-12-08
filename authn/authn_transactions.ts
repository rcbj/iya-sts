// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authn_transactions.ts
//
// ---------------------------------------------------------------------------
// THE SIGN-IN API'S DOORS ON THE TRANSACTION REGISTRY (#2447).
//
// Create, status and revoke are operations of this API. None of them is
// itself protected. The two probes, and since #2491 every sign-in, sign-out
// and consent act the model marks, redeem an identifier, and only after
// the CSRF binding in `authn_api.ts` (`redeemIfMarked()`). The operation
// ids are this document's own (`postAuthnTransactions` and the four beside
// it): the row stores the operation id and not the document.
//
// This API has no bearer gate. A sign-in screen does not present an
// access token, so the caller is THE SIGN-ON SESSION THE BROWSER'S COOKIE
// HOLDS (#2491): its id is passed as `sid` and the registry binds the row
// to it, as it binds a bearer API's row to the session of the token's
// `jti`. The subject is the session's person, or `urn:iya:sts:arrival`
// for a browser not signed in yet — the session a sign-in screen runs in
// before anybody is authenticated. Every door here is reached only after
// `AuthnApi.bound()` accepted the CSRF token of that same session, so a
// page of another origin cannot ask for or spend one. No `jti` is
// invented from `Authorization`. GNAP's interaction door uses the same
// caller (`cookieCaller()`).
//
// `common/transactions` is required inside a handler, not at load. A
// registry decision goes through `authn.answerJson`, with the registry's
// error token. `AuthnApi.refuse()` is not used: it forces
// `invalid_request`. A missing module is answered by the route, and only
// for these doors.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');

type Json = any;

interface AuthnTransactionsDeps {
  log: typeof helpers.log;
}

/**
 * The sign-in API's transaction operations.
 */
class AuthnTransactions {
  /**
   * @param deps - the log
   */
  constructor(private readonly deps: AuthnTransactionsDeps) {
    deps.log.debug("Entering AuthnTransactions.constructor().");
    deps.log.debug("Leaving AuthnTransactions.constructor().");
  }

  /**
   * The dependencies a process uses.
   *
   * @returns the log
   */
  static defaultDeps(): AuthnTransactionsDeps {
    helpers.log.debug("Entering AuthnTransactions.defaultDeps().");
    helpers.log.debug("Leaving AuthnTransactions.defaultDeps().");
    return { log: helpers.log };
  }

  /**
   * The caller the registry binds: the sign-on session behind the
   * browser's cookie, or the empty caller when there is none (create then
   * refuses before a row is stored).
   *
   * @param req - the request
   * @returns the registry's caller
   */
  static callerOf(req: Json): Json {
    helpers.log.debug("Entering AuthnTransactions.callerOf().");
    const caller = AuthnTransactions.cookieCaller(req);
    helpers.log.debug("Leaving AuthnTransactions.callerOf().");
    return caller;
  }

  /**
   * The registry's caller for a page that holds a sign-on session cookie
   * and no access token: the sign-in API, the sign-out and GNAP's
   * interaction pages (#2491).
   *
   * @param req - the request
   * @returns the caller, with `sid` the cookie's session id
   */
  static cookieCaller(req: Json): Json {
    helpers.log.debug("Entering AuthnTransactions.cookieCaller().");
    const empty = { sub: '', realm: '', clientId: '', scopes: [], jti: '',
                    sid: '' };
    let found: Json = null;
    let realm = '';
    try {
      // Lazily: `authn.ts` is built before this door and never requires
      // it, and `realms` is a leaf every module may reach.
      const authn = require('./authn');
      found = authn.cookieSession(req, authn.SESSION_COOKIE);
      realm = String(require('../common/realms').currentId() || '');
    } catch (err) {
      // No session that can be read is no caller: a create is refused and
      // a redeem answers 401, never a row bound to nothing.
      helpers.log.debug("Caught in AuthnTransactions.cookieCaller(): " +
                        ((err && err.message) || err));
      found = null;
    }
    if (!found || found.error || !found.id || !found.session) {
      helpers.log.debug("Leaving AuthnTransactions.cookieCaller(). None.");
      return empty;
    }
    const subject = String(found.session.subjectId || '') ||
                    AuthnTransactions.ARRIVAL;
    helpers.log.debug("Leaving AuthnTransactions.cookieCaller().");
    return { sub: subject, realm: realm, clientId: '', scopes: [], jti: '',
             sid: String(found.id) };
  }

  // The subject of a browser's session before anybody signed in to it.
  static readonly ARRIVAL = 'urn:iya:sts:arrival';

  /**
   * Sends the registry's decision. A challenge and a retry are headers.
   * The error token is the registry's, not `invalid_request`.
   *
   * @param api - the sign-in API
   * @param res - the response
   * @param decision - what the registry returned
   * @returns nothing
   */
  static answer(api: Json, res: Json, decision: Json): void {
    const log = api.deps.log;
    log.debug("Entering AuthnTransactions.answer().");
    if (!decision || decision.ok !== true) {
      const refused = decision || {};
      if (refused.wwwAuthenticate) {
        res.set('WWW-Authenticate', String(refused.wwwAuthenticate));
      }
      if (refused.retryAfterS) {
        res.set('Retry-After', String(refused.retryAfterS));
      }
      const errors = refused.errors ||
        ['The transaction registry could not be reached.'];
      const error = refused.error || 'transaction_unavailable';
      log.debug("Leaving AuthnTransactions.answer(). Refused.");
      // error-code: none — the code is the registry's, on the decision.
      api.deps.errorCodes.mark(res, String(refused.code || 'STS-TXN-0001'));
      api.deps.authn.answerJson(res, Number(refused.status) || 500, {
        ok: false,
        errors: errors,
        error: error,
        error_description: String(errors[0] || error)
      });
      return;
    }
    log.debug("Leaving AuthnTransactions.answer().");
    api.deps.authn.answerJson(res, 200, decision.body);
  }

  /**
   * The registry could not be asked.
   *
   * @param api - the sign-in API
   * @param res - the response
   * @param code - STS-TXN-0001 on create, STS-TXN-0014 otherwise
   * @param sentence - the English sentence
   * @returns nothing
   */
  static unavailable(api: Json, res: Json, code: string,
                     sentence: string): void {
    const log = api.deps.log;
    log.debug("Entering AuthnTransactions.unavailable().");
    api.deps.errorCodes.mark(res, code);
    api.deps.authn.answerJson(res, 503, {
      ok: false,
      errors: [sentence],
      error: 'transaction_unavailable',
      error_description: sentence
    });
    log.debug("Leaving AuthnTransactions.unavailable().");
  }

  /**
   * Forwards a registry refusal from `enforce`. The code is the
   * registry's.
   *
   * @param api - the sign-in API
   * @param res - the response
   * @param status - the HTTP status
   * @param code - the error code
   * @param errors - the sentences
   * @param extra - `{ error }`
   * @returns nothing
   */
  static refuse(api: Json, res: Json, status: number, code: string,
                errors: Json, extra: Json): void {
    const log = api.deps.log;
    log.debug("Entering AuthnTransactions.refuse().");
    const said = errors ||
      ['The transaction registry could not be reached.'];
    const error = (extra && extra.error) || 'transaction_unavailable';
    // error-code: none — the code is the registry's, passed in `code`.
    api.deps.errorCodes.mark(res, String(code || 'STS-TXN-0014'));
    api.deps.authn.answerJson(res, Number(status) || 500, {
      ok: false,
      errors: said,
      error: error,
      error_description: String(said[0] || error)
    });
    log.debug("Leaving AuthnTransactions.refuse().");
  }

  /**
   * Issues one identifier for a protected operation of this API.
   *
   * @param api - the sign-in API
   * @param req - the request
   * @param res - the response
   * @param body - the checked body
   * @returns nothing
   */
  static async create(api: Json, req: Json, res: Json,
                      body: Json): Promise<void> {
    const log = api.deps.log;
    log.debug("Entering AuthnTransactions.create().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.create({
        document: 'authn', req: req,
        caller: AuthnTransactions.callerOf(req), body: body,
        requiredScopes: []
      });
    } catch (err) {
      log.debug("Caught in AuthnTransactions.create(): " +
                ((err && err.message) || err));
      log.debug("Leaving AuthnTransactions.create(). Threw.");
      AuthnTransactions.unavailable(api, res, 'STS-TXN-0001',
        'The transaction registry could not be reached.');
      return;
    }
    log.debug("Leaving AuthnTransactions.create().");
    AuthnTransactions.answer(api, res, decision);
  }

  /**
   * The state of one identifier, by the status handle.
   *
   * @param api - the sign-in API
   * @param req - the request
   * @param res - the response
   * @param body - the checked body
   * @returns nothing
   */
  static async status(api: Json, req: Json, res: Json,
                      body: Json): Promise<void> {
    const log = api.deps.log;
    log.debug("Entering AuthnTransactions.status().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.statusOf({
        caller: AuthnTransactions.callerOf(req), body: body
      });
    } catch (err) {
      log.debug("Caught in AuthnTransactions.status(): " +
                ((err && err.message) || err));
      log.debug("Leaving AuthnTransactions.status(). Threw.");
      AuthnTransactions.unavailable(api, res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    log.debug("Leaving AuthnTransactions.status().");
    AuthnTransactions.answer(api, res, decision);
  }

  /**
   * Revokes one issued identifier of this caller.
   *
   * @param api - the sign-in API
   * @param req - the request
   * @param res - the response
   * @param body - the checked body
   * @returns nothing
   */
  static async revoke(api: Json, req: Json, res: Json,
                      body: Json): Promise<void> {
    const log = api.deps.log;
    log.debug("Entering AuthnTransactions.revoke().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.revoke({
        caller: AuthnTransactions.callerOf(req), body: body
      });
    } catch (err) {
      log.debug("Caught in AuthnTransactions.revoke(): " +
                ((err && err.message) || err));
      log.debug("Leaving AuthnTransactions.revoke(). Threw.");
      AuthnTransactions.unavailable(api, res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    log.debug("Leaving AuthnTransactions.revoke().");
    AuthnTransactions.answer(api, res, decision);
  }
}

const slot = new InstanceSlot<AuthnTransactions>(
  'authn/authn_transactions',
  () => new AuthnTransactions(AuthnTransactions.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The sign-in API's transaction operations (#2447).
 * @namespace
 */
export = {
  AuthnTransactions: AuthnTransactions,
  installInstance: (instance: AuthnTransactions): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin()
};
