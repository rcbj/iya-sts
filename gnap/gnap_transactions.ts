// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_transactions.ts
//
// ---------------------------------------------------------------------------
// GNAP'S INTERACTION DOORS ON THE TRANSACTION REGISTRY (#2447).
//
// Create, status and revoke are operations of this API. None of them is
// itself protected. The two probes, and since #2491 entering a user code
// and answering an approval, redeem an identifier, and only after the CSRF
// binding in `gnap_interact.ts`. The operation ids are this document's own
// (`postGnapTransactions` and the four beside it): the row stores the
// operation id and not the document.
//
// This API has no bearer gate. An interaction page presents the sign-on
// session cookie of the resource owner and no access token, so the caller
// is that session (#2491): `AuthnTransactions.cookieCaller()`, its id as
// `sid`, read only after `GnapInteract.bound()` accepted the CSRF token of
// that same session. No `jti` is invented from `Authorization`.
//
// `common/transactions` is required inside a handler, not at load. A
// registry decision goes through `answerTransaction`, which holds the
// body to `gnap-api-transaction` and keeps the registry's error token.
// `apiRefusal()` is not used for a registry decision: it is the
// interaction API's own refusal shape. A missing module is answered by
// the route, and only for these doors.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');

type Json = any;

interface GnapTransactionsDeps {
  log: typeof helpers.log;
}

/**
 * GNAP's interaction transaction operations.
 */
class GnapTransactions {
  /**
   * @param deps - the log
   */
  constructor(private readonly deps: GnapTransactionsDeps) {
    deps.log.debug("Entering GnapTransactions.constructor().");
    deps.log.debug("Leaving GnapTransactions.constructor().");
  }

  /**
   * The dependencies a process uses.
   *
   * @returns the log
   */
  static defaultDeps(): GnapTransactionsDeps {
    helpers.log.debug("Entering GnapTransactions.defaultDeps().");
    helpers.log.debug("Leaving GnapTransactions.defaultDeps().");
    return { log: helpers.log };
  }

  /**
   * The caller the registry binds: the sign-on session behind the
   * browser's cookie, or the empty caller when there is none.
   *
   * @param req - the request
   * @returns the registry's caller
   */
  static callerOf(req: Json): Json {
    helpers.log.debug("Entering GnapTransactions.callerOf().");
    // Lazily: the sign-in door is a library this one shares the cookie's
    // caller with; neither registers a route at load.
    const door = require('../authn/authn_transactions');
    const caller = door.AuthnTransactions.cookieCaller(req);
    helpers.log.debug("Leaving GnapTransactions.callerOf().");
    return caller;
  }

  /**
   * Sends the registry's decision. A challenge and a retry are headers.
   * The error token is the registry's.
   *
   * @param interact - the interaction API
   * @param res - the response
   * @param decision - what the registry returned
   * @returns nothing
   */
  static answer(interact: Json, res: Json, decision: Json): void {
    const log = interact.deps.log;
    log.debug("Entering GnapTransactions.answer().");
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
      log.debug("Leaving GnapTransactions.answer(). Refused.");
      // error-code: none — the code is the registry's, on the decision.
      interact.deps.errorCodes.mark(res,
        String(refused.code || 'STS-TXN-0001'));
      interact.answerTransaction(res, Number(refused.status) || 500, {
        ok: false,
        errors: errors,
        error: error,
        error_description: String(errors[0] || error)
      });
      return;
    }
    log.debug("Leaving GnapTransactions.answer().");
    interact.answerTransaction(res, 200, decision.body);
  }

  /**
   * The registry could not be asked.
   *
   * @param interact - the interaction API
   * @param res - the response
   * @param code - STS-TXN-0001 on create, STS-TXN-0014 otherwise
   * @param sentence - the English sentence
   * @returns nothing
   */
  static unavailable(interact: Json, res: Json, code: string,
                     sentence: string): void {
    const log = interact.deps.log;
    log.debug("Entering GnapTransactions.unavailable().");
    interact.deps.errorCodes.mark(res, code);
    interact.answerTransaction(res, 503, {
      ok: false,
      errors: [sentence],
      error: 'transaction_unavailable',
      error_description: sentence
    });
    log.debug("Leaving GnapTransactions.unavailable().");
  }

  /**
   * Forwards a registry refusal from `enforce`. The code is the
   * registry's.
   *
   * @param interact - the interaction API
   * @param res - the response
   * @param status - the HTTP status
   * @param code - the error code
   * @param errors - the sentences
   * @param extra - `{ error }`
   * @returns nothing
   */
  static refuse(interact: Json, res: Json, status: number, code: string,
                errors: Json, extra: Json): void {
    const log = interact.deps.log;
    log.debug("Entering GnapTransactions.refuse().");
    const said = errors ||
      ['The transaction registry could not be reached.'];
    const error = (extra && extra.error) || 'transaction_unavailable';
    // error-code: none — the code is the registry's, passed in `code`.
    interact.deps.errorCodes.mark(res, String(code || 'STS-TXN-0014'));
    interact.answerTransaction(res, Number(status) || 500, {
      ok: false,
      errors: said,
      error: error,
      error_description: String(said[0] || error)
    });
    log.debug("Leaving GnapTransactions.refuse().");
  }

  /**
   * Issues one identifier for a protected operation of this API.
   *
   * @param interact - the interaction API
   * @param req - the request
   * @param res - the response
   * @param body - the checked body
   * @returns nothing
   */
  static async create(interact: Json, req: Json, res: Json,
                      body: Json): Promise<void> {
    const log = interact.deps.log;
    log.debug("Entering GnapTransactions.create().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.create({
        document: 'gnap', req: req,
        caller: GnapTransactions.callerOf(req), body: body,
        requiredScopes: []
      });
    } catch (err) {
      log.debug("Caught in GnapTransactions.create(): " +
                ((err && err.message) || err));
      log.debug("Leaving GnapTransactions.create(). Threw.");
      GnapTransactions.unavailable(interact, res, 'STS-TXN-0001',
        'The transaction registry could not be reached.');
      return;
    }
    log.debug("Leaving GnapTransactions.create().");
    GnapTransactions.answer(interact, res, decision);
  }

  /**
   * The state of one identifier, by the status handle.
   *
   * @param interact - the interaction API
   * @param req - the request
   * @param res - the response
   * @param body - the checked body
   * @returns nothing
   */
  static async status(interact: Json, req: Json, res: Json,
                      body: Json): Promise<void> {
    const log = interact.deps.log;
    log.debug("Entering GnapTransactions.status().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.statusOf({
        caller: GnapTransactions.callerOf(req), body: body
      });
    } catch (err) {
      log.debug("Caught in GnapTransactions.status(): " +
                ((err && err.message) || err));
      log.debug("Leaving GnapTransactions.status(). Threw.");
      GnapTransactions.unavailable(interact, res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    log.debug("Leaving GnapTransactions.status().");
    GnapTransactions.answer(interact, res, decision);
  }

  /**
   * Revokes one issued identifier of this caller.
   *
   * @param interact - the interaction API
   * @param req - the request
   * @param res - the response
   * @param body - the checked body
   * @returns nothing
   */
  static async revoke(interact: Json, req: Json, res: Json,
                      body: Json): Promise<void> {
    const log = interact.deps.log;
    log.debug("Entering GnapTransactions.revoke().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.revoke({
        caller: GnapTransactions.callerOf(req), body: body
      });
    } catch (err) {
      log.debug("Caught in GnapTransactions.revoke(): " +
                ((err && err.message) || err));
      log.debug("Leaving GnapTransactions.revoke(). Threw.");
      GnapTransactions.unavailable(interact, res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    log.debug("Leaving GnapTransactions.revoke().");
    GnapTransactions.answer(interact, res, decision);
  }
}

const slot = new InstanceSlot<GnapTransactions>(
  'gnap/gnap_transactions',
  () => new GnapTransactions(GnapTransactions.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * GNAP's interaction transaction operations (#2447).
 * @namespace
 */
export = {
  GnapTransactions: GnapTransactions,
  installInstance: (instance: GnapTransactions): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin()
};
