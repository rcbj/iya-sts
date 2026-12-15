// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: admin_transactions.ts
//
// ---------------------------------------------------------------------------
// THE MANAGEMENT API'S DOORS ON THE TRANSACTION REGISTRY (#2447).
//
// Create, status and revoke are operations of this API. None of them is
// itself protected: creating an identifier does not redeem one, and a
// status or a revoke is named by the status handle, which is not a bearer.
// Since #2491 the sensitive management operations the model marks redeem
// an identifier — passwords, second factors, roles, keys, client
// secrets, deletions — beside the two probes, which redeem one and do
// nothing else.
//
// The operation ids are this document's own (`postAdminTransactions` and
// the four beside it). The row stores the operation id and not the
// document, so they must not repeat an account, report or sign-in
// operation's.
//
// `common/transactions` is required inside a handler, not at load. A
// require here would register the three jobs on the default map when this
// module is first built.
//
// The gate refuses a token that lacks `admin:write` before this handler
// runs, so that refusal spends neither the write budget nor a create.
// `requiredScopes` is still `admin:write`: an operation the table does not
// protect is refused for that, before the scope is asked, and a token that
// reached this handler without the scope is the backstop. Status is the
// one POST the gate and the write budget treat as a read (`readsOnly`).
//
// The caller is `res.locals.apiCaller`. The token's `jti` stays on
// `res.locals.apiTokenClaims` and is not added to the caller the index
// answers. With the gate open (`adminApi.authRequired` off, development
// only) there is no caller and no `jti`: create answers 403 STS-TXN-0004
// and stores nothing. No `jti` is invented.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');

type Json = any;

interface AdminTransactionsDeps {
  log: typeof helpers.log;
}

/**
 * The management API's transaction operations.
 */
class AdminTransactions {
  /**
   * @param deps - the log. Not kept: every method is static and reads the
   *   API's own deps (#2744).
   */
  constructor(deps: AdminTransactionsDeps) {
    deps.log.debug("Entering AdminTransactions.constructor().");
    deps.log.debug("Leaving AdminTransactions.constructor().");
  }

  /**
   * The dependencies a process uses.
   *
   * @returns the log
   */
  static defaultDeps(): AdminTransactionsDeps {
    helpers.log.debug("Entering AdminTransactions.defaultDeps().");
    helpers.log.debug("Leaving AdminTransactions.defaultDeps().");
    return { log: helpers.log };
  }

  /**
   * The caller the registry binds. An absent caller is empty strings, so
   * create refuses before it stores a row rather than answering 401 for
   * a missing object.
   *
   * @param res - the response, after the gate
   * @returns the registry's caller
   */
  static callerOf(res: Json): Json {
    helpers.log.debug("Entering AdminTransactions.callerOf().");
    const caller = (res && res.locals && res.locals.apiCaller) || {};
    const claims = (res && res.locals && res.locals.apiTokenClaims) || {};
    const scopes = Array.isArray(caller.scopes) ? caller.scopes.slice()
                                                 : [];
    // WHETHER THE CALLER IS A PROGRAM (#2761): an application's
    // client-credentials token, or a service account's. Its token has no
    // sign-on session, so the registry binds its identifier to the token
    // itself. `AdminApi.callerIsProgram()` is the one definition; the API
    // is required here, at the request, because it requires this module
    // at load and is fully built by the time a request arrives.
    let program = false;
    if (res && res.locals && res.locals.apiCaller) {
      const api: Json = require('./admin_api');
      program = api.AdminApi.callerIsProgram(caller) === true;
    }
    helpers.log.debug("Leaving AdminTransactions.callerOf().");
    return {
      sub: String(caller.sub || ''),
      realm: String(caller.realm || ''),
      clientId: String(caller.clientId || ''),
      scopes: scopes,
      jti: String(claims.jti || ''),
      program: program
    };
  }

  /**
   * Sends the registry's decision through this API's own answers. A
   * challenge and a retry are headers, set before the body leaves.
   *
   * @param api - the management API
   * @param res - the response
   * @param decision - what the registry returned
   * @returns nothing
   */
  static answer(api: Json, res: Json, decision: Json): void {
    const log = api.deps.log;
    log.debug("Entering AdminTransactions.answer().");
    if (!decision || decision.ok !== true) {
      const refused = decision || {};
      if (refused.wwwAuthenticate) {
        res.set('WWW-Authenticate', String(refused.wwwAuthenticate));
      }
      if (refused.retryAfterS) {
        res.set('Retry-After', String(refused.retryAfterS));
      }
      log.debug("Leaving AdminTransactions.answer(). Refused.");
      // error-code: none — the code is the registry's, on the decision.
      api.deps.errorCodes.mark(res, String(refused.code || 'STS-TXN-0001'));
      api.sendJson(res, Number(refused.status) || 500, {
        ok: false,
        errors: refused.errors ||
          ['The transaction registry could not be reached.'],
        error: refused.error || 'transaction_unavailable'
      });
      return;
    }
    log.debug("Leaving AdminTransactions.answer().");
    api.sendJson(res, 200, decision.body);
  }

  /**
   * The registry could not be asked.
   *
   * @param api - the management API
   * @param res - the response
   * @param code - STS-TXN-0001 on create, STS-TXN-0014 otherwise
   * @param sentence - the English sentence
   * @returns nothing
   */
  static unavailable(api: Json, res: Json, code: string,
                     sentence: string): void {
    const log = api.deps.log;
    log.debug("Entering AdminTransactions.unavailable().");
    api.deps.errorCodes.mark(res, code);
    // STS-TXN-0001 on create, STS-TXN-0014 on status and revoke.
    api.sendJson(res, 503, {
      ok: false,
      errors: [sentence],
      error: 'transaction_unavailable'
    });
    log.debug("Leaving AdminTransactions.unavailable().");
  }

  /**
   * Issues one identifier for a protected operation of this API.
   *
   * @param api - the management API
   * @param req - the request
   * @param res - the response
   * @param body - the checked body
   * @returns the answer
   */
  static async create(api: Json, req: Json, res: Json,
                      body: Json): Promise<void> {
    const log = api.deps.log;
    log.debug("Entering AdminTransactions.create().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.create({
        document: 'management', req: req,
        caller: AdminTransactions.callerOf(res), body: body,
        requiredScopes: ['admin:write']
      });
    } catch (err) {
      // The registry answers its own refusals. A throw is the module not
      // answering, which is the same as the registry being down.
      log.debug("Caught in AdminTransactions.create(): " +
                ((err && err.message) || err));
      log.debug("Leaving AdminTransactions.create(). Threw.");
      AdminTransactions.unavailable(api, res, 'STS-TXN-0001',
        'The transaction registry could not be reached.');
      return;
    }
    log.debug("Leaving AdminTransactions.create().");
    AdminTransactions.answer(api, res, decision);
  }

  /**
   * The state of one identifier, by the status handle.
   *
   * @param api - the management API
   * @param res - the response
   * @param body - the checked body
   * @returns the answer
   */
  static async status(api: Json, res: Json, body: Json): Promise<void> {
    const log = api.deps.log;
    log.debug("Entering AdminTransactions.status().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.statusOf({
        caller: AdminTransactions.callerOf(res), body: body
      });
    } catch (err) {
      log.debug("Caught in AdminTransactions.status(): " +
                ((err && err.message) || err));
      log.debug("Leaving AdminTransactions.status(). Threw.");
      AdminTransactions.unavailable(api, res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    log.debug("Leaving AdminTransactions.status().");
    AdminTransactions.answer(api, res, decision);
  }

  /**
   * Revokes one issued identifier of this caller.
   *
   * @param api - the management API
   * @param res - the response
   * @param body - the checked body
   * @returns the answer
   */
  static async revoke(api: Json, res: Json, body: Json): Promise<void> {
    const log = api.deps.log;
    log.debug("Entering AdminTransactions.revoke().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.revoke({
        caller: AdminTransactions.callerOf(res), body: body
      });
    } catch (err) {
      log.debug("Caught in AdminTransactions.revoke(): " +
                ((err && err.message) || err));
      log.debug("Leaving AdminTransactions.revoke(). Threw.");
      AdminTransactions.unavailable(api, res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    log.debug("Leaving AdminTransactions.revoke().");
    AdminTransactions.answer(api, res, decision);
  }
}

const slot = new InstanceSlot<AdminTransactions>(
  'mgmt-api/admin_transactions',
  () => new AdminTransactions(AdminTransactions.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The management API's transaction operations (#2447).
 * @namespace
 */
export = {
  AdminTransactions: AdminTransactions,
  installInstance: (instance: AdminTransactions): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin()
};
