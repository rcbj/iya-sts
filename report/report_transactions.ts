// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: report_transactions.ts
//
// ---------------------------------------------------------------------------
// THE REPORT API'S DOORS ON THE TRANSACTION REGISTRY (#2447).
//
// Create, status and revoke are operations of this API. None of them is
// itself protected. The two probes, and since #2491 every definition and
// job write the model marks, redeem an identifier. The operation ids are this document's own
// (`postReportTransactions` and the four beside it): the row stores the
// operation id and not the document.
//
// `common/transactions` is required inside a handler, not at load.
//
// The gate already requires `report:use` or `report:admin` for a write.
// The registry ANDs `requiredScopes`, so create passes an empty list: a
// token that holds only one of the two would be refused if both were
// named. Status is a read at the gate (`report:read` is enough). The
// caller's `jti` is `res.locals.reportTokenJti`, set when the token is
// accepted, and is not a member of the caller `/me` answers.
//
// A registry decision is `{ ok, errors, error }`, which is the shape the
// five doors declare. A missing module is answered by the route, in the
// Error shape every other report operation declares, and does not come
// through here.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import InstanceSlot = require('../common/instance_slot');
import HttpStatus = require('../common/http_status');

type Json = any;

interface ReportTransactionsDeps {
  log: typeof helpers.log;
}

/**
 * The report API's transaction operations.
 */
class ReportTransactions {
  /**
   * @param deps - the log
   */
  constructor(private readonly deps: ReportTransactionsDeps) {
    deps.log.debug("Entering ReportTransactions.constructor().");
    deps.log.debug("Leaving ReportTransactions.constructor().");
  }

  /**
   * The dependencies a process uses.
   *
   * @returns the log
   */
  static defaultDeps(): ReportTransactionsDeps {
    helpers.log.debug("Entering ReportTransactions.defaultDeps().");
    helpers.log.debug("Leaving ReportTransactions.defaultDeps().");
    return { log: helpers.log };
  }

  /**
   * The caller the registry binds. The realm is empty: the registry uses
   * the ambient realm, which is the realm the token was accepted in.
   *
   * @param res - the response, after the gate
   * @param who - the report caller
   * @returns the registry's caller
   */
  static callerOf(res: Json, who: Json): Json {
    helpers.log.debug("Entering ReportTransactions.callerOf().");
    const person = who || {};
    const scope = String(person.scope || '').split(/\s+/).filter(
      function (part: string): boolean {
        return part.length > 0;
      });
    helpers.log.debug("Leaving ReportTransactions.callerOf().");
    return {
      sub: String(person.subject || ''),
      realm: '',
      clientId: String(person.clientId || ''),
      scopes: scope,
      jti: String((res && res.locals && res.locals.reportTokenJti) || '')
    };
  }

  /**
   * Sends one JSON answer in this API's cache policy.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the JSON
   * @returns nothing
   */
  /**
   * A refusal in this API's own shape, `Error` in `models/api/report.tsp`:
   * `{ error, error_description }`, as every other report-api refusal is
   * (#2491). It used to be the account API's `{ ok, errors, error }`,
   * which that model does not admit, so the response check answered every
   * registry refusal here with a 500. The page reads `error` alone.
   *
   * @param error - the machine-readable class
   * @param errors - the sentences, or nothing
   * @returns the body
   */
  static errorBody(error: Json, errors: Json): Json {
    helpers.log.debug("Entering ReportTransactions.errorBody().");
    const sentences = Array.isArray(errors) && errors.length
      ? errors.map(String)
      : ['The transaction registry could not be reached.'];
    helpers.log.debug("Leaving ReportTransactions.errorBody().");
    return { error: String(error || 'transaction_unavailable'),
             error_description: sentences.join(' ') };
  }

  static send(res: Json, status: number, body: Json): void {
    helpers.log.debug("Entering ReportTransactions.send().");
    if (res.headersSent) {
      helpers.log.debug("Leaving ReportTransactions.send(). Already sent.");
      return;
    }
    res.set('Cache-Control', 'no-store');
    res.status(status);
    res.type('application/json');
    res.send(JSON.stringify(body));
    helpers.log.debug("Leaving ReportTransactions.send().");
  }

  /**
   * Sends the registry's decision. A challenge and a retry are headers.
   *
   * @param res - the response
   * @param decision - what the registry returned
   * @returns nothing
   */
  static answer(res: Json, decision: Json): void {
    helpers.log.debug("Entering ReportTransactions.answer().");
    if (!decision || decision.ok !== true) {
      const refused = decision || {};
      if (refused.wwwAuthenticate) {
        res.set('WWW-Authenticate', String(refused.wwwAuthenticate));
      }
      if (refused.retryAfterS) {
        res.set('Retry-After', String(refused.retryAfterS));
      }
      helpers.log.debug("Leaving ReportTransactions.answer(). Refused.");
      // error-code: none — the code is the registry's, on the decision.
      errorCodes.mark(res, String(refused.code || 'STS-TXN-0001'));
      ReportTransactions.send(res, Number(refused.status) ||
                                          HttpStatus.INTERNAL_SERVER_ERROR,
        ReportTransactions.errorBody(refused.error, refused.errors));
      return;
    }
    helpers.log.debug("Leaving ReportTransactions.answer().");
    ReportTransactions.send(res, HttpStatus.OK, decision.body);
  }

  /**
   * The registry could not be asked. The body is the doors' shape.
   *
   * @param res - the response
   * @param code - STS-TXN-0001 on create, STS-TXN-0014 otherwise
   * @param sentence - the English sentence
   * @returns nothing
   */
  static unavailable(res: Json, code: string, sentence: string): void {
    const log = helpers.log;
    log.debug("Entering ReportTransactions.unavailable().");
    errorCodes.mark(res, code);
    // STS-TXN-0001 on create, STS-TXN-0014 on status and revoke.
    ReportTransactions.send(res, HttpStatus.SERVICE_UNAVAILABLE,
      ReportTransactions.errorBody('transaction_unavailable', [sentence]));
    log.debug("Leaving ReportTransactions.unavailable().");
  }

  /**
   * Forwards a registry refusal from `enforce`. The code is the
   * registry's.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param code - the error code
   * @param errors - the sentences
   * @param extra - `{ error }`
   * @returns nothing
   */
  // The code is the registry's (STS-TXN-0014 when none was passed).
  static refuse(res: Json, status: number, code: string, errors: Json,
                extra: Json): void {
    helpers.log.debug("Entering ReportTransactions.refuse().");
    // error-code: none — the code is the registry's, passed in `code`.
    errorCodes.mark(res, String(code || 'STS-TXN-0014'));
    ReportTransactions.send(res, Number(status) ||
                                        HttpStatus.INTERNAL_SERVER_ERROR,
      ReportTransactions.errorBody(extra && extra.error, errors));
    helpers.log.debug("Leaving ReportTransactions.refuse().");
  }

  /**
   * Issues one identifier for a protected operation of this API.
   *
   * @param req - the request
   * @param res - the response
   * @param who - the report caller
   * @param body - the posted object
   * @returns nothing
   */
  static async create(req: Json, res: Json, who: Json,
                      body: Json): Promise<void> {
    helpers.log.debug("Entering ReportTransactions.create().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      // The gate already required report:use or report:admin. Naming
      // both here would refuse a token that holds only one.
      decision = await tx.create({
        document: 'report', req: req,
        caller: ReportTransactions.callerOf(res, who), body: body,
        requiredScopes: []
      });
    } catch (err) {
      helpers.log.debug("Caught in ReportTransactions.create(): " +
                        ((err && err.message) || err));
      helpers.log.debug("Leaving ReportTransactions.create(). Threw.");
      ReportTransactions.unavailable(res, 'STS-TXN-0001',
        'The transaction registry could not be reached.');
      return;
    }
    helpers.log.debug("Leaving ReportTransactions.create().");
    ReportTransactions.answer(res, decision);
  }

  /**
   * The state of one identifier, by the status handle.
   *
   * @param res - the response
   * @param who - the report caller
   * @param body - the posted object
   * @returns nothing
   */
  static async status(res: Json, who: Json, body: Json): Promise<void> {
    helpers.log.debug("Entering ReportTransactions.status().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.statusOf({
        caller: ReportTransactions.callerOf(res, who), body: body
      });
    } catch (err) {
      helpers.log.debug("Caught in ReportTransactions.status(): " +
                        ((err && err.message) || err));
      helpers.log.debug("Leaving ReportTransactions.status(). Threw.");
      ReportTransactions.unavailable(res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    helpers.log.debug("Leaving ReportTransactions.status().");
    ReportTransactions.answer(res, decision);
  }

  /**
   * Revokes one issued identifier of this caller.
   *
   * @param res - the response
   * @param who - the report caller
   * @param body - the posted object
   * @returns nothing
   */
  static async revoke(res: Json, who: Json, body: Json): Promise<void> {
    helpers.log.debug("Entering ReportTransactions.revoke().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.revoke({
        caller: ReportTransactions.callerOf(res, who), body: body
      });
    } catch (err) {
      helpers.log.debug("Caught in ReportTransactions.revoke(): " +
                        ((err && err.message) || err));
      helpers.log.debug("Leaving ReportTransactions.revoke(). Threw.");
      ReportTransactions.unavailable(res, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.');
      return;
    }
    helpers.log.debug("Leaving ReportTransactions.revoke().");
    ReportTransactions.answer(res, decision);
  }

  /**
   * The probe's answer, after the route has redeemed the identifier.
   *
   * @param res - the response
   * @returns nothing
   */
  static probe(res: Json): void {
    helpers.log.debug("Entering ReportTransactions.probe().");
    ReportTransactions.send(res, HttpStatus.OK, { ok: true });
    helpers.log.debug("Leaving ReportTransactions.probe().");
  }
}

const slot = new InstanceSlot<ReportTransactions>(
  'report/report_transactions',
  () => new ReportTransactions(ReportTransactions.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The report API's transaction operations (#2447).
 * @namespace
 */
export = {
  ReportTransactions: ReportTransactions,
  installInstance: (instance: ReportTransactions): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin()
};
