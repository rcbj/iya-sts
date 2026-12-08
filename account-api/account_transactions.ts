// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: account_transactions.ts
//
// ---------------------------------------------------------------------------
// THE ACCOUNT API'S DOORS ON THE TRANSACTION REGISTRY (#2447).
//
// Create, status and revoke are operations of this API. None of them is
// itself protected: creating an identifier does not redeem one, and a
// status or a revoke is named by the status handle, which is not a bearer.
// Since #2491 the account operations the model marks redeem an identifier
// — a password, a key, a second factor, a certificate, a consent, a
// device, a grant — beside the two probes, which redeem one and do nothing
// else.
//
// `common/transactions` is required inside a handler, not at load. This
// module is built with the account API, before the composition root
// installs the registry. A require here would register the three jobs on
// the default map.
//
// Create is the one operation the gate lets a read token reach
// (`acceptsReadScope`). The handler then asks the registry to challenge
// the scope the named operation takes. In this slice that is
// `account:manage` when the operation is in the table, and nothing when
// it is not: an operation that is not protected is refused for that,
// before the scope is asked. Status is the one POST that does not count
// as an account write (`readsOnly`).
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const CREATE_BODY = ModelZod.body('account', 'postTransactions');
const STATUS_BODY = ModelZod.body('account', 'postTransactionsStatus');
const REVOKE_BODY = ModelZod.body('account', 'postTransactionsRevoke');

interface AccountTransactionsDeps {
  log: typeof helpers.log;
}

/**
 * The account API's transaction operations.
 */
class AccountTransactions {
  /**
   * @param deps - the log
   */
  constructor(private readonly deps: AccountTransactionsDeps) {
    deps.log.debug("Entering AccountTransactions.constructor().");
    deps.log.debug("Leaving AccountTransactions.constructor().");
  }

  /**
   * The dependencies a process uses.
   *
   * @returns the log
   */
  static defaultDeps(): AccountTransactionsDeps {
    helpers.log.debug("Entering AccountTransactions.defaultDeps().");
    helpers.log.debug("Leaving AccountTransactions.defaultDeps().");
    return { log: helpers.log };
  }

  /**
   * The caller the registry binds, including the token's `jti`.
   *
   * @param caller - who the gate accepted
   * @returns the registry's caller
   */
  static callerOf(caller: AccountCaller): Json {
    helpers.log.debug("Entering AccountTransactions.callerOf().");
    helpers.log.debug("Leaving AccountTransactions.callerOf().");
    return {
      sub: caller.sub, realm: caller.realm, clientId: caller.clientId,
      scopes: caller.scopes, jti: String(caller.jti || '')
    };
  }

  /**
   * Sends the registry's decision through this API's own answers. A
   * challenge and a retry are headers, set before the body leaves.
   *
   * @param ctx - the API's helpers
   * @param res - the response
   * @param decision - what the registry returned
   * @returns nothing
   */
  static answer(ctx: AccountContext, res: Json, decision: Json): unknown {
    const log = ctx.log;
    log.debug("Entering AccountTransactions.answer().");
    if (!decision || decision.ok !== true) {
      const refused = decision || {};
      if (refused.wwwAuthenticate) {
        res.set('WWW-Authenticate', String(refused.wwwAuthenticate));
      }
      if (refused.retryAfterS) {
        res.set('Retry-After', String(refused.retryAfterS));
      }
      log.debug("Leaving AccountTransactions.answer(). Refused.");
      // error-code: none — the code is the registry's, on the decision.
      return ctx.refuse(res, Number(refused.status) || 500,
        String(refused.code || 'STS-TXN-0001'),
        refused.errors ||
          ['The transaction registry could not be reached.'],
        { error: refused.error || 'transaction_unavailable' });
    }
    log.debug("Leaving AccountTransactions.answer().");
    return ctx.json(res, 200, decision.body);
  }

  /**
   * Issues one identifier for a protected operation of this API.
   *
   * @param ctx - the API's helpers
   * @param req - the request
   * @param res - the response
   * @param caller - who the gate accepted
   * @param body - the checked body
   * @returns the answer
   */
  static async create(ctx: AccountContext, req: Json, res: Json,
                      caller: AccountCaller, body: Json): Promise<unknown> {
    const log = ctx.log;
    log.debug("Entering AccountTransactions.create().");
    const tx = require('../common/transactions');
    const named = String((body && body.operation) || '');
    // At the request, the table is already built. During the build this
    // would re-enter operations() and never return.
    const scopes = ctx.operationScopes(named);
    let decision: Json = null;
    try {
      decision = await tx.create({
        document: 'account', req: req,
        caller: AccountTransactions.callerOf(caller), body: body,
        requiredScopes: scopes || []
      });
    } catch (err) {
      // The registry answers its own refusals. A throw is the module not
      // answering, which is the same as the registry being down.
      log.debug("Caught in AccountTransactions.create(): " +
                ((err && err.message) || err));
      log.debug("Leaving AccountTransactions.create(). Threw.");
      return ctx.refuse(res, 503, 'STS-TXN-0001',
        'The transaction registry could not be reached.',
        { error: 'transaction_unavailable' });
    }
    log.debug("Leaving AccountTransactions.create().");
    return AccountTransactions.answer(ctx, res, decision);
  }

  /**
   * The state of one identifier, by the status handle.
   *
   * @param ctx - the API's helpers
   * @param res - the response
   * @param caller - who the gate accepted
   * @param body - the checked body
   * @returns the answer
   */
  static async status(ctx: AccountContext, res: Json, caller: AccountCaller,
                      body: Json): Promise<unknown> {
    const log = ctx.log;
    log.debug("Entering AccountTransactions.status().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.statusOf({
        caller: AccountTransactions.callerOf(caller), body: body
      });
    } catch (err) {
      log.debug("Caught in AccountTransactions.status(): " +
                ((err && err.message) || err));
      log.debug("Leaving AccountTransactions.status(). Threw.");
      return ctx.refuse(res, 503, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.',
        { error: 'transaction_unavailable' });
    }
    log.debug("Leaving AccountTransactions.status().");
    return AccountTransactions.answer(ctx, res, decision);
  }

  /**
   * Revokes one issued identifier of this caller.
   *
   * @param ctx - the API's helpers
   * @param res - the response
   * @param caller - who the gate accepted
   * @param body - the checked body
   * @returns the answer
   */
  static async revoke(ctx: AccountContext, res: Json, caller: AccountCaller,
                      body: Json): Promise<unknown> {
    const log = ctx.log;
    log.debug("Entering AccountTransactions.revoke().");
    const tx = require('../common/transactions');
    let decision: Json = null;
    try {
      decision = await tx.revoke({
        caller: AccountTransactions.callerOf(caller), body: body
      });
    } catch (err) {
      log.debug("Caught in AccountTransactions.revoke(): " +
                ((err && err.message) || err));
      log.debug("Leaving AccountTransactions.revoke(). Threw.");
      return ctx.refuse(res, 503, 'STS-TXN-0014',
        'The transaction registry could not be reached. Try again.',
        { error: 'transaction_unavailable' });
    }
    log.debug("Leaving AccountTransactions.revoke().");
    return AccountTransactions.answer(ctx, res, decision);
  }

  /**
   * The Account API operations.
   *
   * @param ctx - the API's shared helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    log.debug("Entering AccountTransactions.accountOperations().");
    const rows: AccountOperation[] = [
      {
        method: 'POST', path: ctx.BASE + '/transactions',
        operationId: 'postTransactions', access: 'person',
        acceptsReadScope: true, tag: 'Transactions',
        summary: 'Creates a transaction identifier', body: CREATE_BODY,
        handler: function (req, res, caller, input): Promise<unknown> {
          return AccountTransactions.create(ctx, req, res,
            caller as AccountCaller, input.body);
        }
      },
      {
        method: 'POST', path: ctx.BASE + '/transactions/status',
        operationId: 'postTransactionsStatus', access: 'person',
        readsOnly: true, tag: 'Transactions',
        summary: 'Reads a transaction by its status handle',
        body: STATUS_BODY,
        handler: function (req, res, caller, input): Promise<unknown> {
          return AccountTransactions.status(ctx, res,
            caller as AccountCaller, input.body);
        }
      },
      {
        method: 'POST', path: ctx.BASE + '/transactions/revoke',
        operationId: 'postTransactionsRevoke', access: 'person',
        tag: 'Transactions',
        summary: 'Revokes a transaction identifier before it is used',
        body: REVOKE_BODY,
        handler: function (req, res, caller, input): Promise<unknown> {
          return AccountTransactions.revoke(ctx, res,
            caller as AccountCaller, input.body);
        }
      },
      {
        method: 'POST', path: ctx.BASE + '/transactions/probe',
        operationId: 'postTransactionsProbe', access: 'person',
        tag: 'Transactions',
        summary: 'Redeems a transaction identifier',
        handler: function (req, res): unknown {
          return ctx.json(res, 200, { ok: true });
        }
      },
      {
        method: 'POST', path: ctx.BASE + '/transactions/probe-navigation',
        operationId: 'postTransactionsProbeNavigation', access: 'person',
        tag: 'Transactions',
        summary: 'Redeems a transaction identifier bound to the sign-on ' +
                 'session',
        handler: function (req, res): unknown {
          return ctx.json(res, 200, { ok: true });
        }
      }
    ];
    log.debug("Leaving AccountTransactions.accountOperations(). " +
              rows.length);
    return rows;
  }
}

const slot = new InstanceSlot<AccountTransactions>(
  'account-api/account_transactions',
  () => new AccountTransactions(AccountTransactions.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The Account API's transaction operations (#2447).
 * @namespace
 */
export = {
  AccountTransactions: AccountTransactions,
  installInstance: (instance: AccountTransactions): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
