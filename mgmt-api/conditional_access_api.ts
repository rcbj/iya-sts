// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: conditional_access_api.ts
// ---------------------------------------------------------------------------
// THE /admin-api/conditional-access OPERATIONS (#1396).
//
//   GET  /admin-api/conditional-access           the documents and the
//                                                switch
//   POST /admin-api/conditional-access/save
//   POST /admin-api/conditional-access/remove
//   POST /admin-api/conditional-access/import
//   POST /admin-api/conditional-access/export
//   POST /admin-api/conditional-access/simulate
//   POST /admin-api/conditional-access/history
//   POST /admin-api/conditional-access/clear     one person's restrictions
//                                                and signals
//
// EXPORT, SIMULATE AND HISTORY ONLY READ (`readsOnly`): the gate asks
// admin:read of them, as of a GET. They are POSTs because a simulation's
// context and a history's limit are bodies.
//
// POST, NOT PUT AND DELETE, for the same reason the branding operations
// are POST: this API's table, its document and its gate know GET and POST,
// and the console sends a form as a POST whose last segment is the action.
//
// THERE IS NO CONSOLE PAGE. The enablement switch is
// `conditionalAccess.enabled`, a row of the XACML settings group, drawn
// on /admin/xacml by the page that already lists that group. These
// operations are how a machine reads and writes the documents. `mirrors`
// is a sentence, which is what the parity check wants where there is no
// page.
//
// THE SERVICE IS REQUIRED INSIDE A HANDLER, not at load. The management
// API is built before XACML, and the service's wire step fills the
// issuance gate only once the PDP it evaluates through exists (rule 3e,
// protocol_stack.ts at 23c).
//
// A REFUSAL'S BODY IS THE REFUSAL FIELDS ONLY. The service marks the
// result with a code the response must not carry, and a 400 that echoed
// the result would send that mark's neighbours (the decision, the
// policies) as well. The code is marked on the response, beside the
// send, and the body is `ok`, `errors` and the other refusal fields.
//
// It registers no route. `mgmt-api/admin_api.ts` spreads `ROUTES`.
// ---------------------------------------------------------------------------

import ApiRows = require('../common/api_rows');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');

type Res = any;
type Json = any;

interface ConditionalAccessApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // `conditional-access/ca_service.ts`, asked only inside a handler.
  loadService(): Json;
}

const BASE = '/admin-api';

// What a 400 may carry. Anything else the service put on the result —
// a decision, a policy, a code — stays off the wire.
const REFUSAL_KEYS = ['ok', 'errors', 'error', 'error_description',
                      'message', 'why', 'status'];

/**
 * The `/admin-api/conditional-access` operations.
 */
class ConditionalAccessApi {
  /**
   * @param deps - the logger, the body parser, and the service loader
   */
  constructor(private readonly deps: ConditionalAccessApiDeps) {
    deps.log.debug("Entering ConditionalAccessApi.constructor().");
    deps.log.debug("Leaving ConditionalAccessApi.constructor().");
  }

  /**
   * The dependencies the composition root builds this with.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): ConditionalAccessApiDeps {
    helpers.log.debug("Entering ConditionalAccessApi.defaultDeps().");
    helpers.log.debug("Leaving ConditionalAccessApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      loadService: function (): Json {
        return require('../conditional-access/ca_service');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: ConditionalAccessApi): void {
    helpers.log.debug("Entering ConditionalAccessApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving ConditionalAccessApi.wire().");
  }

  /**
   * Sends JSON with `Cache-Control: no-store`.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body
   */
  sendJson<R, S extends number>(res: R, status: S,
           body: IyaApi.AnswerOf<R, S>): void;
  sendJson(res: any, status: number, body: any): void {
    const { log } = this.deps;
    log.debug("Entering ConditionalAccessApi.sendJson(). status=" +
              status);
    res.status(status).type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving ConditionalAccessApi.sendJson().");
  }

  /**
   * Who this request was let in as. The body is not a source of it.
   *
   * @param res - the response
   * @returns the caller's name
   */
  static callerOf(res: Res): string {
    helpers.log.debug("Entering ConditionalAccessApi.callerOf().");
    const caller = res && res.locals && res.locals.apiCaller;
    helpers.log.debug("Leaving ConditionalAccessApi.callerOf().");
    return caller ? String(caller.name || '') : '';
  }

  /**
   * The refusal fields of a service result, and nothing else.
   *
   * @param result - the service's marked result
   * @returns a body a 400 may send
   */
  static refusalOf(result: Json): Json {
    helpers.log.debug("Entering ConditionalAccessApi.refusalOf().");
    const out: Json = {};
    REFUSAL_KEYS.forEach(function (key) {
      if (result &&
          Object.prototype.hasOwnProperty.call(result, key)) {
        out[key] = result[key];
      }
    });
    helpers.log.debug("Leaving ConditionalAccessApi.refusalOf().");
    return out;
  }

  /**
   * The view `GET /admin-api/conditional-access` answers.
   *
   * @returns the documents, the switch and the realm
   */
  view(): Json {
    const { log, loadService } = this.deps;
    log.debug("Entering ConditionalAccessApi.view().");
    const out = loadService().view();
    log.debug("Leaving ConditionalAccessApi.view().");
    return out;
  }

  /**
   * The route table.
   *
   * @returns the rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes: codes, loadService } = this.deps;
    const self = this;
    log.debug("Entering ConditionalAccessApi.buildRoutes().");
    const failed = function (res: Res, e: any): void {
      log.debug("Entering failed().");
      log.error(codes.tag('STS-CA-0002') +
                'conditional access could not answer: ' +
                ((e && e.message) || e));
      codes.mark(res, 'STS-CA-0002');
      self.sendJson(res, 500, { ok: false, errors:
        ['Conditional access could not answer.'] });
      log.debug("Leaving failed().");
    };
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE + '/conditional-access',
        tag: 'XACML', operationId: 'getConditionalAccess',
        mirrors: 'no console page — conditionalAccess.enabled is a ' +
                 'setting of the XACML group on /admin/xacml (#1396)',
        handler: function (req, res): void {
          log.debug("Entering the conditional access view.");
          try {
            self.sendJson(res, 200, self.view());
          } catch (e) {
            log.debug("Caught in the conditional access view: " +
                      ((e && (e as Error).message) || e));
            failed(res, e);
          }
          log.debug("Leaving the conditional access view.");
        } },

      ApiRows.actions({
        method: 'POST',
        route: BASE + '/conditional-access/:action',
        tag: 'XACML',
        mirrors: 'no console page — conditionalAccess.enabled is a ' +
                 'setting of the XACML group on /admin/xacml (#1396)',
        handler: function (req, res): void {
          log.debug("Entering the conditional access action.");
          try {
            const body = parseBody(req);
            const result = loadService().act(
              String(req.params.action || ''), body,
              ConditionalAccessApi.callerOf(res));
            if (!result.ok) {
              const refusal = ConditionalAccessApi.refusalOf(result);
              codes.mark(res, codes.codeOf(result) || 'STS-CA-0013');
              self.sendJson(res, 400, refusal);
              log.debug("Leaving the conditional access action. Refused.");
              return;
            }
            self.sendJson(res, 200, result);
          } catch (e) {
            log.debug("Caught in the conditional access action: " +
                      ((e && (e as Error).message) || e));
            failed(res, e);
          }
          log.debug("Leaving the conditional access action.");
        },
        actions: [
          { action: 'save', operationId: 'saveConditionalAccess' },
          { action: 'remove', operationId: 'removeConditionalAccess' },
          { action: 'import', operationId: 'importConditionalAccess' },
          { action: 'export', operationId: 'exportConditionalAccess',
            readsOnly: true },
          { action: 'simulate',
            operationId: 'simulateConditionalAccess', readsOnly: true },
          { action: 'history', operationId: 'historyConditionalAccess',
            readsOnly: true },
          { action: 'clear', operationId: 'clearConditionalAccess' }
        ] })
    ];
    log.debug("Leaving ConditionalAccessApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<ConditionalAccessApi>(
  'mgmt-api/conditional_access_api',
  function () {
    return new ConditionalAccessApi(ConditionalAccessApi.defaultDeps());
  },
  ConditionalAccessApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The conditional access operations of `/admin-api` (#1396).
 *
 * It registers no route: the management API spreads `ROUTES`.
 */
export = {
  ConditionalAccessApi: ConditionalAccessApi,
  /**
   * Installs the instance the composition root built.
   *
   * @param instance - the instance every facade forwards to
   */
  installInstance: (instance: ConditionalAccessApi): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  /**
   * The installed instance's route table.
   */
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
