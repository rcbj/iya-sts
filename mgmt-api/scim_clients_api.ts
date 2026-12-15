// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: scim_clients_api.ts
// ---------------------------------------------------------------------------
// THE /admin-api/scim/clients OPERATIONS (#552), mirroring Protocols → SCIM's
// Clients tab (rule 7): the outbound SCIM clients as the tab draws them, one
// client's queues and discovery as its page draws them, and the ten acts,
// each `scim/scim_client.ts`'s `act()` — the console's own, since the static
// console sends its forms here.
//
// **NO ANSWER CARRIES A CREDENTIAL.** The view says `passwordSet`,
// `oauthClientSecretSet` and `tlsPrivateKeySet`; the three credentials are
// members an add or a change TAKES and nothing gives back.
//
// It registers no route: `mgmt-api/admin_api.ts` spreads `ROUTES` into its
// table, as it does the secret destinations' operations.
// ---------------------------------------------------------------------------

// Types a row of actions by its own actions' operations (#1579).
import ApiRows = require('../common/api_rows');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import ResponseModelKit = require('../common/response_model_kit');

type Json = any;

interface ScimClientsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // The client, lazily: it is built at 22, after this module and the API.
  loadClients(): Json;
}

const BASE = '/admin-api';

/**
 * The `/admin-api/scim/clients` operations: the clients, one client's page
 * and its ten acts, each the console's own.
 */
class ScimClientsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes and a loader of the
   *   client
   */
  constructor(private readonly deps: ScimClientsApiDeps) {
    deps.log.debug("Entering ScimClientsApi.constructor().");
    deps.log.debug("Leaving ScimClientsApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports, with the
   * client loaded lazily.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): ScimClientsApiDeps {
    helpers.log.debug("Entering ScimClientsApi.defaultDeps().");
    helpers.log.debug("Leaving ScimClientsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      loadClients: function (): Json {
        return require('../scim/scim_client');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: ScimClientsApi): void {
    helpers.log.debug("Entering ScimClientsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving ScimClientsApi.wire().");
  }

  /**
   * Sends a JSON body with `Cache-Control: no-store`.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body, serialised with indentation
   */
  // TYPED BY THE OPERATION (#1579): through a handler's response, the
  // answer is held to the model's at a literal 2xx status
  // (`types/api-handlers.d.ts`).
  sendJson<R, S extends number>(res: R, status: S,
           body: IyaApi.AnswerOf<R, S>): void;
  sendJson(res: any, status: number, body: any): void {
    const { log } = this.deps;
    log.debug("Entering ScimClientsApi.sendJson(). status=" + status);
    // A client's row carries its last delivery's code (#1355).
    res.status(status).type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify(ResponseModelKit.actAnswer(res, body), null, 2));
    log.debug("Leaving ScimClientsApi.sendJson().");
  }

  /**
   * Builds the operations' route table, each row carrying its OpenAPI
   * description and its handler.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes, loadClients } = this.deps;
    const self = this;
    log.debug("Entering ScimClientsApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE + '/scim/clients',
        tag: 'SCIM', operationId: 'getScimClients',
        mirrors: 'GET /admin/scim',
        parameters: [
          { name: 'client', in: 'query', required: false,
            schema: { type: 'string', maxLength: 512,
                      examples: ['no-such-client'] },
            description: 'One client\'s identifier, for its page.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API SCIM clients endpoint.");
          // EVERY CELL'S QUEUES (#553): asked of the other cells, each
          // bounded by the channel's timeout; one that does not answer is
          // listed unreachable, and a service that is one cell asks nobody.
          Promise.resolve().then(function (): Json {
            return loadClients().viewAcrossCells(req.query || {});
          }).then(function (view: Json): void {
            self.sendJson(res, 200, view);
            log.debug("Leaving the management API SCIM clients endpoint.");
          }, function (e: any): void {
            log.error(errorCodes.tag('STS-SCIMC-0018') + 'scim client: ' +
                      'the clients view failed: ' + ((e && e.message) || e));
            errorCodes.mark(res, 'STS-SCIMC-0018');
            self.sendJson(res, 500, { ok: false, errors:
                                        ['The view could not be drawn.'] });
            log.debug("Leaving the management API SCIM clients endpoint. " +
                      "Threw.");
          });
        } },

      ApiRows.actions({ method: 'POST', route: BASE + '/scim/clients/:action',
        tag: 'SCIM', mirrors: 'POST /admin/scim',
        handler: function (req, res): void {
          log.debug("Entering the management API SCIM clients action.");
          const body = Object.assign({}, parseBody(req),
                                     { action: String(req.params.action ||
                                                      '') });
          // THE CALLER is the subject of the token the gate verified
          // (#446), handed to the act beside the body and never in it
          // (rcbj on #1579, 2026-11-11).
          const caller = res.locals && res.locals.apiCaller;
          const actor = String((caller && caller.name) || '');
          Promise.resolve().then(function (): Json {
            return loadClients().act(body, { via: 'api', actor: actor });
          }).then(function (result: Json): void {
            if (!result.ok) {
              // error-code: none — the act's own code, read off the result
              errorCodes.mark(res, errorCodes.codeOf(result) ||
                                   'STS-SCIMC-0018');
            }
            self.sendJson(res, result.ok ? 200 : 400, result);
            log.debug("Leaving the management API SCIM clients action. " +
                      "ok=" + result.ok);
          }, function (e: any): void {
            log.error(errorCodes.tag('STS-SCIMC-0018') + 'scim client: an ' +
                      '/admin-api action failed: ' +
                      ((e && e.message) || e));
            errorCodes.mark(res, 'STS-SCIMC-0018');
            self.sendJson(res, 500, { ok: false, errors:
                                        ['The action could not be ' +
                                         'completed.'] });
            log.debug("Leaving the management API SCIM clients action. " +
                      "Threw.");
          });
        },
        actions: [
          { action: 'add-client', operationId: 'addScimClient' },
          { action: 'update-client', operationId: 'updateScimClient' },
          { action: 'remove-client', operationId: 'removeScimClient' },
          { action: 'issue-certificate',
            operationId: 'issueScimClientCertificate' },
          { action: 'test-connection', operationId: 'testScimClient' },
          { action: 'reconcile', operationId: 'reconcileScimClient' },
          { action: 'deliver-now', operationId: 'deliverScimClientNow' },
          { action: 'retry-delivery', operationId: 'retryScimDelivery' },
          { action: 'retry-dead', operationId: 'retryScimDeadLetters' },
          { action: 'purge-dead', operationId: 'purgeScimDeadLetters' }
        ] })
    ];
    log.debug("Leaving ScimClientsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<ScimClientsApi>(
  'mgmt-api/scim_clients_api',
  () => new ScimClientsApi(ScimClientsApi.defaultDeps()),
  ScimClientsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The outbound SCIM client operations of `/admin-api` (#552), mirroring
 * Protocols → SCIM → Clients.
 *
 * It registers no route: the management API spreads `ROUTES` into its table.
 *
 * @namespace
 */
export = {
  ScimClientsApi: ScimClientsApi,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: ScimClientsApi): void =>
    slot.install(instance),
  /**
   * Tells where the instance in use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  /**
   * The installed instance's route table, which `mgmt-api/admin_api.ts`
   * spreads into its own.
   */
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
