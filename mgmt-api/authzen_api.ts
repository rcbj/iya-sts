// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authzen_api.ts
//
// ---------------------------------------------------------------------------
// THE /admin-api/xacml/authzen OPERATIONS (#563, phase 3, #1162), mirroring
// the AuthZEN tab of /admin/xacml (rule 7): what the tab draws, and its acts
// (three, and since #1180 the callbacks and the four access request acts),
// each `authzen/authzen_admin.ts`'s `act()` — the console's own, since the
// static console sends its forms here. The tab's settings are the
// configuration resource's, as every settings block's are.
//
// It registers no route: `mgmt-api/admin_api.ts` spreads `ROUTES` into its
// table, as it does the secret destinations' operations.
// ---------------------------------------------------------------------------

// Types a row of actions by its own actions' operations (#1579).
import ApiRows = require('../common/api_rows');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');

type Req = any;
type Res = any;
type Json = any;

interface AuthzenApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // The tab's library, lazily: it is only asked inside a handler.
  loadAdmin(): Json;
}

const BASE = '/admin-api';

// The members a catalogue row takes, as `set-attribute` takes them.
const ROW_PROPERTIES = {
  object: { type: 'string', enum: ['subject', 'resource', 'action',
                                   'context'],
            description: 'The AuthZEN object the property is on.' },
  property: { type: 'string', minLength: 1, maxLength: 400,
              description: 'The property\'s name, or a dotted path into a ' +
                           'nested object (owner.country). For context, the ' +
                           'member\'s name; context.application is ' +
                           'reserved.' },
  attributeId: { type: 'string', minLength: 1, maxLength: 512,
                 description: 'The XACML attribute it is sent as. Never ' +
                              'urn:sts:xacml:*, subject-id, resource-id or ' +
                              'action-id, nor a bare directory name in a ' +
                              'subject category.' },
  category: { type: 'string', maxLength: 128,
              description: 'access-subject, resource, action, environment ' +
                           '(or another XACML category, or its URI); the ' +
                           'object\'s own when empty.' },
  dataType: { type: 'string', maxLength: 128,
              description: 'string, boolean, integer, double, date, ' +
                           'dateTime, time, anyURI, dayTimeDuration, ' +
                           'yearMonthDuration, hexBinary, base64Binary, ' +
                           'rfc822Name, x500Name, dnsName, ipAddress, or the ' +
                           'type\'s URI; string when empty.' },
  multiplicity: { type: 'string', enum: ['single', 'bag'],
                  description: 'single (one value) or bag (a JSON array); ' +
                               'single when left out.' },
  description: { type: 'string', maxLength: 500,
                 description: 'Free text for administrators.' }
};

/**
 * The `/admin-api/xacml/authzen` operations: the AuthZEN tab and its three
 * acts, each the console's own.
 */
class AuthzenApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes and a loader of the
   *   tab's library
   */
  constructor(private readonly deps: AuthzenApiDeps) {
    deps.log.debug("Entering AuthzenApi.constructor().");
    deps.log.debug("Leaving AuthzenApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AuthzenApiDeps {
    helpers.log.debug("Entering AuthzenApi.defaultDeps().");
    helpers.log.debug("Leaving AuthzenApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      loadAdmin: function (): Json {
        helpers.log.debug("Entering loadAdmin().");
        helpers.log.debug("Leaving loadAdmin().");
        return require('../authzen/authzen_admin');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AuthzenApi): void {
    helpers.log.debug("Entering AuthzenApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AuthzenApi.wire().");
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
    log.debug("Entering AuthzenApi.sendJson(). status=" + status);
    res.status(status).type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AuthzenApi.sendJson().");
  }

  /**
   * Builds the operations' route table, each row carrying its OpenAPI
   * description and its handler.
   *
   * @returns the rows
   */
  buildRoutes(): Json[] {
    const self = this;
    const { log, parseBody, loadAdmin } = this.deps;
    log.debug("Entering AuthzenApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE + '/xacml/authzen', tag: 'XACML',
        operationId: 'getXacmlAuthzen',
        mirrors: 'GET /admin/xacml',
        parameters: [
          { name: 'caller', in: 'query', required: false,
            schema: { type: 'string' },
            description: 'Looks one caller up by name or DN, in the group ' +
                         'or not.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API AuthZEN endpoint.");
          self.sendJson(res, 200, loadAdmin().view(req.query || {}));
          log.debug("Leaving the management API AuthZEN endpoint.");
        } },
      ApiRows.actions({ method: 'POST',
        route: BASE + '/xacml/authzen/:action', tag: 'XACML',
        mirrors: 'POST /admin/xacml#xacml-tab-authzen',
        handler: async function (req, res): Promise<void> {
          log.debug("Entering the management API AuthZEN action.");
          const body = Object.assign({}, parseBody(req),
                                     { action: String(req.params.action ||
                                                      '') });
          let result: Json;
          // WHO ACTED is the caller the gate verified (#1180): an access
          // request is decided as that person, with the roles the gate
          // found, so the access-control policy is asked about them. An
          // access request's decision is awaited: it takes the task's one
          // claim first (#1590).
          const verified = req.adminApiCaller || {};
          try {
            result = await loadAdmin().act(body, {
              via: 'api',
              actor: String(verified.name || ''),
              // Whose realm decides who they are in this one.
              caller: req.adminApiCaller || null,
              roles: Array.isArray(verified.roles) ? verified.roles : [] });
          } catch (e) {
            if (errorCodes.codeOf(e) === 'STS-CORE-0195') {
              errorCodes.mark(res, 'STS-CORE-0195');
              self.sendJson(res, 403, { ok: false, errors: [e.message] });
              log.debug("Leaving the management API AuthZEN action. Whose " +
                        "caller is not known.");
              return;
            }
            log.error(errorCodes.tag('STS-AUTHZEN-0034') + 'authzen: an ' +
                      '/admin-api action failed: ' + ((e && e.message) || e));
            errorCodes.mark(res, 'STS-AUTHZEN-0034');
            self.sendJson(res, 500, { ok: false, errors:
                                        ['The action could not be ' +
                                         'completed.'] });
            log.debug("Leaving the management API AuthZEN action. Threw.");
            return;
          }
          const code = errorCodes.codeOf(result);
          if (!result.ok) {
            // error-code: none — the act's own code, read off the result
            errorCodes.mark(res, code || 'STS-AUTHZEN-0034');
          }
          // A claim store that could not be asked decided nothing: 503.
          self.sendJson(res, result.ok ? 200
            : code === 'STS-AUTHZEN-0161' ? 503 : 400, result);
          log.debug("Leaving the management API AuthZEN action. ok=" +
                    result.ok);
        },
        actions: [
          { action: 'set-attribute', operationId: 'setAuthzenAttribute' },
          { action: 'remove-attribute', operationId: 'removeAuthzenAttribute' },
          { action: 'set-scope', operationId: 'setAuthzenScope' },
          { action: 'set-callbacks', operationId: 'setAuthzenCallbacks' },
          { action: 'approve-access-request',
            operationId: 'approveAuthzenAccessRequest' },
          { action: 'deny-access-request',
            operationId: 'denyAuthzenAccessRequest' },
          { action: 'revoke-access-request',
            operationId: 'revokeAuthzenAccessRequest' },
          { action: 'cancel-access-request',
            operationId: 'cancelAuthzenAccessRequest' }
        ] })
    ];
    log.debug("Leaving AuthzenApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AuthzenApi>(
  'mgmt-api/authzen_api',
  () => new AuthzenApi(AuthzenApi.defaultDeps()),
  AuthzenApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The AuthZEN operations of `/admin-api` (#563), mirroring the AuthZEN tab.
 *
 * It registers no route: the management API spreads `ROUTES` into its table.
 *
 * @namespace
 */
export = {
  AuthzenApi: AuthzenApi,
  /**
   * Installs the instance the composition root built, and runs its wiring.
   *
   * @param instance - the instance every facade here forwards to
   */
  installInstance: (instance: AuthzenApi): void => slot.install(instance),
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
