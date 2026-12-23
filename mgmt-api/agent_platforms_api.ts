// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_platforms_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-platforms` (#3028, section 20): the outside issuers whose
// agent assertions this realm redeems (`common/agent_platforms.ts`).
//
//   * `GET /admin-api/agent-platforms` — every registration, or the one
//     `platform` names. A realm holds at most a hundred.
//   * `POST /admin-api/agent-platforms/<action>` — `register`, `update`,
//     `suspend`, `resume`, `remove`.
//
// EVERY WRITE IS A SECURITY ADMINISTRATOR'S. The gate in front of this table
// asks for `admin:security` and for the role (`common/security_operations.ts`,
// `admin_api_spec.ts`), and the handler asks the gate's answer again, so a
// row that lost its classification refuses instead of opening. A request
// with no token at all is development's open API, as everywhere here.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import ApiRows = require('../common/api_rows');

type Json = any;

interface AgentPlatformsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // The register, lazily: requiring it here would build it before the
  // composition root installs one.
  loadPlatforms(): Json;
}

const BASE = '/admin-api/agent-platforms';
const ACTIONS = ['register', 'update', 'suspend', 'resume', 'remove'];

const SECURITY_CODE = 'STS-AGENT-0611';
const STORE_CODE = 'STS-AGENT-0606';
const MISSING_CODE = 'STS-AGENT-0607';
const UNREADABLE = 'The platform register could not be read.';
const NO_SUCH = 'No such registration.';
const NEEDS_SECURITY = 'Only a Security Administrator may change which ' +
  'platforms this realm believes.';

/**
 * The platform registrations on `/admin-api` (#3028).
 */
class AgentPlatformsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes and a loader of the
   *   register
   */
  constructor(private readonly deps: AgentPlatformsApiDeps) {
    deps.log.debug("Entering AgentPlatformsApi.constructor().");
    deps.log.debug("Leaving AgentPlatformsApi.constructor().");
  }

  /**
   * The dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentPlatformsApiDeps {
    helpers.log.debug("Entering AgentPlatformsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentPlatformsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      loadPlatforms: function (): Json {
        return require('../common/agent_platforms');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentPlatformsApi): void {
    helpers.log.debug("Entering AgentPlatformsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentPlatformsApi.wire().");
  }

  /**
   * Sends a JSON body with `Cache-Control: no-store`.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body
   */
  sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentPlatformsApi.sendJson(). status=" + status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentPlatformsApi.sendJson().");
  }

  /**
   * The failure answer. The code stays on the response.
   *
   * @param res - the response
   * @param code - the error code
   * @param errors - the sentences
   * @param status - the HTTP status
   */
  sendRefusal(res: Json, code: string, errors: string[],
      status: number): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentPlatformsApi.sendRefusal(). " + code);
    // error-code: none — the act's own code, read off the result
    codes.mark(res, code);
    this.sendJson(res, status, { ok: false, errors: errors });
    log.debug("Leaving AgentPlatformsApi.sendRefusal().");
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering AgentPlatformsApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentPlatforms',
        mirrors: 'GET /admin/agent-platforms',
        parameters: [
          { name: 'platform', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One registration, by the id this service ' +
              'assigned. Omitted is all of them.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API platform read.");
          try {
            const platforms = self.deps.loadPlatforms();
            const id = String((req.query && req.query.platform) || '');
            const found = platforms.list().filter(function (one: Json) {
              return !id || one.id === id;
            }).map(platforms.view);
            if (id && !found.length) {
              self.sendRefusal(res, MISSING_CODE, [NO_SUCH],
                HttpStatus.NOT_FOUND);
            } else {
              self.sendJson(res, HttpStatus.OK,
                { ok: true, platforms: found });
            }
          } catch (e) {
            log.error(codes.tag('STS-AGENT-0606') +
              'agent platforms: the read threw: ' +
              ((e && (e as Error).message) || e));
            self.sendRefusal(res, STORE_CODE, [UNREADABLE],
              HttpStatus.SERVICE_UNAVAILABLE);
          }
          log.debug("Leaving the management API platform read.");
        } },

      ApiRows.actions({ method: 'POST', route: BASE + '/:action',
        tag: 'Directory', mirrors: 'POST /admin/agent-platforms',
        handler: function (req, res): void {
          log.debug("Entering the management API platform action.");
          const action = String((req.params && req.params.action) || '');
          const caller: Json = res.locals && res.locals.apiCaller;
          if (caller && Array.isArray(caller.scopes) &&
              caller.scopes.indexOf('admin:security') < 0) {
            self.sendRefusal(res, SECURITY_CODE, [NEEDS_SECURITY],
              HttpStatus.FORBIDDEN);
            log.debug("Leaving the management API platform action. Not a " +
              "Security Administrator.");
            return;
          }
          const result = self.deps.loadPlatforms().act(action,
            parseBody(req) || {}, String((caller &&
              (caller.name || caller.clientId)) || ''));
          if (!result || result.ok !== true) {
            const code = codes.codeOf(result) || STORE_CODE;
            self.sendRefusal(res, code,
              (result && result.errors) || [UNREADABLE],
              code === STORE_CODE ? HttpStatus.SERVICE_UNAVAILABLE
                : HttpStatus.BAD_REQUEST);
            log.debug("Leaving the management API platform action. Refused.");
            return;
          }
          self.sendJson(res, HttpStatus.OK, result);
          log.debug("Leaving the management API platform action.");
        },
        actions: ACTIONS.map(function (action: string): Json {
          return { action: action,
                   operationId: action + 'AgentPlatform' };
        }) })
    ];
    log.debug("Leaving AgentPlatformsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AgentPlatformsApi>(
  'mgmt-api/agent_platforms_api',
  () => new AgentPlatformsApi(AgentPlatformsApi.defaultDeps()),
  AgentPlatformsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Agent platform registrations on `/admin-api` (#3028). Loading this module
 * registers no route: `mgmt-api/admin_api.ts` spreads `ROUTES`.
 *
 * @namespace
 */
export = {
  AgentPlatformsApi: AgentPlatformsApi,
  installInstance: (instance: AgentPlatformsApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
