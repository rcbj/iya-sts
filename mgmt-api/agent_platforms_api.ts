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
// `admin_api_spec.ts`), and the handler asks the access-control policy
// (`agent_door.ts`), so a row that lost its classification refuses instead
// of opening. A request with no token at all is development's open API, as
// everywhere here.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import ApiRows = require('../common/api_rows');
import CommonProperties = require('../common/properties');
import AgentDoor = require('./agent_door');

type Json = any;

interface AgentPlatformsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  // The register, lazily: requiring it here would build it before the
  // composition root installs one.
  loadPlatforms(): Json;
  // Whose paging every agent list has.
  loadAgents(): Json;
}

const BASE = '/admin-api/agent-platforms';
const ACTIONS = ['register', 'update', 'suspend', 'resume', 'remove'];

const STORE_CODE = 'STS-AGENT-0606';
const MISSING_CODE = 'STS-AGENT-0607';
const UNREADABLE = 'The platform register could not be read.';
const NO_SUCH = 'No such registration.';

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
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadPlatforms: function (): Json {
        return require('../common/agent_platforms');
      },
      loadAgents: function (): Json {
        return require('../common/agents');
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
   * The registrations of an answer: all of them, or one page of those a
   * search finds.
   *
   * @param rows - the registrations, as views
   * @param query - `q`, `page` and `per`
   * @returns `{ platforms }`, with `paging` where one of the three was asked
   */
  searched(rows: Json[], query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentPlatformsApi.searched().");
    let out: Json = { platforms: rows };
    if (query.q || query.page || query.per) {
      const q = String(query.q || '').trim().toLowerCase();
      const found = rows.filter((one) => [one.name, one.issuer,
        one.tenantValue, one.id].join('\n').toLowerCase().indexOf(q) >= 0);
      const cut = this.deps.loadAgents().pageOf(query, found.length);
      out = { platforms: found.slice(cut.offset, cut.offset + cut.perPage),
        // The offset is this module's; JSON leaves out what is undefined.
        paging: Object.assign(cut, { noun: '', offset: undefined }) };
    }
    log.debug("Leaving AgentPlatformsApi.searched().");
    return out;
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
              'assigned. Omitted is all of them.' },
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256 },
            description: 'Only those with this text in their name, issuer, ' +
              'tenant value or id, without case.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1 },
            description: 'Which page to return, clamped. Without q, page ' +
              'and per the answer is all of them.' },
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1,
              maximum: CommonProperties.AGENT_PAGE_MAX, examples: [50] },
            description: 'Rows per page. Defaults to ' +
              CommonProperties.AGENT_PAGE_DEFAULT + ' and is capped at ' +
              CommonProperties.AGENT_PAGE_MAX + '.' }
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
              self.sendJson(res, HttpStatus.OK, Object.assign({ ok: true },
                self.searched(found, req.query || {})));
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
          const body = parseBody(req) || {};
          const caller = self.deps.door.admit(req, res, {
            kind: 'agent-platform', id: String(body.id || ''), act: action,
            refusedAs: 'agent.administration.refused' });
          if (!caller) {
            log.debug("Leaving the agent platforms action. Not admitted.");
            return;
          }
          const result = self.deps.loadPlatforms().act(action,
            body, caller);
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
