// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegations_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-delegations` (#3028, sections 6 and 7).
//
//   * `GET /admin-api/agent-delegations?relationship=<id>` — one
//     relationship, whatever its status. A missing id is refused.
//     There is no list: no act returns the whole register.
//   * `POST /admin-api/agent-delegations/<action>` — `grant`,
//     `suspend`, `resume`, `revoke`. Resume and revoke take the
//     relationship id. An agent id is not that id.
//
// THE CALLER is the subject of the presented token, and only for
// `admin:write`. The delegator, the delegate and the sponsor stay in
// the body. What the delegator holds is the engine's to find out;
// `heldScopes` in the body only takes away. The engine's `authority` is
// forwarded
// and is false: a relationship is not a grant of authority.
//
// A presented token without admin:write is refused here, in every mode,
// the same way `/admin-api/agents` refuses it (`STS-AGENT-0071`). A
// request that presents no token stays development's open API. GET
// does not require admin:write.
//
// This module registers nothing at load. `registerRoutes(app)` is what
// a later composition-root change calls. The paths are the realm's
// paths after the prefix has been stripped.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');
import ApiRows = require('../common/api_rows');

type Json = any;

interface AgentDelegationsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  // The engine, lazily: requiring it while this module loads would
  // ask the slot before a composition root had a chance to install.
  loadDelegations(): Json;
  // The register, lazily for the same reason.
  loadAgents(): Json;
}

const UNKNOWN_CODE = 'STS-AGENT-0180';
const STORE_CODE = 'STS-AGENT-0181';
const NAME_CODE = 'STS-AGENT-0182';
const UNREADABLE_CODE = 'STS-AGENT-0330';
const STORE = 'The delegation could not be stored.';
const NAME = 'Name the relationship.';
const ACTIONS = ['grant', 'suspend', 'resume', 'complete', 'revoke'];

const BASE = '/admin-api/agent-delegations';

/**
 * Grant, suspend, resume, revoke and read for one delegation
 * relationship (#3028).
 */
class AgentDelegationsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, audit, realms,
   *   the verifier and a loader of the engine
   */
  constructor(private readonly deps: AgentDelegationsApiDeps) {
    deps.log.debug("Entering AgentDelegationsApi.constructor().");
    deps.log.debug("Leaving AgentDelegationsApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentDelegationsApiDeps {
    helpers.log.debug("Entering AgentDelegationsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentDelegationsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadDelegations: function (): Json {
        return require('../common/agent_delegations');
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
  static wire(instance: AgentDelegationsApi): void {
    helpers.log.debug("Entering AgentDelegationsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentDelegationsApi.wire().");
  }

  /**
   * Sends a JSON body with `Cache-Control: no-store`.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body, serialised with indentation
   */
  sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.sendJson(). status=" +
      status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentDelegationsApi.sendJson().");
  }

  /**
   * The failure answer. The code stays on the response; the JSON does
   * not carry it.
   *
   * @param res - the response
   * @param code - the error code
   * @param errors - the sentences
   * @param status - the HTTP status
   */
  sendRefusal(res: Json, code: string, errors: string[],
      status: number): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDelegationsApi.sendRefusal(). " + code);
    // error-code: none — the act's own code, read off the result
    codes.mark(res, code);
    this.sendJson(res, status, { ok: false, errors: errors });
    log.debug("Leaving AgentDelegationsApi.sendRefusal().");
  }

  /**
   * The id a suspend, resume or revoke names. Empty is missing.
   *
   * @param body - the parsed body
   * @returns the relationship id, or empty
   */
  relationshipId(body: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.relationshipId().");
    const id = String((body && (body.id || body.relationship)) || '')
      .trim();
    log.debug("Leaving AgentDelegationsApi.relationshipId().");
    return id;
  }

  /**
   * Runs one act. Grant is given the body unchanged, complete the id and the
   * operations, and the others the relationship id only.
   *
   * @param action - grant, suspend, resume, complete or revoke
   * @param body - the parsed body
   * @param actor - the caller, for the history and the audit row; never a
   *   field of the body
   * @returns the engine's answer, or a promise of it
   */
  perform(action: string, body: Json, actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.perform(). " + action);
    const engine = this.deps.loadDelegations();
    const by = { actor: actor, through: 'management' };
    let result: Json = null;
    if (action === 'grant') {
      // The register's door, not the engine's: it refuses a restricted
      // delegator and an agent that is not active.
      result = this.deps.loadAgents().delegate(body, by);
    } else if (action === 'suspend') {
      result = engine.suspend(this.relationshipId(body), by);
    } else if (action === 'resume') {
      result = this.deps.loadAgents()
        .resumeDelegation(this.relationshipId(body), by);
    } else if (action === 'complete') {
      result = engine.complete(this.relationshipId(body),
                               body && body.operations, by);
    } else if (action === 'revoke') {
      result = engine.revoke(this.relationshipId(body), by);
    }
    log.debug("Leaving AgentDelegationsApi.perform().");
    return result;
  }

  /**
   * Registers the table on `app`. The composition root calls this;
   * loading the module does not.
   *
   * @param app - the express application
   * @returns nothing
   */
  registerRoutes(app: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.registerRoutes().");
    const table = routes;
    for (let i = 0; i < table.length; i++) {
      const row = table[i];
      const method = String(row.method || '').toLowerCase();
      if (method === 'get') {
        app.get(row.path || row.route, row.handler);
      } else if (method === 'post') {
        // A row of actions carries `route`, as the table's does.
        app.post(row.path || row.route, row.handler);
      }
    }
    log.debug("Leaving AgentDelegationsApi.registerRoutes().");
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering AgentDelegationsApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentDelegation',
        mirrors: 'GET /admin/agent-delegations',
        parameters: [
          { name: 'relationship', in: 'query', required: true,
            schema: { type: 'string', maxLength: 128 },
            description: 'The relationship id this service assigned. ' +
              'Empty is refused. There is no list of every relationship.' }
        ],
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API delegation read.");
          return Promise.resolve().then(function (): void {
            const query = (req && req.query) || {};
            const id = String(query.relationship || '').trim();
            if (!id) {
              self.sendRefusal(res, NAME_CODE, [NAME],
                HttpStatus.BAD_REQUEST);
              log.debug("Leaving the management API delegation read. " +
                "No id.");
              return;
            }
            const result = self.deps.loadDelegations().read(id);
            if (!result || result.ok !== true) {
              const code = codes.codeOf(result) || STORE_CODE;
              const status = code === 'STS-AGENT-0072' ?
                HttpStatus.NOT_FOUND :
                (code === STORE_CODE ?
                  HttpStatus.SERVICE_UNAVAILABLE :
                  HttpStatus.BAD_REQUEST);
              self.sendRefusal(res, code,
                (result && result.errors) || [STORE], status);
              log.debug("Leaving the management API delegation read. " +
                "Missing.");
              return;
            }
            // The row is what was granted; this is what a use would be
            // given now, and null when a use would be refused.
            const now = self.deps.loadDelegations().liveById(id);
            self.sendJson(res, HttpStatus.OK, {
              ok: true,
              authority: result.authority,
              relationship: result.relationship,
              passesOn: now && now.ok === true ? {
                scopes: now.relationship.scopes,
                operations: now.relationship.operations,
                audiences: now.relationship.audiences,
                resources: now.relationship.resources } : null
            });
            log.debug("Leaving the management API delegation read.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0181') +
              'delegations: the read threw: ' +
              ((e && e.message) || e));
            self.sendRefusal(res, STORE_CODE, [STORE],
              HttpStatus.SERVICE_UNAVAILABLE);
            log.debug("Leaving the management API delegation read. " +
              "Failed.");
          });
        } },

      ApiRows.actions({ method: 'POST', route: BASE + '/:action',
        tag: 'Directory', mirrors: 'POST /admin/agent-delegations',
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API delegation action.");
          const body = parseBody(req) || {};
          const action = String((req.params && req.params.action) || '');
          // Who may is decided before the act is named.
          const caller = self.deps.door.admit(req, res, {
            kind: 'agent-delegation', id: self.relationshipId(body),
            act: action, refusedAs: 'delegation.administration.refused' });
          if (!caller) {
            log.debug("Leaving the management API delegation action. " +
              "Not admitted.");
            return Promise.resolve();
          }
          if (ACTIONS.indexOf(action) < 0) {
            self.sendRefusal(res, UNKNOWN_CODE, [
              'Unknown action "' + action.slice(0, 64) +
              '". The actions are: ' + ACTIONS.join(', ') + '.'
            ], HttpStatus.BAD_REQUEST);
            log.debug("Leaving the management API delegation action. " +
              "Unknown.");
            return Promise.resolve();
          }
          if (action !== 'grant' && !self.relationshipId(body)) {
            self.sendRefusal(res, NAME_CODE, [NAME],
              HttpStatus.BAD_REQUEST);
            log.debug("Leaving the management API delegation action. " +
              "No id.");
            return Promise.resolve();
          }
          return Promise.resolve().then(function (): Json {
            return self.perform(action, body, caller.name);
          }).then(function (result: Json): void {
            if (!result || result.ok !== true) {
              const code = codes.codeOf(result) || STORE_CODE;
              const status = [STORE_CODE, UNREADABLE_CODE]
                .indexOf(code) >= 0 ?
                HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST;
              self.sendRefusal(res, code,
                (result && result.errors) || [STORE], status);
              log.debug("Leaving the management API delegation " +
                "action. Refused.");
              return;
            }
            self.sendJson(res, HttpStatus.OK, {
              ok: true,
              authority: result.authority,
              relationship: result.relationship
            });
            log.debug("Leaving the management API delegation action. " +
              "Done.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0181') +
              'delegations: the ' + action + ' act threw: ' +
              ((e && e.message) || e));
            self.sendRefusal(res, STORE_CODE, [STORE],
              HttpStatus.SERVICE_UNAVAILABLE);
            log.debug("Leaving the management API delegation action. " +
              "Threw.");
          });
        },
        actions: ACTIONS.map(function (action: string): Json {
          return { action: action,
                   operationId: action + 'AgentDelegation' };
        }) })
    ];
    log.debug("Leaving AgentDelegationsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AgentDelegationsApi>(
  'mgmt-api/agent_delegations_api',
  () => new AgentDelegationsApi(AgentDelegationsApi.defaultDeps()),
  AgentDelegationsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Delegation relationships on `/admin-api` (#3028). Loading this
 * module registers no route. `registerRoutes(app)` does.
 *
 * @namespace
 */
export = {
  AgentDelegationsApi: AgentDelegationsApi,
  installInstance: (instance: AgentDelegationsApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  },
  registerRoutes: (app: Json): void => {
    helpers.log.debug("Entering registerRoutes().");
    slot.get().registerRoutes(app);
    helpers.log.debug("Leaving registerRoutes().");
  }
};
