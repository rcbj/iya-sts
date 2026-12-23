// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_decisions_api.ts
//
// ---------------------------------------------------------------------------
// `GET /admin-api/agent-decisions` (#3028, section 10): why an agent was
// permitted or refused.
//
// The rows are `xacml/agent_explanations.ts`'s, of the ambient realm and no
// other. `id` answers one decision, by the id the AuthZEN answer and the
// audit row carry; `agent` and `session` answer the newest of an agent's or
// a session's; none of them, the newest of the realm's.
//
// READ ONLY. Nothing here decides, and nothing deletes a row: retention
// does. The management API's gate has already asked for `admin:read`.
//
// `admin_api.ts` spreads `ROUTES`. Loading this file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');

type Json = any;

const PATH = '/admin-api/agent-decisions';

const QUERY = ['id', 'agent', 'session'].map(function (name) {
  return { name: name, in: 'query', required: false,
           schema: { type: 'string', maxLength: 128 } };
});

interface AgentDecisionsApiDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  loadExplanations(): { find(query: Json): Json };
}

let routes: IyaApi.AdminRow[] = [];

/**
 * The `/admin-api/agent-decisions` operation.
 */
class AgentDecisionsApi {
  /**
   * @param deps - the logger, the error codes and a loader of the store
   */
  constructor(private readonly deps: AgentDecisionsApiDeps) {
    deps.log.debug("Entering AgentDecisionsApi.constructor().");
    deps.log.debug("Leaving AgentDecisionsApi.constructor().");
  }

  /**
   * The dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentDecisionsApiDeps {
    helpers.log.debug("Entering AgentDecisionsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentDecisionsApi.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      loadExplanations: function (): { find(query: Json): Json } {
        return require('../xacml/agent_explanations');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentDecisionsApi): void {
    helpers.log.debug("Entering AgentDecisionsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentDecisionsApi.wire().");
  }

  /**
   * Answers the decisions the query names.
   *
   * @param req - the request
   * @param res - the response
   */
  list(req: Json, res: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDecisionsApi.list().");
    const query = (req && req.query) || {};
    const found = this.deps.loadExplanations().find({
      id: query.id, agent: query.agent, session: query.session });
    let status: number = HttpStatus.OK;
    if (found.ok !== true) {
      const code = String(codes.codeOf(found));
      status = code === 'STS-AGENT-0449' ? HttpStatus.NOT_FOUND
        : HttpStatus.BAD_REQUEST;
      codes.mark(res, code);
    }
    // error-code: none — marked above with the store's own code.
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(found, null, 2));
    log.debug("Leaving AgentDecisionsApi.list(). " + status);
  }

  /**
   * The one operation, as `admin_api.ts` takes its rows.
   *
   * @returns the route rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    log.debug("Entering AgentDecisionsApi.buildRoutes().");
    const self = this;
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: PATH, tag: 'Directory',
        operationId: 'getAgentDecisions',
        mirrors: 'GET /admin/agent-decisions', parameters: QUERY.slice(),
        handler: function (req, res): void {
          self.list(req, res);
        } }
    ];
    log.debug("Leaving AgentDecisionsApi.buildRoutes().");
    return ROUTES;
  }
}

const slot = new InstanceSlot<AgentDecisionsApi>(
  'mgmt-api/agent_decisions_api',
  () => new AgentDecisionsApi(AgentDecisionsApi.defaultDeps()),
  AgentDecisionsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The decisions about agents, for `/admin-api` (#3028).
 *
 * @namespace
 */
export = {
  AgentDecisionsApi: AgentDecisionsApi,
  installInstance: (instance: AgentDecisionsApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): IyaApi.AdminRow[] {
    slot.get();
    return routes;
  }
};
