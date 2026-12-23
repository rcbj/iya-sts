// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-standing` (#3028, section 13): the standing approvals of
// a realm, for an administrator.
//
//   * `GET  /admin-api/agent-standing`            the list, 50 a page
//   * `POST /admin-api/agent-standing/revoke`     the next run asks again
//   * `POST /admin-api/agent-standing/restore`    after a review
//   * `POST /admin-api/agent-standing/schedule`   a shorter schedule
//
// NOTHING HERE GRANTS ONE AND NOTHING COUNTS A RUN. A standing approval
// comes from the person's own approval of a transaction, in the user portal
// (`portal/portal_agent_approvals.ts`), and a run is a token exchange or a
// GNAP request. What a realm allows is the agent approval policy's, which
// only a security administrator changes.
//
// `admin_api.ts` spreads `ROUTES` behind its gate. Who may write is the
// access-control policy's (`agent_door.ts`). The actor is the gate's
// caller.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');

type Json = any;

interface AgentStandingApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  // Lazily: requiring the register here would build it while this loads.
  loadStanding(): Json;
}

const BASE = '/admin-api/agent-standing';

const PER_PAGE = 50;

const PAGE_QUERY = [
  { name: 'page', in: 'query', required: false,
    schema: { type: 'integer', minimum: 1 },
    description: 'The page, from 1. A page past the last is the last.' }
];

/**
 * The `/admin-api/agent-standing` operations (#3028).
 */
class AgentStandingApi {
  /**
   * @param deps - the logger, the body parser, the error codes and a loader
   *   of the register
   */
  constructor(private readonly deps: AgentStandingApiDeps) {
    deps.log.debug("Entering AgentStandingApi.constructor().");
    deps.log.debug("Leaving AgentStandingApi.constructor().");
  }

  /**
   * The dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentStandingApiDeps {
    helpers.log.debug("Entering AgentStandingApi.defaultDeps().");
    helpers.log.debug("Leaving AgentStandingApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadStanding: function (): Json {
        return require('../common/agent_standing');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentStandingApi): void {
    helpers.log.debug("Entering AgentStandingApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentStandingApi.wire().");
  }

  // A JSON body with `Cache-Control: no-store`.
  private sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.sendJson(). status=" + status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentStandingApi.sendJson().");
  }

  /**
   * GET: one page of the realm's standing approvals, newest first.
   *
   * @param req - the request
   * @param res - the response
   */
  list(req: Json, res: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.list().");
    const rows = this.deps.loadStanding().list();
    const pages = Math.max(1, Math.ceil(rows.length / PER_PAGE));
    const asked = Math.floor(Number(req.query && req.query.page)) || 1;
    const page = Math.min(pages, Math.max(1, asked));
    this.sendJson(res, HttpStatus.OK, { ok: true,
      standing: rows.slice((page - 1) * PER_PAGE, page * PER_PAGE),
      paging: { page: page, pages: pages, per: PER_PAGE,
                total: rows.length } });
    log.debug("Leaving AgentStandingApi.list(). " + rows.length);
  }

  /**
   * POST: one act on one standing approval.
   *
   * @param action - `revoke`, `restore` or `schedule`
   * @param req - the request
   * @param res - the response
   */
  async act(action: string, req: Json, res: Json): Promise<void> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentStandingApi.act(). " + action);
    const body = this.deps.parseBody(req) || {};
    const caller = this.deps.door.admit(req, res, { kind: 'agent-standing',
      id: String(body.id || ''), act: action,
      refusedAs: 'agent.administration.refused' });
    if (!caller) {
      log.debug("Leaving AgentStandingApi.act(). Not admitted.");
      return;
    }
    const actor = caller.name;
    const standing = this.deps.loadStanding();
    let result: Json;
    if (action === 'revoke') {
      result = await standing.revoke(body.id, actor);
    } else if (action === 'restore') {
      result = standing.restore(body.id, actor);
    } else {
      result = standing.shorten(body.id,
        { days: body.days, runs: body.runs }, actor);
    }
    let status: number = HttpStatus.OK;
    if (result.ok !== true) {
      const code = codes.codeOf(result);
      // error-code: none — the register's own code, read off the result
      codes.mark(res, code);
      status = code === 'STS-AGENT-0206' ? HttpStatus.NOT_FOUND
        : (code === 'STS-AGENT-0213' ? HttpStatus.SERVICE_UNAVAILABLE
          : HttpStatus.BAD_REQUEST);
    }
    this.sendJson(res, status, result.ok === true ? result
      : { ok: false, errors: result.errors });
    log.debug("Leaving AgentStandingApi.act(). " + status);
  }

  /**
   * The operations, for `admin_api.ts`'s table.
   *
   * @returns the rows
   */
  buildRoutes(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentStandingApi.buildRoutes().");
    const row = function (action: string, operationId: string): Json {
      return { method: 'POST', path: BASE + '/' + action,
        tag: 'Directory', operationId: operationId,
        mirrors: 'POST /admin/agent-standing/' + action,
        handler: function (req: Json, res: Json): Promise<void> {
          return self.act(action, req, res);
        } };
    };
    const table: Json[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentStanding',
        mirrors: 'GET /admin/agent-standing',
        parameters: PAGE_QUERY,
        handler: function (req: Json, res: Json): void {
          self.list(req, res);
        } },
      row('revoke', 'revokeAgentStanding'),
      row('restore', 'restoreAgentStanding'),
      row('schedule', 'scheduleAgentStanding')
    ];
    log.debug("Leaving AgentStandingApi.buildRoutes().");
    return table;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AgentStandingApi>(
  'mgmt-api/agent_standing_api',
  () => new AgentStandingApi(AgentStandingApi.defaultDeps()),
  AgentStandingApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Standing approvals on `/admin-api` (#3028). `admin_api.ts` spreads
 * `ROUTES` behind its gate.
 *
 * @namespace
 */
export = {
  AgentStandingApi: AgentStandingApi,
  installInstance: (instance: AgentStandingApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
