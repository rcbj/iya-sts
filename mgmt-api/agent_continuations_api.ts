// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_continuations_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-sessions/continuations` (#3513): the work agents carry on
// from one application to the next, as this realm's identity provider keeps
// it (`oauth-oidc/continuation_register.ts`).
//
//   * `GET  …/continuations`          the chains, each with its steps
//   * `POST …/continuations/end`      nothing more is issued in a chain
//   * `POST …/continuations/revoke`   nor from one step of it, or any after
//
// NEITHER ACT TAKES A TOKEN BACK. An identity assertion is spent at another
// authorization server within minutes, and the tokens it bought are that
// server's. What ends here is the next one.
//
// NO HANDLE IS ANSWERED. A step's id is the digest the register keeps, which
// continues nothing.
//
// Who may write is the access-control policy's, asked as for an agent's
// session (`agent_door.ts`): the two are the same work, and a policy written
// before this one already decides it.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');

type Json = any;

interface AgentContinuationsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: { audit: (event: Json) => unknown };
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  // Lazily: requiring the register here would make its stores while this
  // loads.
  loadRegister(): Json;
}

const BASE = '/admin-api/agent-sessions/continuations';

const AFTER_QUERY = [
  { name: 'after', in: 'query', required: false,
    schema: { type: 'string', maxLength: 512 },
    description: 'Where the page before said the next one starts.' }
];

/**
 * The `/admin-api/agent-sessions/continuations` operations (#3513).
 */
class AgentContinuationsApi {
  /**
   * @param deps - the logger, the body parser, the error codes, the audit
   *   log, the door and a loader of the register
   */
  constructor(private readonly deps: AgentContinuationsApiDeps) {
    deps.log.debug("Entering AgentContinuationsApi.constructor().");
    deps.log.debug("Leaving AgentContinuationsApi.constructor().");
  }

  /**
   * The dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentContinuationsApiDeps {
    helpers.log.debug("Entering AgentContinuationsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentContinuationsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      audit: audit,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadRegister: function (): Json {
        return require('../oauth-oidc/continuation_register');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentContinuationsApi): void {
    helpers.log.debug("Entering AgentContinuationsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentContinuationsApi.wire().");
  }

  // A JSON body with `Cache-Control: no-store`.
  private sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentContinuationsApi.sendJson(). " + status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentContinuationsApi.sendJson().");
  }

  /**
   * One chain as an administrator reads it: whose work, who began it, and
   * each step. What the chain rests on and what it is counted under are the
   * register's own.
   *
   * @param chain - the chain, with its hops
   * @returns the row
   */
  static row(chain: Json): Json {
    helpers.log.debug("Entering AgentContinuationsApi.row().");
    const live = !chain.ended && Number(chain.expiresAt) > Date.now();
    const out = {
      id: String(chain.id),
      state: chain.ended ? 'ended' : (live ? 'live' : 'expired'),
      username: String(chain.username || ''),
      client: String(chain.client || ''),
      audience: String(chain.audience || ''),
      startedBy: { iss: String(chain.root.iss), sub: String(chain.root.sub) },
      createdAt: new Date(chain.createdAt).toISOString(),
      expiresAt: new Date(chain.expiresAt).toISOString(),
      steps: chain.hops.map(function (hop: Json): Json {
        return { id: String(hop.id), after: String(hop.parent || ''),
          client: String(hop.client || ''),
          audience: String(hop.audience || ''),
          actor: { iss: String(hop.actor.iss), sub: String(hop.actor.sub) },
          createdAt: new Date(hop.createdAt).toISOString(),
          revoked: hop.revoked === true };
      })
    };
    helpers.log.debug("Leaving AgentContinuationsApi.row().");
    return out;
  }

  /**
   * GET: one page of the realm's chains.
   *
   * @param req - the request
   * @param res - the response
   */
  list(req: Json, res: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentContinuationsApi.list().");
    const page = this.deps.loadRegister()
      .list(String((req.query && req.query.after) || ''));
    this.sendJson(res, HttpStatus.OK, { ok: true,
      continuations: page.rows.map(AgentContinuationsApi.row),
      next: String(page.next || '') });
    log.debug("Leaving AgentContinuationsApi.list(). " + page.rows.length);
  }

  /**
   * POST: ends a chain, or one step of it.
   *
   * @param action - `end` or `revoke`
   * @param req - the request
   * @param res - the response
   */
  act(action: string, req: Json, res: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentContinuationsApi.act(). " + action);
    const caller = this.deps.door.admit(req, res, { kind: 'agent-session',
      id: '', act: 'terminate',
      refusedAs: 'agent.session.administration.refused' });
    if (!caller) {
      log.debug("Leaving AgentContinuationsApi.act(). Not admitted.");
      return;
    }
    const id = String((this.deps.parseBody(req) || {}).id || '');
    const register = this.deps.loadRegister();
    const done = !!id && (action === 'end'
      ? register.end(id, 'administrator') : register.revoke(id));
    if (!done) {
      codes.mark(res, 'STS-AGENT-0999');
      this.sendJson(res, HttpStatus.NOT_FOUND, { ok: false, errors: [
        action === 'end' ? 'There is no such work, or it ended already.'
          : 'There is no such step, or it was revoked already.'] });
      log.debug("Leaving AgentContinuationsApi.act(). None.");
      return;
    }
    this.deps.audit.audit({
      action: action === 'end' ? 'agent.continuation.ended'
        : 'agent.continuation.revoked',
      actor: String(caller.name || ''), outcome: 'success',
      protocol: 'Management API', channel: 'https', target: id,
      summary: action === 'end' ? 'Work that agents carry on was ended.'
        : 'One step of work that agents carry on was revoked.' });
    this.sendJson(res, HttpStatus.OK, { ok: true, id: id });
    log.debug("Leaving AgentContinuationsApi.act(). Done.");
  }

  /**
   * The operations, for `admin_api.ts`'s table.
   *
   * @returns the rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentContinuationsApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentContinuations',
        mirrors: 'GET /admin/agent-continuations',
        parameters: AFTER_QUERY,
        handler: function (req, res): void {
          self.list(req, res);
        } },
      { method: 'POST', path: BASE + '/end',
        tag: 'Directory', operationId: 'endAgentContinuation',
        mirrors: 'POST /admin/agent-continuations',
        handler: function (req, res): void {
          self.act('end', req, res);
        } },
      { method: 'POST', path: BASE + '/revoke',
        tag: 'Directory', operationId: 'revokeAgentContinuationStep',
        mirrors: 'POST /admin/agent-continuations',
        handler: function (req, res): void {
          self.act('revoke', req, res);
        } }
    ];
    log.debug("Leaving AgentContinuationsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: IyaApi.AdminRow[] = [];

const slot = new InstanceSlot<AgentContinuationsApi>(
  'mgmt-api/agent_continuations_api',
  () => new AgentContinuationsApi(AgentContinuationsApi.defaultDeps()),
  AgentContinuationsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Continued work on `/admin-api` (#3513). `admin_api.ts` spreads `ROUTES`
 * behind its gate.
 *
 * @namespace
 */
export = {
  AgentContinuationsApi: AgentContinuationsApi,
  installInstance: (instance: AgentContinuationsApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): IyaApi.AdminRow[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
