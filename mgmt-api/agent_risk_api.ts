// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_risk_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-risk` (#3028, section 15): the risk of a realm's agents,
// for an administrator.
//
//   * `GET  /admin-api/agent-risk?agent=`          how one stands, and why
//   * `POST /admin-api/agent-risk/assess`          a score, by a person
//   * `POST /admin-api/agent-risk/compromise`      marks one as compromised,
//     and suspends it
//   * `POST /admin-api/agent-risk/clearCompromise` takes the mark off
//
// AN ADMINISTRATOR GIVES A SCORE AND NEVER A LEVEL, and it stands in place of
// what was recorded before it (`risk/agent_facts.ts`). What follows is the
// policies' to say. What an agent nobody assessed counts as is a security
// administrator's: `agents.unassessedRisk`, and `setUnassessedRisk` on
// `/admin-api/agents`.
//
// `admin_api.ts` spreads `ROUTES` behind its gate, which asks for admin:read
// or admin:write. Whether this caller may assess or mark is the access-control
// policy's (`agent_door.ts`), and an agent never may.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');
import ApiRows = require('../common/api_rows');
import CommonProperties = require('../common/properties');

type Json = any;

interface AgentRiskApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  // Lazily: requiring a register here would build it while this loads.
  loadRisk(): Json;
  loadAgents(): Json;
}

const BASE = '/admin-api/agent-risk';

const NO_AGENT = 'No such agent.';

const ACTIONS = [
  { action: 'assess', operationId: 'assessAgentRisk' as const },
  { action: 'compromise', operationId: 'markAgentCompromised' as const },
  { action: 'clearCompromise', operationId: 'clearAgentCompromise' as const }
];

const AGENT_QUERY = [
  { name: 'agent', in: 'query', required: false,
    schema: { type: 'string', maxLength: 128 },
    description: 'The agent, by the id this service assigned. Without ' +
      'it, the agents marked as compromised.' },
  // The page of the marked ones, as the platforms' list pages: only when
  // asked, so a caller who asks neither is answered as before (rcbj,
  // 2026-12-30).
  { name: 'page', in: 'query', required: false,
    schema: { type: 'integer', minimum: 1, examples: [1] },
    description: 'Without agent: which page of the marked agents to ' +
      'return, clamped. Without page and per the answer is the newest ' +
      'marked, as many as it lists.' },
  { name: 'per', in: 'query', required: false,
    schema: { type: 'integer', minimum: 1,
      maximum: CommonProperties.AGENT_PAGE_MAX, examples: [50] },
    description: 'Without agent: rows per page. Defaults to ' +
      CommonProperties.AGENT_PAGE_DEFAULT + ' and is capped at ' +
      CommonProperties.AGENT_PAGE_MAX + '.' }
];

// What each refusal of the store is answered with; the rest are a 400.
const STATUS: Record<string, number> = {
  'STS-AGENT-0154': HttpStatus.SERVICE_UNAVAILABLE,
  'STS-AGENT-0533': HttpStatus.SERVICE_UNAVAILABLE,
  'STS-AGENT-0565': HttpStatus.SERVICE_UNAVAILABLE
};

/**
 * The `/admin-api/agent-risk` operations (#3028).
 */
class AgentRiskApi {
  /**
   * @param deps - the logger, the body parser, the error codes and loaders
   *   of the two registers
   */
  constructor(private readonly deps: AgentRiskApiDeps) {
    deps.log.debug("Entering AgentRiskApi.constructor().");
    deps.log.debug("Leaving AgentRiskApi.constructor().");
  }

  /**
   * The dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentRiskApiDeps {
    helpers.log.debug("Entering AgentRiskApi.defaultDeps().");
    helpers.log.debug("Leaving AgentRiskApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadRisk: function (): Json {
        return require('../risk/agent_facts');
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
  static wire(instance: AgentRiskApi): void {
    helpers.log.debug("Entering AgentRiskApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentRiskApi.wire().");
  }

  // A JSON body with `Cache-Control: no-store`.
  private sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskApi.sendJson(). status=" + status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentRiskApi.sendJson().");
  }

  // error-code: none — each caller passes its own
  private refuse(res: Json, status: number, code: string,
      sentence: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskApi.refuse(). " + code);
    // error-code: none — the caller's
    this.deps.errorCodes.mark(res, code);
    this.sendJson(res, status, { ok: false, errors: [sentence] });
    log.debug("Leaving AgentRiskApi.refuse().");
  }

  // The id of a registered agent, or '' where the text names none.
  private agentOf(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentRiskApi.agentOf().");
    const text = typeof value === 'string' ? value.trim() : '';
    const held = text && text.length <= 128
      ? this.deps.loadAgents().one(text.replace(/^urn:uuid:/i, '')) : null;
    log.debug("Leaving AgentRiskApi.agentOf(). " + !!held);
    return held ? String(held.identifier) : '';
  }

  // How an agent stands, with what it stands on.
  private view(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentRiskApi.view().");
    const risk = this.deps.loadRisk();
    const now = risk.standing(id);
    log.debug("Leaving AgentRiskApi.view().");
    return { ok: true, risk: { agentId: id, level: now.level,
      compromised: now.compromised, unassessed: now.unassessed,
      assessmentId: now.assessmentId, assessments: risk.history(id) } };
  }

  /**
   * The agents marked as compromised: the newest the register lists, or
   * one page of them where `page` or `per` was asked.
   *
   * @param query - `page` and `per`
   * @returns `{ ok, compromised }`, with `paging` where it was a page
   */
  private markedOf(query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentRiskApi.markedOf().");
    const risk = this.deps.loadRisk();
    if (!query.page && !query.per) {
      log.debug("Leaving AgentRiskApi.markedOf(). The newest.");
      return { ok: true, compromised: risk.marked() };
    }
    const agents = this.deps.loadAgents();
    const total = risk.markedCount();
    const cut = agents.pageOf(query, total);
    const found = risk.markedPage(cut.offset, cut.perPage);
    log.debug("Leaving AgentRiskApi.markedOf(). " + found.rows.length);
    return { ok: true, compromised: found.rows,
      // The offset is this module's; JSON leaves out what is undefined.
      paging: Object.assign(cut, { noun: '', offset: undefined }) };
  }

  /**
   * GET: how one agent stands, or, with none named, the compromised ones.
   *
   * @param req - the request
   * @param res - the response
   */
  read(req: Json, res: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskApi.read().");
    const asked = req.query && req.query.agent;
    const id = this.agentOf(asked);
    if (id) {
      this.sendJson(res, HttpStatus.OK, this.view(id));
    } else if (!asked) {
      this.sendJson(res, HttpStatus.OK, this.markedOf(req.query || {}));
    } else {
      this.refuse(res, HttpStatus.NOT_FOUND, 'STS-AGENT-0539', NO_AGENT);
    }
    log.debug("Leaving AgentRiskApi.read(). " + !!id);
  }

  /**
   * POST: one act on one agent's risk.
   *
   * @param action - `assess`, `compromise` or `clearCompromise`
   * @param req - the request
   * @param res - the response
   */
  act(action: string, req: Json, res: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentRiskApi.act(). " + action);
    if (!ACTIONS.some((one) => one.action === action)) {
      this.refuse(res, HttpStatus.BAD_REQUEST, 'STS-AGENT-0003',
        'Unknown action "' + action.slice(0, 64) + '". The actions are: ' +
        ACTIONS.map((one) => one.action).join(', ') + '.');
      log.debug("Leaving AgentRiskApi.act(). Unknown.");
      return;
    }
    const body = this.deps.parseBody(req) || {};
    const caller = this.deps.door.admit(req, res, { kind: 'agent-risk',
      id: String(body.agent || '').slice(0, 128), act: action,
      refusedAs: 'agent.risk.administration.refused' });
    if (!caller) {
      log.debug("Leaving AgentRiskApi.act(). Not admitted.");
      return;
    }
    const actor = String(caller.name || '');
    const id = this.agentOf(body.agent);
    if (!id) {
      this.refuse(res, HttpStatus.NOT_FOUND, 'STS-AGENT-0539', NO_AGENT);
      log.debug("Leaving AgentRiskApi.act(). No agent.");
      return;
    }
    const risk = this.deps.loadRisk();
    const said = { subject: id, source: 'administrator', by: actor,
                   actor: actor,
                   reason: String(body.reason || '') };
    const result = action === 'assess'
      ? risk.record(Object.assign({ score: body.score, settles: true,
                                    signals: ['administrator'] }, said))
      // One act for whoever learns of it: the agent is suspended as well.
      : (action === 'compromise' ? this.deps.loadAgents().compromised(id, said)
        : risk.clearCompromise(said));
    if (result.ok === true) {
      this.sendJson(res, HttpStatus.OK, this.view(id));
    } else {
      const code = String(codes.codeOf(result));
      // error-code: none — the register's own code, read off the result
      this.refuse(res, STATUS[code] || HttpStatus.BAD_REQUEST, code,
                  String(result.errors[0]));
    }
    log.debug("Leaving AgentRiskApi.act(). " + result.ok);
  }

  /**
   * The operations, for `admin_api.ts`'s table.
   *
   * @returns the rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    log.debug("Entering AgentRiskApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentRisk',
        mirrors: 'GET /admin/agent-risk',
        parameters: AGENT_QUERY,
        handler: (req, res) => {
          this.read(req, res);
        } },
      // By `:action`, which is how the gate knows the act and so asks a
      // Security Administrator's scope of the one that is theirs.
      ApiRows.actions({ method: 'POST', route: BASE + '/:action',
        tag: 'Directory', mirrors: 'POST /admin/agent-risk',
        handler: (req, res) => {
          this.act(String((req.params && req.params.action) || ''), req, res);
        },
        actions: ACTIONS })
    ];
    log.debug("Leaving AgentRiskApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: IyaApi.AdminRow[] = [];

const slot = new InstanceSlot<AgentRiskApi>(
  'mgmt-api/agent_risk_api',
  () => new AgentRiskApi(AgentRiskApi.defaultDeps()),
  AgentRiskApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The risk of agents on `/admin-api` (#3028). `admin_api.ts` spreads
 * `ROUTES` behind its gate.
 *
 * @namespace
 */
export = {
  AgentRiskApi: AgentRiskApi,
  installInstance: (instance: AgentRiskApi): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): IyaApi.AdminRow[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
