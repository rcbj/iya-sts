// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_accountability_api.ts
//
// ---------------------------------------------------------------------------
// WHAT AN ADMINISTRATOR READS ABOUT AGENTS AS EVIDENCE (#3028, section 23):
//
//   GET /admin-api/agent-accountability   the accountability record, whether
//                                         it is signed, and each row
//   GET /admin-api/agent-audit-trail      one agent's or one session's audit
//                                         trail, as signed JSON Lines
//
// READ ONLY. The record is signed in the user portal by the person the realm
// names (`portal/portal_agent_accountability.ts`), and not here. The
// management API's gate has already asked for `admin:read`.
//
// `admin_api.ts` spreads `ROUTES`. Loading this file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');

type Json = any;

const RECORD = '/admin-api/agent-accountability';

const TRAIL = '/admin-api/agent-audit-trail';

const UNREAD = 'The agents could not all be read. Ask again.';

/** Refusals of an export that are not a bad request. */
const STATUS: Record<string, number> = Object.freeze({
  'STS-AGENT-0735': HttpStatus.FORBIDDEN,
  'STS-AGENT-0736': HttpStatus.BAD_REQUEST,
  'STS-AGENT-0737': HttpStatus.SERVICE_UNAVAILABLE });

const query = function (names: string[]): Json[] {
  return names.map(function (name) {
    return { name: name, in: 'query', required: false,
             schema: { type: 'string', maxLength: 128 } };
  });
};

interface AccountabilityApiDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  record(): Json;
  trail(): Json;
}

let routes: IyaApi.AdminRow[] = [];

/**
 * The two operations.
 */
class AgentAccountabilityApi {
  /**
   * @param deps - the logger, the error codes, the record and the trail
   */
  constructor(private readonly deps: AccountabilityApiDeps) {
    deps.log.debug("Entering AgentAccountabilityApi.constructor().");
    deps.log.debug("Leaving AgentAccountabilityApi.constructor().");
  }

  /**
   * The dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AccountabilityApiDeps {
    helpers.log.debug("Entering AgentAccountabilityApi.defaultDeps().");
    helpers.log.debug("Leaving AgentAccountabilityApi.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      record: (): Json => require('../common/agent_accountability'),
      trail: (): Json => require('../common/agent_audit_trail')
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentAccountabilityApi): void {
    helpers.log.debug("Entering AgentAccountabilityApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentAccountabilityApi.wire().");
  }

  private send(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentAccountabilityApi.send(). " + status);
    // error-code: none — a refusal's code was marked by the caller
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentAccountabilityApi.send().");
  }

  /**
   * Answers one page of the record.
   *
   * @param req - the request
   * @param res - the response
   */
  async record(req: Json, res: Json): Promise<void> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentAccountabilityApi.record().");
    try {
      this.send(res, HttpStatus.OK, Object.assign({ ok: true },
        await this.deps.record().view((req && req.query) || {})));
    } catch (e) {
      log.error(codes.tag('STS-AGENT-0730') + 'agents: the accountability ' +
        'record could not be read: ' + ((e && (e as Error).message) || e));
      codes.mark(res, 'STS-AGENT-0730');
      this.send(res, HttpStatus.SERVICE_UNAVAILABLE,
                { ok: false, errors: [UNREAD] });
    }
    log.debug("Leaving AgentAccountabilityApi.record().");
  }

  /**
   * Answers one agent's or one session's audit trail.
   *
   * @param req - the request
   * @param res - the response
   */
  async trail(req: Json, res: Json): Promise<void> {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentAccountabilityApi.trail().");
    const trail = this.deps.trail();
    const found = await trail.export((req && req.query) || {});
    if (found.ok !== true) {
      const code = String(codes.codeOf(found));
      codes.mark(res, code);
      this.send(res, STATUS[code] || HttpStatus.NOT_FOUND,
                { ok: false, errors: found.errors });
      log.debug("Leaving AgentAccountabilityApi.trail(). " + code);
      return;
    }
    res.status(HttpStatus.OK).type('application/jsonl')
      .set('Cache-Control', 'no-store')
      .set('Content-Disposition', 'attachment; filename="agent-audit-' +
        found.name + '.jsonl"')
      .send(trail.lines(found.records));
    log.debug("Leaving AgentAccountabilityApi.trail(). " +
      found.records.length);
  }

  /**
   * The operations, as `admin_api.ts` takes its rows.
   *
   * @returns the route rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    log.debug("Entering AgentAccountabilityApi.buildRoutes().");
    const self = this;
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: RECORD, tag: 'Directory',
        operationId: 'getAgentAccountability',
        mirrors: 'GET /admin/agent-accountability',
        parameters: query(['page', 'check']),
        handler: function (req, res): Promise<void> {
          return self.record(req, res);
        } },
      { method: 'GET', path: TRAIL, tag: 'Directory',
        operationId: 'exportAgentAuditTrail',
        mirrors: 'GET /admin/agent-accountability',
        parameters: query(['agent', 'session', 'from', 'to']),
        handler: function (req, res): Promise<void> {
          return self.trail(req, res);
        } }
    ];
    log.debug("Leaving AgentAccountabilityApi.buildRoutes().");
    return ROUTES;
  }
}

const slot = new InstanceSlot<AgentAccountabilityApi>(
  'mgmt-api/agent_accountability_api',
  () => new AgentAccountabilityApi(AgentAccountabilityApi.defaultDeps()),
  AgentAccountabilityApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The accountability record and an agent's audit trail, for `/admin-api`
 * (#3028).
 *
 * @namespace
 */
export = {
  AgentAccountabilityApi: AgentAccountabilityApi,
  installInstance: (instance: AgentAccountabilityApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): IyaApi.AdminRow[] {
    slot.get();
    return routes;
  }
};
