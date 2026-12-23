// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_holds_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-holds` (#3028, section 14). The part that does not
// sit on the token endpoint.
//
//   * `GET /admin-api/agent-holds` — the realm's holds, held ones
//     first. `?host=<id>` is one host's.
//   * `POST /admin-api/agent-holds/place` — hold every agent acting
//     for one user on one agent host.
//   * `POST /admin-api/agent-holds/restore` — clear that hold after
//     review. The status is the row's, and a hold already restored is a
//     refusal. Standing approvals are neither read from the body nor
//     changed.
//   * `POST /admin-api/agent-holds/check` — whether this agent may
//     proceed. A missing host is a refusal, not a pass.
//
// WHO MAY is the access-control policy's (`xacml/agent_admin_rules.ts`),
// asked through `agent_door.ts` with who calls, what they are to the host,
// and whether the hold a restore names is on them. An administrator, or an
// owner or operator of that host; never an agent, by its own credential or
// by a token that names it; and never the person who is held.
//
// THE ACTOR is the administrator or operator who acted. Place and restore pass
// that caller into the store. A name on the body, including `actor`,
// is not recorded and is not the audit actor.
//
// THE HOST AND THE USER ARE READ FROM THE SERVER. The host has to be
// in this realm's register, and `hosts` on the body is not read: a
// caller who supplied the list could name any host. The user has to be
// a person in this realm's directory, because a hold on a name nobody
// has holds nobody, and would answer that it did.
//
// A request that presents no token, where the management API asks for none,
// is development's open API. The store still refuses the act when that
// request names no caller.
//
// The store is `common/agent_holds.ts`'s own instance, the one the
// token endpoints check, and it mails the notice. `admin_api.ts`
// spreads `ROUTES` behind the management API's gate. Loading this
// module registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
import ownership = require('../common/ownership');
import AgentDoor = require('./agent_door');

type Json = any;

const { Ownership } = ownership;

interface AgentHoldsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: { audit(event: Json): unknown };
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json,
    facts?: (caller: Json) => Json): Json | null };
  // The two registers and the directory, when a handler runs.
  loadHolds(): Json;
  loadHosts(): Json;
  loadAgents(): Json;
}

// The claims store did not answer, so nothing was wrong with the request.
const UNCONFIRMED_CODE = 'STS-AGENT-0468';

const NAME_HOST = 'Name the agent host.';

const NO_USER = 'No such user.';

const LIST_PATH = '/admin-api/agent-holds';

const PLACE_PATH = '/admin-api/agent-holds/place';

const RESTORE_PATH = '/admin-api/agent-holds/restore';

const CHECK_PATH = '/admin-api/agent-holds/check';

/**
 * Place, restore and check for a restriction hold (#3028).
 */
class AgentHoldsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, the parsers, audit, and the loaders
   */
  constructor(private readonly deps: AgentHoldsApiDeps) {
    deps.log.debug("Entering AgentHoldsApi.constructor().");
    deps.log.debug("Leaving AgentHoldsApi.constructor().");
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentHoldsApi): void {
    helpers.log.debug("Entering AgentHoldsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentHoldsApi.wire().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentHoldsApiDeps {
    helpers.log.debug("Entering AgentHoldsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentHoldsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      audit: audit,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadHolds: function (): Json {
        return require('../common/agent_holds');
      },
      loadHosts: function (): Json {
        return require('../common/agent_hosts');
      },
      loadAgents: function (): Json {
        return require('../common/agents');
      }
    };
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
    log.debug("Entering AgentHoldsApi.sendJson().");
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentHoldsApi.sendJson().");
  }

  /**
   * The store's refusal. The code stays on the response. The JSON
   * does not carry it.
   *
   * @param res - the response
   * @param result - the store's answer
   */
  sendStore(res: Json, result: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHoldsApi.sendStore().");
    const code = codes.codeOf(result);
    const given = result && result.errors;
    const errors: string[] = [];
    if (Array.isArray(given)) {
      for (let i = 0; i < given.length; i += 1) {
        errors.push(String(given[i]));
      }
    }
    if (!errors.length) {
      errors.push(NAME_HOST);
    }
    if (code) {
      codes.mark(res, code);
    }
    this.sendJson(res, code === UNCONFIRMED_CODE
      ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST, {
      ok: false,
      errors: errors
    });
    log.debug("Leaving AgentHoldsApi.sendStore().");
  }

  /**
   * Records that a hold was placed or restored. The actor is the
   * caller argument. A throw here does not change the HTTP answer.
   *
   * @param actor - the caller
   * @param action - place or restore
   * @param hold - the stored hold
   */
  recorded(actor: string, action: string, hold: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.recorded().");
    const row = hold || {};
    let name = 'agent.hold.placed';
    let summary = 'A restriction hold was placed.';
    if (action === 'restore') {
      name = 'agent.hold.restored';
      summary = 'A restriction hold was restored.';
    }
    try {
      this.deps.audit.audit({
        action: name,
        actor: actor || '',
        outcome: 'success',
        protocol: 'Management API',
        channel: 'https',
        target: String(row.id || ''),
        summary: summary,
        detail: {
          holdId: String(row.id || ''),
          userId: String(row.userId || ''),
          hostId: String(row.hostId || ''),
          status: String(row.status || '')
        }
      });
    } catch (e) {
      // The hold is already stored. Losing the row does not change
      // the HTTP answer, and the body's actor is not substituted.
      log.debug("Caught in AgentHoldsApi.recorded(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHoldsApi.recorded().");
  }

  /**
   * The host a write is about: the stored hold's for a restore, and
   * otherwise the one the body names.
   *
   * @param body - the parsed body
   * @returns the host's id, or empty
   */
  hostOf(body: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.hostOf().");
    const given = body && typeof body === 'object' ? body : {};
    let host = typeof given.hostId === 'string' ? given.hostId.trim() : '';
    if (given.holdId !== undefined) {
      const held = this.deps.loadHolds().get(given.holdId);
      host = held && held.ok === true ? String(held.hold.hostId) : '';
    }
    log.debug("Leaving AgentHoldsApi.hostOf().");
    return host;
  }

  /**
   * The host a body or a hold names, as the store's list: that host
   * when this realm's register holds it, and nothing otherwise.
   *
   * @param hostId - the id
   * @returns the list the store matches the id against
   */
  hostList(hostId: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.hostList().");
    const id = typeof hostId === 'string' ? hostId.trim().toLowerCase()
      : '';
    const got = id ? this.deps.loadHosts().get(id) : null;
    const out = got && got.ok === true ? [{ id: got.host.id }] : [];
    log.debug("Leaving AgentHoldsApi.hostList(). " + out.length);
    return out;
  }

  /**
   * Places a hold on a person this realm's directory holds. A body
   * that names no user is the store's refusal.
   *
   * @param body - the parsed body
   * @param actor - the caller, or empty
   * @returns the store's answer, or the refusal
   */
  askPlace(body: Json, actor: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHoldsApi.askPlace().");
    const asked = typeof body.userId === 'string' ? body.userId.trim()
      : '';
    let userId = '';
    if (asked) {
      const found = this.deps.loadAgents().person(asked);
      userId = found && found.kind === 'person' ? String(found.dn) : '';
      if (!userId) {
        const refused = { ok: false, errors: [NO_USER] };
        codes.mark(refused, 'STS-AGENT-0312');
        log.debug("Leaving AgentHoldsApi.askPlace(). Nobody.");
        return refused;
      }
    }
    const result = this.deps.loadHolds().place({
      userId: userId,
      hostId: body.hostId,
      hosts: this.hostList(body.hostId)
    }, actor);
    log.debug("Leaving AgentHoldsApi.askPlace().");
    return result;
  }

  /**
   * Runs place, restore or check. The caller argument is the actor
   * for the two writes. Check does not take one.
   *
   * @param action - place, restore or check
   * @param body - the parsed body
   * @param actor - the caller, or empty
   * @returns the store's answer, or a promise of it
   */
  ask(action: string, body: Json, actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.ask().");
    const holds = this.deps.loadHolds();
    let result: Json = null;
    if (action === 'place') {
      result = this.askPlace(body, actor);
    } else if (action === 'restore') {
      const held = holds.get(body.holdId);
      result = held && held.ok !== true ? held : holds.restore({
        holdId: body.holdId,
        hosts: this.hostList(held && held.hold.hostId)
      }, actor);
    } else {
      result = holds.check({
        agentId: body.agentId,
        userId: body.userId,
        holdId: body.holdId,
        hostId: body.hostId,
        hosts: this.hostList(body.hostId)
      });
    }
    log.debug("Leaving AgentHoldsApi.ask().");
    return result;
  }

  /**
   * Lists the realm's holds, or one host's with `?host=`.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  list(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.list().");
    try {
      const host = (req.query || {}).host;
      this.sendJson(res, HttpStatus.OK, this.deps.loadHolds()
        .list(typeof host === 'string' ? host : ''));
      log.debug("Leaving AgentHoldsApi.list().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a hold refusal.
      log.debug("Caught in AgentHoldsApi.list(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Whether the hold a restore names is on the person who asks. The user is
   * resolved again, and the stored name is compared where the directory
   * holds nobody of it now. A directory that does not answer cannot say it
   * is somebody else, so it is them.
   *
   * @param caller - who asks
   * @param body - the parsed body
   * @returns whether it is theirs
   */
  heldBy(caller: Json, body: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.heldBy().");
    const held = this.deps.loadHolds().get(body.holdId);
    if (!caller.dn || !held || held.ok !== true) {
      log.debug("Leaving AgentHoldsApi.heldBy(). Nobody's.");
      return false;
    }
    let own = true;
    try {
      const on = this.deps.loadAgents().person(held.hold.userId);
      own = Ownership.dnKey((on && on.dn) || held.hold.userId) ===
        Ownership.dnKey(caller.dn);
    } catch (e) {
      log.debug("Caught in AgentHoldsApi.heldBy(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHoldsApi.heldBy(). " + own);
    return own;
  }

  /**
   * One act. Who may ask is decided before anything the body says is
   * answered, so a caller who may not is not told which field is missing.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   * @param action - place, restore or check
   */
  async perform(req: Json, res: Json, next: Json,
      action: string): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.perform().");
    try {
      const parsed = this.deps.parseBody(req);
      const body = parsed && typeof parsed === 'object' ? parsed : {};
      const host = this.hostOf(body);
      const self = this;
      const caller = this.deps.door.admit(req, res, { kind: 'agent-hold',
        id: host, act: action, stewards: true,
        refusedAs: 'agent.hold.administration.refused' },
      function (who: Json): Json {
        return { relations: action === 'restore' &&
          self.heldBy(who, body) ? ['held-person'] : [] };
      });
      if (!caller) {
        log.debug("Leaving AgentHoldsApi.perform(). Not admitted.");
        return;
      }
      const result = await this.ask(action, body, caller.name);
      if (!result || result.ok !== true) {
        this.sendStore(res, result);
        log.debug("Leaving AgentHoldsApi.perform(). Refused.");
        return;
      }
      if (action === 'place' || action === 'restore') {
        this.recorded(caller.name, action, result.hold);
      }
      this.sendJson(res, HttpStatus.OK, result);
      log.debug("Leaving AgentHoldsApi.perform().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a hold refusal.
      log.debug("Caught in AgentHoldsApi.perform(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentHoldsApi.perform(). Threw.");
      next(e);
    }
  }

  /**
   * Places a hold. The actor is the caller, not the body.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  place(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.place().");
    log.debug("Leaving AgentHoldsApi.place().");
    return this.perform(req, res, next, 'place');
  }

  /**
   * Restores a hold.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  restore(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.restore().");
    log.debug("Leaving AgentHoldsApi.restore().");
    return this.perform(req, res, next, 'restore');
  }

  /**
   * Checks a hold. A missing host is the store's refusal.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  check(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.check().");
    log.debug("Leaving AgentHoldsApi.check().");
    return this.perform(req, res, next, 'check');
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentHoldsApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: LIST_PATH,
        tag: 'Directory', operationId: 'getAgentHolds',
        mirrors: 'GET /admin/agent-holds',
        parameters: [
          { name: 'host', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One agent host\'s holds. Empty is every ' +
              'host\'s.' }
        ],
        handler: function (req, res, next): void {
          self.list(req, res, next);
        } },
      { method: 'POST', path: PLACE_PATH,
        tag: 'Directory', operationId: 'placeAgentHold',
        mirrors: 'POST /admin/agent-holds/place',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.place(req, res, next);
        } },
      { method: 'POST', path: RESTORE_PATH,
        tag: 'Directory', operationId: 'restoreAgentHold',
        mirrors: 'POST /admin/agent-holds/restore',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.restore(req, res, next);
        } },
      { method: 'POST', path: CHECK_PATH,
        tag: 'Directory', operationId: 'checkAgentHold',
        mirrors: 'POST /admin/agent-holds/check',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.check(req, res, next);
        } }
    ];
    log.debug("Leaving AgentHoldsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: IyaApi.AdminRow[] = [];

const slot = new InstanceSlot<AgentHoldsApi>(
  'mgmt-api/agent_holds_api',
  function (): AgentHoldsApi {
    helpers.log.debug("Entering AgentHoldsApi.build().");
    const instance = new AgentHoldsApi(AgentHoldsApi.defaultDeps());
    helpers.log.debug("Leaving AgentHoldsApi.build().");
    return instance;
  },
  AgentHoldsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Restriction holds on `/admin-api` (#3028, section 14).
 *
 * `admin_api.ts` spreads `ROUTES` behind its gate.
 *
 * @namespace
 */
export = {
  AgentHoldsApi: AgentHoldsApi,
  installInstance: function (instance: AgentHoldsApi): void {
    helpers.log.debug("Entering installInstance().");
    slot.install(instance);
    helpers.log.debug("Leaving installInstance().");
  },
  instanceOrigin: function (): string {
    helpers.log.debug("Entering instanceOrigin().");
    const origin = slot.origin();
    helpers.log.debug("Leaving instanceOrigin().");
    return origin;
  },
  hostOf: slot.forward('hostOf'),
  get ROUTES(): IyaApi.AdminRow[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
