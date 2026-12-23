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
//     review. The status is the row's. Standing approvals are not
//     deleted, and no body field is read as an instruction to delete
//     them.
//   * `POST /admin-api/agent-holds/check` — whether this agent may
//     proceed. A missing host is a refusal, not a pass.
//
// THE ACTOR is the administrator who acted. Place and restore pass
// that caller into the store. A name on the body, including `actor`,
// is not recorded and is not the audit actor.
//
// THE HOST AND THE USER ARE READ FROM THE SERVER. The host has to be
// in this realm's register, and `hosts` on the body is not read: a
// caller who supplied the list could name any host. The user has to be
// a person in this realm's directory, because a hold on a name nobody
// has holds nobody, and would answer that it did.
//
// A presented token without admin:write is refused here, in every
// mode, with the sentence the agent register uses. The gate's scope
// list is that token. A request that presents no token, and no scope
// list, stays development's open API. It is not a 403. The store
// still refuses the act when that request names no caller.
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
import realms = require('../common/realms');
import HttpStatus = require('../common/http_status');

type Json = any;

interface AgentHoldsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: { audit(event: Json): unknown };
  realms: typeof realms;
  verifyOwnJws: typeof helpers.verifyOwnJws;
  // The two registers and the directory, when a handler runs.
  loadHolds(): Json;
  loadHosts(): Json;
  loadAgents(): Json;
}

interface Admitted {
  ok: boolean;
  actor: string;
}

const NEEDS_WRITE = 'This operation needs admin:write.';

const WRITE_CODE = 'STS-AGENT-0071';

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
      realms: realms,
      verifyOwnJws: helpers.verifyOwnJws,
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
    this.sendJson(res, HttpStatus.BAD_REQUEST, {
      ok: false,
      errors: errors
    });
    log.debug("Leaving AgentHoldsApi.sendStore().");
  }

  /**
   * One audit row for a write the token was not allowed to make. The
   * actor is the caller, never a field of the body. A throw here does
   * not change the HTTP answer.
   *
   * @param actor - the caller
   * @param action - the act that was asked for
   */
  note(actor: string, action: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.note().");
    try {
      this.deps.audit.audit({
        action: 'agent.hold.administration.refused',
        actor: actor || '',
        errorCode: 'STS-AGENT-0071',
        outcome: 'refused',
        protocol: 'Management API',
        channel: 'https',
        target: action || '',
        summary: NEEDS_WRITE
      });
    } catch (e) {
      // The refusal is already the answer. Losing the row is recorded
      // here and does not become a second failure.
      log.debug("Caught in AgentHoldsApi.note(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHoldsApi.note().");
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
   * Refuses a presented token that does not carry admin:write. The
   * code is marked and audited, and is not in the JSON.
   *
   * @param res - the response
   * @param action - the act that was asked for
   * @param actor - the caller
   */
  refuseWrite(res: Json, action: string, actor: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHoldsApi.refuseWrite().");
    this.note(actor, action);
    codes.mark(res, WRITE_CODE);
    this.sendJson(res, HttpStatus.FORBIDDEN, {
      ok: false,
      errors: [NEEDS_WRITE]
    });
    log.debug("Leaving AgentHoldsApi.refuseWrite().");
  }

  /**
   * The access token the request presents, or empty.
   *
   * Bearer and DPoP are both a presented token. Anything else is no
   * token, which is development's open management API.
   *
   * @param req - the request
   * @returns the compact token, or empty
   */
  presentedToken(req: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.presentedToken().");
    const headers = (req && req.headers) || {};
    const said = String(headers.authorization ||
      headers.Authorization || '');
    const matched = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(said);
    const token = matched ? matched[2].trim() : '';
    log.debug("Leaving AgentHoldsApi.presentedToken().");
    return token;
  }

  /**
   * The claims of a token this service signed, or null.
   *
   * This realm's key is tried first. A service-wide token presented
   * under a realm prefix was signed by the default realm, so that
   * key is the second try. A token neither key verifies is refused.
   *
   * @param token - the compact token
   * @returns the claims, or null
   */
  verifiedClaims(token: string): Json | null {
    const { log, verifyOwnJws, realms: realmTable } = this.deps;
    log.debug("Entering AgentHoldsApi.verifiedClaims().");
    try {
      const claims = verifyOwnJws(token);
      log.debug("Leaving AgentHoldsApi.verifiedClaims(). This realm.");
      return claims;
    } catch (e) {
      // The ambient key did not verify it. The default realm's key
      // is a different signature, not a second error to the caller.
      log.debug("Caught in AgentHoldsApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    try {
      const claims = realmTable.run(
        realmTable.get(realmTable.DEFAULT_ID), function (): Json {
          return verifyOwnJws(token);
        });
      log.debug("Leaving AgentHoldsApi.verifiedClaims(). " +
        "The default realm.");
      return claims;
    } catch (e) {
      // Neither key verified it. The act is refused, not retried.
      log.debug("Caught in AgentHoldsApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHoldsApi.verifiedClaims(). None.");
    return null;
  }

  /**
   * A name for the store and the audit row. The body is not read.
   * A token's username wins, then its client id, then its subject.
   * The gate's caller uses name, then client id, then subject.
   *
   * @param caller - the gate's caller, if it set one
   * @param claims - the verified claims, if this door verified them
   * @returns the name, or empty
   */
  callerName(caller: Json, claims: Json | null): string {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.callerName().");
    let name = '';
    if (claims) {
      const username = String(claims.username || '').trim();
      const clientId = String(claims.client_id || '').trim();
      const sub = String(claims.sub || '').trim();
      name = username || clientId || sub;
    } else if (caller) {
      const who = String(caller.name || '').trim();
      const clientId = String(caller.clientId || '').trim();
      const sub = String(caller.sub || '').trim();
      name = who || clientId || sub;
    }
    log.debug("Leaving AgentHoldsApi.callerName().");
    return name.slice(0, 256);
  }

  /**
   * Whether this write may proceed.
   *
   * A scope list on the caller is the gate's decision, and
   * admin:write has to be in it. No list and no token is
   * development's open API. A token the gate did not read is
   * verified here, and a scope list that does not include
   * admin:write is refused. The response is already sent when
   * this returns false. The actor is never taken from the body.
   *
   * @param req - the request
   * @param res - the response
   * @param action - the act, for the audit row
   * @returns whether to act, and the caller when it may
   */
  writeAdmitted(req: Json, res: Json, action: string): Admitted {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.writeAdmitted().");
    const caller = res.locals && res.locals.apiCaller;
    if (caller && Array.isArray(caller.scopes)) {
      if (caller.scopes.indexOf('admin:write') >= 0) {
        const actor = this.callerName(caller, null);
        log.debug("Leaving AgentHoldsApi.writeAdmitted(). " +
          "The gate's token.");
        return { ok: true, actor: actor };
      }
      this.refuseWrite(res, action, this.callerName(caller, null));
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). Refused.");
      return { ok: false, actor: '' };
    }
    const token = this.presentedToken(req);
    if (!token) {
      const actor = this.callerName(caller, null);
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). No token.");
      return { ok: true, actor: actor };
    }
    const claims = this.verifiedClaims(token);
    if (!claims) {
      this.refuseWrite(res, action, '');
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). Unverified.");
      return { ok: false, actor: '' };
    }
    const scopes = String(claims.scope || '').split(/\s+/)
      .filter(Boolean);
    if (scopes.indexOf('admin:write') < 0) {
      this.refuseWrite(res, action, this.callerName(null, claims));
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). " +
        "No admin:write.");
      return { ok: false, actor: '' };
    }
    log.debug("Leaving AgentHoldsApi.writeAdmitted(). Verified.");
    return { ok: true, actor: this.callerName(null, claims) };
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
      hosts: this.hostList(body.hostId),
      agentId: body.agentId,
      agentIds: body.agentIds,
      standingApprovalIds: body.standingApprovalIds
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
   * @returns the store's answer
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
   * One act. The write check runs before the body is acted on, so a
   * token without admin:write is not told which field is missing.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   * @param action - place, restore or check
   */
  perform(req: Json, res: Json, next: Json, action: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.perform().");
    try {
      const admitted = this.writeAdmitted(req, res, action);
      if (!admitted.ok) {
        log.debug("Leaving AgentHoldsApi.perform(). No admin:write.");
        return;
      }
      const parsed = this.deps.parseBody(req);
      const body = parsed && typeof parsed === 'object' ? parsed : {};
      const result = this.ask(action, body, admitted.actor);
      if (!result || result.ok !== true) {
        this.sendStore(res, result);
        log.debug("Leaving AgentHoldsApi.perform(). Refused.");
        return;
      }
      if (action === 'place' || action === 'restore') {
        this.recorded(admitted.actor, action, result.hold);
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
  place(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.place().");
    this.perform(req, res, next, 'place');
    log.debug("Leaving AgentHoldsApi.place().");
  }

  /**
   * Restores a hold. No approvals field is required, and none is
   * applied as a deletion.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  restore(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.restore().");
    this.perform(req, res, next, 'restore');
    log.debug("Leaving AgentHoldsApi.restore().");
  }

  /**
   * Checks a hold. A missing host is the store's refusal.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  check(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.check().");
    this.perform(req, res, next, 'check');
    log.debug("Leaving AgentHoldsApi.check().");
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentHoldsApi.buildRoutes().");
    const table: Json[] = [
      { method: 'GET', path: LIST_PATH,
        tag: 'Directory', operationId: 'getAgentHolds',
        mirrors: 'GET /admin/agent-holds',
        parameters: [
          { name: 'host', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One agent host\'s holds. Empty is every ' +
              'host\'s.' }
        ],
        handler: function (req: Json, res: Json, next: Json): void {
          self.list(req, res, next);
        } },
      { method: 'POST', path: PLACE_PATH,
        tag: 'Directory', operationId: 'placeAgentHold',
        mirrors: 'POST /admin/agent-holds/place',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json, next: Json): void {
          self.place(req, res, next);
        } },
      { method: 'POST', path: RESTORE_PATH,
        tag: 'Directory', operationId: 'restoreAgentHold',
        mirrors: 'POST /admin/agent-holds/restore',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json, next: Json): void {
          self.restore(req, res, next);
        } },
      { method: 'POST', path: CHECK_PATH,
        tag: 'Directory', operationId: 'checkAgentHold',
        mirrors: 'POST /admin/agent-holds/check',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json, next: Json): void {
          self.check(req, res, next);
        } }
    ];
    log.debug("Leaving AgentHoldsApi.buildRoutes().");
    return table;
  }
}

let routes: Json[] = [];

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
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
