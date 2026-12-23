// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-standing` (#3028, section 13).
//
//   * `POST /admin-api/agent-standing/enable`
//   * `POST /admin-api/agent-standing/grant`
//   * `POST /admin-api/agent-standing/run`
//   * `POST /admin-api/agent-standing/revoke`
//
// Every act is `common/agent_standing.ts`. This door does not decide
// the binding, the count, or the end. The hash is the engine's: the
// agent, the relationship, the operation, the resource and the
// limits. A session and a transaction are not read here and are not
// added to that hash. chosenBy is the caller's name. A chosenBy, a
// role, or an enabled flag on the body is not the caller.
//
// ENABLE is the security-administrator check, not admin:write. The
// role passed to setEnabled is `security-administrator` or it is not.
// A stated `realm-administrator` stays that role. A presented token
// whose only authority is admin:write is a realm administrator and
// is refused with the engine's role sentence. The console
// role SECURITY_ADMIN is not this role and is not rewritten into it.
// A request that presents no token and states no role is
// development's open management API: the door calls setEnabled as a
// security administrator so the policy can be turned on without a
// token. A stated role is never replaced by that default.
//
// GRANT, RUN and REVOKE refuse a presented token without admin:write
// (STS-AGENT-0071), the same sentence as `/admin-api/agents`. No
// Authorization header and no scope list is the open API and is not
// that refusal. A client id is not an agent id. This door does not
// resolve one to an ou=agents entry, and it does not copy client_id
// onto agentId.
//
// Loading this module registers no route. `admin_api.ts` spreads
// `ROUTES` into the management API's table, behind that table's
// gate. `registerRoutes` still mounts nothing: a route attached
// here would sit outside that gate.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import realms = require('../common/realms');
import HttpStatus = require('../common/http_status');

type Json = any;

interface AgentStandingApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  realms: typeof realms;
  verifyOwnJws: typeof helpers.verifyOwnJws;
  // The engine, lazily. Requiring it while this module loads would
  // build its singleton before a composition root had installed one.
  loadStanding(): Json;
}

interface Admitted {
  ok: boolean;
  claims: Json | null;
}

const NEEDS_WRITE = 'This operation needs admin:write.';
const WRITE_CODE = 'STS-AGENT-0071';
const SECURITY = 'security-administrator';
const REALM = 'realm-administrator';
const UNCOUNTED = 'The run could not be counted.';
const OFF = 'Standing approval is off.';

const BASE = '/admin-api/agent-standing';

/**
 * Standing approval of one recurring activity, on `/admin-api`
 * (#3028, section 13). The engine decides. This class is the door.
 */
class AgentStandingApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, audit,
   *   realms, the verifier and a loader of the engine
   */
  constructor(private readonly deps: AgentStandingApiDeps) {
    deps.log.debug("Entering AgentStandingApi.constructor().");
    deps.log.debug("Leaving AgentStandingApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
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
      audit: audit,
      realms: realms,
      verifyOwnJws: helpers.verifyOwnJws,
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

  /**
   * Sends a JSON body with `Cache-Control: no-store`. The code is
   * not in the body. It was marked on the response, or there is none.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body, serialised with indentation
   */
  sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.sendJson(). status=" +
      status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentStandingApi.sendJson().");
  }

  /**
   * The failure answer. The code stays on the response; the JSON
   * does not carry it.
   *
   * @param res - the response
   * @param code - the error code
   * @param errors - the sentences
   * @param status - the HTTP status
   */
  sendRefusal(res: Json, code: string, errors: string[],
      status: number): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentStandingApi.sendRefusal(). " + code);
    // error-code: none — the act's own code, read off the result
    codes.mark(res, code);
    this.sendJson(res, status, { ok: false, errors: errors });
    log.debug("Leaving AgentStandingApi.sendRefusal().");
  }

  /**
   * One audit row for a write that lacked admin:write. A throw here
   * does not change the HTTP answer.
   *
   * @param actor - the caller, never a field of the body
   * @param action - the act that was asked for
   * @returns nothing
   */
  note(actor: string, action: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.note().");
    try {
      this.deps.audit.audit({
        action: 'standing.administration.refused',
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
      log.debug("Caught in AgentStandingApi.note(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentStandingApi.note().");
  }

  /**
   * Refuses a presented token that does not carry admin:write. The
   * code is marked and audited, and is not in the JSON. Enable does
   * not use this refusal.
   *
   * @param res - the response
   * @param action - the act that was asked for
   * @param actor - the caller
   * @returns nothing
   */
  refuseWrite(res: Json, action: string, actor: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentStandingApi.refuseWrite().");
    this.note(actor, action);
    codes.mark(res, WRITE_CODE);
    this.sendJson(res, HttpStatus.FORBIDDEN, {
      ok: false, errors: [NEEDS_WRITE]
    });
    log.debug("Leaving AgentStandingApi.refuseWrite().");
  }

  /**
   * A thrown engine call. The engine already catches its own claim
   * failure. This is the door's catch, and it reuses that sentence
   * rather than inventing a code.
   *
   * @param res - the response
   * @returns nothing
   */
  failed(res: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.failed().");
    const engine = this.deps.loadStanding();
    const code = engine.constructor.CODE_CLAIM;
    this.sendRefusal(res, code, [UNCOUNTED], HttpStatus.BAD_REQUEST);
    log.debug("Leaving AgentStandingApi.failed().");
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
    log.debug("Entering AgentStandingApi.presentedToken().");
    const headers = (req && req.headers) || {};
    const said = String(headers.authorization ||
      headers.Authorization || '');
    const matched = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(said);
    const token = matched ? matched[2].trim() : '';
    log.debug("Leaving AgentStandingApi.presentedToken(). " +
      (token ? 'Presented.' : 'None.'));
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
    log.debug("Entering AgentStandingApi.verifiedClaims().");
    try {
      const claims = verifyOwnJws(token);
      log.debug("Leaving AgentStandingApi.verifiedClaims(). " +
        "This realm.");
      return claims;
    } catch (e) {
      // The ambient key did not verify it. The default realm's key
      // is a different signature, not a second error to the caller.
      log.debug("Caught in AgentStandingApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    try {
      const claims = realmTable.run(
        realmTable.get(realmTable.DEFAULT_ID), function (): Json {
          return verifyOwnJws(token);
        });
      log.debug("Leaving AgentStandingApi.verifiedClaims(). " +
        "The default realm.");
      return claims;
    } catch (e) {
      // Neither key verified it. The act is refused, not retried.
      log.debug("Caught in AgentStandingApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentStandingApi.verifiedClaims(). None.");
    return null;
  }

  /**
   * A name for the caller: the verified token's name or client id,
   * otherwise the gate's caller. Never a field of the body.
   *
   * @param caller - the gate's caller, if it set one
   * @param claims - the verified claims, if this door verified them
   * @returns the name, or empty
   */
  callerLabel(caller: Json, claims: Json | null): string {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.callerLabel().");
    let name = '';
    if (claims) {
      name = String(claims.username || claims.client_id || '').trim();
    } else if (caller) {
      name = String(caller.name || caller.clientId || '').trim();
    }
    log.debug("Leaving AgentStandingApi.callerLabel().");
    return name.slice(0, 256);
  }

  /**
   * The scope list a presented token carries. The verified claims
   * win over the gate's list. No list is the open API.
   *
   * @param caller - the gate's caller
   * @param claims - the verified claims, or null
   * @returns the scopes, possibly empty
   */
  scopesOf(caller: Json, claims: Json | null): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.scopesOf().");
    let list: string[] = [];
    if (claims) {
      list = String(claims.scope || '').split(/\s+/).filter(Boolean);
    } else if (caller && Array.isArray(caller.scopes)) {
      list = caller.scopes.map(function (one: Json): string {
        return String(one || '');
      }).filter(Boolean);
    }
    log.debug("Leaving AgentStandingApi.scopesOf().");
    return list;
  }

  /**
   * Every role string on the caller and the claims. The body's role
   * is not here. Blank strings are not roles.
   *
   * @param caller - the gate's caller
   * @param claims - the verified claims, or null
   * @returns the roles, in the order they were stated
   */
  rolesOf(caller: Json, claims: Json | null): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.rolesOf().");
    const sources: Json[] = [];
    if (caller) {
      sources.push(caller.role);
      if (Array.isArray(caller.roles)) {
        sources.push.apply(sources, caller.roles);
      }
    }
    if (claims) {
      sources.push(claims.role);
      if (Array.isArray(claims.roles)) {
        sources.push.apply(sources, claims.roles);
      }
    }
    const found: string[] = [];
    for (let i = 0; i < sources.length; i++) {
      if (typeof sources[i] !== 'string') {
        continue;
      }
      const text = sources[i].trim();
      if (text) {
        found.push(text);
      }
    }
    log.debug("Leaving AgentStandingApi.rolesOf().");
    return found;
  }

  /**
   * The role setEnabled will see.
   *
   * `security-administrator` wins, then `realm-administrator`, then
   * any other stated role left as it was (SECURITY_ADMIN is not
   * rewritten). admin:write with no standing role is a realm
   * administrator. No token and no stated role is the open API,
   * which is allowed to turn the policy on.
   *
   * @param caller - the gate's caller
   * @param claims - the verified claims, or null
   * @param scopes - the presented scopes
   * @param presented - whether a token was presented
   * @returns the role string, possibly empty
   */
  standingRole(caller: Json, claims: Json | null, scopes: string[],
      presented: boolean): string {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.standingRole().");
    const listed = this.rolesOf(caller, claims);
    let role = '';
    if (listed.indexOf(SECURITY) >= 0) {
      role = SECURITY;
    } else if (listed.indexOf(REALM) >= 0) {
      role = REALM;
    } else if (listed.length > 0) {
      role = listed[0];
    } else if (scopes.indexOf('admin:write') >= 0) {
      role = REALM;
    } else if (!presented) {
      role = SECURITY;
    }
    log.debug("Leaving AgentStandingApi.standingRole().");
    return role;
  }

  /**
   * The actor for enable. The body is not an argument: its role and
   * its chosenBy are not this person.
   *
   * An unverified token is not a security administrator. The empty
   * role is what setEnabled refuses.
   *
   * @param req - the request
   * @param res - the response
   * @returns `{ name, role }`
   */
  actorForEnable(req: Json, res: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.actorForEnable().");
    const caller = res.locals && res.locals.apiCaller;
    const token = this.presentedToken(req);
    let claims: Json | null = null;
    if (token) {
      claims = this.verifiedClaims(token);
      if (!claims) {
        log.debug("Leaving AgentStandingApi.actorForEnable(). " +
          "Unverified.");
        return { name: '', role: '' };
      }
    }
    const presented = !!token ||
      !!(caller && Array.isArray(caller.scopes));
    const scopes = this.scopesOf(caller, claims);
    const role = this.standingRole(caller, claims, scopes, presented);
    const name = this.callerLabel(caller, claims);
    log.debug("Leaving AgentStandingApi.actorForEnable().");
    return { name: name, role: role };
  }

  /**
   * The actor for grant, run and revoke. The name is the caller.
   * The body is not consulted, so chosenBy on it cannot win.
   *
   * @param caller - the gate's caller
   * @param claims - the claims this door verified, or null
   * @returns the actor
   */
  actorForAct(caller: Json, claims: Json | null): Json {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.actorForAct().");
    const actor = { name: this.callerLabel(caller, claims) };
    log.debug("Leaving AgentStandingApi.actorForAct().");
    return actor;
  }

  /**
   * Whether a grant, run or revoke may proceed.
   *
   * A scope list on the caller is the gate's decision, and
   * admin:write has to be in it. No list and no token is
   * development's open API. A token the gate did not read is
   * verified here, and a scope list that does not include
   * admin:write is refused. The response is already sent when
   * this returns false. Enable does not call this.
   *
   * @param req - the request
   * @param res - the response
   * @param action - grant, run or revoke
   * @returns whether to act, and the claims when this door verified
   */
  writeAdmitted(req: Json, res: Json, action: string): Admitted {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.writeAdmitted().");
    const caller = res.locals && res.locals.apiCaller;
    if (caller && Array.isArray(caller.scopes)) {
      if (caller.scopes.indexOf('admin:write') >= 0) {
        log.debug("Leaving AgentStandingApi.writeAdmitted(). " +
          "The gate's token.");
        return { ok: true, claims: null };
      }
      this.refuseWrite(res, action, this.callerLabel(caller, null));
      log.debug("Leaving AgentStandingApi.writeAdmitted(). Refused.");
      return { ok: false, claims: null };
    }
    const token = this.presentedToken(req);
    if (!token) {
      log.debug("Leaving AgentStandingApi.writeAdmitted(). No token.");
      return { ok: true, claims: null };
    }
    const claims = this.verifiedClaims(token);
    if (!claims) {
      this.refuseWrite(res, action, '');
      log.debug("Leaving AgentStandingApi.writeAdmitted(). " +
        "Unverified.");
      return { ok: false, claims: null };
    }
    const scopes = String(claims.scope || '').split(/\s+/).filter(Boolean);
    if (scopes.indexOf('admin:write') < 0) {
      this.refuseWrite(res, action, this.callerLabel(null, claims));
      log.debug("Leaving AgentStandingApi.writeAdmitted(). " +
        "No admin:write.");
      return { ok: false, claims: null };
    }
    log.debug("Leaving AgentStandingApi.writeAdmitted(). Verified.");
    return { ok: true, claims: claims };
  }

  /**
   * The approval id a revoke names. `session` is not an id.
   *
   * @param body - the parsed body
   * @returns the id, or empty
   */
  approvalId(body: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.approvalId().");
    const id = String((body && (body.approvalId || body.id)) || '')
      .trim();
    log.debug("Leaving AgentStandingApi.approvalId().");
    return id;
  }

  /**
   * Sends the engine's answer. A refusal is 400. The admin:write
   * refusal is not this path. The code on the result is marked on
   * the response and is not copied into the JSON.
   *
   * @param res - the response
   * @param result - the engine's answer
   * @returns nothing
   */
  answer(res: Json, result: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentStandingApi.answer().");
    if (result && result.ok === true) {
      this.sendJson(res, HttpStatus.OK, result);
      log.debug("Leaving AgentStandingApi.answer(). Accepted.");
      return;
    }
    const code = codes.codeOf(result);
    const errors = (result && result.errors) || [];
    const said = errors.length ? errors : [OFF];
    if (code) {
      this.sendRefusal(res, code, said, HttpStatus.BAD_REQUEST);
    } else {
      // The engine marks every refusal it returns. A result with
      // no code is still not given a new one.
      this.sendJson(res, HttpStatus.BAD_REQUEST, {
        ok: false, errors: said
      });
    }
    log.debug("Leaving AgentStandingApi.answer().");
  }

  /**
   * Turns standing approval on or off. The boolean is the body's
   * `enabled`, passed through so a string cannot become true. The
   * actor is the caller, not the body.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async enable(req: Json, res: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.enable().");
    const body = this.deps.parseBody(req) || {};
    const actor = this.actorForEnable(req, res);
    try {
      const result = this.deps.loadStanding()
        .setEnabled(actor, body.enabled);
      this.answer(res, result);
      log.debug("Leaving AgentStandingApi.enable().");
    } catch (e) {
      log.debug("Caught in AgentStandingApi.enable(): " +
        ((e && (e as Error).message) || e));
      this.failed(res);
      log.debug("Leaving AgentStandingApi.enable().");
    }
  }

  /**
   * Records one standing approval. The body is the activity. The
   * actor is the caller, so chosenBy on the body is not stored.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async grant(req: Json, res: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.grant().");
    const admitted = this.writeAdmitted(req, res, 'grant');
    if (!admitted.ok) {
      log.debug("Leaving AgentStandingApi.grant(). No admin:write.");
      return;
    }
    const body = this.deps.parseBody(req) || {};
    const caller = res.locals && res.locals.apiCaller;
    const actor = this.actorForAct(caller, admitted.claims);
    try {
      const result = this.deps.loadStanding().grant(actor, body);
      this.answer(res, result);
      log.debug("Leaving AgentStandingApi.grant().");
    } catch (e) {
      log.debug("Caught in AgentStandingApi.grant(): " +
        ((e && (e as Error).message) || e));
      this.failed(res);
      log.debug("Leaving AgentStandingApi.grant().");
    }
  }

  /**
   * Counts one matching run. Limit fields on the body are the
   * engine's to ignore. This door does not fill a stored limit
   * from an omitted one, and it does not clear one.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async run(req: Json, res: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.run().");
    const admitted = this.writeAdmitted(req, res, 'run');
    if (!admitted.ok) {
      log.debug("Leaving AgentStandingApi.run(). No admin:write.");
      return;
    }
    const body = this.deps.parseBody(req) || {};
    const caller = res.locals && res.locals.apiCaller;
    const actor = this.actorForAct(caller, admitted.claims);
    try {
      const result = await this.deps.loadStanding().run(actor, body);
      this.answer(res, result);
      log.debug("Leaving AgentStandingApi.run().");
    } catch (e) {
      log.debug("Caught in AgentStandingApi.run(): " +
        ((e && (e as Error).message) || e));
      this.failed(res);
      log.debug("Leaving AgentStandingApi.run().");
    }
  }

  /**
   * Revokes one standing approval. The id is the body's approval
   * id. A session id is not that id. The actor is the caller.
   *
   * @param req - the request
   * @param res - the response
   * @returns nothing
   */
  async revoke(req: Json, res: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.revoke().");
    const admitted = this.writeAdmitted(req, res, 'revoke');
    if (!admitted.ok) {
      log.debug("Leaving AgentStandingApi.revoke(). No admin:write.");
      return;
    }
    const body = this.deps.parseBody(req) || {};
    const caller = res.locals && res.locals.apiCaller;
    const actor = this.actorForAct(caller, admitted.claims);
    try {
      const result = this.deps.loadStanding()
        .revoke(actor, this.approvalId(body));
      this.answer(res, result);
      log.debug("Leaving AgentStandingApi.revoke().");
    } catch (e) {
      log.debug("Caught in AgentStandingApi.revoke(): " +
        ((e && (e as Error).message) || e));
      this.failed(res);
      log.debug("Leaving AgentStandingApi.revoke().");
    }
  }

  /**
   * Builds the four operations. The handlers own the body, so the
   * table's schema check does not replace their sentences. None of
   * them is mounted here.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentStandingApi.buildRoutes().");
    const table: Json[] = [
      { method: 'POST', path: BASE + '/enable',
        tag: 'Directory', operationId: 'setAgentStandingEnabled',
        mirrors: 'POST /admin/agent-standing/enable',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json): Promise<void> {
          return self.enable(req, res);
        } },
      { method: 'POST', path: BASE + '/grant',
        tag: 'Directory', operationId: 'grantAgentStanding',
        mirrors: 'POST /admin/agent-standing/grant',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json): Promise<void> {
          return self.grant(req, res);
        } },
      { method: 'POST', path: BASE + '/run',
        tag: 'Directory', operationId: 'runAgentStanding',
        mirrors: 'POST /admin/agent-standing/run',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json): Promise<void> {
          return self.run(req, res);
        } },
      { method: 'POST', path: BASE + '/revoke',
        tag: 'Directory', operationId: 'revokeAgentStanding',
        mirrors: 'POST /admin/agent-standing/revoke',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json): Promise<void> {
          return self.revoke(req, res);
        } }
    ];
    log.debug("Leaving AgentStandingApi.buildRoutes().");
    return table;
  }

  /**
   * Mounts nothing. `admin_api.ts` spreads `ROUTES` into the
   * management API's table. Attaching the paths to `app` here would
   * put them outside that table's gate.
   *
   * @param _app - the express application, ignored
   * @returns nothing
   */
  registerRoutes(_app: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentStandingApi.registerRoutes().");
    log.debug("Leaving AgentStandingApi.registerRoutes().");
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
 * Standing approval on `/admin-api` (#3028, section 13).
 *
 * Loading this module registers no route. `admin_api.ts` spreads
 * `ROUTES` into the management table. `registerRoutes` still mounts
 * nothing.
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
  },
  registerRoutes: (_app: Json): void => {
    helpers.log.debug("Entering registerRoutes().");
    slot.get().registerRoutes(_app);
    helpers.log.debug("Leaving registerRoutes().");
  }
};
