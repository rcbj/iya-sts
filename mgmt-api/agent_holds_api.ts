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
// WHO MAY. An administrator, with admin:write; or an owner or an operator
// of that agent host, with owner:write, when the access-control policy's
// owner rule permits it (`ownerAgentHostActions`). The gate has asked the
// policy; this door asks again whether the person is one, so it does not
// rest on the gate alone. NEVER AN AGENT, by its own credential or by a
// token that names it: an agent that lifts the hold on itself is not held.
// And a host's operator who is the person held does not restore their own.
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
// Any other presented token is refused here, in every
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
import AgentCaller = require('./agent_caller');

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
  ownership(): Json;
}

interface Admitted {
  ok: boolean;
  actor: string;
  /** The username of an owner or operator who is no administrator. */
  steward?: string;
}

const NEEDS_WRITE = 'This operation needs admin:write.';

// The claims store did not answer, so nothing was wrong with the request.
const UNCONFIRMED_CODE = 'STS-AGENT-0468';

const NOT_AGENT = 'An agent does not place or restore a hold.';

const NOT_OWN = 'Somebody else has to restore a hold on you.';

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
      },
      ownership: function (): Json {
        return require('../common/ownership');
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
   * One audit row for a write the caller was not allowed to make. The
   * actor is the caller, never a field of the body. A throw here does
   * not change the HTTP answer.
   *
   * @param actor - the caller
   * @param action - the act that was asked for
   * @param code - why it was refused
   * @param sentence - what the caller is told
   */
  note(actor: string, action: string, code: string,
      sentence: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.note().");
    try {
      this.deps.audit.audit({
        action: 'agent.hold.administration.refused',
        actor: actor || '',
        errorCode: code,
        // error-code: none — the caller's, on the line above
        outcome: 'refused',
        protocol: 'Management API',
        channel: 'https',
        target: action || '',
        summary: sentence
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
   * Refuses a caller who may not make this write. The code is marked and
   * audited, and is not in the JSON.
   *
   * @param res - the response
   * @param action - the act that was asked for
   * @param actor - the caller
   * @param code - why; the token's scope where it is omitted
   * @param sentence - what the caller is told
   */
  refuseWrite(res: Json, action: string, actor: string,
      code: string = WRITE_CODE, sentence: string = NEEDS_WRITE): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHoldsApi.refuseWrite().");
    this.note(actor, action, code, sentence);
    codes.mark(res, code);
    this.sendJson(res, HttpStatus.FORBIDDEN, {
      ok: false,
      errors: [sentence]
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
   * Whether this caller is an agent, or acts through one.
   *
   * @param caller - the gate's caller, or null
   * @param claims - the verified claims, or null
   * @returns whether any party the token names is an agent
   */
  isAgent(caller: Json, claims: Json | null): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.isAgent().");
    const from = claims || {};
    const row = caller || {};
    const yes = this.deps.loadAgents().actorIsAgent({
      name: String(row.name || from.username || '').trim(),
      sub: String(from.sub || row.sub || '').trim(),
      clientId: String(from.client_id || row.clientId || '').trim(),
      parties: AgentCaller.partiesOf(claims)
    }) === true;
    log.debug("Leaving AgentHoldsApi.isAgent(). " + yes);
    return yes;
  }

  /**
   * Whether this write may proceed.
   *
   * admin:write is an administrator. owner:write is one of the named
   * host's owners or operators, as a person. An agent is refused whatever
   * it carries. No token at all is development's open API. The gate's
   * claims are used where it verified the token, and the token is verified
   * here where it did not. The response is already sent when this is not
   * ok. The actor is never taken from the body.
   *
   * @param req - the request
   * @param res - the response
   * @param action - the act, for the audit row
   * @param body - the parsed body, read for the host alone
   * @returns whether to act, and the caller when it may
   */
  writeAdmitted(req: Json, res: Json, action: string, body: Json):
      Admitted {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.writeAdmitted().");
    const locals = res.locals || {};
    const caller = locals.apiCaller || null;
    const gated = !!caller && Array.isArray(caller.scopes);
    const token = gated ? '' : this.presentedToken(req);
    if (!gated && !token) {
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). No token.");
      return { ok: true, actor: this.callerName(caller, null) };
    }
    const claims = gated ? null : this.verifiedClaims(token);
    if (!gated && !claims) {
      this.refuseWrite(res, action, '');
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). Unverified.");
      return { ok: false, actor: '' };
    }
    const actor = this.callerName(gated ? caller : null, claims);
    if (this.isAgent(gated ? caller : null,
      gated ? locals.apiTokenClaims || null : claims)) {
      this.refuseWrite(res, action, actor, 'STS-AGENT-0470', NOT_AGENT);
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). An agent.");
      return { ok: false, actor: '' };
    }
    const scopes: string[] = gated ? caller.scopes
      : String(claims && claims.scope || '').split(/\s+/);
    if (scopes.indexOf('admin:write') >= 0) {
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). An administrator.");
      return { ok: true, actor: actor };
    }
    const person = gated
      ? (caller.kind === 'application' ? '' : String(caller.name || ''))
      : String(claims && claims.username || '').trim();
    const host = this.hostOf(body);
    if (person && host && action !== 'check' &&
        scopes.indexOf('owner:write') >= 0 &&
        this.deps.ownership().owns(person, 'agent-host', host) === true) {
      log.debug("Leaving AgentHoldsApi.writeAdmitted(). The host's.");
      return { ok: true, actor: actor, steward: person };
    }
    this.refuseWrite(res, action, actor);
    log.debug("Leaving AgentHoldsApi.writeAdmitted(). Refused.");
    return { ok: false, actor: '' };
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
   * Whether an owner or operator asks to restore the hold on themselves.
   * An administrator may: nobody is above them to ask.
   *
   * @param admitted - the caller
   * @param action - the act
   * @param body - the parsed body
   * @returns whether it is theirs
   */
  ownHold(admitted: Admitted, action: string, body: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.ownHold().");
    let own = false;
    if (admitted.steward && action === 'restore') {
      const held = this.deps.loadHolds().get(body.holdId);
      const agents = this.deps.loadAgents();
      const self = agents.person(admitted.steward);
      const on = held && held.ok === true
        ? agents.person(held.hold.userId) : null;
      // A person who cannot be told apart is not somebody else.
      own = !self || !self.dn || !on || !on.dn ||
        String(self.dn).toLowerCase() === String(on.dn).toLowerCase();
    }
    log.debug("Leaving AgentHoldsApi.ownHold(). " + own);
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
      const admitted = this.writeAdmitted(req, res, action, body);
      if (!admitted.ok) {
        log.debug("Leaving AgentHoldsApi.perform(). Not admitted.");
        return;
      }
      if (this.ownHold(admitted, action, body)) {
        this.refuseWrite(res, action, admitted.actor, 'STS-AGENT-0471',
          NOT_OWN);
        log.debug("Leaving AgentHoldsApi.perform(). Their own.");
        return;
      }
      const result = await this.ask(action, body, admitted.actor);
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
