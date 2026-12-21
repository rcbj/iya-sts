// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-evidence` (#3028, section 18): the HTTP door in
// front of the workload-evidence link. It does not send mail. Mailpit
// and SMTP stay out. The link module stores the hash, sets the
// fifteen-minute expiry, and spends the claim.
//
//   * `POST /admin-api/agent-evidence/offer` — one link. The body is
//     the module's offer. An address field is passed through, and the
//     module refuses it: this door does not read one. The caller is
//     put on the offer. The module does not store it.
//   * `POST /admin-api/agent-evidence/reveal` — the raw token, once.
//     The write check runs first. The offer id is not admission, and
//     a refusal does not ask the module, so the token stays. The
//     second call is the module's refusal. The token is not logged.
//   * `POST /admin-api/agent-evidence/submit` — the person's text.
//     The same check runs first, and a refusal does not spend the
//     claim. `text` is only the field they sent. A digest the offer
//     stored is not copied into it. The spend is the module's claim.
//     A second submit is the module's refusal.
//
// A presented token with admin:write is an administrator. A presented
// token without it is admitted only when that subject is the named
// agent's owner or an operator, which is the register's own check, the
// same one the agent door uses. The link module's role check is the
// addressee (owner, operator, or administrator) and does not know the
// caller. No Authorization header, and no scope list from the gate, is
// development's open API and is not an administrator. Offer, reveal
// and submit all ask it before the link module. A refusal has already
// answered, and the module is not called, so a reveal does not hand
// out the token and a submit does not spend the claim.
//
// THIS MODULE IS NOT MOUNTED. It is not required from
// `common/protocol_stack.ts` or spread into `mgmt-api/admin_api.ts`.
// `ROUTES` is the table a later registration can spread. Loading this
// file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import HttpStatus = require('../common/http_status');

type Json = any;

interface AgentEvidenceApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  realms: typeof realms;
  verifyOwnJws: typeof helpers.verifyOwnJws;
  // The link and the register, lazily. Requiring either while this
  // module loads would ask for them before a test had installed one.
  loadMail(): Json;
  loadAgents(): Json;
}

interface Admitted {
  ok: boolean;
  caller: Json;
}

const NEEDS_WRITE = 'This operation needs admin:write.';

const UNCONFIRMED = 'The workload-evidence link could not be ' +
  'confirmed unused.';

const OFFER_PATH = '/admin-api/agent-evidence/offer';

const REVEAL_PATH = '/admin-api/agent-evidence/reveal';

const SUBMIT_PATH = '/admin-api/agent-evidence/submit';

/**
 * The `/admin-api/agent-evidence` operations. Not mounted.
 */
class AgentEvidenceApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, realms, the
   *   verifier, and loaders for the link and the register
   */
  constructor(private readonly deps: AgentEvidenceApiDeps) {
    deps.log.debug("Entering AgentEvidenceApi.constructor().");
    deps.log.debug("Leaving AgentEvidenceApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentEvidenceApiDeps {
    helpers.log.debug("Entering AgentEvidenceApi.defaultDeps().");
    helpers.log.debug("Leaving AgentEvidenceApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      realms: realms,
      verifyOwnJws: helpers.verifyOwnJws,
      loadMail: function (): Json {
        return require('../common/agent_evidence_mail');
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
  static wire(instance: AgentEvidenceApi): void {
    helpers.log.debug("Entering AgentEvidenceApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentEvidenceApi.wire().");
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
    log.debug("Entering AgentEvidenceApi.sendJson(). status=" +
      status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentEvidenceApi.sendJson().");
  }

  /**
   * The link module's refusal. The code stays on the response. The
   * JSON does not carry it.
   *
   * @param res - the response
   * @param code - the error code
   * @param errors - the sentences
   * @param status - the HTTP status
   */
  sendRefusal(res: Json, code: string, errors: string[],
      status: number): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentEvidenceApi.sendRefusal(). " + code);
    // error-code: none — the link's own code, read off the result
    codes.mark(res, code);
    this.sendJson(res, status, { ok: false, errors: errors });
    log.debug("Leaving AgentEvidenceApi.sendRefusal().");
  }

  /**
   * A throw from the link module. The link is not confirmed, and the
   * code is the module's. The JSON does not carry it.
   *
   * @param res - the response
   */
  sendThrown(res: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentEvidenceApi.sendThrown().");
    codes.mark(res, 'STS-AGENT-0273');
    this.sendJson(res, HttpStatus.SERVICE_UNAVAILABLE, {
      ok: false,
      errors: [UNCONFIRMED]
    });
    log.debug("Leaving AgentEvidenceApi.sendThrown().");
  }

  /**
   * Refuses a presented token that does not carry admin:write and is
   * not the agent's owner or an operator. The code is marked and is
   * not in the JSON.
   *
   * @param res - the response
   */
  refuseWrite(res: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentEvidenceApi.refuseWrite().");
    codes.mark(res, 'STS-AGENT-0071');
    this.sendJson(res, HttpStatus.FORBIDDEN, {
      ok: false,
      errors: [NEEDS_WRITE]
    });
    log.debug("Leaving AgentEvidenceApi.refuseWrite().");
  }

  /**
   * The access token the request presents, or empty.
   *
   * Bearer and DPoP are both a presented token. Anything else is no
   * token, which is development's open management API. The token is
   * not written to the log.
   *
   * @param req - the request
   * @returns the compact token, or empty
   */
  presentedToken(req: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.presentedToken().");
    const headers = (req && req.headers) || {};
    const said = String(headers.authorization ||
      headers.Authorization || '');
    const matched = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(said);
    const token = matched ? matched[2].trim() : '';
    log.debug("Leaving AgentEvidenceApi.presentedToken(). " +
      (token ? 'Presented.' : 'None.'));
    return token;
  }

  /**
   * The claims of a token this service signed, or null.
   *
   * This realm's key is tried first. A service-wide token presented
   * under a realm prefix was signed by the default realm, so that
   * key is the second try. A token neither key verifies is refused.
   * The token is not written to the log.
   *
   * @param token - the compact token
   * @returns the claims, or null
   */
  verifiedClaims(token: string): Json | null {
    const { log, verifyOwnJws, realms: realmTable } = this.deps;
    log.debug("Entering AgentEvidenceApi.verifiedClaims().");
    try {
      const claims = verifyOwnJws(token);
      log.debug("Leaving AgentEvidenceApi.verifiedClaims(). " +
        "This realm.");
      return claims;
    } catch (e) {
      // The ambient key did not verify it. The default realm's key
      // is a different signature, not a second error to the caller.
      log.debug("Caught in AgentEvidenceApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    try {
      const claims = realmTable.run(
        realmTable.get(realmTable.DEFAULT_ID), function (): Json {
          return verifyOwnJws(token);
        });
      log.debug("Leaving AgentEvidenceApi.verifiedClaims(). " +
        "The default realm.");
      return claims;
    } catch (e) {
      // Neither key verified it. The act is refused, not retried.
      log.debug("Caught in AgentEvidenceApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentEvidenceApi.verifiedClaims(). None.");
    return null;
  }

  /**
   * The actor the link is offered to see. Claims this door verified
   * are the caller. The gate's caller is used when the gate already
   * verified the token, and when development presented none.
   * `administrator` is admin:write, not the addressee role.
   *
   * @param caller - the gate's caller
   * @param claims - the claims this door verified, or null
   * @param administrator - whether the token carries admin:write
   * @returns the caller passed to the link module
   */
  actorOf(caller: Json, claims: Json | null,
      administrator: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.actorOf().");
    const admin = administrator === true;
    if (claims) {
      const clientId = String(claims.client_id || '').trim()
        .slice(0, 256);
      const sub = String(claims.sub || '').trim().slice(0, 256);
      const username = String(claims.username || '').trim();
      const application = sub === clientId ||
        sub.indexOf('urn:sts:client:') === 0;
      const actor = {
        name: (username || clientId).slice(0, 256),
        kind: application ? 'application' : 'person',
        sub: sub,
        clientId: clientId,
        administrator: admin
      };
      log.debug("Leaving AgentEvidenceApi.actorOf(). From the token.");
      return actor;
    }
    const actor = {
      name: String((caller && caller.name) || ''),
      kind: String((caller && caller.kind) || ''),
      sub: String((caller && caller.sub) || ''),
      clientId: String((caller && caller.clientId) || ''),
      administrator: admin
    };
    log.debug("Leaving AgentEvidenceApi.actorOf(). From the caller.");
    return actor;
  }

  /**
   * Whether the subject holds this agent, as owner or operator.
   *
   * The register answers. A missing id, a long id, a subject that is
   * not a person, and a register that cannot be read are not. The
   * answer fails closed. The link module does not make this check:
   * its role is who the link is for.
   *
   * @param name - the token's subject
   * @param body - the offer body
   * @returns whether that person holds the named agent
   */
  holds(name: string, body: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.holds().");
    const who = String(name || '').trim();
    if (!who || who.length > 128) {
      log.debug("Leaving AgentEvidenceApi.holds(). No.");
      return false;
    }
    const id = String((body && (body.agentId || body.id ||
      body.agent)) || '').trim();
    if (!id || id.length > 128) {
      log.debug("Leaving AgentEvidenceApi.holds(). No id.");
      return false;
    }
    try {
      const register = this.deps.loadAgents();
      const view = register.list({ agent: id });
      if (!view || view.kind !== 'one' || !view.agent) {
        log.debug("Leaving AgentEvidenceApi.holds(). Missing.");
        return false;
      }
      const found = register.person(who);
      if (!found || found.kind !== 'person' || !found.dn) {
        log.debug("Leaving AgentEvidenceApi.holds(). Not a person.");
        return false;
      }
      const agent = view.agent;
      const operators = Array.isArray(agent.operators) ?
        agent.operators : [];
      const yes = found.dn === agent.owner ||
        operators.indexOf(found.dn) >= 0;
      log.debug("Leaving AgentEvidenceApi.holds(). " + yes);
      return yes;
    } catch (e) {
      // An unreadable register is not a grant. The offer is refused.
      log.debug("Caught in AgentEvidenceApi.holds(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentEvidenceApi.holds(). Unreadable.");
      return false;
    }
  }

  /**
   * Whether this offer may proceed, and the caller to pass.
   *
   * admin:write is an administrator, before the owner is considered.
   * A token without it is admitted only when the subject is the
   * owner or an operator of the named agent. No list and no token is
   * development's open API, and is not an administrator. The response
   * is already sent when this returns false.
   *
   * @param req - the request
   * @param res - the response
   * @param body - the offer body
   * @returns whether to offer, and the caller when it may
   */
  writeAdmitted(req: Json, res: Json, body: Json): Admitted {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.writeAdmitted().");
    const caller = res.locals && res.locals.apiCaller;
    const none: Admitted = { ok: false, caller: null };
    if (caller && Array.isArray(caller.scopes)) {
      if (caller.scopes.indexOf('admin:write') >= 0) {
        const actor = this.actorOf(caller, null, true);
        log.debug("Leaving AgentEvidenceApi.writeAdmitted(). " +
          "The gate's token.");
        return { ok: true, caller: actor };
      }
      if (this.holds(caller.name, body)) {
        const actor = this.actorOf(caller, null, false);
        log.debug("Leaving AgentEvidenceApi.writeAdmitted(). " +
          "Holds it.");
        return { ok: true, caller: actor };
      }
      this.refuseWrite(res);
      log.debug("Leaving AgentEvidenceApi.writeAdmitted(). Refused.");
      return none;
    }
    const token = this.presentedToken(req);
    if (!token) {
      const actor = this.actorOf(caller, null, false);
      log.debug("Leaving AgentEvidenceApi.writeAdmitted(). No token.");
      return { ok: true, caller: actor };
    }
    const claims = this.verifiedClaims(token);
    if (!claims) {
      this.refuseWrite(res);
      log.debug("Leaving AgentEvidenceApi.writeAdmitted(). " +
        "Unverified.");
      return none;
    }
    const scopes = String(claims.scope || '').split(/\s+/)
      .filter(Boolean);
    const username = String(claims.username || '').trim();
    if (scopes.indexOf('admin:write') >= 0) {
      const actor = this.actorOf(null, claims, true);
      log.debug("Leaving AgentEvidenceApi.writeAdmitted(). Verified.");
      return { ok: true, caller: actor };
    }
    if (this.holds(username, body)) {
      const actor = this.actorOf(null, claims, false);
      log.debug("Leaving AgentEvidenceApi.writeAdmitted(). Holds it.");
      return { ok: true, caller: actor };
    }
    this.refuseWrite(res);
    log.debug("Leaving AgentEvidenceApi.writeAdmitted(). " +
      "No admin:write.");
    return none;
  }

  /**
   * A plain object body. An array, null or a primitive is an empty
   * body, which the link module then refuses as a missing field.
   *
   * @param value - what the body parser returned
   * @returns a plain object
   */
  plainBody(value: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.plainBody().");
    let body = {};
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      body = value;
    }
    log.debug("Leaving AgentEvidenceApi.plainBody().");
    return body;
  }

  /**
   * The offer the module sees. Every field of the body is kept, so an
   * address is still there for the module to refuse. `caller` is the
   * subject this door resolved, never a field the body sent.
   *
   * @param body - the plain body
   * @param caller - the resolved caller
   * @returns the offer input
   */
  offeredBody(body: Json, caller: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.offeredBody().");
    const input: Json = {};
    const names = Object.keys(body || {});
    for (let i = 0; i < names.length; i++) {
      input[names[i]] = body[names[i]];
    }
    input.caller = caller;
    log.debug("Leaving AgentEvidenceApi.offeredBody().");
    return input;
  }

  /**
   * The submit the module sees. `text` is copied only when the body
   * sent it. The stored digest is not written into that field, and
   * neither is any other value the offer kept.
   *
   * @param body - the plain body
   * @returns the submit input
   */
  submitBody(body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.submitBody().");
    const input: Json = {};
    if (Object.prototype.hasOwnProperty.call(body, 'token')) {
      input.token = body.token;
    }
    if (Object.prototype.hasOwnProperty.call(body, 'text')) {
      input.text = body.text;
    }
    if (Object.prototype.hasOwnProperty.call(body, 'actorDn')) {
      input.actorDn = body.actorDn;
    }
    log.debug("Leaving AgentEvidenceApi.submitBody().");
    return input;
  }

  /**
   * The link module's answer. A refusal is 400. A success is the
   * module's object, which on reveal is the only place the raw token
   * is written, and it is written to the response rather than a log.
   *
   * @param res - the response
   * @param result - the module's answer
   */
  answer(res: Json, result: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentEvidenceApi.answer().");
    if (!result || result.ok !== true) {
      const code = codes.codeOf(result) || 'STS-AGENT-0268';
      const errors = (result && result.errors) || [
        'No such workload-evidence link.'];
      this.sendRefusal(res, code, errors, HttpStatus.BAD_REQUEST);
      log.debug("Leaving AgentEvidenceApi.answer(). Refused.");
      return;
    }
    this.sendJson(res, HttpStatus.OK, result);
    log.debug("Leaving AgentEvidenceApi.answer().");
  }

  /**
   * Offers one link. The write check runs first. The module then
   * refuses an address, a bad role, or a missing digest on its own.
   *
   * @param req - the request
   * @param res - the response
   * @returns a promise, so a caller can wait for the answer
   */
  offer(req: Json, res: Json): Promise<void> {
    const { log, parseBody } = this.deps;
    log.debug("Entering AgentEvidenceApi.offer().");
    const body = this.plainBody(parseBody(req));
    const admitted = this.writeAdmitted(req, res, body);
    if (!admitted.ok) {
      log.debug("Leaving AgentEvidenceApi.offer(). No admin:write.");
      return Promise.resolve();
    }
    const input = this.offeredBody(body, admitted.caller);
    let result: Json = null;
    try {
      result = this.deps.loadMail().offer(input);
    } catch (e) {
      // The link module does not throw for a refusal. A throw is a
      // broken dependency, and the client is not handed a token.
      log.debug("Caught in AgentEvidenceApi.offer(): " +
        ((e && (e as Error).message) || e));
      this.sendThrown(res);
      log.debug("Leaving AgentEvidenceApi.offer(). Threw.");
      return Promise.resolve();
    }
    this.answer(res, result);
    log.debug("Leaving AgentEvidenceApi.offer().");
    return Promise.resolve();
  }

  /**
   * Returns the raw token once. The write check runs first. A
   * refusal has already answered, and the module is not asked, so
   * the token stays for a caller who is admitted. The module deletes
   * it on the first call it does see. This method does not log the
   * result.
   *
   * @param req - the request
   * @param res - the response
   * @returns a promise, so a caller can wait for the answer
   */
  reveal(req: Json, res: Json): Promise<void> {
    const { log, parseBody } = this.deps;
    log.debug("Entering AgentEvidenceApi.reveal().");
    const body = this.plainBody(parseBody(req));
    const admitted = this.writeAdmitted(req, res, body);
    if (!admitted.ok) {
      log.debug("Leaving AgentEvidenceApi.reveal(). No admin:write.");
      return Promise.resolve();
    }
    let result: Json = null;
    try {
      result = this.deps.loadMail().reveal({ offerId: body.offerId });
    } catch (e) {
      // A throw is a broken dependency. There is no token to return,
      // and none is written here.
      log.debug("Caught in AgentEvidenceApi.reveal(): " +
        ((e && (e as Error).message) || e));
      this.sendThrown(res);
      log.debug("Leaving AgentEvidenceApi.reveal(). Threw.");
      return Promise.resolve();
    }
    this.answer(res, result);
    log.debug("Leaving AgentEvidenceApi.reveal().");
    return Promise.resolve();
  }

  /**
   * Submits the person's text. The write check runs first. A refusal
   * has already answered, and the claim is not spent. The claim the
   * module makes is still its own. A second submit is refused there.
   * The token is not logged.
   *
   * @param req - the request
   * @param res - the response
   * @returns a promise, so a caller can wait for the answer
   */
  submit(req: Json, res: Json): Promise<void> {
    const { log, parseBody } = this.deps;
    const self = this;
    log.debug("Entering AgentEvidenceApi.submit().");
    const body = this.plainBody(parseBody(req));
    const admitted = this.writeAdmitted(req, res, body);
    if (!admitted.ok) {
      log.debug("Leaving AgentEvidenceApi.submit(). No admin:write.");
      return Promise.resolve();
    }
    const input = this.submitBody(body);
    let pending: Promise<Json>;
    try {
      pending = this.deps.loadMail().submit(input);
    } catch (e) {
      // claim() does not reject. A throw before the promise is a
      // broken dependency, and the link is not spent here.
      log.debug("Caught in AgentEvidenceApi.submit(): " +
        ((e && (e as Error).message) || e));
      this.sendThrown(res);
      log.debug("Leaving AgentEvidenceApi.submit(). Throw.");
      return Promise.resolve();
    }
    log.debug("Leaving AgentEvidenceApi.submit().");
    let sent = false;
    return Promise.resolve(pending).then(function (result: Json): void {
      self.answer(res, result);
      sent = true;
    }).catch(function (e: Json): void {
      // The module already turns a rejected claim into a refusal. A
      // rejection that still arrives is the same unconfirmed link.
      // Express's statusCode starts at 200, so that is not the signal
      // that this handler has already answered.
      self.deps.log.debug("Caught in AgentEvidenceApi.submit(): " +
        ((e && e.message) || e));
      if (!sent) {
        self.sendThrown(res);
      }
    });
  }

  /**
   * Builds the operations' route table. Nothing in this method
   * registers the rows on an application.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentEvidenceApi.buildRoutes().");
    const table = [
      { method: 'POST', path: OFFER_PATH,
        operationId: 'offerAgentEvidence',
        handler: function (req: Json, res: Json): Promise<void> {
          return self.offer(req, res);
        } },
      { method: 'POST', path: REVEAL_PATH,
        operationId: 'revealAgentEvidence',
        handler: function (req: Json, res: Json): Promise<void> {
          return self.reveal(req, res);
        } },
      { method: 'POST', path: SUBMIT_PATH,
        operationId: 'submitAgentEvidence',
        handler: function (req: Json, res: Json): Promise<void> {
          return self.submit(req, res);
        } }
    ];
    log.debug("Leaving AgentEvidenceApi.buildRoutes().");
    return table;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AgentEvidenceApi>(
  'mgmt-api/agent_evidence_api',
  function (): AgentEvidenceApi {
    helpers.log.debug("Entering AgentEvidenceApi.build().");
    const instance = new AgentEvidenceApi(
      AgentEvidenceApi.defaultDeps());
    helpers.log.debug("Leaving AgentEvidenceApi.build().");
    return instance;
  },
  AgentEvidenceApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Workload-evidence link operations for `/admin-api` (#3028).
 *
 * Not mounted: `common/protocol_stack.ts` does not require this
 * module, and `mgmt-api/admin_api.ts` does not spread `ROUTES`.
 *
 * @namespace
 */
export = {
  AgentEvidenceApi: AgentEvidenceApi,
  installInstance: function (instance: AgentEvidenceApi): void {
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
