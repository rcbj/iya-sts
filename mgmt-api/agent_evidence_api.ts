// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-evidence/offer` (#3028, section 18): mails one
// workload-evidence link, to a person who owns or operates the agent or
// administers the realm.
//
// THE OFFER IS ALL THERE IS HERE. The person follows the link to the portal
// and answers as themselves (`portal/portal_agent_evidence.ts`). The token is
// in no answer of this API, and there is no operation that returns it: a
// token an administrator could read is one the mailbox did not prove. An
// administrator who has the evidence themselves records it with
// `POST /admin-api/agents/attestWorkload`.
//
// `common/agent_evidence_mail.ts` reads what the addressee is to the agent,
// and refuses an address, a digest or a text on the body.
//
// A presented token with admin:write is admitted. One without it is
// admitted only when its subject is the agent's owner or an operator.
// No Authorization header, and no scope list from the gate, is
// development's open API. A refusal has already answered, and the
// module is not called.
//
// `admin_api.ts` spreads `ROUTES` behind the management API's gate.
// Loading this file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import HttpStatus = require('../common/http_status');
import AgentCaller = require('./agent_caller');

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

/**
 * The `/admin-api/agent-evidence` operations.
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
   * @returns the claims and the realm whose key signed them, or null
   */
  verifiedClaims(token: string): { claims: Json, realm: string } | null {
    const { log, verifyOwnJws, realms: realmTable } = this.deps;
    log.debug("Entering AgentEvidenceApi.verifiedClaims().");
    try {
      const claims = verifyOwnJws(token);
      log.debug("Leaving AgentEvidenceApi.verifiedClaims(). " +
        "This realm.");
      return { claims: claims, realm: String(realmTable.currentId()) };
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
      return { claims: claims, realm: realmTable.DEFAULT_ID };
    } catch (e) {
      // Neither key verified it. The act is refused, not retried.
      log.debug("Caught in AgentEvidenceApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentEvidenceApi.verifiedClaims(). None.");
    return null;
  }

  /**
   * The caller a verified token names, in the shape the gate's is.
   *
   * @param claims - the claims this door verified
   * @param realm - the realm whose key signed the token
   * @returns `{ name, kind, realm, scopes }`
   */
  callerOf(claims: Json, realm: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.callerOf().");
    const clientId = String(claims.client_id || '').trim();
    const sub = String(claims.sub || '').trim();
    const username = String(claims.username || '').trim();
    const application = !username || sub === clientId ||
      sub.indexOf('urn:sts:client:') === 0;
    const caller = {
      name: (username || clientId).slice(0, 256),
      kind: application ? 'application' : 'person',
      realm: realm,
      scopes: String(claims.scope || '').split(/\s+/).filter(Boolean)
    };
    log.debug("Leaving AgentEvidenceApi.callerOf().");
    return caller;
  }

  /**
   * Whether this act on this agent's evidence may proceed, and who
   * asks. The response is already sent when `ok` is false.
   *
   * @param req - the request
   * @param res - the response
   * @param agentId - the agent's id, as the body gave it
   * @returns whether to proceed, and the caller when it may
   */
  writeAdmitted(req: Json, res: Json, agentId: Json): Admitted {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.writeAdmitted().");
    let caller = res.locals && res.locals.apiCaller;
    if (!caller || !Array.isArray(caller.scopes)) {
      const token = this.presentedToken(req);
      if (!token) {
        log.debug("Leaving AgentEvidenceApi.writeAdmitted(). No token.");
        return { ok: true, caller: null };
      }
      const verified = this.verifiedClaims(token);
      caller = verified ? this.callerOf(verified.claims, verified.realm)
        : null;
    }
    if (caller && caller.scopes.indexOf('admin:write') >= 0) {
      log.debug("Leaving AgentEvidenceApi.writeAdmitted(). Writes.");
      return { ok: true, caller: caller };
    }
    const id = typeof agentId === 'string' ? agentId.trim() : '';
    if (caller && id && id.length <= 128) {
      const role = this.deps.loadMail().roleOf(AgentCaller.dnOf(caller,
        this.deps.loadAgents()), id);
      if (role === 'owner' || role === 'operator') {
        log.debug("Leaving AgentEvidenceApi.writeAdmitted(). Holds it.");
        return { ok: true, caller: caller };
      }
    }
    this.refuseWrite(res);
    log.debug("Leaving AgentEvidenceApi.writeAdmitted(). Refused.");
    return { ok: false, caller: null };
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
   * The link module's answer. A refusal is 400. A success is the
   * module's object, which has no token in it.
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
   * makes every other refusal.
   *
   * @param req - the request
   * @param res - the response
   * @returns a promise, so a caller can wait for the answer
   */
  offer(req: Json, res: Json): Promise<void> {
    const { log, parseBody } = this.deps;
    log.debug("Entering AgentEvidenceApi.offer().");
    const body = this.plainBody(parseBody(req));
    let result: Json = null;
    try {
      const admitted = this.writeAdmitted(req, res, body.agentId);
      if (!admitted.ok) {
        log.debug("Leaving AgentEvidenceApi.offer(). No admin:write.");
        return Promise.resolve();
      }
      result = this.deps.loadMail().offer(body,
        String((admitted.caller && admitted.caller.name) || ''));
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
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentEvidenceApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'POST', path: OFFER_PATH,
        tag: 'Directory', operationId: 'offerAgentEvidence',
        mirrors: 'POST /admin/agent-evidence/offer',
        handlerOwnsBody: true,
        handler: function (req, res): Promise<void> {
          return self.offer(req, res);
        } }
    ];
    log.debug("Leaving AgentEvidenceApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: IyaApi.AdminRow[] = [];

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
 * The workload-evidence link's operation on `/admin-api` (#3028).
 *
 * `admin_api.ts` spreads `ROUTES` behind its gate.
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
  get ROUTES(): IyaApi.AdminRow[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
