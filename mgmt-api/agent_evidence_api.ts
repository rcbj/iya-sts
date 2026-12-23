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
// asks the policy whether a link may go to them, and refuses an address, a
// digest or a text on the body.
//
// Who may is the access-control policy's (`agent_door.ts`), asked with
// what the caller is to the agent. A refusal has already answered, and
// the module is not called, so nothing is spent.
//
// `admin_api.ts` spreads `ROUTES` behind the management API's gate.
// Loading this file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');

type Json = any;

interface AgentEvidenceApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  // The link, lazily. Requiring it while this module loads would ask for
  // it before a test had installed one.
  loadMail(): Json;
}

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
   * @param deps - the logger, body parser, error codes, the door, and the
   *   loader of the link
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
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadMail: function (): Json {
        return require('../common/agent_evidence_mail');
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
   * Whether this act on one agent's evidence may proceed. The answer is
   * already sent when it may not.
   *
   * @param req - the request
   * @param res - the response
   * @param action - the act
   * @param agentId - the agent's id, as the body gave it
   * @returns the caller, or null
   */
  admitted(req: Json, res: Json, action: string,
      agentId: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.admitted(). " + action);
    const named = typeof agentId === 'string' ? agentId.trim() : '';
    const id = named.length <= 128 ? named : '';
    const caller = this.deps.door.admit(req, res, { kind: 'agent-evidence',
      id: id, act: action, of: ['agent', id],
      refusedAs: 'agent.administration.refused' });
    log.debug("Leaving AgentEvidenceApi.admitted(). " + !!caller);
    return caller;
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
   * Offers one link. The door asks first. The module then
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
      const caller = this.admitted(req, res, 'offer', body.agentId);
      if (!caller) {
        log.debug("Leaving AgentEvidenceApi.offer(). Not admitted.");
        return Promise.resolve();
      }
      result = this.deps.loadMail().offer(body, caller);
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
