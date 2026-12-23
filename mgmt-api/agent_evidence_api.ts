// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_evidence_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-evidence` (#3028, section 18): the HTTP door in
// front of the workload-evidence link. The link module stores the
// hash, sets the fifteen-minute expiry, mails the link, and spends
// the claim.
//
//   * `POST /admin-api/agent-evidence/offer` — one link, to a person
//     who owns or operates the agent, or administers the realm. An
//     address field is passed through, and the module refuses it.
//   * `POST /admin-api/agent-evidence/reveal` — a token for the link,
//     once. The second call is the module's refusal. The token is not
//     logged.
//   * `POST /admin-api/agent-evidence/submit` — the person's text,
//     from the person the link was sent to. A digest the offer stored
//     is not copied into it. A second submit is the module's refusal.
//
// THREE FACTS ARE THE SERVER'S, AND THE BODY CANNOT STATE THEM.
//   * The addressee's role. `addresseeRole` on the body used to be
//     believed, so a link could go to anybody called an owner. It is
//     read from the agent's register entry and the realm's roster.
//   * The person submitting. `actorDn` on the body used to be believed,
//     so whoever held the token could answer as the addressee. It is
//     the token's subject, and a request with no token is nobody.
//   * The agent a link is about. Reveal and submit used to admit the
//     owner of whichever agent the BODY named. They ask about the
//     agent the link was offered for.
// The realm is the ambient one.
//
// A presented token with admin:write is admitted. One without it is
// admitted only when its subject is the agent's owner or an operator.
// No Authorization header, and no scope list from the gate, is
// development's open API. A refusal has already answered, and the
// module is not called, so nothing is spent.
//
// `admin_api.ts` spreads `ROUTES` behind the management API's gate.
// Loading this file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');

type Json = any;

interface AgentEvidenceApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  realms: typeof realms;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  administration(): Json;
  // The link and the register, lazily. Requiring either while this
  // module loads would ask for them before a test had installed one.
  loadMail(): Json;
  loadAgents(): Json;
  // The realm's administrators, by role.
  loadRoster(): Json;
}

const NO_AGENT = 'No such agent.';

const NO_PERSON = 'No such user.';

const UNCONFIRMED = 'The workload-evidence link could not be ' +
  'confirmed unused.';

const OFFER_PATH = '/admin-api/agent-evidence/offer';

const REVEAL_PATH = '/admin-api/agent-evidence/reveal';

const SUBMIT_PATH = '/admin-api/agent-evidence/submit';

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
      door: new AgentDoor(AgentDoor.defaultDeps()),
      administration: function (): Json {
        return require('../common/agent_administration');
      },
      loadMail: function (): Json {
        return require('../common/agent_evidence_mail');
      },
      loadAgents: function (): Json {
        return require('../common/agents');
      },
      loadRoster: function (): Json {
        return require('../admin-ui/admin_rbac');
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
   * @param agent - the agent, or null when there is none
   * @returns the caller, or null
   */
  admitted(req: Json, res: Json, action: string, agent: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.admitted(). " + action);
    const id = agent ? String(agent.id) : '';
    const caller = this.deps.door.admit(req, res, { kind: 'agent-evidence',
      id: id, act: action, of: ['agent', id],
      refusedAs: 'agent.administration.refused' });
    log.debug("Leaving AgentEvidenceApi.admitted(). " + !!caller);
    return caller;
  }

  /**
   * What the person a link would go to is to the agent: its owner, one of
   * its operators, by themselves or by a group, or an administrator of the
   * realm by membership.
   *
   * @param dn - the person's DN
   * @param agent - the agent's register entry
   * @returns the words the policy reads
   */
  private addressee(dn: string, agent: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.addressee().");
    const administration = this.deps.administration();
    const words: string[] = administration.relations(
      administration.describe({ name: dn, kind: 'person' }),
      { owner: agent.owner, operator: agent.operators });
    const held = this.deps.loadRoster().rolesOf(dn);
    // `open` is development's unclaimed console, which gives every
    // signed-in person every role. That is not an administrator.
    if (held && held.write === true && held.open !== true) {
      words.push('administrator');
    }
    log.debug("Leaving AgentEvidenceApi.addressee(). " + words.join(' '));
    return words;
  }

  /**
   * One agent of this realm's register, or null.
   *
   * @param agentId - the id the register assigned
   * @returns the entry, or null
   */
  agentOf(agentId: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentEvidenceApi.agentOf().");
    const id = typeof agentId === 'string' ? agentId.trim() : '';
    let agent: Json = null;
    if (id && id.length <= 128) {
      const view = this.deps.loadAgents().list({ agent: id });
      agent = view && view.kind === 'one' && view.agent ? view.agent
        : null;
    }
    log.debug("Leaving AgentEvidenceApi.agentOf().");
    return agent;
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
   * The offer the module sees. An address is still there for the module
   * to refuse. The role is what the register says the addressee is.
   *
   * @param body - the plain body
   * @param agent - the agent, or null
   * @param caller - who offers it
   * @returns the offer input, or the refusal
   */
  offeredBody(body: Json, agent: Json, caller: Json): Json {
    const { log, errorCodes: codes, realms: realmTable } = this.deps;
    log.debug("Entering AgentEvidenceApi.offeredBody().");
    const refuse = function (code: string, sentence: string): Json {
      const out = { ok: false, errors: [sentence] };
      // error-code: none — the caller names a literal, below
      codes.mark(out, code);
      return out;
    };
    const input: Json = Object.assign({}, body, {
      realm: String(realmTable.currentId()), addresseeRole: ''
    });
    const asked = typeof body.addresseeDn === 'string'
      ? body.addresseeDn.trim() : '';
    if (body.agentId && !agent) {
      log.debug("Leaving AgentEvidenceApi.offeredBody(). No agent.");
      return refuse('STS-AGENT-0314', NO_AGENT);
    }
    if (agent && asked) {
      const found = this.deps.loadAgents().person(asked);
      if (!found || found.kind !== 'person') {
        log.debug("Leaving AgentEvidenceApi.offeredBody(). Nobody.");
        return refuse('STS-AGENT-0312', NO_PERSON);
      }
      input.addresseeDn = found.dn;
      const administration = this.deps.administration();
      const roles = this.addressee(found.dn, agent);
      const held = administration.objectFacts(caller, 'agent', agent.id);
      const refused = administration.decide({ kind: 'agent-evidence',
        id: agent.id, act: 'offer', aspect: 'address', caller: caller,
        relations: held.relations, state: held.state, addressee: roles });
      if (refused) {
        log.debug("Leaving AgentEvidenceApi.offeredBody(). Unrelated.");
        return refused;
      }
      input.addresseeRole = roles[0];
    }
    log.debug("Leaving AgentEvidenceApi.offeredBody().");
    return { ok: true, input: input };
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
    let result: Json = null;
    try {
      const agent = this.agentOf(body.agentId);
      const caller = this.admitted(req, res, 'offer', agent);
      if (!caller) {
        log.debug("Leaving AgentEvidenceApi.offer(). Not admitted.");
        return Promise.resolve();
      }
      const offered = this.offeredBody(body, agent, caller);
      result = offered.ok !== true ? offered
        : this.deps.loadMail().offer(offered.input);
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
  async reveal(req: Json, res: Json): Promise<void> {
    const { log, parseBody } = this.deps;
    log.debug("Entering AgentEvidenceApi.reveal().");
    const body = this.plainBody(parseBody(req));
    try {
      const links = this.deps.loadMail();
      const held = links.stored({ offerId: body.offerId });
      const agent = held.ok === true ? this.agentOf(held.link.agentId)
        : null;
      if (!this.admitted(req, res, 'reveal', agent)) {
        log.debug("Leaving AgentEvidenceApi.reveal(). Not admitted.");
        return;
      }
      this.answer(res, await links.reveal({ offerId: body.offerId }));
    } catch (e) {
      // A throw is a broken dependency. There is no token to return,
      // and none is written here.
      log.debug("Caught in AgentEvidenceApi.reveal(): " +
        ((e && (e as Error).message) || e));
      this.sendThrown(res);
    }
    log.debug("Leaving AgentEvidenceApi.reveal().");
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
  async submit(req: Json, res: Json): Promise<void> {
    const { log, parseBody } = this.deps;
    log.debug("Entering AgentEvidenceApi.submit().");
    const body = this.plainBody(parseBody(req));
    try {
      const links = this.deps.loadMail();
      const about = links.agentOfToken(body.token);
      const caller = this.admitted(req, res, 'submit',
        about ? this.agentOf(about) : null);
      if (!caller) {
        log.debug("Leaving AgentEvidenceApi.submit(). Not admitted.");
        return;
      }
      this.answer(res, await links.submit({ token: body.token,
        text: body.text, caller: caller }));
    } catch (e) {
      // The module turns a rejected claim into a refusal. A throw is a
      // broken dependency, and the link is the same unconfirmed one.
      log.debug("Caught in AgentEvidenceApi.submit(): " +
        ((e && (e as Error).message) || e));
      this.sendThrown(res);
    }
    log.debug("Leaving AgentEvidenceApi.submit().");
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
        } },
      { method: 'POST', path: REVEAL_PATH,
        tag: 'Directory', operationId: 'revealAgentEvidence',
        mirrors: 'POST /admin/agent-evidence/reveal',
        handlerOwnsBody: true,
        handler: function (req, res): Promise<void> {
          return self.reveal(req, res);
        } },
      { method: 'POST', path: SUBMIT_PATH,
        tag: 'Directory', operationId: 'submitAgentEvidence',
        mirrors: 'POST /admin/agent-evidence/submit',
        handlerOwnsBody: true,
        handler: function (req, res): Promise<void> {
          return self.submit(req, res);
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
 * Workload-evidence link operations for `/admin-api` (#3028).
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
