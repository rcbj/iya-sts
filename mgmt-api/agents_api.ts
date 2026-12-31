// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agents_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agents` (#3028): Directory → Agents, for a machine (rule 7,
// the console/API parity rule) — and, since the console is a static
// application over `/admin-api` (#446), the operations the page is drawn
// from and posts to.
//
//   * `GET /admin-api/agents` — the register, paged, filtered by a
//     substring, a lifecycle and an owner. `?agent=<id>` is one agent.
//   * `GET /admin-api/agents/new` — what a create takes, for the console's
//     create page (#3256).
//   * `POST /admin-api/agents/clientTokens` — how many tokens recording an
//     OAuth client for an agent would revoke, as numbers. The console asks
//     it and warns; no other caller has to.
//   * `POST /admin-api/agents/verifyCard` — whether an A2A Agent Card is
//     signed by a platform this realm trusts, or by this realm (#3721).
//   * `POST /admin-api/agents/<action>` — `create`, `update`, `activate`,
//     `suspend`, `resume`, `restrict`, `unrestrict`, `expire`, `revoke`,
//     `terminate`, `quarantine`, `releaseQuarantine`, `askSponsor`, `review`,
//     `runDrill`, `setCard`, `importCardSkills`,
//     and the credential acts `issueCredential`, `rotateCredential`,
//     `activateCredential`, `suspendCredential`, `revokeCredential`,
//     `attestWorkload` and `resolveCredential`. Suspending and
//     revoking keep those words on the path. Their operationIds are
//     `suspendAgentCredential` and `revokeAgentCredential`, because
//     the credential-status operations already own the shorter names.
//
// THE CALLER is the subject of the token the gate verified, never the
// body's (#1579). The token's client id is passed only so the register
// can see whether that client id is a stored OAuth credential of some
// agent. It is never the agent's id. An agent is not a person, a
// client, a service account or a device. The owner is a person, a group,
// or an application, and the sponsor is one person. A credential is a reference
// and confers no authority. None of these acts changes a token.
//
// WHO MAY IS THE ACCESS-CONTROL POLICY'S, which `common/agents.ts` asks:
// it knows which attributes an update changes. This file describes the
// caller (`common/agent_administration.ts`, `fromManagement()`) from what
// the gate verified. A token the gate did not look at, which development's
// open API allows, is verified there, against this realm's key and then the
// default realm's, so a service-wide token under a realm prefix is the same
// caller. A request that presents no token stays that open API and is not
// an administrator.
// ---------------------------------------------------------------------------

import ApiRows = require('../common/api_rows');
import HttpStatus = require('../common/http_status');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import CommonProperties = require('../common/properties');
import CreateForms = require('../admin-core/create_forms');

type Json = any;

interface AgentsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  // Reads who is calling. The register asks the access-control policy.
  administration(): Json;
  // The register, lazily: it is asked when the routes are built and
  // inside a handler, not at this module's load.
  loadAgents(): Json;
  // What the realm says of operations. Throws when it cannot be read.
  operations(): Json;
}

// The refusals that are about WHO asked, which are audited, and those of
// them that are a 403. The rest have always been a 400.
const FORBIDDEN = Object.freeze(['STS-AGENT-0071', 'STS-AGENT-0514',
  'STS-AGENT-0518', 'STS-AGENT-0875', 'STS-AGENT-0712',
  'STS-AGENT-0720']);
const NOT_THIS_ACTOR = Object.freeze(FORBIDDEN.concat(['STS-AGENT-0004',
  'STS-AGENT-0064', 'STS-AGENT-0519', 'STS-AGENT-0350', 'STS-AGENT-0370',
  'STS-AGENT-0371']));

const QUARANTINE_CODE = 'STS-AGENT-0700';

// The most sessions on the page of one agent.
const SESSIONS_MAX = 50;

const BASE = '/admin-api';

const OPERATION: Record<string, string> = {
  create: 'createAgent',
  update: 'updateAgent',
  activate: 'activateAgent',
  suspend: 'suspendAgent',
  resume: 'resumeAgent',
  restrict: 'restrictAgent',
  unrestrict: 'unrestrictAgent',
  expire: 'expireAgent',
  revoke: 'revokeAgent',
  terminate: 'terminateAgent',
  quarantine: 'quarantineAgent',
  releaseQuarantine: 'releaseAgentQuarantine',
  askSponsor: 'askAgentSponsor',
  review: 'reviewAgent',
  runDrill: 'runAgentDrill',
  issueCredential: 'issueCredential',
  rotateCredential: 'rotateCredential',
  activateCredential: 'activateCredential',
  // Credential status already owns `suspendCredential` and
  // `revokeCredential` as operationIds. The path keeps the short
  // action; the document gets a name of its own.
  suspendCredential: 'suspendAgentCredential',
  revokeCredential: 'revokeAgentCredential',
  attestWorkload: 'attestWorkload',
  resolveCredential: 'resolveCredential',
  setApprovalPolicy: 'setAgentApprovalPolicy',
  setUnassessedRisk: 'setAgentUnassessedRisk',
  registerSchema: 'registerAgentSchema',
  setCard: 'setAgentCard',
  importCardSkills: 'importAgentCardSkills'
};

/**
 * The `/admin-api/agents` operations: the list, the lifecycle acts and
 * the credential acts.
 */
class AgentsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, audit, realms,
   *   the verifier and a loader of the register
   */
  constructor(private readonly deps: AgentsApiDeps) {
    deps.log.debug("Entering AgentsApi.constructor().");
    deps.log.debug("Leaving AgentsApi.constructor().");
  }

  /**
   * A body whose lists hold no empty text. A form posts an empty box for a
   * value nobody typed, and a list of only those is an empty list.
   *
   * @param body - the parsed body
   * @returns the body, its lists copied
   */
  static withoutBlanks(body: Json): Json {
    helpers.log.debug("Entering AgentsApi.withoutBlanks().");
    const out: Json = Object.assign({}, body);
    Object.keys(out).forEach(function (name) {
      if (Array.isArray(out[name])) {
        out[name] = out[name].filter((one: unknown) => one !== '');
      }
    });
    helpers.log.debug("Leaving AgentsApi.withoutBlanks().");
    return out;
  }

  // The agent's A2A Agent Card (#3721): the card as it was written, who is
  // shown it, and where it is published.
  private card(req: Json, id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.card().");
    const held = this.deps.loadAgents().one(id);
    const document = require('../a2a/agent_cards').cardOf(held);
    log.debug("Leaving AgentsApi.card(). " + !!document);
    return { document: document ? held.card : null,
      visibility: (held && held.cardVisibility) || 'nobody',
      url: document ? require('../a2a/agent_cards').AgentCards.urlOf(
        helpers.baseUrlOf(req), id) : null };
  }

  // The delegations a review of an agent answers for, or null.
  private live(id: string): Json[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.live().");
    let out: Json[] | null = null;
    try {
      out = require('../common/agent_reviews').live(id);
    } catch (e) {
      // The page says so; a review is refused until they can be read.
      log.warn('agents: the live delegations of ' + id + ' could not be ' +
        'read: ' + ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentsApi.live().");
    return out;
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentsApiDeps {
    helpers.log.debug("Entering AgentsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      audit: audit,
      administration: function (): Json {
        return require('../common/agent_administration');
      },
      loadAgents: function (): Json {
        return require('../common/agents');
      },
      operations: function (): Json {
        // The realm's layer (#3584): this lists what the realm names, and a
        // host's own classes are on the host (`/admin-api/agent-hosts`).
        return require('../common/agent_operations').ofRealm();
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentsApi): void {
    helpers.log.debug("Entering AgentsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentsApi.wire().");
  }

  /**
   * Sends a JSON body with `Cache-Control: no-store`.
   *
   * @param res - the response
   * @param status - the HTTP status
   * @param body - the body, serialised with indentation
   */
  sendJson<R, S extends number>(res: R, status: S,
      body: IyaApi.AnswerOf<R, S>): void;
  sendJson(res: Json, status: number, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.sendJson(). status=" + status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentsApi.sendJson().");
  }

  /**
   * The failure answer for a code. 0005 and 0830 are 404. 0006, 0373, 0519,
   * 0727, 0831, 0850, 0851 and 0853 are 503. 0856 is 409: trying again
   * does not help. Every other refusal is 400. The code stays on the
   * response; the JSON does not carry it.
   *
   * @param res - the response
   * @param code - the error code
   * @param errors - the sentences
   */
  sendRefusal(res: Json, code: string, errors: string[],
      forbidden: boolean = false): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentsApi.sendRefusal(). " + code);
    // error-code: none — the act's own code, read off the result
    codes.mark(res, code);
    const body = { ok: false, errors: errors };
    if (code === 'STS-AGENT-0005' || code === 'STS-AGENT-0830') {
      this.sendJson(res, HttpStatus.NOT_FOUND, body);
    } else if (code === 'STS-AGENT-0006' || code === 'STS-AGENT-0373' ||
        code === 'STS-AGENT-0519' ||
        code === 'STS-AGENT-0727' || code === 'STS-AGENT-0831' ||
        code === 'STS-AGENT-0850' || code === 'STS-AGENT-0851' ||
        code === 'STS-AGENT-0853' || code === 'STS-A2A-0008') {
      this.sendJson(res, HttpStatus.SERVICE_UNAVAILABLE, body);
    } else if (code === 'STS-AGENT-0856') {
      this.sendJson(res, HttpStatus.CONFLICT, body);
    } else if (forbidden || FORBIDDEN.indexOf(code) >= 0) {
      this.sendJson(res, HttpStatus.FORBIDDEN, body);
    } else {
      // error-code: none — marked above with the act's own code
      this.sendJson(res, HttpStatus.BAD_REQUEST, body);
    }
    log.debug("Leaving AgentsApi.sendRefusal().");
  }

  /**
   * One audit row for a refusal. A throw here does not change the
   * HTTP answer.
   *
   * @param actor - the caller, never a field of the body
   * @param action - the act that was asked for
   * @param code - the refusal's code
   * @param summary - the refusal's sentence
   * @param agent - the agent it named, or empty
   * @returns nothing
   */
  note(actor: string, action: string, code: string,
      summary: string, agent: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.note().");
    try {
      this.deps.audit.audit({
        action: 'agent.administration.refused',
        actor: actor || '',
        errorCode: code,
        // error-code: none — the refusal's own code, on the line above
        outcome: 'refused',
        protocol: 'Management API',
        channel: 'https',
        target: action || '',
        summary: summary,
        detail: agent ? { agent: agent.slice(0, 128) } : undefined
      });
    } catch (e) {
      // The refusal is already the answer. Losing the row is recorded
      // here and does not become a second failure.
      log.debug("Caught in AgentsApi.note(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentsApi.note().");
  }

  /**
   * One page of the operations the realm has named: the ones it gave a class
   * and the ones it forbids. An operation is compared without its case, and
   * one with two classes is listed with each.
   *
   * @param query - `q`, `page` and `per`
   * @returns the answer
   * @throws when the realm's lists cannot be read
   */
  operationsPage(query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.operationsPage().");
    const said = this.deps.operations();
    const never = new Set<string>(said.forbidden.operations.map(
      (one: string) => one.toLowerCase()));
    const classed = new Set<string>(said.classes.map(
      (one: Json) => one.operation.toLowerCase()));
    const row = (operation: string, of: string): Json => ({
      operation: operation, class: of,
      forbidden: never.has(operation.toLowerCase()) });
    const q = String(query.q || '').trim().toLowerCase();
    const found = said.classes.map((one: Json) => row(one.operation, one.of))
      .concat(said.forbidden.operations.filter((one: string) =>
        !classed.has(one.toLowerCase())).map((one: string) => row(one, '')))
      .filter((one: Json) => one.operation.toLowerCase().indexOf(q) >= 0)
      .sort((a: Json, b: Json) => a.operation.localeCompare(b.operation));
    const cut = this.deps.loadAgents().pageOf(query, found.length);
    log.debug("Leaving AgentsApi.operationsPage(). " + found.length);
    return { ok: true,
      operations: found.slice(cut.offset, cut.offset + cut.perPage),
      // The offset is this module's; JSON leaves out what is undefined.
      paging: Object.assign(cut, { noun: '', offset: undefined }) };
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering AgentsApi.buildRoutes().");
    const names: string[] = self.deps.loadAgents().ACTIONS;
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE + '/agents',
        tag: 'Directory', operationId: 'getAgents',
        mirrors: 'GET /admin/agents',
        parameters: [
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256 },
            description: 'A case-insensitive substring of the id, the ' +
              'display name, the purpose or the description.' },
          { name: 'lifecycle', in: 'query', required: false,
            schema: { type: 'string', maxLength: 32 },
            description: 'The lifecycle a reader sees: pending, active, ' +
              'suspended, restricted, expired, revoked or terminated. ' +
              'expired includes an agent whose expiry is past. An ' +
              'unknown value matches nothing.' },
          { name: 'owner', in: 'query', required: false,
            schema: { type: 'string', maxLength: 1024 },
            description: 'A person, a group, or an application, by ' +
              'name or distinguished name, or a case-insensitive ' +
              'substring of the stored owner.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'Which page of the match to return. CLAMPED ' +
              'rather than refused: a page past the end returns the ' +
              'last one, and the reply says which page it actually is.' },
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1,
              maximum: CommonProperties.AGENT_PAGE_MAX, examples: [50] },
            description: 'Rows per page. Defaults to ' +
              CommonProperties.AGENT_PAGE_DEFAULT + ' and is capped at ' +
              CommonProperties.AGENT_PAGE_MAX + '.' },
          { name: 'agent', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One agent, by the id this service assigned. ' +
              'Empty is the list.' }
        ],
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API agents endpoint.");
          return Promise.resolve().then(function (): void {
            const view = self.deps.loadAgents().list(req.query || {});
            if (view.kind === 'missing') {
              codes.mark(res, 'STS-AGENT-0005');
              self.sendJson(res, HttpStatus.NOT_FOUND, {
                found: false,
                agent: null,
                errors: view.errors || ['No such agent.']
              });
              log.debug("Leaving the management API agents endpoint. " +
                "Missing.");
              return;
            }
            if (view.kind === 'one') {
              self.sendJson(res, HttpStatus.OK, {
                found: true,
                agent: view.agent,
                liveDelegations: self.live(String(view.agent.id)),
                card: self.card(req, String(view.agent.id)),
                schemas: require('../common/agent_schemas').view(
                  self.deps.loadAgents().one(String(view.agent.id))),
                hosts: require('../common/agent_question')
                  .placesOf(String(view.agent.id)),
                sessions: require('../common/agent_sessions')
                  .recentOf(String(view.agent.id), SESSIONS_MAX)
                  .map(require('./agent_sessions_api').actingIn)
              });
              log.debug("Leaving the management API agents endpoint. One.");
              return;
            }
            self.sendJson(res, HttpStatus.OK, {
              total: view.total,
              matched: view.matched,
              filter: view.filter,
              agents: view.agents,
              page: view.page,
              pages: view.pages,
              perPage: view.perPage,
              agentsPaging: view.agentsPaging
            });
            log.debug("Leaving the management API agents endpoint.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0006') + 'agents: the list ' +
              'could not be read: ' + ((e && e.message) || e));
            codes.mark(res, 'STS-AGENT-0006');
            self.sendJson(res, HttpStatus.SERVICE_UNAVAILABLE,
              { ok: false,
                errors: ['The agent could not be stored.'] });
            log.debug("Leaving the management API agents endpoint. Failed.");
          });
        } },

      // A POST that changes nothing: who may is the act's own question, and a
      // token that can only read does not say its caller may record one.
      { method: 'POST', path: BASE + '/agents/clientTokens',
        tag: 'Directory', operationId: 'countAgentClientTokens',
        mirrors: 'POST /admin/agents',
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API agent client tokens " +
            "endpoint.");
          const body = parseBody(req) || {};
          return Promise.resolve().then(function (): Promise<Json> {
            const caller = self.deps.administration()
              .fromManagement(req, res);
            return self.deps.loadAgents().clientTokensAtStake(body, caller);
          }).then(function (result: Json): void {
            if (result.ok !== true) {
              self.sendRefusal(res, codes.codeOf(result) ||
                'STS-AGENT-0831', result.errors);
              log.debug("Leaving the management API agent client tokens " +
                "endpoint. Refused.");
              return;
            }
            self.sendJson(res, HttpStatus.OK, { ok: true,
              tokens: result.tokens, people: result.people,
              more: result.more });
            log.debug("Leaving the management API agent client tokens " +
              "endpoint.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0831') + 'agents: the tokens of ' +
              'a client could not be counted: ' + ((e && e.message) || e));
            self.sendRefusal(res, 'STS-AGENT-0831',
              ['The tokens of that client could not be counted.']);
            log.debug("Leaving the management API agent client tokens " +
              "endpoint. Failed.");
          });
        } },

      { method: 'POST', path: BASE + '/agents/verifyCard',
        tag: 'Directory', operationId: 'verifyAgentCard',
        mirrors: 'POST /admin/agents',
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API agent card check.");
          const body = parseBody(req) || {};
          return Promise.resolve().then(function (): Promise<Json> {
            const barred = self.deps.administration().decide({
              kind: 'agent-card', id: String(body.platform || '').trim(),
              act: 'verify', relations: [], state: [],
              caller: self.deps.administration().fromManagement(req, res) });
            if (barred) {
              return Promise.resolve(barred);
            }
            let card: Json = null;
            try {
              card = JSON.parse(String(body.card || ''));
            } catch (e) {
              // Judged as a card that is no JSON object.
              log.debug("Caught in the management API agent card check: " +
                ((e && (e as Error).message) || e));
            }
            return require('../a2a/agent_cards').verify(card,
              String(body.platform || '').trim());
          }).then(function (result: Json): void {
            if (result.ok !== true) {
              const code = codes.codeOf(result) || 'STS-A2A-0008';
              // error-code: none — the check's own, marked by sendRefusal()
              self.sendRefusal(res, code, result.errors);
            } else {
              self.sendJson(res, HttpStatus.OK, result);
            }
            log.debug("Leaving the management API agent card check.");
          });
        } },

      { method: 'GET', path: BASE + '/agent-operations',
        tag: 'Directory', operationId: 'getAgentOperations',
        mirrors: 'GET /admin/agents',
        parameters: [
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256 },
            description: 'Only those with this text in their name, without ' +
              'case.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1 },
            description: 'Which page to return, clamped.' },
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1,
              maximum: CommonProperties.AGENT_PAGE_MAX, examples: [50] },
            description: 'Rows per page. Defaults to ' +
              CommonProperties.AGENT_PAGE_DEFAULT + ' and is capped at ' +
              CommonProperties.AGENT_PAGE_MAX + '.' }
        ],
        handler: function (req, res): void {
          log.debug("Entering the management API agent operations endpoint.");
          let page: Json = null;
          try {
            page = self.operationsPage(req.query || {});
          } catch (e) {
            log.error(codes.tag('STS-AGENT-0832') + 'agents: what the realm ' +
              'says of operations could not be read: ' +
              ((e && (e as Error).message) || e));
          }
          if (page) {
            self.sendJson(res, HttpStatus.OK, page);
          } else {
            codes.mark(res, 'STS-AGENT-0832');
            self.sendJson(res, HttpStatus.SERVICE_UNAVAILABLE, { ok: false,
              errors: ['The operations of this realm could not be read.'] });
          }
          log.debug("Leaving the management API agent operations endpoint.");
        } },

      { method: 'GET', path: BASE + '/agents/new',
        tag: 'Directory', operationId: 'getNewAgentForm',
        mirrors: 'GET /admin/agents/new',
        handler: function (_req, res): void {
          log.debug("Entering the management API new-agent endpoint.");
          self.sendJson(res, HttpStatus.OK, {
            createFields: CreateForms.fieldsOf('agents') });
          log.debug("Leaving the management API new-agent endpoint.");
        } },

      ApiRows.actions({ method: 'POST', route: BASE + '/agents/:action',
        tag: 'Directory',
        mirrors: 'POST /admin/agents and POST /admin/agents/new',
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API agents action.");
          const body = AgentsApi.withoutBlanks(parseBody(req) || {});
          const action = String(req.params.action || '');
          // THE CALLER is the subject of the token the gate verified,
          // never the body's (#1579). The register asks the policy.
          const caller = self.deps.administration()
            .fromManagement(req, res);
          const register = self.deps.loadAgents();
          if (names.indexOf(action) < 0) {
            codes.mark(res, 'STS-AGENT-0003');
            self.sendJson(res, HttpStatus.BAD_REQUEST, { ok: false, errors: [
              'Unknown action "' + action.slice(0, 64) +
              '". The actions are: ' +
              // A route of its own, which changes nothing.
              names.concat('clientTokens', 'verifyCard')
                .join(', ') + '.'] });
            log.debug("Leaving the management API agents action. Unknown.");
            return Promise.resolve();
          }
          return Promise.resolve().then(function (): Json {
            return register.act(action, body, caller);
          }).then(function (result: Json): void {
            if (!result || result.ok !== true) {
              const code = codes.codeOf(result) || 'STS-AGENT-0006';
              if (NOT_THIS_ACTOR.indexOf(code) >= 0) {
                const actor = String(caller.name || '');
                self.note(actor, action, code,
                  String((result.errors && result.errors[0]) || ''),
                  String(body.id || ''));
              }
              // An agent in quarantine is nobody's to change but an
              // administrator's, who is told its state.
              self.sendRefusal(res, code, (result && result.errors) ||
                ['The agent could not be stored.'],
              code === QUARANTINE_CODE &&
                caller.standing.indexOf('administrator') < 0);
              log.debug("Leaving the management API agents action. " +
                "Refused.");
              return;
            }
            self.sendJson(res, HttpStatus.OK, {
              ok: true,
              message: String(result.message || ''),
              agent: result.agent
            });
            log.debug("Leaving the management API agents action. Done.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0006') + 'agents: the ' +
              action + ' act threw: ' + ((e && e.message) || e));
            codes.mark(res, 'STS-AGENT-0006');
            self.sendJson(res, HttpStatus.SERVICE_UNAVAILABLE,
              { ok: false,
                errors: ['The agent could not be stored.'] });
            log.debug("Leaving the management API agents action. Threw.");
          });
        },
        actions: names.map(function (action: string): Json {
          return { action: action, operationId: OPERATION[action] };
        }) })
    ];
    log.debug("Leaving AgentsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AgentsApi>(
  'mgmt-api/agents_api',
  () => new AgentsApi(AgentsApi.defaultDeps()),
  AgentsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The agent operations of `/admin-api` (#3028), mirroring Directory →
 * Agents. It registers no route: the management API spreads `ROUTES`
 * into its table.
 *
 * @namespace
 */
export = {
  AgentsApi: AgentsApi,
  installInstance: (instance: AgentsApi): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
