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
//   * `POST /admin-api/agents/<action>` — `create`, `update`, `activate`,
//     `suspend`, `resume`, `restrict`, `expire`, `revoke`, `terminate`,
//     `quarantine`, `releaseQuarantine`, `askSponsor`,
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
// A presented token with admin:write is a realm administrator, including
// one who is also an operator. A presented token without admin:write is
// admitted here only when its subject is the owner or an operator of the
// named agent, and that caller is not an administrator. Create, and an
// act on an agent that person does not hold, stay refused. The management
// API's own gate checks scopes only when the mode checks them, and
// development's open API does not. A request that presents no token stays
// that open API and is not an administrator. A token the gate already
// verified is read from `res.locals.apiCaller.scopes`. A token the gate
// did not look at is verified here, against this realm's key and then the
// default realm's, so a service-wide token under a realm prefix is the
// same caller.
// ---------------------------------------------------------------------------

import ApiRows = require('../common/api_rows');
import AgentCaller = require('./agent_caller');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import realms = require('../common/realms');
import CommonProperties = require('../common/properties');

type Json = any;

interface AgentsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  realms: typeof realms;
  verifyOwnJws: typeof helpers.verifyOwnJws;
  // The register, lazily: it is asked when the routes are built and
  // inside a handler, not at this module's load.
  loadAgents(): Json;
}

const NEEDS_WRITE = 'This operation needs admin:write.';
const WRITE_CODE = 'STS-AGENT-0071';

// The register's refusals that are about WHO asked, which are audited as
// the door's own are: an agent, an operator, a steward binding a credential
// that is not theirs, and anybody binding this service's own application.
const NOT_THIS_ACTOR = Object.freeze(['STS-AGENT-0004', 'STS-AGENT-0064',
  'STS-AGENT-0370', 'STS-AGENT-0371', 'STS-AGENT-0514']);

// Refused to an owner and an operator of an agent in quarantine.
const QUARANTINE_CODE = 'STS-AGENT-0700';

// The one act that is a security administrator's (`security_operations.ts`),
// with the scope the gate asks for it. No owner and no operator has it.
const POLICY_ACT = 'setApprovalPolicy';
const POLICY_SCOPE = 'admin:security';
const NEEDS_SECURITY = 'This operation needs admin:security.';

const BASE = '/admin-api';

const OPERATION: Record<string, string> = {
  create: 'createAgent',
  update: 'updateAgent',
  activate: 'activateAgent',
  suspend: 'suspendAgent',
  resume: 'resumeAgent',
  restrict: 'restrictAgent',
  expire: 'expireAgent',
  revoke: 'revokeAgent',
  terminate: 'terminateAgent',
  quarantine: 'quarantineAgent',
  releaseQuarantine: 'releaseAgentQuarantine',
  askSponsor: 'askAgentSponsor',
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
  setApprovalPolicy: 'setAgentApprovalPolicy'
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
      realms: realms,
      verifyOwnJws: helpers.verifyOwnJws,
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
   * The failure answer for a code. 0005 is 404, 0006 and 0373 are 503,
   * and every other refusal is 400. The code stays on the response; the
   * JSON does not carry it.
   *
   * @param res - the response
   * @param code - the error code
   * @param errors - the sentences
   */
  sendRefusal(res: Json, code: string, errors: string[]): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentsApi.sendRefusal(). " + code);
    // error-code: none — the act's own code, read off the result
    codes.mark(res, code);
    const body = { ok: false, errors: errors };
    if (code === 'STS-AGENT-0005') {
      this.sendJson(res, 404, body);
    } else if (code === 'STS-AGENT-0006' || code === 'STS-AGENT-0373') {
      this.sendJson(res, 503, body);
    } else {
      this.sendJson(res, 400, body);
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
  note(actor: string, action: string, code: string = WRITE_CODE,
      summary: string = NEEDS_WRITE, agent: string = ''): void {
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
   * Refuses a presented token that does not carry the act's scope. The
   * code is marked and audited, and is not in the JSON.
   *
   * @param res - the response
   * @param action - the act that was asked for
   * @param actor - the caller
   * @returns nothing
   */
  refuseWrite(res: Json, action: string, actor: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentsApi.refuseWrite().");
    const policy = action === POLICY_ACT;
    // Whoever holds the agent is told that its state refused them, and not
    // that they do not hold it.
    const held = policy ? null : (res.locals || {}).agentQuarantine;
    const code = policy ? 'STS-AGENT-0514' :
      (held ? QUARANTINE_CODE : WRITE_CODE);
    const sentence = policy ? NEEDS_SECURITY :
      (held ? String(held.errors[0]) : NEEDS_WRITE);
    this.note(actor, action, code, sentence);
    codes.mark(res, code);
    // error-code: none — marked above
    this.sendJson(res, 403, { ok: false, errors: [sentence] });
    log.debug("Leaving AgentsApi.refuseWrite().");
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
    log.debug("Entering AgentsApi.presentedToken().");
    const headers = (req && req.headers) || {};
    const said = String(headers.authorization ||
      headers.Authorization || '');
    const matched = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(said);
    const token = matched ? matched[2].trim() : '';
    log.debug("Leaving AgentsApi.presentedToken(). " +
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
    log.debug("Entering AgentsApi.verifiedClaims().");
    try {
      const claims = verifyOwnJws(token);
      log.debug("Leaving AgentsApi.verifiedClaims(). This realm.");
      return claims;
    } catch (e) {
      // The ambient key did not verify it. The default realm's key
      // is a different signature, not a second error to the caller.
      log.debug("Caught in AgentsApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    try {
      const claims = realmTable.run(
        realmTable.get(realmTable.DEFAULT_ID), function (): Json {
          return verifyOwnJws(token);
        });
      log.debug("Leaving AgentsApi.verifiedClaims(). " +
        "The default realm.");
      return claims;
    } catch (e) {
      // Neither key verified it. The act is refused, not retried.
      log.debug("Caught in AgentsApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentsApi.verifiedClaims(). None.");
    return null;
  }

  /**
   * A name for the audit row: the caller's name or client id, never
   * a field of the body.
   *
   * @param caller - the gate's caller, if it set one
   * @param claims - the verified claims, if this door verified them
   * @returns the name, or empty
   */
  callerLabel(caller: Json, claims: Json | null): string {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.callerLabel().");
    let name = '';
    if (claims) {
      name = String(claims.username || claims.client_id || '').trim();
    } else if (caller) {
      name = String(caller.name || caller.clientId || '').trim();
    }
    log.debug("Leaving AgentsApi.callerLabel().");
    return name.slice(0, 256);
  }

  /**
   * Whether the subject holds this agent, as owner or operator, directly
   * or through a group. Create is never that. A missing id and a register
   * that cannot be read are not. The answer fails closed.
   *
   * @param action - the act
   * @param body - the body; `id` is the agent, as the register reads it
   * @param name - the token's subject
   * @param req - the request
   * @param res - the response, which holds the gate's caller
   * @returns whether that person holds the named agent, and the
   *   access-control policy lets them do this to it
   */
  relates(action: string, body: Json, name: string, req: Json,
      res: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.relates().");
    const id = String((body && body.id) || '').trim();
    const yes = action !== 'create' && !!id && id.length <= 128 &&
      require('../common/ownership').owns(name, 'agent', id) === true &&
      this.permitted(action, id, req, res);
    log.debug("Leaving AgentsApi.relates(). " + yes);
    return yes;
  }

  // The policy's answer about this act on this agent. The gate asks it too,
  // where it checks scopes; a deputy, who has a relation at all times and
  // rights at some, is judged here in every mode.
  private permitted(action: string, id: string, req: Json,
      res: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.permitted(). " + action);
    const administration = require('../common/agent_administration');
    const caller = administration.fromManagement(req, res);
    const facts = administration.objectFacts(caller, 'agent', id);
    const refused = administration.decide({ kind: 'agent', id: id,
      act: action, caller: caller, relations: facts.relations,
      state: facts.state });
    if (refused && res.locals &&
        this.deps.errorCodes.codeOf(refused) === QUARANTINE_CODE) {
      res.locals.agentQuarantine = refused;
    }
    log.debug("Leaving AgentsApi.permitted(). " + !refused);
    return !refused;
  }

  /**
   * Whether this write may proceed, and whether the caller is a
   * realm administrator.
   *
   * admin:write is an administrator, before the owner is considered.
   * A token without it is admitted only when it carries owner:write
   * and the subject is the owner or an operator of the named agent:
   * a steward, who is not an administrator. No list and no token is
   * development's open API, and is not an administrator. The response is
   * already sent when this returns false.
   *
   * @param req - the request
   * @param res - the response
   * @param action - the act
   * @param body - the body
   * @returns whether to act, the claims this door verified, and the
   *   administrator flag
   */
  writeAdmitted(req: Json, res: Json, action: string, body: Json):
      { ok: boolean, claims: Json | null, administrator: boolean } {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.writeAdmitted().");
    const caller = res.locals && res.locals.apiCaller;
    const asked = String(action || '');
    const policy = asked === POLICY_ACT;
    const wanted = policy ? POLICY_SCOPE : 'admin:write';
    if (caller && Array.isArray(caller.scopes)) {
      if (caller.scopes.indexOf(wanted) >= 0) {
        log.debug("Leaving AgentsApi.writeAdmitted(). The gate's token.");
        return { ok: true, claims: null, administrator: true };
      }
      if (!policy && caller.kind !== 'application' &&
          caller.scopes.indexOf('owner:write') >= 0 &&
          this.relates(asked, body, caller.name, req, res)) {
        log.debug("Leaving AgentsApi.writeAdmitted(). Holds it.");
        return { ok: true, claims: null, administrator: false };
      }
      this.refuseWrite(res, asked, this.callerLabel(caller, null));
      log.debug("Leaving AgentsApi.writeAdmitted(). Refused.");
      return { ok: false, claims: null, administrator: false };
    }
    const token = this.presentedToken(req);
    if (!token) {
      log.debug("Leaving AgentsApi.writeAdmitted(). No token.");
      return { ok: true, claims: null, administrator: false };
    }
    const claims = this.verifiedClaims(token);
    if (!claims) {
      this.refuseWrite(res, asked, '');
      log.debug("Leaving AgentsApi.writeAdmitted(). Unverified.");
      return { ok: false, claims: null, administrator: false };
    }
    const scopes = String(claims.scope || '').split(/\s+/).filter(Boolean);
    const username = String(claims.username || '').trim();
    if (scopes.indexOf(wanted) >= 0) {
      log.debug("Leaving AgentsApi.writeAdmitted(). Verified.");
      return { ok: true, claims: claims, administrator: true };
    }
    if (!policy && username && scopes.indexOf('owner:write') >= 0 &&
        this.relates(asked, body, username, req, res)) {
      log.debug("Leaving AgentsApi.writeAdmitted(). Holds it.");
      return { ok: true, claims: claims, administrator: false };
    }
    this.refuseWrite(res, asked, this.callerLabel(null, claims));
    log.debug("Leaving AgentsApi.writeAdmitted(). No admin:write.");
    return { ok: false, claims: null, administrator: false };
  }

  /**
   * The actor the register sees.
   *
   * Claims this door verified are the caller: client_credentials
   * carries no username, so the name is the client id. The client id
   * is passed only for the register's credential check. The gate's
   * caller is used when the gate already verified the token, and when
   * development presented none.
   *
   * @param caller - the gate's caller
   * @param claims - the claims this door verified, or null
   * @param administrator - whether the token carries admin:write
   * @param presented - the claims the gate verified, or null
   * @returns the actor
   */
  actorOf(caller: Json, claims: Json | null,
      administrator: boolean, presented: Json = null): Json {
    const { log } = this.deps;
    log.debug("Entering AgentsApi.actorOf().");
    const admin = administrator === true;
    // Admitted without admin:write, on a token: `writeAdmitted()` let it in
    // as the agent's owner or operator. No token at all is development.
    const steward = !admin && !!(claims || (caller &&
      Array.isArray(caller.scopes)));
    const parties = AgentCaller.partiesOf(claims || presented);
    if (claims) {
      const clientId = String(claims.client_id || '').trim().slice(0, 256);
      const sub = String(claims.sub || '').trim().slice(0, 256);
      const username = String(claims.username || '').trim();
      const application = sub === clientId ||
        sub.indexOf('urn:sts:client:') === 0;
      const actor = {
        name: (username || clientId).slice(0, 256),
        kind: application ? 'application' : 'person',
        sub: sub,
        clientId: clientId,
        administrator: admin,
        steward: steward,
        parties: parties
      };
      log.debug("Leaving AgentsApi.actorOf(). From the token.");
      return actor;
    }
    const actor = {
      name: String((caller && caller.name) || ''),
      kind: String((caller && caller.kind) || ''),
      sub: String((caller && caller.sub) || ''),
      clientId: String((caller && caller.clientId) || ''),
      administrator: admin,
      steward: steward,
      parties: parties
    };
    log.debug("Leaving AgentsApi.actorOf(). From the caller.");
    return actor;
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
              self.sendJson(res, 404, {
                found: false,
                agent: null,
                errors: view.errors || ['No such agent.']
              });
              log.debug("Leaving the management API agents endpoint. " +
                "Missing.");
              return;
            }
            if (view.kind === 'one') {
              self.sendJson(res, 200, {
                found: true,
                agent: view.agent
              });
              log.debug("Leaving the management API agents endpoint. One.");
              return;
            }
            self.sendJson(res, 200, {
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
            self.sendJson(res, 503, { ok: false, errors: [
              'The agent could not be stored.'] });
            log.debug("Leaving the management API agents endpoint. Failed.");
          });
        } },

      ApiRows.actions({ method: 'POST', route: BASE + '/agents/:action',
        tag: 'Directory', mirrors: 'POST /admin/agents',
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API agents action.");
          const body = parseBody(req) || {};
          const action = String(req.params.action || '');
          // admin:write is an administrator. A token without it is
          // admitted only for that agent's owner or an operator.
          // No token is development, and is not an administrator.
          const admitted = self.writeAdmitted(req, res, action, body);
          if (!admitted.ok) {
            log.debug("Leaving the management API agents action. " +
              "No admin:write.");
            return Promise.resolve();
          }
          // THE CALLER is the subject of the token the gate verified,
          // never the body's (#1579). The client id is read only to
          // match a stored OAuth credential.
          const caller = res.locals && res.locals.apiCaller;
          const actor = self.actorOf(caller, admitted.claims,
            admitted.administrator,
            (res.locals && res.locals.apiTokenClaims) || null);
          const register = self.deps.loadAgents();
          if (names.indexOf(action) < 0) {
            codes.mark(res, 'STS-AGENT-0003');
            self.sendJson(res, 400, { ok: false, errors: [
              'Unknown action "' + action.slice(0, 64) +
              '". The actions are: ' + names.join(', ') + '.'] });
            log.debug("Leaving the management API agents action. Unknown.");
            return Promise.resolve();
          }
          return Promise.resolve().then(function (): Json {
            return register.act(action, body, actor);
          }).then(function (result: Json): void {
            if (!result || result.ok !== true) {
              const code = codes.codeOf(result) || 'STS-AGENT-0006';
              if (NOT_THIS_ACTOR.indexOf(code) >= 0) {
                self.note(actor.name, action, code,
                  String((result.errors && result.errors[0]) || ''),
                  String(body.id || ''));
              }
              self.sendRefusal(res, code, (result && result.errors) ||
                ['The agent could not be stored.']);
              log.debug("Leaving the management API agents action. " +
                "Refused.");
              return;
            }
            self.sendJson(res, 200, {
              ok: true,
              message: String(result.message || ''),
              agent: result.agent
            });
            log.debug("Leaving the management API agents action. Done.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0006') + 'agents: the ' +
              action + ' act threw: ' + ((e && e.message) || e));
            codes.mark(res, 'STS-AGENT-0006');
            self.sendJson(res, 503, { ok: false, errors: [
              'The agent could not be stored.'] });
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
