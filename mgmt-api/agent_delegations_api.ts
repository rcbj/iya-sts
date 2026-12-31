// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegations_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-delegations` (#3028, sections 6 and 7).
//
//   * `GET /admin-api/agent-delegations?relationship=<id>` — one
//     relationship, whatever its status, with what an administrator's page
//     draws of it: the chain above it, what was passed on from it, its open
//     sessions, the requests waiting on it and its standing approvals.
//   * `GET /admin-api/agent-delegations` — one page of the relationships of
//     the `agent` and the `person` named, in a `state`. With neither named,
//     the newest. No act returns the whole register, and none reads it: the
//     page is the delegation index's (`common/agent_delegation_index.ts`).
//   * `POST /admin-api/agent-delegations/<action>` — `grant`,
//     `suspend`, `resume`, `revoke`. Resume and revoke take the
//     relationship id. An agent id is not that id. The last three take a
//     `reason`, which is text somebody typed: it is bounded here, kept in
//     the history and on the audit row, and decides nothing.
//
// WHO MAY is the access-control policy's (`agent_door.ts`). The caller
// is the subject of the presented token. The delegator, the delegate and the sponsor stay in
// the body. What the delegator holds is the engine's to find out;
// `heldScopes` in the body only takes away. The engine's `authority` is
// forwarded
// and is false: a relationship is not a grant of authority.
//
// This module registers nothing at load. `registerRoutes(app)` is what
// a later composition-root change calls. The paths are the realm's
// paths after the prefix has been stripped.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');
import ApiRows = require('../common/api_rows');
import CommonProperties = require('../common/properties');

type Json = any;

interface AgentDelegationsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  // The engine, lazily: requiring it while this module loads would
  // ask the slot before a composition root had a chance to install.
  loadDelegations(): Json;
  // The register, lazily for the same reason.
  loadAgents(): Json;
  // What else the page of one relationship is drawn from, lazily too.
  loadSessions(): Json;
  // A session with the agents it came through.
  actingIn(session: Json): Json;
  loadApprovals(): Json;
  loadStanding(): Json;
  // The entry a name is, or ''.
  dnOf(name: string): string;
  // The first people whose username has a text in it, and whether more do.
  peopleNamed(text: string): Promise<{ people: Json[], more: boolean }>;
}

const UNKNOWN_CODE = 'STS-AGENT-0180';
const STORE_CODE = 'STS-AGENT-0181';
const NAME_CODE = 'STS-AGENT-0182';
const UNREADABLE_CODE = 'STS-AGENT-0330';
const UNREAD_GROUP_CODE = 'STS-AGENT-0746';
const REASON_CODE = 'STS-AGENT-0741';
const STORE = 'The delegation could not be stored.';
const NAME = 'Name the relationship.';
const REASONED = ['suspend', 'resume', 'revoke'];
// The most relationships, and standing approvals, on the page of one.
const PART_MAX = 50;
// The most agents whose name matches a search that are looked under.
const NAMED_MAX = 50;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const ACTIONS = ['grant', 'suspend', 'resume', 'complete', 'revoke'];

const BASE = '/admin-api/agent-delegations';

const Q = 'Only relationships that name an agent with this text in its name ' +
  'or id, or a person with it in their username, on any side. Of the people ' +
  'the first ten are looked for, by three characters or more, and a whole ' +
  'username always. On its own, the id of one relationship finds that one.';

/**
 * Grant, suspend, resume, revoke and read for one delegation
 * relationship (#3028).
 */
class AgentDelegationsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, audit, realms,
   *   the verifier and a loader of the engine
   */
  constructor(private readonly deps: AgentDelegationsApiDeps) {
    deps.log.debug("Entering AgentDelegationsApi.constructor().");
    deps.log.debug("Leaving AgentDelegationsApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentDelegationsApiDeps {
    helpers.log.debug("Entering AgentDelegationsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentDelegationsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadDelegations: function (): Json {
        return require('../common/agent_delegations');
      },
      loadAgents: function (): Json {
        return require('../common/agents');
      },
      loadSessions: function (): Json {
        return require('../common/agent_sessions');
      },
      actingIn: function (session: Json): Json {
        return require('./agent_sessions_api').actingIn(session);
      },
      loadApprovals: function (): Json {
        return require('../common/agent_approvals');
      },
      loadStanding: function (): Json {
        return require('../common/agent_standing');
      },
      dnOf: function (name: string): string {
        const facts = require('../common/credentials')
          .delegationFactsFor(name);
        return facts && facts.found ? String(facts.dn) : '';
      },
      peopleNamed: function (text: string): Promise<Json> {
        return require('../ldap/ldap_server').delegateCandidates(text,
          { everybody: true });
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentDelegationsApi): void {
    helpers.log.debug("Entering AgentDelegationsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentDelegationsApi.wire().");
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
    log.debug("Entering AgentDelegationsApi.sendJson(). status=" +
      status);
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentDelegationsApi.sendJson().");
  }

  /**
   * The failure answer. The code stays on the response; the JSON does
   * not carry it.
   *
   * @param res - the response
   * @param code - the error code
   * @param errors - the sentences
   * @param status - the HTTP status
   */
  sendRefusal(res: Json, code: string, errors: string[],
      status: number): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDelegationsApi.sendRefusal(). " + code);
    // error-code: none — the act's own code, read off the result
    codes.mark(res, code);
    this.sendJson(res, status, { ok: false, errors: errors });
    log.debug("Leaving AgentDelegationsApi.sendRefusal().");
  }

  /**
   * The id a suspend, resume or revoke names. Empty is missing.
   *
   * @param body - the parsed body
   * @returns the relationship id, or empty
   */
  relationshipId(body: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.relationshipId().");
    const id = String((body && (body.id || body.relationship)) || '')
      .trim();
    log.debug("Leaving AgentDelegationsApi.relationshipId().");
    return id;
  }

  // The display names of the agents some rows name, by urn.
  private namesIn(rows: Json[]): Record<string, string> {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.namesIn().");
    const agents = this.deps.loadAgents();
    const out: Record<string, string> = {};
    rows.forEach(function (row) {
      [row.delegator, row.delegate].forEach(function (name: string): void {
        if (out[name] !== undefined || !/^urn:uuid:/i.test(name)) {
          return;
        }
        const found = agents.list({ agent: name.slice(9) });
        out[name] = found && found.agent ?
          String(found.agent.displayName || '') : '';
      });
    });
    log.debug("Leaving AgentDelegationsApi.namesIn().");
    return out;
  }

  // Relationships as a list draws them.
  private summaries(rows: Json[]): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.summaries().");
    const engine = this.deps.loadDelegations();
    const names = this.namesIn(rows);
    log.debug("Leaving AgentDelegationsApi.summaries(). " + rows.length);
    return rows.map(function (row) {
      return { id: row.id, delegator: row.delegator,
        delegatorName: names[row.delegator] || '', delegate: row.delegate,
        delegateName: names[row.delegate] || '', sponsor: row.sponsor,
        state: engine.stateOf(row), operations: row.operations.slice(),
        expiresAt: row.expiresAt };
    });
  }

  // Whom a search is for: the agents with the text in their name or id, the
  // person of that username, and the first people with it in theirs.
  private async among(q: string): Promise<{ names: string[],
                                            more: boolean }> {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.among().");
    const found = this.deps.loadAgents().list({ q: q, per: NAMED_MAX });
    const exact = this.deps.dnOf(q);
    const people = await this.deps.peopleNamed(q);
    const names = (found.agents || []).map((one: Json) => 'urn:uuid:' +
      one.id).concat(exact ? [exact] : [],
      people.people.map((one: Json) => String(one.dn)));
    log.debug("Leaving AgentDelegationsApi.among(). " + names.length);
    return { names: names, more: people.more === true ||
      Number(found.matched) > NAMED_MAX };
  }

  /**
   * One page of the relationships.
   *
   * @param query - `q`, `agent`, `person`, `state`, `page` and `per`
   * @returns a promise of `{ ok: true, filter, relationships, more, paging }`,
   *   or of a refusal when the register cannot be read
   */
  async pageOf(query: Json): Promise<Json> {
    const { log, dnOf } = this.deps;
    log.debug("Entering AgentDelegationsApi.pageOf().");
    const engine = this.deps.loadDelegations();
    const agents = this.deps.loadAgents();
    const text = function (name: string): string {
      return String(query[name] || '').trim();
    };
    const agent = text('agent');
    const person = text('person');
    const q = text('q');
    const filter = { q: q, agent: agent, person: person,
                     state: text('state') };
    const cut = agents.pageOf(query, Infinity);
    // A name that is nobody's matches nothing, never everything.
    const who = person && person.indexOf(',') < 0 ? dnOf(person) : person;
    // On its own, the id of one is that one.
    const named = UUID.test(q) && !agent && !person && !filter.state
      ? engine.read(q) : null;
    const among = q && !(named && named.ok === true) ? await this.among(q)
      : null;
    const found = named && named.ok === true ?
      { ok: true, relationships: [named.relationship], total: 1,
        more: false } :
      person && !who ?
        { ok: true, relationships: [], total: 0, more: false } :
        engine.page({ agent: UUID.test(agent) ? 'urn:uuid:' + agent : agent,
                      person: who, state: filter.state,
                      among: among ? among.names : undefined },
                    cut.offset, cut.perPage);
    if (found.ok !== true) {
      log.debug("Leaving AgentDelegationsApi.pageOf(). Refused.");
      return found;
    }
    log.debug("Leaving AgentDelegationsApi.pageOf(). " + found.total);
    return { ok: true, authority: false, filter: filter,
      relationships: this.summaries(found.relationships),
      more: found.more || !!among && among.more,
      // The offset is this module's, and JSON leaves out what is undefined.
      paging: Object.assign(agents.pageOf(query, found.total),
                            { noun: '', offset: undefined }) };
  }

  /**
   * One list's place in the answer about one relationship: which rows of it,
   * and its paging. `AgentHostsApi.cut()`'s shape.
   *
   * @param query - the request's query, for `per`
   * @param param - the parameter that moves it
   * @param total - how many rows it has
   * @returns `{ offset, limit, paging }`
   */
  private cut(query: Json, param: string, total: number): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.cut(). " + param);
    const of = this.deps.loadAgents().pageOf({ page: query[param],
      per: query.per }, total);
    log.debug("Leaving AgentDelegationsApi.cut().");
    // JSON leaves out what is undefined: the offset is this module's.
    return { offset: of.offset, limit: of.perPage, paging: Object.assign({},
      of, { param: param, noun: '', offset: undefined }) };
  }

  /**
   * Whether the answer about one relationship pages its open sessions and
   * the transactions waiting on it. Only where one of their parameters, or
   * `per`, was asked: an answer to a caller who asked none is all of them,
   * as it was before they paged (rcbj, 2026-12-30).
   *
   * @param query - the request's query
   * @returns whether they page
   */
  static pagesParts(query: Json): boolean {
    helpers.log.debug("Entering AgentDelegationsApi.pagesParts().");
    const out = ['sessionsPage', 'waitingPage', 'per'].some(
      (name) => query[name] !== undefined && query[name] !== '');
    helpers.log.debug("Leaving AgentDelegationsApi.pagesParts(). " + out);
    return out;
  }

  /**
   * One relationship, with what is above it, under it and open on it.
   *
   * @param id - the relationship id
   * @param query - optional; `onwardPage`, `sessionsPage`, `waitingPage`
   *   and `per`
   * @returns the answer, or a refusal
   */
  oneOf(id: string, query: Json = {}): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.oneOf().");
    const engine = this.deps.loadDelegations();
    const result = engine.read(id);
    if (!result || result.ok !== true) {
      log.debug("Leaving AgentDelegationsApi.oneOf(). Refused.");
      return result;
    }
    // What was passed on is read from the index a page at a time: the first
    // read asks one row for the total, the second the page.
    const counted = engine.page({ parent: id }, 0, 1);
    if (counted.ok !== true) {
      log.debug("Leaving AgentDelegationsApi.oneOf(). Uncounted.");
      return counted;
    }
    // It paged before as its newest PART_MAX, which is the default page.
    const onwardCut = this.cut(query, 'onwardPage', counted.total);
    const onward = engine.page({ parent: id }, onwardCut.offset,
                               onwardCut.limit);
    if (onward.ok !== true) {
      log.debug("Leaving AgentDelegationsApi.oneOf(). Unreadable.");
      return onward;
    }
    // The row is what was granted; this is what a use would be given now,
    // and null when a use would be refused.
    const now = engine.liveById(id);
    const chain = engine.chainOf(id);
    const sessions = this.deps.loadSessions().openOn(id);
    const waiting = this.deps.loadApprovals().waitingOn(id);
    const paged = AgentDelegationsApi.pagesParts(query);
    const sessionsCut = this.cut(query, 'sessionsPage', sessions.length);
    const waitingCut = this.cut(query, 'waitingPage', waiting.length);
    const part = function (rows: Json[], cut: Json): Json[] {
      log.debug("Entering part().");
      log.debug("Leaving part().");
      return paged ? rows.slice(cut.offset, cut.offset + cut.limit) : rows;
    };
    log.debug("Leaving AgentDelegationsApi.oneOf().");
    return Object.assign({
      ok: true,
      authority: result.authority,
      relationship: result.relationship,
      passesOn: now && now.ok === true ? {
        scopes: now.relationship.scopes,
        operations: now.relationship.operations,
        audiences: now.relationship.audiences,
        resources: now.relationship.resources } : null,
      state: engine.stateOf(result.relationship),
      chain: chain && chain.ok === true ?
        this.summaries(chain.rows.slice().reverse()) : null,
      onward: this.summaries(onward.relationships),
      onwardTotal: onward.total,
      onwardPaging: onwardCut.paging,
      sessions: part(sessions, sessionsCut).map(this.deps.actingIn),
      waiting: part(waiting, waitingCut).map(
        function (one: Json): Json {
          return { id: one.id, operation: one.operation,
            resource: one.resource, at: one.at, expiresAt: one.expiresAt };
        }),
      standing: this.deps.loadStanding().listOf(id).slice(0, PART_MAX)
        .map(function (one: Json): Json {
          return { id: one.id, state: one.state, operation: one.operation,
            resource: one.resource, chosenBy: one.chosenBy, runs: one.runs,
            maxRuns: one.maxRuns, endsAt: one.endsAt };
        })
    }, paged ? { sessionsPaging: sessionsCut.paging,
                 waitingPaging: waitingCut.paging } : {});
  }

  /**
   * Runs one act. Grant is given the body unchanged, complete the id and the
   * operations, and the others the relationship id only.
   *
   * @param action - grant, suspend, resume, complete or revoke
   * @param body - the parsed body
   * @param actor - the caller, for the history and the audit row; never a
   *   field of the body
   * @param reason - why, as the caller typed it
   * @returns the engine's answer, or a promise of it
   */
  perform(action: string, body: Json, actor: string,
          reason = ''): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.perform(). " + action);
    const engine = this.deps.loadDelegations();
    const by = { actor: actor, through: 'management', reason: reason };
    let result: Json = null;
    if (action === 'grant') {
      // The register's door, not the engine's: it refuses a restricted
      // delegator and an agent that is not active.
      result = this.deps.loadAgents().delegate(body, by);
    } else if (action === 'suspend') {
      result = engine.suspend(this.relationshipId(body), by);
    } else if (action === 'resume') {
      result = this.deps.loadAgents()
        .resumeDelegation(this.relationshipId(body), by);
    } else if (action === 'complete') {
      result = engine.complete(this.relationshipId(body),
                               body && body.operations, by);
    } else if (action === 'revoke') {
      result = engine.revoke(this.relationshipId(body), by);
    }
    log.debug("Leaving AgentDelegationsApi.perform().");
    return result;
  }

  /**
   * Registers the table on `app`. The composition root calls this;
   * loading the module does not.
   *
   * @param app - the express application
   * @returns nothing
   */
  registerRoutes(app: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentDelegationsApi.registerRoutes().");
    const table = routes;
    for (let i = 0; i < table.length; i++) {
      const row = table[i];
      const method = String(row.method || '').toLowerCase();
      if (method === 'get') {
        app.get(row.path || row.route, row.handler);
      } else if (method === 'post') {
        // A row of actions carries `route`, as the table's does.
        app.post(row.path || row.route, row.handler);
      }
    }
    log.debug("Leaving AgentDelegationsApi.registerRoutes().");
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log, parseBody, errorCodes: codes } = this.deps;
    const self = this;
    log.debug("Entering AgentDelegationsApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentDelegation',
        mirrors: 'GET /admin/agent-delegations',
        parameters: [
          { name: 'relationship', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One relationship, by the id this service ' +
              'assigned. Empty is the list.' },
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256 },
            description: Q },
          { name: 'agent', in: 'query', required: false,
            schema: { type: 'string', maxLength: 1024 },
            description: 'Only relationships that this agent delegates or ' +
              'receives: its id, its urn or its distinguished name.' },
          { name: 'person', in: 'query', required: false,
            schema: { type: 'string', maxLength: 1024 },
            description: 'Only relationships that this person delegated ' +
              'or sponsors, by username or distinguished name. The ' +
              'distinguished name of a group or an application does too.' },
          { name: 'state', in: 'query', required: false,
            schema: { type: 'string', maxLength: 32 },
            description: 'What a relationship is now: active, suspended, ' +
              'expired or revoked. expired is one whose time is over and ' +
              'that nobody revoked. An unknown value matches nothing.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'Which page of the match to return. A page past ' +
              'the end returns the last one.' },
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1,
              maximum: CommonProperties.AGENT_PAGE_MAX, examples: [50] },
            description: 'Rows per page. Defaults to ' +
              CommonProperties.AGENT_PAGE_DEFAULT + ' and is capped at ' +
              CommonProperties.AGENT_PAGE_MAX + '. With relationship, ' +
              'of each list of it that pages.' },
          { name: 'onwardPage', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'With relationship: which page of those passed ' +
              'on from it. A page past the end returns the last one.' },
          { name: 'sessionsPage', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'With relationship: which page of its open ' +
              'sessions. A page past the end returns the last one.' },
          { name: 'waitingPage', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'With relationship: which page of the ' +
              'transactions waiting on it. A page past the end returns ' +
              'the last one.' }
        ],
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API delegation read.");
          return Promise.resolve().then(async function (): Promise<void> {
            const query = (req && req.query) || {};
            const id = String(query.relationship || '').trim();
            const result = id ? self.oneOf(id, query)
              : await self.pageOf(query);
            if (!result || result.ok !== true) {
              const code = codes.codeOf(result) || STORE_CODE;
              const status = code === 'STS-AGENT-0072' ?
                HttpStatus.NOT_FOUND :
                ([STORE_CODE, UNREADABLE_CODE].indexOf(code) >= 0 ?
                  HttpStatus.SERVICE_UNAVAILABLE :
                  HttpStatus.BAD_REQUEST);
              self.sendRefusal(res, code,
                (result && result.errors) || [STORE], status);
              log.debug("Leaving the management API delegation read. " +
                "Missing.");
              return;
            }
            self.sendJson(res, HttpStatus.OK, result);
            log.debug("Leaving the management API delegation read.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0181') +
              'delegations: the read threw: ' +
              ((e && e.message) || e));
            self.sendRefusal(res, STORE_CODE, [STORE],
              HttpStatus.SERVICE_UNAVAILABLE);
            log.debug("Leaving the management API delegation read. " +
              "Failed.");
          });
        } },

      ApiRows.actions({ method: 'POST', route: BASE + '/:action',
        tag: 'Directory', mirrors: 'POST /admin/agent-delegations',
        handler: function (req, res): Promise<void> {
          log.debug("Entering the management API delegation action.");
          const body = parseBody(req) || {};
          const action = String((req.params && req.params.action) || '');
          // Who may is decided before the act is named.
          const caller = self.deps.door.admit(req, res, {
            kind: 'agent-delegation', id: self.relationshipId(body),
            act: action, refusedAs: 'delegation.administration.refused' });
          if (!caller) {
            log.debug("Leaving the management API delegation action. " +
              "Not admitted.");
            return Promise.resolve();
          }
          if (ACTIONS.indexOf(action) < 0) {
            self.sendRefusal(res, UNKNOWN_CODE, [
              'Unknown action "' + action.slice(0, 64) +
              '". The actions are: ' + ACTIONS.join(', ') + '.'
            ], HttpStatus.BAD_REQUEST);
            log.debug("Leaving the management API delegation action. " +
              "Unknown.");
            return Promise.resolve();
          }
          if (action !== 'grant' && !self.relationshipId(body)) {
            self.sendRefusal(res, NAME_CODE, [NAME],
              HttpStatus.BAD_REQUEST);
            log.debug("Leaving the management API delegation action. " +
              "No id.");
            return Promise.resolve();
          }
          const reason = REASONED.indexOf(action) >= 0 ?
            AgentDoor.reasonOf(body) : '';
          if (reason === null) {
            self.sendRefusal(res, REASON_CODE, [AgentDoor.REASON],
              HttpStatus.BAD_REQUEST);
            log.debug("Leaving the management API delegation action. " +
              "Reason.");
            return Promise.resolve();
          }
          const actor = String(caller.name || '');
          return Promise.resolve().then(function (): Json {
            return self.perform(action, body, actor, reason);
          }).then(function (result: Json): void {
            if (!result || result.ok !== true) {
              const code = codes.codeOf(result) || STORE_CODE;
              const status = [STORE_CODE, UNREADABLE_CODE, UNREAD_GROUP_CODE]
                .indexOf(code) >= 0 ?
                HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST;
              self.sendRefusal(res, code,
                (result && result.errors) || [STORE], status);
              log.debug("Leaving the management API delegation " +
                "action. Refused.");
              return;
            }
            self.sendJson(res, HttpStatus.OK, {
              ok: true,
              authority: result.authority,
              relationship: result.relationship
            });
            log.debug("Leaving the management API delegation action. " +
              "Done.");
          }).catch(function (e: Json): void {
            log.error(codes.tag('STS-AGENT-0181') +
              'delegations: the ' + action + ' act threw: ' +
              ((e && e.message) || e));
            self.sendRefusal(res, STORE_CODE, [STORE],
              HttpStatus.SERVICE_UNAVAILABLE);
            log.debug("Leaving the management API delegation action. " +
              "Threw.");
          });
        },
        actions: ACTIONS.map(function (action: string): Json {
          return { action: action,
                   operationId: action + 'AgentDelegation' };
        }) })
    ];
    log.debug("Leaving AgentDelegationsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AgentDelegationsApi>(
  'mgmt-api/agent_delegations_api',
  () => new AgentDelegationsApi(AgentDelegationsApi.defaultDeps()),
  AgentDelegationsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Delegation relationships on `/admin-api` (#3028). Loading this
 * module registers no route. `registerRoutes(app)` does.
 *
 * @namespace
 */
export = {
  AgentDelegationsApi: AgentDelegationsApi,
  installInstance: (instance: AgentDelegationsApi): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  get ROUTES(): Json[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  },
  registerRoutes: (app: Json): void => {
    helpers.log.debug("Entering registerRoutes().");
    slot.get().registerRoutes(app);
    helpers.log.debug("Leaving registerRoutes().");
  }
};
