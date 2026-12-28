// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_sessions_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-sessions` (#3028, section 8): list one execution
// session or the realm's retained sessions, open one, and terminate
// one. Terminating a session does not end its delegation and does not
// end another session that names the same delegation. Ended sessions
// stay in the list. A missing id is a refusal. `live` is not taken
// from the body.
//
//   * `GET /admin-api/agent-sessions` — the realm's retained sessions,
//     ended ones included. `?session=<id>` is one session. Empty is
//     the list. A repeated `session` is refused, not the list.
//   * `POST /admin-api/agent-sessions/open` — one live session. The
//     body is `agentId`, `delegationId` and `audience`.
//   * `POST /admin-api/agent-sessions/terminate` — end that id only.
//     The body is `id`.
//
// WHO MAY is the access-control policy's, asked through `agent_door.ts` on
// the two writes. GET is a read, which the management API's gate decides.
//
// The composition root builds this module before `admin_api`, and
// that API spreads `ROUTES`. `registerRoutes` walks the same table.
// A successful JSON answer on a path the OpenAPI document does not
// list is replaced with 500, so the operations also exist in
// `models/api/management.tsp`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import ClosedSets = require('../common/closed_sets');
import HttpStatus = require('../common/http_status');
import AgentDoor = require('./agent_door');

type Json = any;

interface AgentSessionsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  closedSets: typeof ClosedSets;
  loadSessions(): Json;
  // The agents of a delegation's chain, the first one first.
  agentsOf(delegationId: string): string[];
  loadCorrelation(): Json;
  loadDecisions(): Json;
}

interface AskedSession {
  mode: string;
  id: string;
}

const LIST_PATH = '/admin-api/agent-sessions';

const OPEN_PATH = '/admin-api/agent-sessions/open';

const TERMINATE_PATH = '/admin-api/agent-sessions/terminate';

const OPEN_KEYS = ['agentId', 'delegationId', 'audience'];

const TERMINATE_KEYS = ['id'];

const LIST_QUERY = [
  { name: 'session', in: 'query', required: false,
    schema: { type: 'string', maxLength: 128 } }
];

const NOT_A_STRING = 'The query parameter "session" must be a value ' +
  'of type string.';

/**
 * The `/admin-api/agent-sessions` operations.
 */
class AgentSessionsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, audit, realms,
   *   the verifier, the query check and a loader of the store
   */
  constructor(private readonly deps: AgentSessionsApiDeps) {
    deps.log.debug("Entering AgentSessionsApi.constructor().");
    deps.log.debug("Leaving AgentSessionsApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * The session store is required when a handler runs, not at load.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentSessionsApiDeps {
    helpers.log.debug("Entering AgentSessionsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentSessionsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      audit: audit,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      closedSets: ClosedSets,
      loadSessions: function (): Json {
        return require('../common/agent_sessions');
      },
      agentsOf: function (delegationId: string): string[] {
        return require('../common/agent_approvers').agents(delegationId);
      },
      loadCorrelation: function (): Json {
        return require('../common/agent_correlation');
      },
      loadDecisions: function (): Json {
        return require('../xacml/agent_explanations');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentSessionsApi): void {
    helpers.log.debug("Entering AgentSessionsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentSessionsApi.wire().");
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
    log.debug("Entering AgentSessionsApi.sendJson().");
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentSessionsApi.sendJson().");
  }

  /**
   * The store's refusal. An unknown id is 404, and every other is 400.
   * The code stays on the response. The JSON does not carry it.
   *
   * @param res - the response
   * @param result - the store's answer
   */
  sendStore(res: Json, result: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentSessionsApi.sendStore().");
    const code = codes.codeOf(result) || 'STS-AGENT-0090';
    const errors = (result && result.errors) || ['Name the session.'];
    const body = { ok: false, errors: errors };
    codes.mark(res, code);
    this.sendJson(res, code === 'STS-AGENT-0091' ? HttpStatus.NOT_FOUND
      : HttpStatus.BAD_REQUEST, body);
    log.debug("Leaving AgentSessionsApi.sendStore().");
  }

  /**
   * Records that a session was opened or terminated. The session id is
   * `detail.sessionId`, which is what `GET /admin-api/audit?session=`
   * matches. A throw here does not change the HTTP answer.
   *
   * @param actor - the caller
   * @param action - `agent.session.opened` or `agent.session.terminated`
   * @param session - the stored session
   */
  recorded(actor: string, action: string, session: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.recorded().");
    const row = session || {};
    let summary = 'An execution session was opened.';
    if (action === 'agent.session.terminated') {
      summary = 'An execution session was terminated.';
    }
    try {
      this.deps.audit.audit({
        action: action,
        actor: actor || '',
        outcome: 'success',
        protocol: 'Management API',
        channel: 'https',
        target: String(row.id || ''),
        summary: summary,
        detail: {
          sessionId: String(row.id || ''),
          agentId: String(row.agentId || ''),
          delegationId: String(row.delegationId || ''),
          audience: String(row.audience || ''),
          agents: this.actingIn(row).agents.join(', ')
        }
      });
    } catch (e) {
      // The session is already stored. Losing the row does not change
      // the HTTP answer.
      log.debug("Caught in AgentSessionsApi.recorded(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentSessionsApi.recorded().");
  }

  /**
   * A session with the agents it came through. A gateway's session alone
   * names the gateway, and not the agent that acts for the person.
   *
   * @param session - the stored session
   * @returns the session, with `agents`
   */
  actingIn(session: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.actingIn().");
    log.debug("Leaving AgentSessionsApi.actingIn().");
    return Object.assign({}, session, {
      agents: this.deps.agentsOf(String(session.delegationId || '')) });
  }

  /**
   * Whom a session was for and what happened in it, from the correlation
   * store, with every session of the same run and the decisions asked in
   * each. A session whose row is gone answers empty members.
   *
   * @param id - the session id
   * @returns the correlation
   */
  correlationOf(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.correlationOf().");
    const held = this.deps.loadCorrelation().retrieve(id);
    const facts = held.ok === true ? held.record : {};
    const out = {
      person: String(facts.person || ''),
      sponsor: String(facts.sponsor || ''),
      chain: Array.isArray(facts.chain) ? facts.chain : [],
      events: held.ok === true ? held.events : [],
      trail: this.deps.loadCorrelation().trail(id).map((one: Json): Json => {
        return this.hopOf(one);
      })
    };
    log.debug("Leaving AgentSessionsApi.correlationOf().");
    return out;
  }

  /**
   * One session of a run: who acted in it, for whom, what was decided and
   * what happened.
   *
   * @param held - the session's correlation
   * @returns the hop
   */
  hopOf(held: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.hopOf().");
    const facts = held.record;
    const row = this.deps.loadSessions().get(held.id);
    const session = row && row.ok === true ? row.session : {};
    const decided = this.deps.loadDecisions().find({ session: held.id });
    const out = {
      session: held.id,
      agent: String(facts.agent || ''),
      person: String(facts.person || ''),
      sponsor: String(facts.sponsor || ''),
      audience: String(session.audience || ''),
      chain: Array.isArray(facts.chain) ? facts.chain : [],
      events: held.events,
      decisions: decided.ok === true ? decided.decisions : []
    };
    log.debug("Leaving AgentSessionsApi.hopOf().");
    return out;
  }

  /**
   * Refuses a query name or a query type the list operation does not
   * declare.
   *
   * @param res - the response
   * @param shape - the closed-set answer
   */
  refuseQuery(res: Json, shape: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentSessionsApi.refuseQuery().");
    const sentence = String((shape && shape.sentence) || '');
    const body = { ok: false, errors: [sentence] };
    if (shape && shape.problem === 'type') {
      codes.mark(res, 'STS-API-0143');
      this.sendJson(res, HttpStatus.BAD_REQUEST, body);
    } else {
      codes.mark(res, 'STS-API-0142');
      this.sendJson(res, HttpStatus.BAD_REQUEST, body);
    }
    log.debug("Leaving AgentSessionsApi.refuseQuery().");
  }

  /**
   * Refuses a `session` query that is not one string. A repeat would
   * otherwise be read as no id, and the answer would be the whole list.
   *
   * @param res - the response
   */
  refuseRepeated(res: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentSessionsApi.refuseRepeated().");
    codes.mark(res, 'STS-API-0143');
    this.sendJson(res, HttpStatus.BAD_REQUEST, {
      ok: false,
      errors: [NOT_A_STRING]
    });
    log.debug("Leaving AgentSessionsApi.refuseRepeated().");
  }

  /**
   * Refuses a body member the operation does not declare. The sentence
   * is the one the management API uses for an additional property.
   *
   * @param res - the response
   * @param name - the member
   */
  refuseMember(res: Json, name: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentSessionsApi.refuseMember().");
    codes.mark(res, 'STS-API-0009');
    this.sendJson(res, HttpStatus.BAD_REQUEST, {
      ok: false,
      errors: ['"' + name + '" is not a member of this request. The ' +
        'operation\'s schema in the OpenAPI document lists what is.']
    });
    log.debug("Leaving AgentSessionsApi.refuseMember().");
  }

  /**
   * A plain object body. An array, null or a primitive is an empty
   * body, which the store then refuses as a missing field.
   *
   * @param value - what the body parser returned
   * @returns a plain object
   */
  plainBody(value: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.plainBody().");
    let body = {};
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      body = value;
    }
    log.debug("Leaving AgentSessionsApi.plainBody().");
    return body;
  }

  /**
   * The first body member the operation does not declare, or empty.
   *
   * @param body - the plain body
   * @param allowed - the members the operation takes
   * @returns the member, or ''
   */
  extraMember(body: Json, allowed: string[]): string {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.extraMember().");
    const names = Object.keys(body || {});
    let extra = '';
    for (let i = 0; i < names.length; i += 1) {
      if (allowed.indexOf(names[i]) < 0) {
        extra = names[i];
        break;
      }
    }
    log.debug("Leaving AgentSessionsApi.extraMember().");
    return extra;
  }

  /**
   * Whether the query is one this operation declares. The response is
   * already sent when this returns false.
   *
   * @param req - the request
   * @param res - the response
   * @param parameters - the declared query parameters
   * @returns whether to continue
   */
  queryOk(req: Json, res: Json, parameters: Json[]): boolean {
    const { log, closedSets } = this.deps;
    log.debug("Entering AgentSessionsApi.queryOk().");
    const query = (req && req.query) || {};
    const shape = closedSets.checkQueryDeclared(parameters, query);
    if (!shape.ok) {
      this.refuseQuery(res, shape);
      log.debug("Leaving AgentSessionsApi.queryOk(). Refused.");
      return false;
    }
    log.debug("Leaving AgentSessionsApi.queryOk().");
    return true;
  }

  /**
   * What `?session=` asks for. A blank value is the list. A value that
   * is not one string is `bad`, so it is not read as the list.
   *
   * @param query - the request's query
   * @returns `list`, `one` or `bad`
   */
  oneSession(query: Json): AskedSession {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.oneSession().");
    const raw = query ? query.session : undefined;
    let mode = 'list';
    let id = '';
    if (Array.isArray(raw) ||
        (raw !== undefined && raw !== null && typeof raw !== 'string')) {
      mode = 'bad';
    } else if (typeof raw === 'string' && raw.trim()) {
      mode = 'one';
      id = raw.trim();
    }
    log.debug("Leaving AgentSessionsApi.oneSession().");
    return { mode: mode, id: id };
  }

  /**
   * Lists the realm's sessions, or reads one by `?session=`.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  list(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.list().");
    try {
      if (!this.queryOk(req, res, LIST_QUERY)) {
        log.debug("Leaving AgentSessionsApi.list(). Query.");
        return;
      }
      const asked = this.oneSession((req && req.query) || {});
      if (asked.mode === 'bad') {
        this.refuseRepeated(res);
        log.debug("Leaving AgentSessionsApi.list(). Not a string.");
        return;
      }
      const store = this.deps.loadSessions();
      if (asked.mode === 'one') {
        const result = store.get(asked.id);
        if (!result || result.ok !== true) {
          this.sendStore(res, result);
          log.debug("Leaving AgentSessionsApi.list(). Missing.");
          return;
        }
        this.sendJson(res, HttpStatus.OK, {
          ok: true,
          session: this.actingIn(result.session),
          correlation: this.correlationOf(result.session.id)
        });
        log.debug("Leaving AgentSessionsApi.list(). One.");
        return;
      }
      const listed = store.list();
      this.sendJson(res, HttpStatus.OK, {
        ok: true,
        sessions: ((listed && listed.sessions) || []).map(
          (one: Json): Json => {
            return this.actingIn(one);
          })
      });
      log.debug("Leaving AgentSessionsApi.list().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a session refusal.
      log.debug("Caught in AgentSessionsApi.list(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Opens one live session. The write check runs before the body is
   * read, so a token without admin:write is not told which field is
   * missing.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  open(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.open().");
    try {
      if (!this.queryOk(req, res, [])) {
        log.debug("Leaving AgentSessionsApi.open(). Query.");
        return;
      }
      const caller = this.deps.door.admit(req, res, {
        kind: 'agent-session', id: '', act: 'open',
        refusedAs: 'agent.session.administration.refused' });
      if (!caller) {
        log.debug("Leaving AgentSessionsApi.open(). Not admitted.");
        return;
      }
      const body = this.plainBody(this.deps.parseBody(req));
      const extra = this.extraMember(body, OPEN_KEYS);
      if (extra) {
        this.refuseMember(res, extra);
        log.debug("Leaving AgentSessionsApi.open(). Extra member.");
        return;
      }
      const result = this.deps.loadSessions().open({
        agentId: body.agentId,
        delegationId: body.delegationId,
        audience: body.audience
      });
      if (!result || result.ok !== true) {
        this.sendStore(res, result);
        log.debug("Leaving AgentSessionsApi.open(). Refused.");
        return;
      }
      const actor = String(caller.name || '');
      this.recorded(actor, 'agent.session.opened', result.session);
      this.sendJson(res, HttpStatus.OK, {
        ok: true,
        session: this.actingIn(result.session)
      });
      log.debug("Leaving AgentSessionsApi.open().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a session refusal.
      log.debug("Caught in AgentSessionsApi.open(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Ends that session id and no other. The id is the body's `id`.
   * `session` and `delegationId` are not read as a substitute, and
   * `live` is not applied.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  terminate(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.terminate().");
    try {
      if (!this.queryOk(req, res, [])) {
        log.debug("Leaving AgentSessionsApi.terminate(). Query.");
        return;
      }
      const caller = this.deps.door.admit(req, res, {
        kind: 'agent-session', id: '', act: 'terminate',
        refusedAs: 'agent.session.administration.refused' });
      if (!caller) {
        log.debug("Leaving AgentSessionsApi.terminate(). " +
          "Not admitted.");
        return;
      }
      const body = this.plainBody(this.deps.parseBody(req));
      const extra = this.extraMember(body, TERMINATE_KEYS);
      if (extra) {
        this.refuseMember(res, extra);
        log.debug("Leaving AgentSessionsApi.terminate(). Extra member.");
        return;
      }
      const result = this.deps.loadSessions().terminate(body.id);
      if (!result || result.ok !== true) {
        this.sendStore(res, result);
        log.debug("Leaving AgentSessionsApi.terminate(). Refused.");
        return;
      }
      const actor = String(caller.name || '');
      this.recorded(actor, 'agent.session.terminated', result.session);
      this.sendJson(res, HttpStatus.OK, {
        ok: true,
        session: this.actingIn(result.session)
      });
      log.debug("Leaving AgentSessionsApi.terminate().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a session refusal.
      log.debug("Caught in AgentSessionsApi.terminate(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * The three operations. The handlers own the body, so the table's
   * schema check does not replace their sentences.
   *
   * @returns the route rows
   */
  buildRoutes(): Json[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentSessionsApi.buildRoutes().");
    const fault = function (err: Json): void {
      log.debug("Caught in AgentSessionsApi.buildRoutes(): " +
        ((err && err.message) || err));
      throw err;
    };
    const table: Json[] = [
      { method: 'GET', path: LIST_PATH,
        tag: 'Directory', operationId: 'getAgentSessions',
        mirrors: 'GET /admin/agent-sessions',
        parameters: LIST_QUERY.slice(),
        handler: function (req: Json, res: Json): void {
          log.debug("Entering the management API session list.");
          self.list(req, res, fault);
          log.debug("Leaving the management API session list.");
        } },
      { method: 'POST', path: OPEN_PATH,
        tag: 'Directory', operationId: 'openAgentSession',
        mirrors: 'POST /admin/agent-sessions',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json): void {
          log.debug("Entering the management API session open.");
          self.open(req, res, fault);
          log.debug("Leaving the management API session open.");
        } },
      { method: 'POST', path: TERMINATE_PATH,
        tag: 'Directory', operationId: 'terminateAgentSession',
        mirrors: 'POST /admin/agent-sessions',
        handlerOwnsBody: true,
        handler: function (req: Json, res: Json): void {
          log.debug("Entering the management API session terminate.");
          self.terminate(req, res, fault);
          log.debug("Leaving the management API session terminate.");
        } }
    ];
    log.debug("Leaving AgentSessionsApi.buildRoutes().");
    return table;
  }

  /**
   * Mounts the three routes from the table. The management API spreads
   * that table itself; this remains for a caller that mounts the
   * module after the gate.
   *
   * @param app - the express application
   */
  registerRoutes(app: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentSessionsApi.registerRoutes().");
    const table = routes;
    for (let i = 0; i < table.length; i++) {
      const row = table[i];
      const method = String(row.method || '').toLowerCase();
      if (method === 'get') {
        app.get(row.path, row.handler);
      } else if (method === 'post') {
        app.post(row.path, row.handler);
      }
    }
    log.debug("Leaving AgentSessionsApi.registerRoutes().");
  }
}

let routes: Json[] = [];

const slot = new InstanceSlot<AgentSessionsApi>(
  'mgmt-api/agent_sessions_api',
  function (): AgentSessionsApi {
    helpers.log.debug("Entering AgentSessionsApi.build().");
    const instance = new AgentSessionsApi(AgentSessionsApi.defaultDeps());
    helpers.log.debug("Leaving AgentSessionsApi.build().");
    return instance;
  },
  AgentSessionsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Execution-session operations for `/admin-api` (#3028).
 *
 * The composition root builds the instance. `admin_api` spreads
 * `ROUTES`.
 *
 * @namespace
 */
export = {
  AgentSessionsApi: AgentSessionsApi,
  installInstance: function (instance: AgentSessionsApi): void {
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
  },
  actingIn: function (session: Json): Json {
    helpers.log.debug("Entering actingIn().");
    const out = slot.get().actingIn(session);
    helpers.log.debug("Leaving actingIn().");
    return out;
  },
  registerRoutes: function (app: Json): void {
    helpers.log.debug("Entering registerRoutes().");
    slot.get().registerRoutes(app);
    helpers.log.debug("Leaving registerRoutes().");
  }
};
