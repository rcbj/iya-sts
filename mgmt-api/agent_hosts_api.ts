// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hosts_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-hosts` (#3028, section 17).
//
//   * `GET /admin-api/agent-hosts` — a page of the hosts `q` finds, with
//     their counters. The search is the register's index, so only the
//     page's hosts are read.
//   * `GET /admin-api/agent-hosts?host=<id>` — one host, a page of its
//     live sessions and one of the agents that run on it. An unknown
//     id is the module's not-found refusal, HTTP 404.
//   * `GET /admin-api/agent-hosts/new` — what a create takes, for the
//     console's create page.
//   * `POST /admin-api/agent-hosts/create` — an administrator.
//   * `POST /admin-api/agent-hosts/update` — an administrator.
//   * `POST /admin-api/agent-hosts/delete` — an administrator.
//   * `POST /admin-api/agent-hosts/end-session` — an administrator
//     ends that session.
//
// `admin_api.ts` spreads `ROUTES` behind the management API's gate.
// Loading this module registers nothing. Every answer is
// `Cache-Control: no-store`. The code stays on the response. The
// JSON does not carry it.
//
// WHO MAY IS THE ACCESS-CONTROL POLICY'S (`agent_door.ts`), and the
// register asks it again about the owners a change would leave. As it
// is built in, every write here is an administrator's; an owner or an
// operator manages a host in the portal
// (`portal/portal_agent_hosts.ts`). No header and no list is
// development's open API, whose caller is nobody and no administrator.
// The body's `administrator` is never a fact of the question.
//
// NO OPERATION HERE OPENS A SESSION. A host session is opened by the
// host's own authentication at the door that issues its grant
// (`common/agent_host_sessions.ts`), and a request to this API is an
// administrator's. Ending one is an administrator's act, and the id a
// session is listed by is good for that alone: it is a digest, and no
// token or grant is in any answer here.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
import CommonProperties = require('../common/properties');
import CreateForms = require('../admin-core/create_forms');
import AgentDoor = require('./agent_door');

type Json = any;

interface AgentHostsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json): Json | null };
  loadHosts(): Json;
  loadHolds(): Json;
  loadAgents(): Json;
  loadPlatforms(): Json;
}

const NO_HOST = 'No such host.';

const NO_PRINCIPAL = 'An owner, an operator or a supervisor has to be a ' +
  'person or a group in this directory.';

const BASE = '/admin-api/agent-hosts';

const NEW_PATH = BASE + '/new';

const CREATE_PATH = BASE + '/create';

const UPDATE_PATH = BASE + '/update';

const DELETE_PATH = BASE + '/delete';

const END_PATH = BASE + '/end-session';
// The registration statuses an outside platform's agents stand on its host
// in: a suspended registration's agents are still listed there
// (`AgentPlatforms.hostFor()`).
const STANDING = ['active', 'suspended'];

/**
 * The `/admin-api/agent-hosts` operations (#3028, section 17).
 */
class AgentHostsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, body parser, error codes, audit, realms,
   *   the verifier and a loader of the host store
   */
  constructor(private readonly deps: AgentHostsApiDeps) {
    deps.log.debug("Entering AgentHostsApi.constructor().");
    deps.log.debug("Leaving AgentHostsApi.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * The host store is required when a handler runs, not at load.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentHostsApiDeps {
    helpers.log.debug("Entering AgentHostsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentHostsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      audit: audit,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadHosts: function (): Json {
        return require('../common/agent_hosts');
      },
      loadHolds: function (): Json {
        return require('../common/agent_holds');
      },
      loadAgents: function (): Json {
        return require('../common/agents');
      },
      loadPlatforms: function (): Json {
        return require('../common/agent_platforms');
      }
    };
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentHostsApi): void {
    helpers.log.debug("Entering AgentHostsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentHostsApi.wire().");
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
    log.debug("Entering AgentHostsApi.sendJson().");
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentHostsApi.sendJson().");
  }

  /**
   * The store's refusal. An unknown host is 404. Every other
   * refusal is 400. The code stays on the response. The JSON does
   * not carry it.
   *
   * @param res - the response
   * @param result - the store's answer
   */
  sendStore(res: Json, result: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHostsApi.sendStore().");
    const code = codes.codeOf(result) || '';
    const errors = (result && result.errors) || [NO_HOST];
    const sentence = String(errors[0] || '');
    let status = HttpStatus.BAD_REQUEST;
    if (sentence === NO_HOST) {
      status = HttpStatus.NOT_FOUND;
    }
    if (code) {
      // error-code: none — the store's own code, read off the result
      codes.mark(res, code);
    }
    this.sendJson(res, status, { ok: false, errors: errors });
    log.debug("Leaving AgentHostsApi.sendStore().");
  }

  /**
   * One audit row for an act that was done. A throw here does not
   * change the HTTP answer.
   *
   * @param actor - the subject the store saw
   * @param action - created, updated, deleted or session-ended
   * @param result - the store's answer
   */
  recorded(actor: Json, action: string, result: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.recorded().");
    const host = (result && result.host) || {};
    try {
      this.deps.audit.audit({
        action: 'agent.host.' + action,
        actor: String((actor && actor.name) || ''),
        outcome: 'success',
        protocol: 'Management API',
        channel: 'https',
        target: String(host.id || result.id || ''),
        summary: 'An agent host was changed: ' + action + '.',
        detail: {
          displayName: String(host.displayName || ''),
          owners: host.owners || [],
          operators: host.operators || [],
          // Who supervises its agents in place of the realm's (#3523): a
          // change to them is recorded with every change of the host.
          supervisors: host.supervisors || [],
          // What it classes over the realm's (#3584): a change to them is
          // recorded with every change of the host.
          operationClasses: host.operationClasses || [],
          application: String(host.application || ''),
          clientId: String(host.clientId || '')
        }
      });
    } catch (e) {
      // The act is done. Losing the row does not undo it.
      log.debug("Caught in AgentHostsApi.recorded(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHostsApi.recorded().");
  }

  /**
   * Whether one write may proceed. The answer is already sent when it may
   * not. The register asks again for what a change writes.
   *
   * @param req - the request
   * @param res - the response
   * @param action - the act
   * @param body - the plain body, read for the host's id alone
   * @returns the caller, or null
   */
  admitted(req: Json, res: Json, action: string, body: Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.admitted(). " + action);
    const id = this.hostId(body);
    const caller = this.deps.door.admit(req, res, { kind: 'agent-host',
      id: typeof id === 'string' ? id : '', act: action, stewards: true,
      refusedAs: 'agent.host.administration.refused' });
    log.debug("Leaving AgentHostsApi.admitted(). " + !!caller);
    return caller;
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
    log.debug("Entering AgentHostsApi.plainBody().");
    let body = {};
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      body = value;
    }
    log.debug("Leaving AgentHostsApi.plainBody().");
    return body;
  }

  /**
   * The host id the body names. `host` wins over `id`. Neither is
   * read from a session id.
   *
   * @param body - the plain body
   * @returns the id the body sent, or empty
   */
  hostId(body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.hostId().");
    let id: Json = '';
    if (body && Object.prototype.hasOwnProperty.call(body, 'host')) {
      id = body.host;
    } else if (body &&
        Object.prototype.hasOwnProperty.call(body, 'id')) {
      id = body.id;
    }
    log.debug("Leaving AgentHostsApi.hostId().");
    return id;
  }

  /**
   * The body with its owners, operators and supervisors as directory DNs.
   * A name that is no person and no group of this realm is refused: a host
   * owned by a misspelling has nobody who can manage it.
   *
   * @param body - the plain body
   * @returns the body the store reads, or a refusal
   */
  withPrincipals(body: Json): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHostsApi.withPrincipals().");
    const agents = this.deps.loadAgents();
    const out = Object.assign({}, body);
    let bad = false;
    ['owners', 'operators', 'supervisors'].forEach(function (field) {
      const given = body[field];
      if (typeof given !== 'string' && !Array.isArray(given)) {
        return;
      }
      out[field] = [].concat(given as any).map(function (one: Json): Json {
        if (typeof one !== 'string' || !one.trim()) {
          return one;
        }
        const found = agents.principal(one);
        if (found.kind !== 'person' && found.kind !== 'group') {
          bad = true;
          return one;
        }
        return found.dn;
      });
    });
    if (bad) {
      const refused = { ok: false, errors: [NO_PRINCIPAL] };
      codes.mark(refused, 'STS-AGENT-0313');
      log.debug("Leaving AgentHostsApi.withPrincipals(). Refused.");
      return refused;
    }
    log.debug("Leaving AgentHostsApi.withPrincipals().");
    return { ok: true, body: out };
  }

  /**
   * The store's success, or its refusal.
   *
   * @param res - the response
   * @param result - the store's answer
   * @param body - the success JSON
   * @returns nothing
   */
  answer(res: Json, result: Json, body: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.answer().");
    if (!result || result.ok !== true) {
      this.sendStore(res, result);
      log.debug("Leaving AgentHostsApi.answer(). Refused.");
      return;
    }
    this.sendJson(res, HttpStatus.OK, body);
    log.debug("Leaving AgentHostsApi.answer().");
  }

  /**
   * One list's place in the answer: which rows of it, and its paging.
   *
   * @param query - the request's query, for `per`
   * @param page - the page of this list that was asked for
   * @param total - how many rows it has
   * @param param - the parameter that moves it
   * @returns `{ offset, limit, paging }`
   */
  private cut(query: Json, page: Json, total: number, param: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.cut(). " + param);
    const of = this.deps.loadAgents().pageOf({ page: page, per: query.per },
      total);
    log.debug("Leaving AgentHostsApi.cut().");
    // JSON leaves out what is undefined: the offset is this module's.
    return { offset: of.offset, limit: of.perPage, paging: Object.assign({},
      of, { param: param, noun: '', offset: undefined }) };
  }

  /**
   * A page of the agents that run on a host: those of its OAuth client, and
   * those of each outside platform registered to run there.
   *
   * @param host - the host
   * @param query - the request's query
   * @returns `{ agents, agentsPaging }`, both null where the agents could
   *   not be read
   */
  private agentsOn(host: Json, query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.agentsOn().");
    let out: Json = { agents: null, agentsPaging: null };
    try {
      const agents = this.deps.loadAgents();
      const platforms = this.deps.loadPlatforms();
      // The agents of every name of the host's application: its client ids
      // (#3521), its identifier and its GNAP instance identifiers (#3586);
      // and those that name the host (#3695).
      const refs = this.deps.loadHosts().namesOf(host)
        .map((one: string) => agents.clientRef(one))
        .concat([agents.hostRef(host.id)])
        .concat(platforms.list().filter((one: Json) => one.host === host.id &&
          platforms.hostFor(one.issuer, one.tenantValue,
            STANDING) === host.id)
          .map((one: Json) => agents.platformRef(one.issuer,
            one.tenantValue)));
      const cut = this.cut(query, query.agentsPage,
        agents.running(refs, 0, 1).total, 'agentsPage');
      out = { agents: agents.running(refs, cut.offset, cut.limit).rows,
              agentsPaging: cut.paging };
    } catch (e) {
      // The page says they could not be read. It is not told as none.
      log.warn('agent hosts: the agents of ' + host.id + ' could not be ' +
        'read: ' + ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHostsApi.agentsOn().");
    return out;
  }

  /**
   * A page of the hosts `q` finds, or one host by `?host=` with a page of
   * its live sessions and of the agents that run on it. A value that is not
   * one string is not the list.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  list(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.list().");
    try {
      const query = (req && req.query) || {};
      const raw = query.host;
      const store = this.deps.loadHosts();
      const missing = raw === undefined || raw === null || raw === '';
      if (!missing) {
        const result = store.get(raw);
        if (!result || result.ok !== true) {
          this.sendStore(res, result);
          log.debug("Leaving AgentHostsApi.list(). Refused.");
          return;
        }
        const live = store.liveSessions(result.host.id);
        const cut = this.cut(query, query.sessionsPage, live.length,
          'sessionsPage');
        this.sendJson(res, HttpStatus.OK, Object.assign({
          ok: true,
          host: result.host,
          sessions: live.slice(cut.offset, cut.offset + cut.limit),
          sessionsPaging: cut.paging
        }, this.agentsOn(result.host, query)));
        log.debug("Leaving AgentHostsApi.list(). One.");
        return;
      }
      const q = typeof query.q === 'string' ? query.q.trim() : '';
      const found = store.find(q);
      const cut = this.cut(query, query.page, found.length, 'page');
      this.sendJson(res, HttpStatus.OK, {
        ok: true,
        hosts: store.reports(found.slice(cut.offset,
          cut.offset + cut.limit)),
        filter: { q: q },
        paging: cut.paging
      });
      log.debug("Leaving AgentHostsApi.list().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a host refusal.
      log.debug("Caught in AgentHostsApi.list(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Creates a host. The write check runs before the body is read,
   * so a token without admin:write is not told which field is
   * missing. A session id on the body does not open a session: the
   * store ignores it, and this door does not call openSession.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  async create(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.create().");
    try {
      const body = this.plainBody(this.deps.parseBody(req));
      const subject = this.admitted(req, res, 'create', body);
      if (!subject) {
        log.debug("Leaving AgentHostsApi.create(). Not admitted.");
        return;
      }
      const named = this.withPrincipals(body);
      const result = named.ok !== true ? named
        : await this.deps.loadHosts().createClaimed(subject, named.body);
      if (result && result.ok === true) {
        this.recorded(subject, 'created', result);
      }
      this.answer(res, result, {
        ok: true,
        host: result && result.host
      });
      log.debug("Leaving AgentHostsApi.create().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a host refusal.
      log.debug("Caught in AgentHostsApi.create(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Changes one host. The body is only the fields to change.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  async update(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.update().");
    try {
      const body = this.plainBody(this.deps.parseBody(req));
      const subject = this.admitted(req, res, 'update', body);
      if (!subject) {
        log.debug("Leaving AgentHostsApi.update(). Not admitted.");
        return;
      }
      const named = this.withPrincipals(body);
      const result = named.ok !== true ? named
        : await this.deps.loadHosts().updateClaimed(subject,
          this.hostId(body), named.body);
      if (result && result.ok === true) {
        this.recorded(subject, 'updated', result);
      }
      this.answer(res, result, {
        ok: true,
        host: result && result.host
      });
      log.debug("Leaving AgentHostsApi.update().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a host refusal.
      log.debug("Caught in AgentHostsApi.update(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Deletes a host. The same presented-token gate as create. An
   * owner who is not an administrator is the module's refusal, not
   * a 403, when no token was presented.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  async delete(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.delete().");
    try {
      const body = this.plainBody(this.deps.parseBody(req));
      const subject = this.admitted(req, res, 'delete', body);
      if (!subject) {
        log.debug("Leaving AgentHostsApi.delete(). Not admitted.");
        return;
      }
      const result = await this.deps.loadHosts().deleteClaimed(
        subject, this.hostId(body));
      if (result && result.ok === true) {
        this.deps.loadHolds().forgetHost(result.id);
        this.recorded(subject, 'deleted', result);
      }
      this.answer(res, result, {
        ok: true,
        id: result && result.id
      });
      log.debug("Leaving AgentHostsApi.delete().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a host refusal.
      log.debug("Caught in AgentHostsApi.delete(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Ends one session. The id is the body's sessionId. A client id
   * is not substituted for it.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  async end(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.end().");
    try {
      const body = this.plainBody(this.deps.parseBody(req));
      const subject = this.admitted(req, res, 'end-session', body);
      if (!subject) {
        log.debug("Leaving AgentHostsApi.end(). Not admitted.");
        return;
      }
      let sessionId: Json = '';
      if (Object.prototype.hasOwnProperty.call(body, 'sessionId')) {
        sessionId = body.sessionId;
      }
      const result = this.deps.loadHosts().endSession(
        this.hostId(body), sessionId);
      if (result && result.ok === true) {
        await require('../common/agent_host_sessions').released(
          result.host.id, result.session.id);
        this.recorded(subject, 'session-ended', result);
      }
      this.answer(res, result, {
        ok: true,
        host: result && result.host,
        session: result && result.session
      });
      log.debug("Leaving AgentHostsApi.end().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a host refusal.
      log.debug("Caught in AgentHostsApi.end(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentHostsApi.buildRoutes().");
    const pageParameter = (name: string, what: string): Json => ({
      name: name, in: 'query', required: false,
      schema: { type: 'integer', minimum: 1, examples: [1] },
      description: what + ' A page past the end returns the last one.' });
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentHosts',
        mirrors: 'GET /admin/agent-hosts',
        parameters: [
          { name: 'host', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One host, by the id this service assigned. ' +
              'Empty is the list of counters.' },
          { name: 'q', in: 'query', required: false,
            schema: { type: 'string', maxLength: 256 },
            description: 'Beginnings of words of the display name or the ' +
              'client id, all of which have to match, or a whole host id.' },
          pageParameter('page', 'Which page of the list to return.'),
          pageParameter('sessionsPage', 'With host: which page of its ' +
            'live sessions.'),
          pageParameter('agentsPage', 'With host: which page of the ' +
            'agents that run on it.'),
          { name: 'per', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1,
              maximum: CommonProperties.AGENT_PAGE_MAX, examples: [50] },
            description: 'Rows per page. Defaults to ' +
              CommonProperties.AGENT_PAGE_DEFAULT + ' and is capped at ' +
              CommonProperties.AGENT_PAGE_MAX + '.' }
        ],
        handler: function (req, res, next): void {
          self.list(req, res, next);
        } },
      { method: 'GET', path: NEW_PATH,
        tag: 'Directory', operationId: 'getNewAgentHostForm',
        mirrors: 'GET /admin/agent-hosts/new',
        handler: function (_req, res): void {
          log.debug("Entering the management API new-agent-host endpoint.");
          self.sendJson(res, HttpStatus.OK, {
            createFields: CreateForms.fieldsOf('agentHosts') });
          log.debug("Leaving the management API new-agent-host endpoint.");
        } },
      { method: 'POST', path: CREATE_PATH,
        tag: 'Directory', operationId: 'createAgentHost',
        mirrors: 'POST /admin/agent-hosts and POST /admin/agent-hosts/new',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.create(req, res, next);
        } },
      { method: 'POST', path: UPDATE_PATH,
        tag: 'Directory', operationId: 'updateAgentHost',
        mirrors: 'POST /admin/agent-hosts',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.update(req, res, next);
        } },
      { method: 'POST', path: DELETE_PATH,
        tag: 'Directory', operationId: 'deleteAgentHost',
        mirrors: 'POST /admin/agent-hosts',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.delete(req, res, next);
        } },
      { method: 'POST', path: END_PATH,
        tag: 'Directory', operationId: 'endAgentHostSession',
        mirrors: 'POST /admin/agent-hosts',
        handlerOwnsBody: true,
        handler: function (req, res, next): void {
          self.end(req, res, next);
        } }
    ];
    log.debug("Leaving AgentHostsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: IyaApi.AdminRow[] = [];

const slot = new InstanceSlot<AgentHostsApi>(
  'mgmt-api/agent_hosts_api',
  function (): AgentHostsApi {
    helpers.log.debug("Entering AgentHostsApi.build().");
    const instance = new AgentHostsApi(AgentHostsApi.defaultDeps());
    helpers.log.debug("Leaving AgentHostsApi.build().");
    return instance;
  },
  AgentHostsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Agent-host operations for `/admin-api` (#3028, section 17).
 *
 * `admin_api.ts` spreads `ROUTES` behind its gate.
 *
 * @namespace
 */
export = {
  AgentHostsApi: AgentHostsApi,
  installInstance: function (instance: AgentHostsApi): void {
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
