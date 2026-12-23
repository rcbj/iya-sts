// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_hosts_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-hosts` (#3028, section 17).
//
//   * `GET /admin-api/agent-hosts` — every host's counters.
//   * `GET /admin-api/agent-hosts?host=<id>` — one host. An unknown
//     id is the module's not-found refusal, HTTP 404.
//   * `POST /admin-api/agent-hosts/create` — an administrator.
//   * `POST /admin-api/agent-hosts/update` — an administrator.
//   * `POST /admin-api/agent-hosts/delete` — an administrator.
//   * `POST /admin-api/agent-hosts/open-session` — refused: this
//     request has not authenticated the host.
//   * `POST /admin-api/agent-hosts/end-session` — an administrator
//     ends that session.
//
// `admin_api.ts` spreads `ROUTES` behind the management API's gate.
// Loading this module registers nothing. Every answer is
// `Cache-Control: no-store`. The code stays on the response. The
// JSON does not carry it.
//
// EVERY WRITE IS AN ADMINISTRATOR'S. A presented token without
// admin:write is refused here, in every mode, with the sentence the
// agent register uses, and one that carries it is an administrator,
// which is what the gate decided too. An owner or an operator of a
// host who is not an administrator manages it in the portal
// (`portal/portal_agent_hosts.ts`), where their groups are read from
// the directory and an operator may change neither the owners nor the
// operators. No header and no list is development's open API: the act
// is attempted, and nobody is an administrator, so the store refuses.
// The body's `administrator` is never that fact.
//
// OPEN DOES NOT READ AUTHENTICATION FROM THE BODY. This process has
// no already-accepted host authentication on the request, so the
// evidence is not authenticated and openSession refuses it.
// authenticated, clientId, mechanism, session and sessionId are not
// copied out of the body. A device grant is not invented here. The
// positive open stays on AgentHosts.openSession when a caller hands
// it server-built evidence. Ending a session may still name the id
// in the body: that ends a session and does not open one.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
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
}

const NO_HOST = 'No such host.';

const NO_PRINCIPAL = 'An owner or an operator has to be a person or a ' +
  'group in this directory.';

const BASE = '/admin-api/agent-hosts';

const CREATE_PATH = BASE + '/create';

const UPDATE_PATH = BASE + '/update';

const DELETE_PATH = BASE + '/delete';

const OPEN_PATH = BASE + '/open-session';

const END_PATH = BASE + '/end-session';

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
   * The body with its owners and operators as directory DNs. A name
   * that is no person and no group of this realm is refused: a host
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
    ['owners', 'operators'].forEach(function (field) {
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
   * Evidence for openSession. Nothing on the JSON body is
   * authentication. This request has no host authentication the
   * server already accepted, so the object is not authenticated
   * and openSession refuses it.
   *
   * @param _body - the plain body, not read
   * @returns evidence openSession refuses as not authenticated
   */
  evidenceOf(_body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.evidenceOf().");
    // No host authentication was already accepted on this request.
    // Do not invent a device grant. A body field is not evidence.
    const evidence = { authenticated: false };
    log.debug("Leaving AgentHostsApi.evidenceOf().");
    return evidence;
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
   * Lists every host, or reads one by `?host=`. A value that is not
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
        this.answer(res, result, {
          ok: true,
          host: result && result.host
        });
        log.debug("Leaving AgentHostsApi.list(). One.");
        return;
      }
      const listed = store.reports();
      this.sendJson(res, HttpStatus.OK, {
        ok: true,
        hosts: (listed && listed.hosts) || []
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
  create(req: Json, res: Json, next: Json): void {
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
        : this.deps.loadHosts().create(subject, named.body);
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
  update(req: Json, res: Json, next: Json): void {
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
        : this.deps.loadHosts().update(subject, this.hostId(body),
          named.body);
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
  delete(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.delete().");
    try {
      const body = this.plainBody(this.deps.parseBody(req));
      const subject = this.admitted(req, res, 'delete', body);
      if (!subject) {
        log.debug("Leaving AgentHostsApi.delete(). Not admitted.");
        return;
      }
      const result = this.deps.loadHosts().delete(subject,
        this.hostId(body));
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
   * Asks the module to open a session. The evidence is not
   * authenticated: this request has no host authentication the
   * server already accepted, and the body is not that evidence.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  open(req: Json, res: Json, next: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.open().");
    try {
      const body = this.plainBody(this.deps.parseBody(req));
      if (!this.admitted(req, res, 'open-session', body)) {
        log.debug("Leaving AgentHostsApi.open(). Not admitted.");
        return;
      }
      const result = this.deps.loadHosts().openSession(
        this.hostId(body), this.evidenceOf(body));
      this.answer(res, result, {
        ok: true,
        host: result && result.host,
        session: result && result.session
      });
      log.debug("Leaving AgentHostsApi.open().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a host refusal.
      log.debug("Caught in AgentHostsApi.open(): " +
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
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: BASE,
        tag: 'Directory', operationId: 'getAgentHosts',
        mirrors: 'GET /admin/agent-hosts',
        parameters: [
          { name: 'host', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One host, by the id this service assigned. ' +
              'Empty is the list of counters.' }
        ],
        handler: function (req, res, next): void {
          self.list(req, res, next);
        } },
      { method: 'POST', path: CREATE_PATH,
        tag: 'Directory', operationId: 'createAgentHost',
        mirrors: 'POST /admin/agent-hosts/create',
        handlerOwnsBody: true,
        handler: function (req, res, next): void {
          self.create(req, res, next);
        } },
      { method: 'POST', path: UPDATE_PATH,
        tag: 'Directory', operationId: 'updateAgentHost',
        mirrors: 'POST /admin/agent-hosts/update',
        handlerOwnsBody: true,
        handler: function (req, res, next): void {
          self.update(req, res, next);
        } },
      { method: 'POST', path: DELETE_PATH,
        tag: 'Directory', operationId: 'deleteAgentHost',
        mirrors: 'POST /admin/agent-hosts/delete',
        handlerOwnsBody: true,
        handler: function (req, res, next): void {
          self.delete(req, res, next);
        } },
      { method: 'POST', path: OPEN_PATH,
        tag: 'Directory', operationId: 'openAgentHostSession',
        mirrors: 'POST /admin/agent-hosts/open-session',
        handlerOwnsBody: true,
        handler: function (req, res, next): void {
          self.open(req, res, next);
        } },
      { method: 'POST', path: END_PATH,
        tag: 'Directory', operationId: 'endAgentHostSession',
        mirrors: 'POST /admin/agent-hosts/end-session',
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
