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
import realms = require('../common/realms');
import HttpStatus = require('../common/http_status');
import AgentCaller = require('./agent_caller');

type Json = any;

interface AgentHostsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  realms: typeof realms;
  verifyOwnJws: typeof helpers.verifyOwnJws;
  loadHosts(): Json;
  loadHolds(): Json;
  loadAgents(): Json;
}

interface Presented {
  presented: boolean;
  write: boolean;
  person: Json;
}

const NEEDS_WRITE = 'This operation needs admin:write.';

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
      realms: realms,
      verifyOwnJws: helpers.verifyOwnJws,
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
        actor: this.callerLabel(actor),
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
   * One audit row for a write the token was not allowed
   * to make. A throw here does not change the HTTP answer.
   *
   * @param actor - the caller, never a field of the body
   * @param action - the act that was asked for
   */
  note(actor: string, action: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.note().");
    try {
      this.deps.audit.audit({
        action: 'agent.host.administration.refused',
        actor: actor || '',
        errorCode: 'STS-AGENT-0071',
        outcome: 'refused',
        protocol: 'Management API',
        channel: 'https',
        target: action || '',
        summary: NEEDS_WRITE
      });
    } catch (e) {
      // The refusal is already the answer. Losing the row is recorded
      // here and does not become a second failure.
      log.debug("Caught in AgentHostsApi.note(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHostsApi.note().");
  }

  /**
   * Refuses a presented token that does not carry admin:write. The
   * code is marked and audited, and is not in the JSON.
   *
   * @param res - the response
   * @param action - the act that was asked for
   * @param actor - the caller
   */
  refuseWrite(res: Json, action: string, actor: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHostsApi.refuseWrite().");
    this.note(actor, action);
    codes.mark(res, 'STS-AGENT-0071');
    this.sendJson(res, HttpStatus.FORBIDDEN, {
      ok: false,
      errors: [NEEDS_WRITE]
    });
    log.debug("Leaving AgentHostsApi.refuseWrite().");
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
    log.debug("Entering AgentHostsApi.presentedToken().");
    const headers = (req && req.headers) || {};
    const said = String(headers.authorization ||
      headers.Authorization || '');
    const matched = /^(Bearer|DPoP)\s+(\S+)\s*$/i.exec(said);
    const token = matched ? matched[2].trim() : '';
    log.debug("Leaving AgentHostsApi.presentedToken().");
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
    log.debug("Entering AgentHostsApi.verifiedClaims().");
    try {
      const claims = verifyOwnJws(token);
      log.debug("Leaving AgentHostsApi.verifiedClaims(). This realm.");
      return claims;
    } catch (e) {
      // The ambient key did not verify it. The default realm's key
      // is a different signature, not a second error to the caller.
      log.debug("Caught in AgentHostsApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    try {
      const claims = realmTable.run(
        realmTable.get(realmTable.DEFAULT_ID), function (): Json {
          return verifyOwnJws(token);
        });
      log.debug("Leaving AgentHostsApi.verifiedClaims(). " +
        "The default realm.");
      return claims;
    } catch (e) {
      // Neither key verified it. The act is refused, not retried.
      log.debug("Caught in AgentHostsApi.verifiedClaims(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHostsApi.verifiedClaims(). None.");
    return null;
  }

  /**
   * A name for the audit row: the caller's name or client id, never
   * a field of the body.
   *
   * @param person - the gate's caller, or the claims
   * @returns the name, or empty
   */
  callerLabel(person: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.callerLabel().");
    const row = person && typeof person === 'object' ? person : {};
    const name = String(row.name || row.username || row.clientId ||
      row.client_id || '').trim();
    log.debug("Leaving AgentHostsApi.callerLabel().");
    return name.slice(0, 256);
  }

  /**
   * Whether a token was presented, whether it carries admin:write,
   * and the person the gate or the token named.
   *
   * A scope list is the gate's decision. No list and no token is
   * development's open API. The body's fields are not read here.
   *
   * @param req - the request
   * @param res - the response
   * @returns the three facts
   */
  presented(req: Json, res: Json): Presented {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.presented().");
    const caller = res && res.locals && res.locals.apiCaller;
    if (caller && Array.isArray(caller.scopes)) {
      const write = caller.scopes.indexOf('admin:write') >= 0;
      log.debug("Leaving AgentHostsApi.presented(). The gate.");
      return { presented: true, write: write, person: caller };
    }
    const token = this.presentedToken(req);
    if (!token) {
      log.debug("Leaving AgentHostsApi.presented(). No token.");
      return {
        presented: false,
        write: false,
        person: caller || {}
      };
    }
    const claims = this.verifiedClaims(token);
    if (!claims) {
      log.debug("Leaving AgentHostsApi.presented(). Unverified.");
      return {
        presented: true,
        write: false,
        person: caller || {}
      };
    }
    const scopes = String(claims.scope || '').split(/\s+/)
      .filter(Boolean);
    const write = scopes.indexOf('admin:write') >= 0;
    const person = caller || {
      name: String(claims.username || claims.client_id || ''),
      sub: String(claims.sub || '')
    };
    log.debug("Leaving AgentHostsApi.presented(). Verified.");
    return { presented: true, write: write, person: person };
  }

  /**
   * The subject the host store sees.
   *
   * Groups and the distinguished name come from the caller object. A
   * presented token with admin:write is an administrator, and a request
   * with no token keeps the flag the caller object already has.
   *
   * @param person - the gate's caller, or the token's claims
   * @param administrator - whether this act passes the flag
   * @returns the subject
   */
  subjectOf(person: Json, administrator: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.subjectOf().");
    const row = person && typeof person === 'object' ? person : {};
    const groups: string[] = [];
    if (Array.isArray(row.groups)) {
      for (let i = 0; i < row.groups.length; i += 1) {
        if (typeof row.groups[i] === 'string') {
          groups.push(row.groups[i]);
        }
      }
    }
    const subject = {
      dn: typeof row.dn === 'string' && row.dn ? row.dn
        : AgentCaller.dnOf(row, this.deps.loadAgents()),
      name: typeof row.name === 'string' ? row.name : '',
      sub: typeof row.sub === 'string' ? row.sub : '',
      realm: typeof row.realm === 'string' ? row.realm : '',
      groups: groups,
      administrator: administrator === true
    };
    log.debug("Leaving AgentHostsApi.subjectOf().");
    return subject;
  }

  /**
   * Whether a write may call the store. A presented token
   * without admin:write has already been answered. The response is
   * sent when this returns false.
   *
   * @param req - the request
   * @param res - the response
   * @param action - the act, for the audit row
   * @returns the subject when the store may be called, or null
   */
  writer(req: Json, res: Json, action: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.writer().");
    const gate = this.presented(req, res);
    if (gate.presented && !gate.write) {
      this.refuseWrite(res, action, this.callerLabel(gate.person));
      log.debug("Leaving AgentHostsApi.writer(). Refused.");
      return null;
    }
    let administrator = gate.person &&
      gate.person.administrator === true;
    if (gate.presented && gate.write) {
      administrator = true;
    }
    const subject = this.subjectOf(gate.person, administrator);
    log.debug("Leaving AgentHostsApi.writer().");
    return subject;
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
  async create(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHostsApi.create().");
    try {
      const subject = this.writer(req, res, 'create');
      if (!subject) {
        log.debug("Leaving AgentHostsApi.create(). No admin:write.");
        return;
      }
      const body = this.plainBody(this.deps.parseBody(req));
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
      const subject = this.writer(req, res, 'update');
      if (!subject) {
        log.debug("Leaving AgentHostsApi.update(). No admin:write.");
        return;
      }
      const body = this.plainBody(this.deps.parseBody(req));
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
      const subject = this.writer(req, res, 'delete');
      if (!subject) {
        log.debug("Leaving AgentHostsApi.delete(). No admin:write.");
        return;
      }
      const body = this.plainBody(this.deps.parseBody(req));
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
      if (!this.writer(req, res, 'open-session')) {
        log.debug("Leaving AgentHostsApi.open(). No admin:write.");
        return;
      }
      const body = this.plainBody(this.deps.parseBody(req));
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
      const subject = this.writer(req, res, 'end-session');
      if (!subject) {
        log.debug("Leaving AgentHostsApi.end(). No admin:write.");
        return;
      }
      const body = this.plainBody(this.deps.parseBody(req));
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
        handler: function (req, res, next): Promise<void> {
          return self.create(req, res, next);
        } },
      { method: 'POST', path: UPDATE_PATH,
        tag: 'Directory', operationId: 'updateAgentHost',
        mirrors: 'POST /admin/agent-hosts/update',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.update(req, res, next);
        } },
      { method: 'POST', path: DELETE_PATH,
        tag: 'Directory', operationId: 'deleteAgentHost',
        mirrors: 'POST /admin/agent-hosts/delete',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.delete(req, res, next);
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
