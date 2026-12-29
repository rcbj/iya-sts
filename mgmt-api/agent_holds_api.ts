// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_holds_api.ts
//
// ---------------------------------------------------------------------------
// `/admin-api/agent-holds` (#3028, section 14). The part that does not
// sit on the token endpoint.
//
//   * `GET /admin-api/agent-holds` — a page of the realm's holds, held ones
//     first, by host, person and state. A hold is on one person at one host
//     and on nothing else: `agent`, `delegation` and `platform` find the
//     holds at the hosts they run on. The answer says for each hold whether
//     this caller may restore it, and for each of those hosts whether they
//     may place one. That is a preview, which does nothing, and the act is
//     decided again when it is asked for.
//   * `POST /admin-api/agent-holds/place` — hold every agent acting
//     for one user on one agent host.
//   * `POST /admin-api/agent-holds/restore` — clear that hold after
//     review. The status is the row's, and a hold already restored is a
//     refusal. Standing approvals are neither read from the body nor
//     changed.
//   * `POST /admin-api/agent-holds/check` — whether this agent may
//     proceed. A missing host is a refusal, not a pass.
//
// WHO MAY is the access-control policy's (`xacml/agent_admin_rules.ts`),
// asked through `agent_door.ts` with who calls, what they are to the host,
// and whether the hold a restore names is on them. An administrator, or an
// owner or operator of that host; never an agent, by its own credential or
// by a token that names it; and never the person who is held.
//
// THE ACTOR is the administrator or operator who acted. Place and restore pass
// that caller into the store. A name on the body, including `actor`,
// is not recorded and is not the audit actor.
//
// THE HOST AND THE USER ARE READ FROM THE SERVER. The host has to be
// in this realm's register, and `hosts` on the body is not read: a
// caller who supplied the list could name any host. The user has to be
// a person in this realm's directory, because a hold on a name nobody
// has holds nobody, and would answer that it did. The one exception is the
// restore of a hold in force whose host was deleted while it was placed:
// the hold's own row names the host, and it is lifted there.
//
// A request that presents no token, where the management API asks for none,
// is development's open API. The store still refuses the act when that
// request names no caller.
//
// The store is `common/agent_holds.ts`'s own instance, the one the
// token endpoints check, and it mails the notice. `admin_api.ts`
// spreads `ROUTES` behind the management API's gate. Loading this
// module registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
import CommonProperties = require('../common/properties');
import ownership = require('../common/ownership');
import AgentDoor = require('./agent_door');

type Json = any;

const { Ownership } = ownership;

interface AgentHoldsApiDeps {
  log: typeof helpers.log;
  parseBody: typeof helpers.parseBody;
  errorCodes: typeof errorCodes;
  audit: { audit(event: Json): unknown };
  // Who may ask, which the access-control policy decides.
  door: { admit(req: Json, res: Json, asked: Json,
    facts?: (caller: Json) => Json): Json | null;
    may(caller: Json, asked: Json, facts?: (caller: Json) => Json): boolean;
    callerOf(req: Json, res: Json): Json };
  // The two registers and the directory, when a handler runs.
  loadHolds(): Json;
  loadHosts(): Json;
  loadAgents(): Json;
  loadDelegations(): Json;
  loadPlatforms(): Json;
  // The hosts a hold stops an agent at, or null when they are not readable.
  hostsOf(agent: string): string[] | null;
}

// The claims store did not answer, so nothing was wrong with the request.
const UNCONFIRMED_CODE = 'STS-AGENT-0468';

const NAME_HOST = 'Name the agent host.';

const UNREADABLE = 'The hosts of the agent could not be read.';

// `read()`'s code for an id that is no delegation.
const NO_DELEGATION = 'STS-AGENT-0072';

const FILTERS = ['host', 'agent', 'delegation', 'platform', 'person',
                 'state'];

// The most hosts a page offers a hold at.
const HOSTS_MAX = 50;

const NO_USER = 'No such user.';

const HOST_ALONE = 'Name the agent host in hostId alone. A holdId names a ' +
  'hold that is there already.';

const ONE_OF_THEM = 'Name the agent host in hostId, or a hold in holdId, and ' +
  'not both. A hold says which host it is on.';

const LIST_PATH = '/admin-api/agent-holds';

const PLACE_PATH = '/admin-api/agent-holds/place';

const RESTORE_PATH = '/admin-api/agent-holds/restore';

const CHECK_PATH = '/admin-api/agent-holds/check';

/**
 * Place, restore and check for a restriction hold (#3028).
 */
class AgentHoldsApi {
  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger, the parsers, audit, and the loaders
   */
  constructor(private readonly deps: AgentHoldsApiDeps) {
    deps.log.debug("Entering AgentHoldsApi.constructor().");
    deps.log.debug("Leaving AgentHoldsApi.constructor().");
  }

  /**
   * Builds the route table for the installed instance.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AgentHoldsApi): void {
    helpers.log.debug("Entering AgentHoldsApi.wire().");
    routes = instance.buildRoutes();
    helpers.log.debug("Leaving AgentHoldsApi.wire().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentHoldsApiDeps {
    helpers.log.debug("Entering AgentHoldsApi.defaultDeps().");
    helpers.log.debug("Leaving AgentHoldsApi.defaultDeps().");
    return {
      log: helpers.log,
      parseBody: helpers.parseBody,
      errorCodes: errorCodes,
      audit: audit,
      door: new AgentDoor(AgentDoor.defaultDeps()),
      loadHolds: function (): Json {
        return require('../common/agent_holds');
      },
      loadHosts: function (): Json {
        return require('../common/agent_hosts');
      },
      loadAgents: function (): Json {
        return require('../common/agents');
      },
      loadDelegations: function (): Json {
        return require('../common/agent_delegations');
      },
      loadPlatforms: function (): Json {
        return require('../common/agent_platforms');
      },
      hostsOf: function (agent: string): string[] | null {
        return require('../common/agent_question').hostsOf(agent);
      }
    };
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
    log.debug("Entering AgentHoldsApi.sendJson().");
    res.status(status).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify(body, null, 2));
    log.debug("Leaving AgentHoldsApi.sendJson().");
  }

  /**
   * The store's refusal. The code stays on the response. The JSON
   * does not carry it.
   *
   * @param res - the response
   * @param result - the store's answer
   */
  sendStore(res: Json, result: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHoldsApi.sendStore().");
    const code = codes.codeOf(result);
    const given = result && result.errors;
    const errors: string[] = [];
    if (Array.isArray(given)) {
      for (let i = 0; i < given.length; i += 1) {
        errors.push(String(given[i]));
      }
    }
    if (!errors.length) {
      errors.push(NAME_HOST);
    }
    if (code) {
      codes.mark(res, code);
    }
    this.sendJson(res, code === UNCONFIRMED_CODE
      ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST, {
      ok: false,
      errors: errors
    });
    log.debug("Leaving AgentHoldsApi.sendStore().");
  }

  /**
   * Records that a hold was placed or restored. The actor is the
   * caller argument. A throw here does not change the HTTP answer.
   *
   * @param actor - the caller
   * @param action - place or restore
   * @param hold - the stored hold
   */
  recorded(actor: string, action: string, hold: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.recorded().");
    const row = Object.assign({ events: [] }, hold);
    let name = 'agent.hold.placed';
    let summary = 'A restriction hold was placed.';
    if (action === 'restore') {
      name = 'agent.hold.restored';
      summary = 'A restriction hold was lifted.';
    }
    try {
      this.deps.audit.audit({
        action: name,
        actor: actor || '',
        outcome: 'success',
        protocol: 'Management API',
        channel: 'https',
        target: String(row.id || ''),
        summary: summary,
        detail: {
          holdId: String(row.id || ''),
          userId: String(row.userId || ''),
          hostId: String(row.hostId || ''),
          status: String(row.status || ''),
          reason: String((row.events[row.events.length - 1] || {}).reason ||
            '')
        }
      });
    } catch (e) {
      // The hold is already stored. Losing the row does not change
      // the HTTP answer, and the body's actor is not substituted.
      log.debug("Caught in AgentHoldsApi.recorded(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHoldsApi.recorded().");
  }

  /**
   * The host a write changes, which is the host the policy is asked about:
   * the stored hold's for a restore or a check that names one, and the
   * body's `hostId` for a hold that is placed.
   *
   * @param action - place, restore or check
   * @param body - the parsed body
   * @returns the host's id, or empty
   */
  hostOf(action: string, body: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.hostOf(). " + action);
    const given = body && typeof body === 'object' ? body : {};
    let host = typeof given.hostId === 'string' && action !== 'restore'
      ? given.hostId.trim() : '';
    if (action !== 'place' && given.holdId !== undefined) {
      const held = this.deps.loadHolds().get(given.holdId);
      host = held && held.ok === true ? String(held.hold.hostId) : '';
    }
    log.debug("Leaving AgentHoldsApi.hostOf().");
    return host;
  }

  /**
   * The host a body or a hold names, as the store's list: that host
   * when this realm's register holds it, and nothing otherwise.
   *
   * @param hostId - the id
   * @returns the list the store matches the id against
   */
  hostList(hostId: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.hostList().");
    const id = typeof hostId === 'string' ? hostId.trim().toLowerCase()
      : '';
    const got = id ? this.deps.loadHosts().get(id) : null;
    const out = got && got.ok === true ? [{ id: got.host.id }] : [];
    log.debug("Leaving AgentHoldsApi.hostList(). " + out.length);
    return out;
  }

  /**
   * The host a restore is of: the register's, or, for a host deleted while
   * the hold was being placed, the id the hold itself names, so a hold that
   * outlived its host can still be lifted. The hold is this realm's row, so
   * no caller chose the id.
   *
   * @param held - the stored hold, as `get()` answers it
   * @returns the list the store matches the id against
   */
  restoreList(held: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.restoreList().");
    const hostId = held && held.ok === true ? held.hold.hostId : '';
    const listed = this.hostList(hostId);
    const gone = !listed.length && typeof hostId === 'string' &&
      !!hostId.trim() && held.hold.status === 'held';
    log.debug("Leaving AgentHoldsApi.restoreList(). " + gone);
    return gone ? [{ id: hostId.trim() }] : listed;
  }

  /**
   * Places a hold on a person this realm's directory holds. A body
   * that names no user is the store's refusal.
   *
   * @param body - the parsed body
   * @param actor - the caller, or empty
   * @returns the store's answer, or the refusal
   */
  askPlace(body: Json, actor: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHoldsApi.askPlace().");
    const asked = typeof body.userId === 'string' ? body.userId.trim()
      : '';
    let userId = '';
    if (asked) {
      const found = this.deps.loadAgents().person(asked);
      userId = found && found.kind === 'person' ? String(found.dn) : '';
      if (!userId) {
        const refused = { ok: false, errors: [NO_USER] };
        codes.mark(refused, 'STS-AGENT-0312');
        log.debug("Leaving AgentHoldsApi.askPlace(). Nobody.");
        return refused;
      }
    }
    const result = this.deps.loadHolds().place({
      userId: userId,
      hostId: body.hostId,
      hosts: this.hostList(body.hostId),
      reason: AgentDoor.reasonOf(body)
    }, actor);
    log.debug("Leaving AgentHoldsApi.askPlace().");
    return result;
  }

  /**
   * Runs place, restore or check. The caller argument is the actor
   * for the two writes. Check does not take one.
   *
   * @param action - place, restore or check
   * @param body - the parsed body
   * @param actor - the caller, or empty
   * @returns the store's answer, or a promise of it
   */
  ask(action: string, body: Json, actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.ask().");
    const holds = this.deps.loadHolds();
    let result: Json = null;
    if (action === 'place') {
      result = this.askPlace(body, actor);
    } else if (action === 'restore') {
      const held = holds.get(body.holdId);
      result = held && held.ok !== true ? held : holds.restore({
        holdId: body.holdId,
        hosts: this.restoreList(held),
        reason: AgentDoor.reasonOf(body)
      }, actor);
    } else {
      // A check that names a hold is of the host that hold is on.
      const held = body.holdId === undefined ? null : holds.get(body.holdId);
      const hostId = held && held.ok === true ? held.hold.hostId
        : body.hostId;
      result = held && held.ok !== true ? held : holds.check({
        agentId: body.agentId,
        userId: body.userId,
        holdId: body.holdId,
        hostId: hostId,
        hosts: this.hostList(hostId)
      });
    }
    log.debug("Leaving AgentHoldsApi.ask().");
    return result;
  }

  /**
   * The hosts a list is of, and whom a hold placed from it would be on.
   *
   * @param query - `host`, `agent`, `delegation` and `platform`
   * @returns the ids of the hosts, null when none was asked for; and the
   *   person the delegation begins with, or ''. Null when a register could
   *   not be read
   */
  private whereOf(query: Json): { hosts: string[] | null, person: string } |
      null {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.whereOf().");
    const text = function (name: string): string {
      return typeof query[name] === 'string' ? query[name].trim() : '';
    };
    const sets: (string[] | null)[] = [];
    let person = '';
    let agent = text('agent');
    if (agent) {
      sets.push(this.deps.hostsOf(agent));
    }
    if (text('delegation')) {
      const chain = this.deps.loadDelegations().chainOf(text('delegation'));
      const rows = chain && chain.ok === true ? chain.rows : [];
      agent = rows.length ? String(rows[0].delegate) : '';
      const first = rows.length ? String(rows[rows.length - 1].delegator) : '';
      const found = first ? this.deps.loadAgents().person(first) : null;
      person = found && found.kind === 'person' ? String(found.dn) : '';
      // A delegation nobody has is at no host. A chain with a link that is
      // missing is one nobody can answer for.
      const unknown = !rows.length && this.deps.errorCodes.codeOf(
        this.deps.loadDelegations().read(text('delegation'))) ===
        NO_DELEGATION;
      sets.push(agent ? this.deps.hostsOf(agent) : (unknown ? [] : null));
    }
    if (text('platform')) {
      const one = this.deps.loadPlatforms().list().find(
        (row: Json) => row.id === text('platform'));
      sets.push(one && one.host ? [String(one.host)] : []);
    }
    if (text('host')) {
      sets.push([text('host').toLowerCase()]);
    }
    log.debug("Leaving AgentHoldsApi.whereOf(). " + sets.length);
    if (sets.some((one) => one === null)) {
      return null;
    }
    // Each name that was given narrows the list.
    return { person: person, hosts: sets.length ?
      (sets as string[][]).reduce((all, one) => all.filter(
        (id) => one.indexOf(id) >= 0)) : null };
  }

  /**
   * One page of the holds, what each stops and what this caller may do.
   * Only the rows of the page and the hosts asked for are put to the policy.
   *
   * @param query - the filters, `page` and `per`
   * @param caller - who asks
   * @returns the answer, or null when a register could not be read
   */
  pageOf(query: Json, caller: Json): Json {
    const { log, door } = this.deps;
    log.debug("Entering AgentHoldsApi.pageOf().");
    const agents = this.deps.loadAgents();
    const where = this.whereOf(query);
    if (!where) {
      log.debug("Leaving AgentHoldsApi.pageOf(). Unreadable.");
      return null;
    }
    const filter: Record<string, string> = {};
    FILTERS.forEach(function (name) {
      filter[name] = typeof query[name] === 'string' ? query[name].trim()
        : '';
    });
    const who = filter.person ? agents.person(filter.person) : null;
    const nobody = !!filter.person && !(who && who.dn);
    const cut = agents.pageOf(query, Infinity);
    const found = this.deps.loadHolds().list({
      hosts: nobody ? [] : where.hosts, userId: who ? who.dn : '',
      state: filter.state }, cut.offset, cut.perPage);
    const names: Record<string, string> = {};
    const nameOf = (id: string): string => {
      if (names[id] === undefined) {
        // Without its counters, which are read from every session it has.
        const got = this.deps.loadHosts().get(id, false);
        names[id] = got && got.ok === true ? String(
          got.host.displayName || '') : '';
      }
      return names[id];
    };
    const asked = function (host: string, act: string): Json {
      return { kind: 'agent-hold', id: host, act: act, stewards: true,
               refusedAs: '' };
    };
    const holds = found.holds.map((one: Json): Json =>
      Object.assign({}, one, { hostName: nameOf(one.hostId),
        mayRestore: one.status === 'held' && door.may(caller,
          asked(one.hostId, 'restore'), (by: Json): Json => ({ relations:
            this.isOn(by, one) ? ['held-person'] : [] })) }));
    const hosts = (where.hosts || []).slice(0, HOSTS_MAX)
      .filter((id) => !!nameOf(id)).map((id) => ({ id: id,
        displayName: nameOf(id),
        mayPlace: door.may(caller, asked(id, 'place')) }));
    log.debug("Leaving AgentHoldsApi.pageOf(). " + found.total);
    return { ok: true, holds: holds, total: found.total, filter: filter,
      hosts: hosts, person: where.person,
      hostsMore: (where.hosts || []).length > HOSTS_MAX,
      // The offset is this module's, and JSON leaves out what is undefined.
      paging: Object.assign(agents.pageOf(query, found.total),
                            { noun: '', offset: undefined }) };
  }

  /**
   * Answers a page of the realm's holds.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  list(req: Json, res: Json, next: Json): void {
    const { log, door } = this.deps;
    log.debug("Entering AgentHoldsApi.list().");
    try {
      const page = this.pageOf(req.query || {}, door.callerOf(req, res));
      if (page) {
        this.sendJson(res, HttpStatus.OK, page);
      } else {
        this.deps.errorCodes.mark(res, 'STS-AGENT-0743');
        this.sendJson(res, HttpStatus.SERVICE_UNAVAILABLE,
          { ok: false, errors: [UNREADABLE] });
      }
      log.debug("Leaving AgentHoldsApi.list().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a hold refusal.
      log.debug("Caught in AgentHoldsApi.list(): " +
        ((e && (e as Error).message) || e));
      next(e);
    }
  }

  /**
   * Whether the hold a restore names is on the person who asks. The user is
   * resolved again, and the stored name is compared where the directory
   * holds nobody of it now. A directory that does not answer cannot say it
   * is somebody else, so it is them.
   *
   * @param caller - who asks
   * @param body - the parsed body
   * @returns whether it is theirs
   */
  heldBy(caller: Json, body: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.heldBy().");
    const held = this.deps.loadHolds().get(body.holdId);
    const own = !!held && held.ok === true && this.isOn(caller, held.hold);
    log.debug("Leaving AgentHoldsApi.heldBy(). " + own);
    return own;
  }

  // Whether a hold is on this caller, as heldBy() says.
  private isOn(caller: Json, hold: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.isOn().");
    let own = !!caller.dn;
    try {
      const on = own ? this.deps.loadAgents().person(hold.userId) : null;
      own = own && Ownership.dnKey((on && on.dn) || hold.userId) ===
        Ownership.dnKey(caller.dn);
    } catch (e) {
      log.debug("Caught in AgentHoldsApi.isOn(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHoldsApi.isOn(). " + own);
    return own;
  }

  /**
   * One act. Who may ask is decided before anything the body says is
   * answered, so a caller who may not is not told which field is missing.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   * @param action - place, restore or check
   */
  async perform(req: Json, res: Json, next: Json,
      action: string): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.perform().");
    try {
      const parsed = this.deps.parseBody(req);
      const body = parsed && typeof parsed === 'object' ? parsed : {};
      const host = this.hostOf(action, body);
      const self = this;
      const caller = this.deps.door.admit(req, res, { kind: 'agent-hold',
        id: host, act: action, stewards: true,
        refusedAs: 'agent.hold.administration.refused' },
      function (who: Json): Json {
        return { relations: action === 'restore' &&
          self.heldBy(who, body) ? ['held-person'] : [] };
      });
      if (!caller) {
        log.debug("Leaving AgentHoldsApi.perform(). Not admitted.");
        return;
      }
      if (action !== 'check' && AgentDoor.reasonOf(body) === null) {
        this.deps.errorCodes.mark(res, 'STS-AGENT-0742');
        this.sendJson(res, HttpStatus.BAD_REQUEST,
          { ok: false, errors: [AgentDoor.REASON] });
        log.debug("Leaving AgentHoldsApi.perform(). Reason.");
        return;
      }
      if (body.holdId !== undefined && (action === 'place' ||
          (action === 'check' && body.hostId !== undefined))) {
        this.deps.errorCodes.mark(res, 'STS-AGENT-0744');
        this.sendJson(res, HttpStatus.BAD_REQUEST,
          { ok: false, errors: [action === 'place' ? HOST_ALONE
            : ONE_OF_THEM] });
        log.debug("Leaving AgentHoldsApi.perform(). It names a hold.");
        return;
      }
      const actor = String(caller.name || '');
      const result = await this.ask(action, body, actor);
      if (!result || result.ok !== true) {
        this.sendStore(res, result);
        log.debug("Leaving AgentHoldsApi.perform(). Refused.");
        return;
      }
      if (action === 'place' || action === 'restore') {
        this.recorded(actor, action, result.hold);
      }
      this.sendJson(res, HttpStatus.OK, result);
      log.debug("Leaving AgentHoldsApi.perform().");
    } catch (e) {
      // A throw is the fault boundary's failure, not a hold refusal.
      log.debug("Caught in AgentHoldsApi.perform(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentHoldsApi.perform(). Threw.");
      next(e);
    }
  }

  /**
   * Places a hold. The actor is the caller, not the body.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  place(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.place().");
    log.debug("Leaving AgentHoldsApi.place().");
    return this.perform(req, res, next, 'place');
  }

  /**
   * Restores a hold.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  restore(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.restore().");
    log.debug("Leaving AgentHoldsApi.restore().");
    return this.perform(req, res, next, 'restore');
  }

  /**
   * Checks a hold. A missing host is the store's refusal.
   *
   * @param req - the request
   * @param res - the response
   * @param next - the fault boundary
   */
  check(req: Json, res: Json, next: Json): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AgentHoldsApi.check().");
    log.debug("Leaving AgentHoldsApi.check().");
    return this.perform(req, res, next, 'check');
  }

  /**
   * Builds the operations' route table.
   *
   * @returns the route rows
   */
  buildRoutes(): IyaApi.AdminRow[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering AgentHoldsApi.buildRoutes().");
    const ROUTES: IyaApi.AdminRow[] = [
      { method: 'GET', path: LIST_PATH,
        tag: 'Directory', operationId: 'getAgentHolds',
        mirrors: 'GET /admin/agent-holds',
        parameters: [
          { name: 'host', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'One agent host\'s holds. Empty is every ' +
              'host\'s.' },
          { name: 'agent', in: 'query', required: false,
            schema: { type: 'string', maxLength: 1024 },
            description: 'The holds at every host this agent runs on, by ' +
              'its id or its urn. One of them stops the agent while it ' +
              'acts for the person held.' },
          { name: 'delegation', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'The holds at every host of the agent that ' +
              'receives this delegation. person in the answer is who the ' +
              'delegation begins with, when that is a person.' },
          { name: 'platform', in: 'query', required: false,
            schema: { type: 'string', maxLength: 128 },
            description: 'The holds at the host this platform ' +
              'registration names.' },
          { name: 'person', in: 'query', required: false,
            schema: { type: 'string', maxLength: 1024 },
            description: 'The holds on one person, by username or ' +
              'distinguished name.' },
          { name: 'state', in: 'query', required: false,
            schema: { type: 'string', maxLength: 32 },
            description: 'held, or cleared for one that was lifted. ' +
              'An unknown value matches nothing.' },
          { name: 'page', in: 'query', required: false,
            schema: { type: 'integer', minimum: 1, examples: [1] },
            description: 'Which page of the match to return. A page past ' +
              'the end returns the last one.' },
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
      { method: 'POST', path: PLACE_PATH,
        tag: 'Directory', operationId: 'placeAgentHold',
        mirrors: 'POST /admin/agent-holds',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.place(req, res, next);
        } },
      { method: 'POST', path: RESTORE_PATH,
        tag: 'Directory', operationId: 'restoreAgentHold',
        mirrors: 'POST /admin/agent-holds',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.restore(req, res, next);
        } },
      { method: 'POST', path: CHECK_PATH,
        tag: 'Directory', operationId: 'checkAgentHold',
        mirrors: 'no console page — a gateway or a script asks it',
        handlerOwnsBody: true,
        handler: function (req, res, next): Promise<void> {
          return self.check(req, res, next);
        } }
    ];
    log.debug("Leaving AgentHoldsApi.buildRoutes().");
    return ROUTES;
  }
}

let routes: IyaApi.AdminRow[] = [];

const slot = new InstanceSlot<AgentHoldsApi>(
  'mgmt-api/agent_holds_api',
  function (): AgentHoldsApi {
    helpers.log.debug("Entering AgentHoldsApi.build().");
    const instance = new AgentHoldsApi(AgentHoldsApi.defaultDeps());
    helpers.log.debug("Leaving AgentHoldsApi.build().");
    return instance;
  },
  AgentHoldsApi.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Restriction holds on `/admin-api` (#3028, section 14).
 *
 * `admin_api.ts` spreads `ROUTES` behind its gate.
 *
 * @namespace
 */
export = {
  AgentHoldsApi: AgentHoldsApi,
  installInstance: function (instance: AgentHoldsApi): void {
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
  hostOf: slot.forward('hostOf'),
  get ROUTES(): IyaApi.AdminRow[] {
    helpers.log.debug("Entering ROUTES().");
    slot.get();
    helpers.log.debug("Leaving ROUTES().");
    return routes;
  }
};
