// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_hosts.ts — AGENT HOSTS A PERSON OWNS OR OPERATES
// (#3028).
//
// Resources I own already lists roles, groups, service accounts and
// applications. A host is the same kind of object, on its own pages
// rather than a fifth owned kind: `/portal/agent-hosts` and
// `/portal/agent-hosts/host?id=`. The id is the query the portal
// router already forwards. There is no second router.
//
// THE ACCOUNT API IS THE ONLY DOOR, and the person is the token's subject.
// WHAT THEY MAY DO IS THE ACCESS-CONTROL POLICY'S (`portal_agent_door.ts`):
// an owner changes the operators, the roles and the owners, and never leaves
// a host with none or with only themselves; an operator changes none of the
// three; nobody creates, deletes, renames or binds a host here, or sets what
// a Security Administrator decides. The caller is never an administrator
// here, so one who is not an owner does not change a host in the portal.
//
// An email, a role claimed in the body, and a host id that is not the id on
// the record are not authority. Who the person is comes from the directory.
//
// The store is constructed for the handler. The default is the process
// singleton. A test passes its own instance.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import PortalAgentDoor = require('./portal_agent_door');
import PortalProperties = require('./properties');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const PER_PAGE = PortalProperties.PER_PAGE;

const NAME_HOST = 'Name the host.';

const NO_PRINCIPAL = 'The directory holds no person and no group by one ' +
  'of those names.';

const NO_HOST = 'No such host.';

const NAME_CALLER = 'Name the caller.';

interface HostDeps {
  log: { debug(message: string): void };
  hosts: () => Json;
  agents: () => Json;
  audit: () => Json;
  errorCodes: { codeOf(target: object): string };
}

// A DN as the directory compares it. Case and the spaces around a
// comma do not matter.
function dnKey(dn: unknown): string {
  helpers.log.debug("Entering dnKey().");
  helpers.log.debug("Leaving dnKey().");
  return String(dn || '').trim().toLowerCase().replace(/\s*,\s*/g, ',');
}

function querySchema(operationId: string, names: string[]): Json {
  helpers.log.debug("Entering querySchema().");
  let out: Json = null;
  try {
    out = ModelZod.query('account', operationId);
  } catch (e) {
    helpers.log.debug("Caught in querySchema(): " +
      ((e && e.message) || e));
    const zod = require('zod');
    const shape: Json = {};
    names.forEach(function (name: string): void {
      shape[name] = zod.string().optional();
    });
    out = zod.object(shape);
  }
  helpers.log.debug("Leaving querySchema().");
  return out;
}

// id is required. The lists are a string or an array of strings,
// which is what one form control and a repeated control each send.
// enabled, policy and standing are accepted so the handler can refuse
// them. A display name is not a field: renaming is not this operation.
function bodySchema(operationId: string): Json {
  helpers.log.debug("Entering bodySchema().");
  let out: Json = null;
  try {
    out = ModelZod.body('account', operationId);
  } catch (e) {
    helpers.log.debug("Caught in bodySchema(): " +
      ((e && e.message) || e));
    const zod = require('zod');
    const list = zod.union([zod.string(), zod.array(zod.string())]);
    out = zod.object({
      id: zod.string(),
      owners: list.optional(),
      operators: list.optional(),
      roles: list.optional(),
      addOwner: zod.string().optional(),
      enabled: zod.boolean().optional(),
      policy: zod.string().optional(),
      standing: zod.boolean().optional()
    });
  }
  helpers.log.debug("Leaving bodySchema().");
  return out;
}

/**
 * Agent hosts the signed-in person owns or operates (#3028).
 */
class PortalAgentHosts {
  /**
   * Builds the module over its store and the directory.
   *
   * @param deps - the store, the directory and the logger
   */
  constructor(private readonly deps: HostDeps) {
    deps.log.debug("Entering PortalAgentHosts.constructor().");
    deps.log.debug("Leaving PortalAgentHosts.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): HostDeps {
    helpers.log.debug("Entering PortalAgentHosts.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentHosts.defaultDeps().");
    return {
      log: helpers.log,
      hosts: function hosts(): Json {
        helpers.log.debug("Entering hosts().");
        helpers.log.debug("Leaving hosts().");
        return require('../common/agent_hosts');
      },
      agents: function (): Json {
        return require('../common/agents');
      },
      audit: function (): Json {
        return require('../common/audit');
      },
      errorCodes: require('../common/error_codes')
    };
  }

  /**
   * Blank lines dropped. A string is one value or one value a line.
   *
   * @param value - the body's field
   * @returns the texts
   */
  private lines(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.lines().");
    const raw = Array.isArray(value) ? value : [value];
    const out: string[] = [];
    raw.forEach(function (one: unknown): void {
      String(one === undefined || one === null ? '' : one)
        .split(/\r?\n/)
        .forEach(function (line: string): void {
          const trimmed = line.trim();
          if (trimmed) {
            out.push(trimmed);
          }
        });
    });
    log.debug("Leaving PortalAgentHosts.lines(). " + out.length);
    return out;
  }

  /**
   * `owner`, `operator`, `both`, or `''` when the person is neither.
   *
   * @param person - the caller, as the policy is asked about them
   * @param host - the store's host
   * @returns the role
   */
  private place(person: Json, host: Json): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.place().");
    const held: string[] = require('../common/agent_administration')
      .relations(person, { owner: host.owners, operator: host.operators });
    const role = held.length > 1 ? 'both' : (held[0] || '');
    log.debug("Leaving PortalAgentHosts.place(). " + role);
    return role;
  }

  /**
   * Whether the person may do this to a host. The answer is already sent
   * when they may not.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param person - the caller, as the policy is asked about them
   * @param id - the host
   * @param act - the act
   * @param attributes - what a change writes
   * @returns whether they may
   */
  private admitted(ctx: AccountContext, res: Json, person: Json, id: string,
                   act: string, attributes: string[] = []): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.admitted(). " + act);
    const held = require('../common/agent_administration')
      .objectFacts(person, 'agent-host', id);
    const yes = PortalAgentDoor.admit(ctx, res, { kind: 'agent-host',
      id: id, act: act, caller: person, relations: held.relations,
      state: held.state, attributes: attributes });
    log.debug("Leaving PortalAgentHosts.admitted(). " + yes);
    return yes;
  }

  /**
   * The host as the page draws it. The client id and the SPIFFE ids
   * stay on the store.
   *
   * @param host - the store's host
   * @returns the fields the page shows
   */
  private shown(host: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.shown().");
    const out = {
      id: host.id,
      displayName: host.displayName,
      owners: host.owners || [],
      operators: host.operators || [],
      roles: host.roles || [],
      // Its own Agent Supervisors (#3523), shown to whom the host is shown.
      supervisors: host.supervisors || [],
      live: host.live,
      unique: host.unique
    };
    log.debug("Leaving PortalAgentHosts.shown().");
    return out;
  }

  /**
   * The page number, at least 1.
   *
   * @param query - the operation's query
   * @returns the page
   */
  private pageOf(query: Json): number {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.pageOf().");
    const n = Number(query && query.page);
    let at = 1;
    if (Number.isFinite(n) && n >= 1) {
      at = Math.floor(n);
    }
    log.debug("Leaving PortalAgentHosts.pageOf().");
    return at;
  }

  /**
   * One page of the hosts whose owner or operator DNs name this person.
   *
   * @param person - the caller, as the policy is asked about them
   * @param query - `page`
   * @returns `{ kind, rows, paging }`
   */
  private list(person: Json, query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.list().");
    const mine: Json[] = [];
    let hosts: Json[] = [];
    try {
      hosts = this.deps.hosts().stewardedBy(person.keys || []);
    } catch (e) {
      log.debug("Caught in PortalAgentHosts.list(): " +
        ((e && e.message) || e));
    }
    const self = this;
    hosts.forEach(function (host: Json): void {
      const role = self.place(person, host);
      if (!role) {
        return;
      }
      const row = self.shown(host);
      row.role = role;
      mine.push(row);
    });
    const pages = Math.max(1, Math.ceil(mine.length / PER_PAGE));
    const at = Math.min(pages, this.pageOf(query));
    const shown = mine.slice((at - 1) * PER_PAGE, at * PER_PAGE);
    log.debug("Leaving PortalAgentHosts.list(). " + mine.length);
    return {
      kind: 'hosts',
      rows: shown,
      paging: { page: at, pages: pages, per: PER_PAGE,
                total: mine.length }
    };
  }

  /**
   * One host the person owns or operates, or a null host when the
   * query names none. An id that is not theirs is the same answer as
   * an id the store does not have.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param query - `id`
   * @returns the answer
   */
  private one(ctx: AccountContext, res: Json,
              caller: AccountCaller | null, query: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.one().");
    const id = String((query && query.id) || '').trim();
    if (!id) {
      log.debug("Leaving PortalAgentHosts.one(). No id.");
      return ctx.json(res, 200, { kind: 'host', host: null, role: '' });
    }
    const person = PortalAgentDoor.who(caller);
    if (!this.admitted(ctx, res, person, id, 'read')) {
      log.debug("Leaving PortalAgentHosts.one(). Not permitted.");
      return undefined;
    }
    let got: Json = { ok: false, errors: [NO_HOST] };
    try {
      got = this.deps.hosts().get(id);
    } catch (e) {
      log.debug("Caught in PortalAgentHosts.one(): " +
        ((e && e.message) || e));
    }
    const codes = ctx.errorCodes || this.deps.errorCodes;
    if (!got.ok) {
      log.debug("Leaving PortalAgentHosts.one(). Missing.");
      return ctx.refuse(res, 404, codes.codeOf(got) ||
        'STS-AGENT-0248', got.errors || [NO_HOST]);
    }
    const role = this.place(person, got.host);
    log.debug("Leaving PortalAgentHosts.one().");
    return ctx.json(res, 200, {
      kind: 'host', host: this.shown(got.host), role: role
    });
  }

  /**
   * Puts the directory's own name in place of each owner and operator the
   * host does not have yet. A person and a group are the only two there are.
   *
   * @param patch - the change, whose lists are rewritten
   * @param host - the host as it is
   * @returns false when a name is neither
   */
  private resolved(patch: Json, host: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.resolved().");
    let ok = true;
    ['owners', 'operators'].forEach((field) => {
      const held = (host[field] || []).map(dnKey);
      if (patch[field]) {
        patch[field] = patch[field].map((name: string): string => {
          if (held.indexOf(dnKey(name)) >= 0) {
            return name;
          }
          const found = this.deps.agents().principal(name);
          ok = ok && (found.kind === 'person' || found.kind === 'group');
          return found.dn;
        });
      }
    });
    log.debug("Leaving PortalAgentHosts.resolved(). " + ok);
    return ok;
  }

  /**
   * The audit row of a change, as `/admin-api` writes it.
   *
   * @param username - who made it
   * @param host - the host as it is now
   */
  private recorded(username: string, host: Json): void {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.recorded().");
    this.deps.audit().audit({
      action: 'agent.host.updated', actor: username, outcome: 'success',
      protocol: 'User portal', channel: 'portal', target: host.id,
      summary: 'An agent host was changed in the portal.',
      detail: { displayName: host.displayName, owners: host.owners,
                operators: host.operators, clientId: host.clientId }
    });
    log.debug("Leaving PortalAgentHosts.recorded().");
  }

  /**
   * Changes operators, roles or owners. The store decides the owner
   * rules. This method does not pass a display name, a client id, or
   * `administrator: true`.
   *
   * @param ctx - the account API's helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the signed-in person
   * @param input - the checked body
   * @returns the answer
   */
  private update(ctx: AccountContext, req: Json, res: Json,
                 caller: AccountCaller | null, input: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.update().");
    if (!caller || !caller.username) {
      log.debug("Leaving PortalAgentHosts.update(). No caller.");
      return ctx.refuse(res, 400, 'STS-AGENT-0203', NAME_CALLER);
    }
    const body = (input && input.body) ||
      (req && req.body) || {};
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      log.debug("Leaving PortalAgentHosts.update(). No body.");
      return ctx.refuse(res, 400, 'STS-AGENT-0245', NAME_HOST);
    }
    const id = String(body.id || '').trim();
    if (!id) {
      log.debug("Leaving PortalAgentHosts.update(). No id.");
      return ctx.refuse(res, 400, 'STS-AGENT-0245', NAME_HOST);
    }
    const person = PortalAgentDoor.who(caller);
    const asked = ['create', 'delete'].indexOf(body.action) >= 0 ?
      body.action : 'update';
    const written = ['enabled', 'policy', 'standing', 'displayName',
      'clientId', 'spiffeIds', 'owners', 'operators', 'roles',
      // Shown here and changed by an administrator: the policy refuses it
      // (#3523, `portal-supervisors`).
      'supervisors']
      .filter((name) => Object.prototype.hasOwnProperty.call(body, name))
      .concat(body.action === 'rename' ? ['displayName'] : [])
      .concat(body.addOwner ? ['owners'] : []);
    if (!this.admitted(ctx, res, person, id, asked, written)) {
      log.debug("Leaving PortalAgentHosts.update(). Not permitted.");
      return undefined;
    }
    let got: Json = { ok: false, errors: [NO_HOST] };
    try {
      got = this.deps.hosts().get(id);
    } catch (e) {
      log.debug("Caught in PortalAgentHosts.update(): " +
        ((e && e.message) || e));
    }
    const codes = ctx.errorCodes || this.deps.errorCodes;
    if (!got.ok) {
      log.debug("Leaving PortalAgentHosts.update(). Missing.");
      return ctx.refuse(res, 404, codes.codeOf(got) ||
        'STS-AGENT-0248', got.errors || [NO_HOST]);
    }
    const role = this.place(person, got.host);
    const savedText = ctx.translatorFor(caller.username)
      .text('portalAgents.host.saved');
    const patch: Json = {};
    let owners: string[] | null = null;
    if (Object.prototype.hasOwnProperty.call(body, 'owners')) {
      owners = this.lines(body.owners);
    }
    if (Object.prototype.hasOwnProperty.call(body, 'addOwner')) {
      const extra = this.lines(body.addOwner);
      if (extra.length) {
        const base = owners === null ? (got.host.owners || []).slice()
                                      : owners.slice();
        extra.forEach(function (dn: string): void {
          base.push(dn);
        });
        owners = base;
      }
    }
    if (owners !== null) {
      patch.owners = owners;
    }
    if (Object.prototype.hasOwnProperty.call(body, 'operators')) {
      patch.operators = this.lines(body.operators);
    }
    if (Object.prototype.hasOwnProperty.call(body, 'roles')) {
      patch.roles = this.lines(body.roles);
    }
    if (!Object.keys(patch).length) {
      log.debug("Leaving PortalAgentHosts.update(). Nothing to change.");
      return ctx.json(res, 200, {
        ok: true, message: savedText,
        view: { kind: 'host', host: this.shown(got.host), role: role }
      });
    }
    if (!this.resolved(patch, got.host)) {
      log.debug("Leaving PortalAgentHosts.update(). Nobody by that name.");
      return ctx.refuse(res, 400, 'STS-AGENT-0583', NO_PRINCIPAL);
    }
    let saved: Json = { ok: false, errors: [NO_HOST] };
    try {
      saved = this.deps.hosts().update(person, id, patch);
    } catch (e) {
      log.debug("Caught in PortalAgentHosts.update(): " +
        ((e && e.message) || e));
    }
    if (!saved.ok) {
      log.debug("Leaving PortalAgentHosts.update(). Refused.");
      return ctx.refuse(res, 403, codes.codeOf(saved) ||
        'STS-AGENT-0254', saved.errors || [NO_HOST]);
    }
    this.recorded(caller.username, saved.host);
    const nextRole = this.place(person, saved.host);
    log.debug("Leaving PortalAgentHosts.update().");
    return ctx.json(res, 200, {
      ok: true, message: savedText,
      view: {
        kind: 'host', host: this.shown(saved.host),
        role: nextRole || role
      }
    });
  }

  /**
   * The operations, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentHosts.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/agent-hosts',
        operationId: 'getAgentHosts', tag: 'Agent hosts',
        access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-hosts',
        query: querySchema('getAgentHosts', ['page']),
        handler: function (req, res, caller, input): unknown {
          const query = (input && input.query) ||
            (req && req.query) || {};
          const person = PortalAgentDoor.who(caller);
          return self.admitted(ctx, res, person, '', 'list')
            ? ctx.json(res, 200, self.list(person, query)) : undefined;
        } },
      { method: 'GET', path: ctx.BASE + '/agent-hosts/host',
        operationId: 'getAgentHost', tag: 'Agent hosts',
        access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-hosts/host',
        query: querySchema('getAgentHost', ['id']),
        handler: function (req, res, caller, input): unknown {
          const query = (input && input.query) ||
            (req && req.query) || {};
          return self.one(ctx, res, caller, query);
        } },
      { method: 'POST', path: ctx.BASE + '/agent-hosts/host',
        operationId: 'updateAgentHost', tag: 'Agent hosts',
        access: 'person',
        mirrors: 'POST ' + ctx.PORTAL + '/agent-hosts/host',
        // Who may run agents there, and as whom.
        recentAuth: true,
        body: bodySchema('updateAgentHost'),
        handler: function (req, res, caller, input): unknown {
          return self.update(ctx, req, res, caller, input || {});
        } }
    ];
    log.debug("Leaving PortalAgentHosts.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentHosts>(
  'portal/portal_agent_hosts',
  () => new PortalAgentHosts(PortalAgentHosts.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Agent hosts the signed-in person owns or operates (#3028).
 * @namespace
 */
export = {
  PortalAgentHosts: PortalAgentHosts,
  installInstance: (instance: PortalAgentHosts): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
