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
// THE ACCOUNT API IS THE ONLY DOOR, and the person is the token's
// subject. Creating, deleting and renaming are not done here. A
// security-administrator policy (enabled, policy, standing) is not
// edited here. An owner changes operators, other roles, and owners
// except the last owner. An operator can change none of them. Those
// two refusals are the host store's, on the directory DNs already
// stored on the host. This module does not set `administrator`, so a
// realm administrator who is not an owner does not change a host
// through the portal.
//
// An email, a role claimed in the body, and a host id that is not the
// id on the record are not authority. The person's DN comes from the
// directory (`groupsOfUser`), or from `caller.dn` when the directory
// has not answered one. A DN under `ou=agents` does not administer.
//
// The store is constructed for the handler. The default is the process
// singleton. A test passes its own instance.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import PortalProperties = require('./properties');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const PER_PAGE = PortalProperties.PER_PAGE;

const NOT_PORTAL = 'Creating, deleting, and renaming a host are ' +
  'not done from the portal.';

const STANDING = 'Only a security administrator can set standing ' +
  'approval.';

const NOT_ADMIN = 'An agent does not administer the register.';

const NAME_HOST = 'Name the host.';

const NO_PRINCIPAL = 'The directory holds no person and no group by one ' +
  'of those names.';

const NO_HOST = 'No such host.';

const NAME_CALLER = 'Name the caller.';

interface HostDeps {
  log: { debug(message: string): void };
  hosts: () => Json;
  directory: () => Json;
  agents: () => Json;
  audit: () => Json;
  errorCodes: { codeOf(target: object): string };
}

interface Who {
  dn: string;
  groups: string[];
  username: string;
  sub: string;
  realm: string;
  agent: boolean;
}

// A DN as the directory compares it. Case and the spaces around a
// comma do not matter.
function dnKey(dn: unknown): string {
  helpers.log.debug("Entering dnKey().");
  helpers.log.debug("Leaving dnKey().");
  return String(dn || '').trim().toLowerCase().replace(/\s*,\s*/g, ',');
}

// A distinguished name under ou=agents. A bare username is not one.
function agentDn(dn: string): boolean {
  helpers.log.debug("Entering agentDn().");
  const key = dnKey(dn);
  const yes = /(^|,)ou=agents(,|$)/.test(key);
  helpers.log.debug("Leaving agentDn(). " + yes);
  return yes;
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
      directory: function directory(): Json {
        helpers.log.debug("Entering directory().");
        helpers.log.debug("Leaving directory().");
        return require('../ldap/ldap_server');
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
   * Who the token is, as directory DNs. The body is not read.
   *
   * @param caller - the signed-in person
   * @returns the DN, the groups, and whether that DN is an agent
   */
  private who(caller: AccountCaller | null): Who {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.who().");
    const out: Who = {
      dn: '', groups: [], username: '', sub: '', realm: '',
      agent: false
    };
    if (!caller) {
      log.debug("Leaving PortalAgentHosts.who(). Nobody.");
      return out;
    }
    out.username = String(caller.username || '');
    out.sub = String(caller.sub || '');
    out.realm = String(caller.realm || '');
    let found: Json = null;
    try {
      found = this.deps.directory().groupsOfUser(out.username) || {};
    } catch (e) {
      log.debug("Caught in PortalAgentHosts.who(): " +
        ((e && e.message) || e));
      found = {};
    }
    if (found && found.dn) {
      out.dn = String(found.dn);
    } else if ((caller as Json).dn) {
      out.dn = String((caller as Json).dn);
    }
    if (found && Array.isArray(found.groups)) {
      out.groups = found.groups.map(function (one: Json): string {
        return String((one && one.dn) || '');
      }).filter(Boolean);
    }
    out.agent = agentDn(out.dn);
    log.debug("Leaving PortalAgentHosts.who().");
    return out;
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
   * Whether any DN on the host is the person or a group they are in.
   *
   * @param person - `who()`
   * @param values - the DNs on the host
   * @returns whether one matches
   */
  private named(person: Who, values: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.named().");
    const keys = [dnKey(person.dn)].concat(
      (person.groups || []).map(dnKey)).filter(Boolean);
    const list = Array.isArray(values) ? values : [];
    let yes = false;
    for (let i = 0; i < list.length && !yes; i += 1) {
      if (keys.indexOf(dnKey(list[i])) >= 0) {
        yes = true;
      }
    }
    log.debug("Leaving PortalAgentHosts.named(). " + yes);
    return yes;
  }

  /**
   * `owner`, `operator`, `both`, or `''` when the person is neither.
   * A realm on both sides that differs is neither.
   *
   * @param person - `who()`
   * @param host - the store's host
   * @returns the role
   */
  private place(person: Who, host: Json): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.place().");
    let role = '';
    const otherRealm = person.realm && host && host.realm &&
      person.realm !== host.realm;
    if (!otherRealm && host) {
      const owner = this.named(person, host.owners);
      const operator = this.named(person, host.operators);
      if (owner && operator) {
        role = 'both';
      } else if (owner) {
        role = 'owner';
      } else if (operator) {
        role = 'operator';
      }
    }
    log.debug("Leaving PortalAgentHosts.place(). " + role);
    return role;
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
      live: host.live,
      unique: host.unique
    };
    log.debug("Leaving PortalAgentHosts.shown().");
    return out;
  }

  /**
   * The caller the store compares to the DNs on the record.
   * `administrator` is never set: the portal is not the admin API.
   *
   * @param person - `who()`
   * @returns the store's caller
   */
  private storeCaller(person: Who): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.storeCaller().");
    const out = {
      dn: person.dn,
      name: person.dn,
      sub: person.sub,
      administrator: false,
      groups: person.groups.slice(),
      realm: person.realm
    };
    log.debug("Leaving PortalAgentHosts.storeCaller().");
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
   * @param caller - the signed-in person
   * @param query - `page`
   * @returns `{ kind, rows, paging }`
   */
  private list(caller: AccountCaller | null, query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.list().");
    const person = this.who(caller);
    const mine: Json[] = [];
    let reported: Json = { hosts: [] };
    try {
      reported = this.deps.hosts().reports() || { hosts: [] };
    } catch (e) {
      log.debug("Caught in PortalAgentHosts.list(): " +
        ((e && e.message) || e));
    }
    const self = this;
    (reported.hosts || []).forEach(function (one: Json): void {
      let got: Json = { ok: false };
      try {
        got = self.deps.hosts().get(one.id);
      } catch (e) {
        log.debug("Caught in PortalAgentHosts.list(): " +
          ((e && e.message) || e));
      }
      if (!got.ok) {
        return;
      }
      const role = self.place(person, got.host);
      if (!role) {
        return;
      }
      const row = self.shown(got.host);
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
    const person = this.who(caller);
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
    if (!role) {
      log.debug("Leaving PortalAgentHosts.one(). Not theirs.");
      return ctx.refuse(res, 404, 'STS-AGENT-0248', NO_HOST);
    }
    log.debug("Leaving PortalAgentHosts.one().");
    return ctx.json(res, 200, {
      kind: 'host', host: this.shown(got.host), role: role
    });
  }

  /**
   * Whether the body tries to set a security-administrator policy.
   *
   * @param body - the parsed body
   * @returns whether standing, enabled or policy was sent
   */
  private setsPolicy(body: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.setsPolicy().");
    const yes = Object.prototype.hasOwnProperty.call(body, 'enabled') ||
      Object.prototype.hasOwnProperty.call(body, 'policy') ||
      Object.prototype.hasOwnProperty.call(body, 'standing');
    log.debug("Leaving PortalAgentHosts.setsPolicy(). " + yes);
    return yes;
  }

  /**
   * Whether the body tries to create, delete or rename.
   *
   * @param body - the parsed body
   * @returns whether the portal does not do that act
   */
  private setsPortal(body: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentHosts.setsPortal().");
    const action = typeof body.action === 'string' ? body.action : '';
    const yes = action === 'create' || action === 'delete' ||
      action === 'rename' ||
      Object.prototype.hasOwnProperty.call(body, 'displayName') ||
      Object.prototype.hasOwnProperty.call(body, 'clientId') ||
      Object.prototype.hasOwnProperty.call(body, 'spiffeIds');
    log.debug("Leaving PortalAgentHosts.setsPortal(). " + yes);
    return yes;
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
    const person = this.who(caller);
    if (person.agent) {
      log.debug("Leaving PortalAgentHosts.update(). An agent.");
      return ctx.refuse(res, 403, 'STS-AGENT-0004', NOT_ADMIN);
    }
    const body = (input && input.body) ||
      (req && req.body) || {};
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      log.debug("Leaving PortalAgentHosts.update(). No body.");
      return ctx.refuse(res, 400, 'STS-AGENT-0245', NAME_HOST);
    }
    if (this.setsPolicy(body)) {
      log.debug("Leaving PortalAgentHosts.update(). Policy.");
      return ctx.refuse(res, 403, 'STS-AGENT-0202', STANDING);
    }
    if (this.setsPortal(body)) {
      // error-code: none — the portal does not create, delete or rename
      log.debug("Leaving PortalAgentHosts.update(). Not the portal.");
      return ctx.json(res, 403, { ok: false, errors: [NOT_PORTAL] });
    }
    const id = String(body.id || '').trim();
    if (!id) {
      log.debug("Leaving PortalAgentHosts.update(). No id.");
      return ctx.refuse(res, 400, 'STS-AGENT-0245', NAME_HOST);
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
    if (!role) {
      log.debug("Leaving PortalAgentHosts.update(). Not theirs.");
      return ctx.refuse(res, 404, 'STS-AGENT-0248', NO_HOST);
    }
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
      saved = this.deps.hosts().update(
        this.storeCaller(person), id, patch);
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
          return ctx.json(res, 200, self.list(caller, query));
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
