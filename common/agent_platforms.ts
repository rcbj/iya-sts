// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_platforms.ts
//
// ---------------------------------------------------------------------------
// THE PLATFORMS WHOSE AGENT ASSERTIONS A REALM REDEEMS (#3028, section 20).
//
// One entry under `ou=agentPlatforms` is one outside issuer, for ONE of the
// two grants: `wag`, a Workload Authorization Grant, or `id-jag`, an Identity
// Assertion Authorization Grant. An issuer trusted for one is not trusted for
// the other. With no entry, no assertion of either kind is accepted, which is
// how a realm starts.
//
// A REGISTRATION SAYS WHO IS BELIEVED AND AUTHORIZES NOTHING. A redeemed
// grant still needs a live delegation from a person of this realm, and the
// registration's scopes and audiences only take away from it.
//
// A SECURITY ADMINISTRATOR MAKES IT, by every door: the management API's gate
// and the LDAP socket ask for the role (`common/security_operations.ts`,
// `ldap_server.js` `securityNeedOf()`), and the management API asks the
// access-control policy (`mgmt-api/agent_door.ts`), which decides it.
//
// THE SPONSOR IS A PERSON, which is that policy's rule too. The agents of a `wag` registration act for them,
// each on a delegation from them. A group holds no scope of its own
// (`delegator_authority.ts`), so a delegation from one would allow nothing.
//
// ONE ASSERTION MATCHES AT MOST ONE REGISTRATION. Under one issuer and
// profile there is one registration with no tenant, or several that read the
// SAME claim and expect different values. Anything else is refused when it is
// written, and `match()` answers nobody when two match: two administrators
// may have written at once.
//
// FIRST USE IS OFF. Where it is on, a workload nobody registered becomes an
// agent the first time it presents a grant, up to `agentLimit` of them.
//
// WHERE ITS KEYS ARE is one of three (#3517): written on the registration, an
// https URL, or what the issuer itself publishes, which `issuerMetadata` asks
// for (`oauth-oidc/issuer_metadata.ts`).
//
// WHO MAY PRESENT AN ASSERTION is `binding`. `assertion`: only the holder of
// the key the assertion names, so a stolen one is useless. `request`: whoever
// proves a key of their own, which the token is then bound to, and which is
// what a registration that says nothing means. `none`: anybody, for a
// platform whose agents hold no key; only a `wag` registration may say it.
//
// `rules` turn what a `wag` assertion says about its agent into scopes. Each
// is a claim, the value it has, the scopes, and the audiences they are for
// where not all of them. They are one more limit, never a grant: no rule adds
// a scope the registration, the delegation or a policy leaves out.
//
// A realm holds at most `MAX` registrations, so reading them all is bounded.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import DomainMap = require('./domain_map');
import ModelTables = require('./model_tables');
import InstanceSlot = require('./instance_slot');

type Json = any;

const PROFILES = ['wag', 'id-jag'];
const ACTIONS = ['register', 'update', 'suspend', 'resume', 'remove'];

const TEXT_MAX = 1024;
const NAME_MAX = 256;
const LIST_MAX = 64;
const JWKS_MAX = 65536;
const RULES_MAX = 32;
const RULES_TEXT_MAX = 65536;
const BINDINGS = ['assertion', 'request', 'none'];
const RULE_KEYS = ['claim', 'value', 'scopes', 'audiences'];
const DAYS_MAX = 365;
const DAYS_DEFAULT = 90;

const CONTROL = /[\u0000-\u001f\u007f]/;
const SPACE = /\s/;

// Claims every assertion has or that say who it is about: none of them can
// tell one tenant from another.
const NOT_A_TENANT = ['iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'jti',
  'scope', 'cnf', 'act', 'client_id', 'nickname', 'resource'];

const FIELD_CODE = 'STS-AGENT-0605';
const STORE_CODE = 'STS-AGENT-0606';
const MISSING_CODE = 'STS-AGENT-0607';
const TAKEN_CODE = 'STS-AGENT-0608';
const FULL_CODE = 'STS-AGENT-0609';
const ACTION_CODE = 'STS-AGENT-0612';

const UNREADABLE = 'The platform register could not be read.';
const NOT_STORED = 'The registration could not be stored.';
const NO_SUCH = 'No such registration.';
const NOT_KEPT = 'Where this registration\'s agents ran could not be ' +
  'recorded, so it was not changed. Try again.';

interface Rule {
  claim: string;
  value: string;
  scopes: string[];
  audiences: string[];
}

interface Platform {
  id: string;
  name: string;
  profile: string;
  issuer: string;
  tenantClaim: string;
  tenantValue: string;
  jwks: string;
  jwksUri: string;
  issuerMetadata: boolean;
  binding: string;
  rules: Rule[];
  sponsor: string;
  scopes: string[];
  audiences: string[];
  operations: string[];
  host: string;
  firstUse: boolean;
  agentLimit: number;
  delegationDays: number;
  federation: string;
  status: string;
  createdBy: string;
}

interface PlatformDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  store(operation: string, args: Json[]): Json;
  person(name: string): { kind: string, dn: string };
  hostExists(id: string): boolean;
  relationship(id: string): Json;
  keysProblem(spec: Json): string;
  audit(event: Json): void;
  administration(): Json;
  stands(dn: string): boolean;
}

/**
 * The platform registrations of one realm.
 */
class AgentPlatforms {
  /** How many registrations a realm holds. */
  static readonly MAX = 100;

  /** The most agents first use may register for one registration. */
  static readonly AGENT_MAX = 100;

  /** The object classes and attributes, from the model. */
  static readonly SCHEMA = ModelTables.schema('agentPlatform');

  /**
   * Builds the register from its dependencies.
   *
   * @param deps - the logger, the directory's hooks and the lookups
   */
  constructor(private readonly deps: PlatformDeps) {
    deps.log.debug("Entering AgentPlatforms.constructor().");
    deps.log.debug("Leaving AgentPlatforms.constructor().");
  }

  /**
   * The dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): PlatformDeps {
    helpers.log.debug("Entering AgentPlatforms.defaultDeps().");
    helpers.log.debug("Leaving AgentPlatforms.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      store: function (operation: string, args: Json[]): Json {
        return require('./credentials').agentPlatformStore(operation, args);
      },
      person: function (name: string): { kind: string, dn: string } {
        return require('./agents').person(name);
      },
      hostExists: function (id: string): boolean {
        return require('./agent_hosts').get(id).ok === true;
      },
      relationship: function (id: string): Json {
        return require('../federation/federation').get(id);
      },
      keysProblem: function (spec: Json): string {
        return require('./truststores').Truststores.keySetProblem(spec,
                                                                  false);
      },
      audit: function (event: Json): void {
        require('./audit').audit(event);
      },
      administration: function (): Json {
        return require('./agent_administration');
      },
      stands: function (dn: string): boolean {
        const { AgentDelegations } = require('./agent_delegations');
        return require('./delegator_authority')
          .standing(AgentDelegations.party(dn)) === 'enabled';
      }
    };
  }

  /**
   * One entry as a registration, or null for one that is not whole. An entry
   * that cannot be read as one matches nothing.
   *
   * @param row - `{ dn, attributes }`
   * @returns the registration, or null
   */
  private rowFrom(row: Json): Platform | null {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.rowFrom().");
    const c: Json = DomainMap.fromEntry('AgentPlatform',
      (row && row.attributes) || {}, { derived: { realm: '' } });
    if (!c.identifier || PROFILES.indexOf(c.profile) < 0 || !c.issuer) {
      log.debug("Leaving AgentPlatforms.rowFrom(). Not one.");
      return null;
    }
    const text = function (value: unknown): string {
      return typeof value === 'string' ? value : '';
    };
    const list = function (value: unknown): string[] {
      return Array.isArray(value) ? value.map(String) : [];
    };
    const count = function (value: unknown, most: number): number {
      return typeof value === 'number' && value > 0
        ? Math.min(value, most) : 0;
    };
    // A rule or a binding that cannot be read, or a binding this profile may
    // not have, is a limit nobody can apply, so the registration matches
    // nothing. `shaped()` refuses each; an entry can be written without it.
    const rules = AgentPlatforms.rulesOf(list(c.rules));
    if (typeof rules === 'string' || (c.binding !== undefined &&
        BINDINGS.indexOf(c.binding) < 0) ||
        (c.binding === 'none' && c.profile !== 'wag')) {
      log.debug("Leaving AgentPlatforms.rowFrom(). Not whole.");
      return null;
    }
    const out: Platform = {
      id: String(c.identifier),
      name: text(c.name),
      profile: String(c.profile),
      issuer: String(c.issuer),
      tenantClaim: text(c.tenantClaim),
      tenantValue: text(c.tenantValue),
      jwks: text(c.jwks),
      jwksUri: text(c.jwksUri),
      issuerMetadata: c.issuerMetadata === true,
      binding: c.binding === undefined ? 'request' : text(c.binding),
      rules: rules,
      sponsor: text(c.sponsor),
      scopes: list(c.scopes),
      audiences: list(c.audiences),
      operations: list(c.operations),
      host: text(c.host),
      firstUse: c.firstUse === true,
      agentLimit: count(c.agentLimit, AgentPlatforms.AGENT_MAX),
      delegationDays: count(c.delegationDays, DAYS_MAX),
      federation: text(c.federation),
      // Anything but `active` is suspended.
      status: c.status === 'active' ? 'active' : 'suspended',
      createdBy: text(c.createdBy)
    };
    log.debug("Leaving AgentPlatforms.rowFrom().");
    return out;
  }

  /**
   * The attributes an entry is replaced with. What is empty is left out.
   *
   * @param p - the registration
   * @returns the attributes
   */
  private static attributesOf(p: Platform): Json {
    helpers.log.debug("Entering AgentPlatforms.attributesOf().");
    const all: Record<string, string[]> = {
      Name: [p.name], Profile: [p.profile], Issuer: [p.issuer],
      TenantClaim: [p.tenantClaim], TenantValue: [p.tenantValue],
      Jwks: [p.jwks], JwksUri: [p.jwksUri], Sponsor: [p.sponsor],
      IssuerMetadata: [p.issuerMetadata ? 'TRUE' : ''],
      Binding: [p.binding],
      Rule: p.rules.map(function (one: Rule): string {
        return JSON.stringify(one);
      }),
      Scope: p.scopes, Audience: p.audiences, Operation: p.operations,
      Host: [p.host],
      FirstUse: [p.firstUse ? 'TRUE' : ''],
      AgentLimit: [p.agentLimit ? String(p.agentLimit) : ''],
      DelegationDays: [p.delegationDays ? String(p.delegationDays) : ''],
      Federation: [p.federation], Status: [p.status],
      CreatedBy: [p.createdBy]
    };
    const out: Record<string, string[]> = {
      objectClass: ['top', 'stsAgentPlatform'], cn: [p.id]
    };
    Object.keys(all).forEach(function (name: string): void {
      const values = all[name].filter(Boolean);
      if (values.length) {
        out['stsAgentPlatform' + name] = values;
      }
    });
    helpers.log.debug("Leaving AgentPlatforms.attributesOf().");
    return out;
  }

  /**
   * Every registration of this realm, by name. It throws where the directory
   * cannot be read: no caller may take that for "none".
   *
   * @returns the registrations
   */
  list(): Platform[] {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.list().");
    const rows: Json[] = this.deps.store('listAgentPlatformEntries', []);
    const out: Platform[] = [];
    rows.forEach((row: Json): void => {
      const one = this.rowFrom(row);
      if (one) {
        out.push(one);
      }
    });
    out.sort(function (a: Platform, b: Platform): number {
      return a.name.localeCompare(b.name) || (a.id < b.id ? -1 : 1);
    });
    log.debug("Leaving AgentPlatforms.list(). " + out.length);
    return out;
  }

  /**
   * One registration by its id.
   *
   * @param id - the id
   * @returns the registration, or null
   */
  get(id: string): Platform | null {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.get().");
    const out = this.list().filter(function (one: Platform): boolean {
      return one.id === id;
    })[0] || null;
    log.debug("Leaving AgentPlatforms.get(). " + !!out);
    return out;
  }

  /**
   * The one active registration an assertion's claims match, or null. The
   * claims are not verified yet: this chooses whose keys to verify with.
   * Everything is compared as an exact string. Two matches are none.
   *
   * @param profile - `wag` or `id-jag`, from the assertion's own header
   * @param claims - the assertion's claims
   * @returns the registration, or null
   */
  match(profile: string, claims: Json): Platform | null {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.match(). " + profile);
    const said = claims || {};
    const found = this.list().filter(function (one: Platform): boolean {
      return one.status === 'active' && one.profile === profile &&
        one.issuer === said.iss && (!one.tenantClaim ||
          (Object.prototype.hasOwnProperty.call(said, one.tenantClaim) &&
           said[one.tenantClaim] === one.tenantValue));
    });
    log.debug("Leaving AgentPlatforms.match(). " + found.length);
    return found.length === 1 ? found[0] : null;
  }

  /**
   * The host a workload issuer's agents run on, from the registration whose
   * status is one of `states`. A registration is `active` or `suspended` and
   * nothing else; one removed is deleted, so it places nobody whatever is
   * asked. ACTING asks the default, active only: a suspended registration's
   * agents act on no host through it. STANDING asks for both: a suspended
   * registration's agents are still its host's, supervised by its host's
   * supervisors and listed among its agents (`agent_question.ts`'s
   * `hostsOf()`, `mgmt-api/agent_hosts_api.ts`, the portal's supervision).
   * A hold there stops what was issued: suspending a registration keeps its
   * host under its issuer and tenant first (`keptHost()`), as a move does,
   * and what an agent was issued on is kept under the agent
   * (`agent_bound_hosts.ts`).
   *
   * @param issuer - the issuer
   * @param tenant - the tenant's value, or ''
   * @param states - the registration statuses that place, or null for any
   * @returns the host, or '' where none is registered
   */
  hostFor(issuer: unknown, tenant: unknown,
      states: string[] | null = ['active']): string {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.hostFor().");
    const found = this.list().filter(function (one: Platform): boolean {
      return one.profile === 'wag' &&
        (!states || states.indexOf(String(one.status)) >= 0) &&
        one.issuer === String(issuer || '') &&
        String(one.tenantValue || '') === String(tenant || '');
    })[0];
    log.debug("Leaving AgentPlatforms.hostFor(). " + !!found);
    return found ? found.host : '';
  }

  /**
   * Which profiles this realm redeems now, for the published metadata.
   *
   * @returns `wag` and `id-jag`, those with an active registration
   */
  profiles(): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.profiles().");
    const rows = this.list();
    const out = PROFILES.filter(function (profile: string): boolean {
      return rows.some(function (one: Platform): boolean {
        return one.profile === profile && one.status === 'active';
      });
    });
    log.debug("Leaving AgentPlatforms.profiles(). " + out.join(' '));
    return out;
  }

  /**
   * One act of a Security Administrator.
   *
   * @param action - register, update, suspend, resume or remove
   * @param body - the fields, and the `id` of every act but a register
   * @param actor - the caller a door described, or this service's own name
   *   for itself
   * @returns `{ ok: true, platform }` or a refusal
   */
  act(action: string, body: Json, actor: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.act(). " + action);
    let out: Json;
    try {
      out = this.perform(action, body || {}, this.callerOf(actor));
    } catch (e) {
      log.debug("Caught in AgentPlatforms.act(): " +
        ((e && (e as Error).message) || e));
      out = this.refuse(STORE_CODE, UNREADABLE);
    }
    log.debug("Leaving AgentPlatforms.act(). " + out.ok);
    return out;
  }

  /**
   * The caller an act was given. A name alone is this service itself.
   *
   * @param actor - a caller the door described, or a name
   * @returns the caller
   */
  private callerOf(actor: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.callerOf().");
    const out = actor && Array.isArray(actor.standing) ? actor
      : this.deps.administration().describe({ name: String(actor || ''),
        realm: require('./realms').currentId(),
        kind: 'person', standing: ['internal'] });
    log.debug("Leaving AgentPlatforms.callerOf().");
    return out;
  }

  /**
   * Asks the access-control policy whether this sponsor may answer for the
   * platform. It is told what the name is, and whether the person can still
   * sign in.
   *
   * @param caller - who acts
   * @param p - the registration
   * @param action - the act
   * @returns the refusal, or null
   */
  private unanswered(caller: Json, p: Platform, action: string): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.unanswered(). " + action);
    const administration = this.deps.administration();
    const who = p.sponsor ? this.deps.person(p.sponsor)
      : { kind: 'none', dn: '' };
    const out = administration.decide({ kind: 'agent-platform', id: p.id,
      act: action, aspect: 'answer-for-platform', caller: caller,
      state: ['sponsor-' + who.kind].concat(
        who.dn && this.deps.stands(who.dn) ? ['sponsor-stands'] : []) });
    log.debug("Leaving AgentPlatforms.unanswered(). " + !!out);
    return out;
  }

  private perform(action: string, body: Json, caller: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.perform().");
    const actor = String(caller.name || '');
    if (ACTIONS.indexOf(action) < 0) {
      log.debug("Leaving AgentPlatforms.perform(). Unknown.");
      return this.refuse(ACTION_CODE, 'Unknown action "' +
        String(action).slice(0, 64) + '". The actions are: ' +
        ACTIONS.join(', ') + '.');
    }
    const all = this.list();
    const id = String(body.id || '');
    const held = all.filter(function (one: Platform): boolean {
      return one.id === id;
    })[0] || null;
    if (action === 'register' && all.length >= AgentPlatforms.MAX) {
      log.debug("Leaving AgentPlatforms.perform(). Full.");
      return this.refuse(FULL_CODE, 'This realm already has ' +
        AgentPlatforms.MAX + ' registrations.');
    }
    if (action !== 'register' && !held) {
      log.debug("Leaving AgentPlatforms.perform(). None.");
      return this.refuse(MISSING_CODE, NO_SUCH);
    }
    let next: Platform;
    if (action === 'register' || action === 'update') {
      const read = this.shaped(body, held, actor);
      if (read.ok !== true) {
        log.debug("Leaving AgentPlatforms.perform(). Fields.");
        return read;
      }
      next = read.platform;
      const clash = AgentPlatforms.clash(next, all);
      if (clash) {
        log.debug("Leaving AgentPlatforms.perform(). Taken.");
        return this.refuse(TAKEN_CODE, clash);
      }
    } else {
      next = Object.assign({}, held,
        { status: action === 'resume' ? 'active' : 'suspended' });
    }
    if (next.profile === 'wag' && action !== 'remove' &&
        action !== 'suspend') {
      const unanswered = this.unanswered(caller, next, action);
      if (unanswered) {
        log.debug("Leaving AgentPlatforms.perform(). Sponsor.");
        return unanswered;
      }
    }
    if (held && !this.keptHost(held, action === 'remove' ? null : next)) {
      log.debug("Leaving AgentPlatforms.perform(). Not kept.");
      return this.refuse('STS-AGENT-1007', NOT_KEPT);
    }
    const stored = action === 'remove'
      ? this.deps.store('deleteAgentPlatformEntry', [id])
      : this.deps.store('writeAgentPlatformEntry',
                        [next.id, AgentPlatforms.attributesOf(next)]);
    if (stored !== true) {
      log.debug("Leaving AgentPlatforms.perform(). Not stored.");
      return this.refuse(STORE_CODE, NOT_STORED);
    }
    this.deps.audit({
      action: 'agent.platform', actor: actor, outcome: 'success',
      protocol: 'Management API', channel: 'https', target: next.id,
      summary: 'Agent platform ' + action + ': ' + next.issuer,
      detail: { act: action, profile: next.profile, issuer: next.issuer,
                tenant: next.tenantValue, status: next.status,
                firstUse: next.firstUse, agentLimit: next.agentLimit }
    });
    log.debug("Leaving AgentPlatforms.perform().");
    return { ok: true, platform: this.view(next) };
  }

  /**
   * Keeps the host a registration names before it names another, or another
   * issuer or tenant, or goes, or stops being active, so a hold there still
   * stops what its agents were issued there (`agent_bound_hosts.ts`). The
   * suspension is still recorded though standing (`hostFor()` asked for
   * both statuses) keeps a suspended registration's host: the holds of the
   * agent that asks are read at the hosts it acts on, which are active
   * only, and at what it was issued on (`agent_question.ts`, `hosts()`), so
   * without the record a hold at that host would not stop an agent of a
   * suspended registration acting through another credential.
   *
   * @param held - the registration as it is
   * @param next - what it becomes, or null when it is removed
   * @returns false when that could not be recorded
   */
  private keptHost(held: Platform, next: Platform | null): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.keptHost().");
    const same = !!next && next.status === 'active' &&
      next.host === held.host &&
      next.issuer === held.issuer &&
      String(next.tenantValue || '') === String(held.tenantValue || '');
    let ok = true;
    if (held.host && !same) {
      try {
        require('./agent_bound_hosts').keepPlatform(held.issuer,
          String(held.tenantValue || ''), held.host);
      } catch (e) {
        log.debug("Caught in AgentPlatforms.keptHost(): " +
          ((e && (e as Error).message) || e));
        ok = false;
      }
    }
    log.debug("Leaving AgentPlatforms.keptHost(). " + ok);
    return ok;
  }

  /**
   * The registration a body describes, over the one it changes.
   *
   * @param body - the fields
   * @param held - the registration being changed, or null
   * @param actor - who registers it
   * @returns `{ ok: true, platform }` or a refusal
   */
  private shaped(body: Json, held: Platform | null, actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.shaped().");
    const was: Json = held || { id: require('./crypto').randomUuid(), name: '',
      profile: '', issuer: '', tenantClaim: '', tenantValue: '', jwks: '',
      jwksUri: '', issuerMetadata: false, binding: 'request', rules: [],
      sponsor: '', scopes: [], audiences: [],
      operations: [], host: '', firstUse: false, agentLimit: 0,
      delegationDays: DAYS_DEFAULT, federation: '', status: 'active', createdBy: actor };
    const p: Platform = Object.assign({}, was);
    const problems: string[] = [];
    const sent = function (key: string): boolean {
      return body[key] !== undefined && body[key] !== null;
    };
    const takeText = function (key: string, most: number): void {
      if (sent(key)) {
        const value = body[key];
        if (typeof value !== 'string' || value.length > most ||
            (key !== 'jwks' && CONTROL.test(value))) {
          problems.push('The field ' + key + ' was rejected.');
        } else {
          (p as Json)[key] = value.trim();
        }
      }
    };
    takeText('name', NAME_MAX);
    takeText('jwks', JWKS_MAX);
    ['issuer', 'tenantClaim', 'tenantValue', 'jwksUri', 'sponsor', 'host',
      'federation'].forEach(function (key: string): void {
      takeText(key, TEXT_MAX);
    });
    if (sent('issuerMetadata')) {
      p.issuerMetadata = body.issuerMetadata === true ||
        body.issuerMetadata === 'true';
    }
    // One place for the keys replaces the others. Two sent is refused below.
    // An empty one says nothing: the console sends every box of its form.
    const named = [['jwks', p.jwks], ['jwksUri', p.jwksUri],
      ['issuerMetadata', p.issuerMetadata]].filter(function (one): boolean {
      return sent(String(one[0])) && !!one[1];
    }).map(function (one): string {
      return String(one[0]);
    });
    if (named.length) {
      p.jwks = named.indexOf('jwks') >= 0 ? p.jwks : '';
      p.jwksUri = named.indexOf('jwksUri') >= 0 ? p.jwksUri : '';
      p.issuerMetadata = named.indexOf('issuerMetadata') >= 0;
    }
    if (sent('binding')) {
      p.binding = String(body.binding);
    }
    if (sent('rules')) {
      const read = AgentPlatforms.rulesOf(body.rules);
      if (typeof read === 'string') {
        problems.push(read);
      } else {
        p.rules = read;
      }
    }
    ['scopes', 'audiences', 'operations'].forEach(function (key: string): void {
      if (sent(key)) {
        const read = AgentPlatforms.listOf(body[key]);
        if (!read) {
          problems.push('The field ' + key + ' was rejected.');
        } else {
          (p as Json)[key] = read;
        }
      }
    });
    if (sent('firstUse')) {
      p.firstUse = body.firstUse === true || body.firstUse === 'true';
    }
    ([['agentLimit', AgentPlatforms.AGENT_MAX],
      ['delegationDays', DAYS_MAX]] as [string, number][]).forEach(
      function (pair): void {
        if (sent(pair[0]) && body[pair[0]] !== '') {
          const value = Number(body[pair[0]]);
          if (!Number.isInteger(value) || value < 1 || value > pair[1]) {
            problems.push('The field ' + pair[0] + ' is a whole number ' +
              'from 1 to ' + pair[1] + '.');
          } else {
            (p as Json)[pair[0]] = value;
          }
        }
      });
    // Which grant and which issuer are what the registration IS. Another is
    // another registration, so agents made from this one stay this one's.
    if (held) {
      ['issuer', 'tenantClaim', 'tenantValue'].forEach(
        function (key: string): void {
          if ((p as Json)[key] !== (held as Json)[key]) {
            problems.push('The field ' + key + ' cannot be changed. ' +
              'Register the platform again.');
          }
        });
      if (sent('profile') && body.profile !== held.profile) {
        problems.push('The field profile cannot be changed. Register the ' +
          'platform again.');
      }
    } else {
      p.profile = PROFILES.indexOf(body.profile) >= 0 ? body.profile : '';
    }
    const refused = this.problem(p, problems);
    if (refused) {
      log.debug("Leaving AgentPlatforms.shaped(). Refused.");
      return refused;
    }
    log.debug("Leaving AgentPlatforms.shaped().");
    return { ok: true, platform: p };
  }

  /**
   * What is wrong with a whole registration, or null. It also resolves the
   * sponsor to a distinguished name.
   *
   * @param p - the registration
   * @param problems - what its fields already got wrong
   * @returns the refusal, or null
   */
  private problem(p: Platform, problems: string[]): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.problem().");
    let url: URL | null = null;
    try {
      url = new URL(p.issuer);
    } catch (e) {
      log.debug("Caught in AgentPlatforms.problem(): " +
        ((e && (e as Error).message) || e));
      url = null;
    }
    if (!p.profile) {
      problems.push('The profile is wag or id-jag.');
    }
    if (!p.name) {
      problems.push('Name the platform.');
    }
    if (!url || url.protocol !== 'https:' || url.search || url.hash ||
        url.username || SPACE.test(p.issuer)) {
      problems.push('The issuer is an https URL with no query and no ' +
        'fragment.');
    }
    if (!p.tenantClaim !== !p.tenantValue ||
        NOT_A_TENANT.indexOf(p.tenantClaim) >= 0) {
      problems.push('A tenant is a claim and the value it must have. The ' +
        'claim is one the issuer uses for its tenants.');
    }
    const keys = p.issuerMetadata
      ? (p.jwks || p.jwksUri ? 'they are written here, at a URL, or read ' +
        'from the issuer\'s metadata, one of the three' : '')
      : this.deps.keysProblem({ jwks: p.jwks, jwksUri: p.jwksUri });
    if (keys || (p.jwksUri && !/^https:/i.test(p.jwksUri))) {
      problems.push('The keys were rejected: ' +
        (keys || 'a jwks_uri is an https URL') + '.');
    }
    if (!p.scopes.length || !p.audiences.length) {
      problems.push('Name at least one scope and one audience. None allows ' +
        'nothing.');
    }
    if (p.host && !this.deps.hostExists(p.host)) {
      problems.push('No such agent host.');
    }
    if (BINDINGS.indexOf(p.binding) < 0) {
      problems.push('The binding is assertion, request or none.');
    }
    if (p.profile === 'wag') {
      if (!p.host) {
        problems.push('Name the agent host the platform runs its agents on.');
      }
      if (p.firstUse && !p.agentLimit) {
        problems.push('First use needs a limit on the agents it registers.');
      }
      if (p.firstUse && !p.operations.length) {
        problems.push('First use needs the operations its agents may do. A ' +
          'delegation that lists none allows nothing.');
      }
      if (p.federation) {
        problems.push('A wag registration has no federation relationship.');
      }
    } else if (p.profile === 'id-jag') {
      const link = p.federation ? this.deps.relationship(p.federation) : null;
      if (!link) {
        problems.push('Name the federation relationship whose links say ' +
          'which person a subject is.');
      }
      if (p.binding === 'none') {
        problems.push('An id-jag registration always needs a proven key.');
      }
      if (p.rules.length) {
        problems.push('An id-jag registration has no rules: its assertions ' +
          'are about a person, and the delegation says what they may ask.');
      }
      if (p.firstUse || p.sponsor || p.host || p.operations.length) {
        problems.push('An id-jag registration has no sponsor, no host, no ' +
          'operations and no first use: its agents are registered already ' +
          'and act for the person each assertion is about.');
      }
    }
    if (problems.length) {
      log.debug("Leaving AgentPlatforms.problem(). Fields.");
      return this.refuse(FIELD_CODE, ...problems);
    }
    if (p.profile === 'wag') {
      p.sponsor = (p.sponsor && this.deps.person(p.sponsor).dn) ||
        p.sponsor;
    }
    log.debug("Leaving AgentPlatforms.problem(). None.");
    return null;
  }

  /**
   * Why this registration cannot stand beside the others, or ''.
   *
   * @param p - the registration
   * @param all - every registration
   * @returns the sentence, or ''
   */
  private static clash(p: Platform, all: Platform[]): string {
    helpers.log.debug("Entering AgentPlatforms.clash().");
    const beside = all.filter(function (one: Platform): boolean {
      return one.id !== p.id && one.profile === p.profile &&
        one.issuer === p.issuer;
    });
    let out = '';
    if (beside.some(function (one: Platform): boolean {
      return one.tenantClaim !== p.tenantClaim;
    })) {
      out = 'Every registration of one issuer reads the same tenant claim.';
    } else if (beside.some(function (one: Platform): boolean {
      return one.tenantValue === p.tenantValue;
    })) {
      out = 'That issuer and tenant are already registered.';
    }
    helpers.log.debug("Leaving AgentPlatforms.clash(). " + !!out);
    return out;
  }

  /**
   * A list of scopes, audiences or operations, or null for one that is not
   * usable. A text is one value to a line or a space, and so is a member of a
   * list: the console sends what was typed in one field as a list of one.
   *
   * @param value - a list, or a text
   * @returns the values, or null
   */
  private static listOf(value: unknown): string[] | null {
    helpers.log.debug("Entering AgentPlatforms.listOf().");
    const raw = typeof value === 'string' ? [value] : value;
    const list = Array.isArray(raw) ? raw.flatMap(function (one): unknown[] {
      return typeof one === 'string' ? one.split(/\s+/) : [one];
    }).filter(function (one) {
      return one !== '';
    }) : null;
    const ok = !!list && list.length <= LIST_MAX && list.every(
      function (one: unknown): boolean {
        return typeof one === 'string' && one.length <= TEXT_MAX &&
          !SPACE.test(one) && !CONTROL.test(one);
      });
    helpers.log.debug("Leaving AgentPlatforms.listOf(). " + ok);
    return ok ? Array.from(new Set(list as string[])) : null;
  }

  /**
   * The rules of a registration: a list of them, their JSON, or the JSON of
   * the list. A member nobody knows is refused rather than dropped, because
   * it was written to mean something.
   *
   * @param value - what was sent, or what the directory holds
   * @returns the rules, or the sentence of what is wrong
   */
  private static rulesOf(value: unknown): Rule[] | string {
    helpers.log.debug("Entering AgentPlatforms.rulesOf().");
    const text = function (one: unknown): boolean {
      return typeof one === 'string' && !!one && one.length <= TEXT_MAX &&
        !CONTROL.test(one);
    };
    let list: Json = value;
    try {
      const read = function (one: Json): Json {
        if (typeof one !== 'string') {
          return one;
        }
        if (one.length > RULES_TEXT_MAX) {
          throw new Error('too long');
        }
        return one.trim() ? JSON.parse(one) : [];
      };
      list = read(list);
      list = Array.isArray(list) ? list.flatMap(read) : null;
    } catch (e) {
      helpers.log.debug("Caught in AgentPlatforms.rulesOf(): " +
        ((e && (e as Error).message) || e));
      list = null;
    }
    if (!list || list.length > RULES_MAX) {
      helpers.log.debug("Leaving AgentPlatforms.rulesOf(). Not a list.");
      return 'The rules are a JSON list of at most ' + RULES_MAX + '.';
    }
    const out: Rule[] = [];
    for (const one of list) {
      const whole = !!one && typeof one === 'object' &&
        Object.keys(one).every(function (key: string): boolean {
          return RULE_KEYS.indexOf(key) >= 0;
        });
      const scopes = whole ? AgentPlatforms.listOf(one.scopes) : null;
      const audiences = whole
        ? AgentPlatforms.listOf(one.audiences || []) : null;
      if (!scopes || !scopes.length || !audiences || !text(one.claim) ||
          !text(one.value)) {
        helpers.log.debug("Leaving AgentPlatforms.rulesOf(). Not a rule.");
        return 'A rule is a claim, the value it has, the scopes it allows, ' +
          'and the audiences they are for where not all of them.';
      }
      if (NOT_A_TENANT.indexOf(one.claim) >= 0) {
        helpers.log.debug("Leaving AgentPlatforms.rulesOf(). The claim.");
        return 'A rule cannot read ' + one.claim + '. It reads a claim the ' +
          'issuer states about its agent, such as its roles.';
      }
      out.push({ claim: one.claim, value: one.value, scopes: scopes,
                 audiences: audiences });
    }
    helpers.log.debug("Leaving AgentPlatforms.rulesOf(). " + out.length);
    return out;
  }

  /**
   * The scopes a registration's rules allow an assertion for one audience, or
   * null where it has no rules. A claim that is a list has each of its
   * members. Everything is compared as an exact string.
   *
   * @param p - the registration
   * @param claims - the assertion's verified claims
   * @param target - the one audience
   * @returns the scopes, none of them where no rule holds
   */
  static ruled(p: { rules?: Rule[] }, claims: Json, target: string):
      string[] | null {
    helpers.log.debug("Entering AgentPlatforms.ruled().");
    const rules = p.rules || [];
    if (!rules.length) {
      helpers.log.debug("Leaving AgentPlatforms.ruled(). No rules.");
      return null;
    }
    const out = rules.filter(function (one: Rule): boolean {
      const said = Object.prototype.hasOwnProperty.call(claims, one.claim)
        ? claims[one.claim] : undefined;
      return (said === one.value || (Array.isArray(said) &&
        said.indexOf(one.value) >= 0)) &&
        (!one.audiences.length || one.audiences.indexOf(target) >= 0);
    }).flatMap(function (one: Rule): string[] {
      return one.scopes;
    });
    helpers.log.debug("Leaving AgentPlatforms.ruled(). " + out.length);
    return Array.from(new Set(out));
  }

  /**
   * A registration as an answer sends it. The keys are public.
   *
   * @param p - the registration
   * @returns the view
   */
  view(p: Platform): Json {
    const { log } = this.deps;
    log.debug("Entering AgentPlatforms.view().");
    log.debug("Leaving AgentPlatforms.view().");
    return Object.assign({}, p, { rules: p.rules.map(function (one: Rule) {
      return Object.assign({}, one);
    }), scopes: p.scopes.slice(),
                                  audiences: p.audiences.slice(),
                                  operations: p.operations.slice() });
  }

  private refuse(code: string, ...sentences: string[]): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentPlatforms.refuse(). " + code);
    // error-code: none — the caller's code, marked here
    const out = codes.mark({ ok: false, errors: sentences }, code);
    log.debug("Leaving AgentPlatforms.refuse().");
    return out;
  }
}

const slot = new InstanceSlot<AgentPlatforms>(
  'common/agent_platforms',
  () => new AgentPlatforms(AgentPlatforms.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The platform registrations (#3028). No route is registered.
 * @namespace
 */
export = {
  AgentPlatforms: AgentPlatforms,
  /**
   * Installs the instance the facades forward to.
   *
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: AgentPlatforms): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  list: slot.forward('list'),
  get: slot.forward('get'),
  match: slot.forward('match'),
  hostFor: slot.forward('hostFor'),
  profiles: slot.forward('profiles'),
  act: slot.forward('act'),
  view: slot.forward('view'),
  ruled: AgentPlatforms.ruled,
  SCHEMA: AgentPlatforms.SCHEMA
};
