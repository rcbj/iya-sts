// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_limits.ts
//
// ===========================================================================
// AN AGENT DOES NOT CHANGE WHAT LIMITS AGENTS (#3028, rcbj 2026-12-23).
//
// `agent_stewards.ts` is about who answers for one agent. This is about what
// every agent is held by: the settings its rules read, the policies, the
// roles and groups that give it rights, whoever administers this service, and
// what was revoked.
//
// THE FACTS ARE GATHERED HERE and `xacml/agent_limits_policy.ts` decides. It
// is asked of the engine directly and not through `access_gate.ts`, because
// what it protects is what that gate reads. Anything but a clean Permit
// refuses: a fact that is missing, a register that throws, an engine that
// does not answer.
//
// ASKED TWICE. The management API's gate asks about the route and the
// settings its body names, before the act (`routeRefusal()`). The stores ask
// again where they write (`guard()`, through
// `ProtectedFields.limitRefusal()`), so an act that reaches a setting, a
// policy, a role or a group another way is refused there.
//
// ONLY AN AGENT IS REFUSED: any party of the credential, as
// `Agents.actorIsAgent()` reads them, in the realm that issued it and in the
// realm written. A default realm's token reaches every realm, and its agent
// is in the default realm's register alone.
//
// A library (rule 3): it registers no route and reaches the registers when
// it is asked.
// ===========================================================================

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import realms = require('./realms');
import model = require('../xacml/xacml_model');
import policy = require('../xacml/agent_limits_policy');
import xacmlRequest = require('../xacml/xacml_request');

const { log } = helpers;
const { AuthorizationRequest } = xacmlRequest;
const { FACT, WRITES, STATES } = policy;

type Json = any;
type Refusal = { ok: false, errors: string[] };

/** The reason the policy gives, to the code and the sentence. */
const REFUSALS: Record<string, [string, string]> = Object.freeze({
  'setting': ['STS-AGENT-0683',
    'An agent does not change a setting that limits agents.'],
  'policy': ['STS-AGENT-0684',
    'An agent does not change a policy, or what one reads.'],
  'own-rights': ['STS-AGENT-0685',
    'An agent does not change a role or a group that gives it rights.'],
  'administrator': ['STS-AGENT-0686',
    'An agent does not change who administers this service.'],
  'restore': ['STS-AGENT-0687',
    'An agent does not undo a revocation or drop the limits of a realm.'],
  'trust': ['STS-AGENT-0690',
    'An agent does not change what this service trusts, its keys, or where ' +
    'its secrets are kept.'],
  'record': ['STS-AGENT-0691',
    'An agent does not change what is recorded, or where it is sent.'],
  'accepted': ['STS-AGENT-0692',
    'An agent does not change which credentials, clients, and connections ' +
    'this service accepts, or how much of each.'],
  'bind': ['STS-AGENT-0693',
    'An agent\'s certificate does not sign a person in to the directory.'],
  'unclassified': ['STS-AGENT-0688',
    'This operation is not one an agent may use.']
});
const UNKNOWN: [string, string] = ['STS-AGENT-0689',
  'What limits agents could not be read, so this was refused.'];

// How deep a body is read for the settings it names, and how many it names.
const BODY_DEPTH = 6;
const MOST_SETTINGS = 256;

/** What is asked of one principal, where a store writes. */
interface Asked {
  settings?: string[];
  write: string;
  // The role written, as it is stored and as it would be.
  role?: { name: string, after: Json };
  // The group written, and its members after it.
  group?: { dn: string, members: string[] };
}

interface Facts {
  settings?: string[];
  area?: string[];
  operation?: string[];
  write: string;
  states?: string[];
}

interface AgentLimitsDeps {
  log: typeof log;
  realms: Json;
  agents: () => Json;
  stewards: () => Json;
  directory: () => Json;
  ownership: () => Json;
  roles: () => Json;
  applications: () => Json;
  rbac: () => Json;
  delegation: () => Json;
  pdp: () => Json;
}

/** What the caller goes by, and what it holds. */
interface Own {
  // Whether this is the realm its rights come from.
  here: boolean;
  names: Set<string>;
  groups: Set<string>;
}

/**
 * Asks whether an agent may make one administrative write.
 */
class AgentLimits {
  private built: Json = null;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger and lazy reads of the registers
   */
  constructor(private readonly deps: AgentLimitsDeps) {
    deps.log.debug("Entering AgentLimits.constructor().");
    deps.log.debug("Leaving AgentLimits.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentLimitsDeps {
    log.debug("Entering AgentLimits.defaultDeps().");
    log.debug("Leaving AgentLimits.defaultDeps().");
    return {
      log: log,
      realms: realms,
      agents: (): Json => require('./agents'),
      stewards: (): Json => require('./agent_stewards'),
      directory: (): Json => require('../ldap/ldap_server'),
      ownership: (): Json => require('./ownership'),
      roles: (): Json => require('./roles'),
      applications: (): Json => require('./applications'),
      rbac: (): Json => require('../admin-ui/admin_rbac'),
      delegation: (): Json => require('./delegation_policy'),
      pdp: (): Json => require('../xacml/xacml_pdp')
    };
  }

  /**
   * Whether any party of a caller's credential is an agent.
   *
   * @param actor - `Agents.actorIsAgent()`'s actor, with the `realm` that
   *   issued its credential
   * @returns `agent`, `` or `unreadable`
   */
  private callerIs(actor: Json): string {
    const { log, realms: table } = this.deps;
    log.debug("Entering AgentLimits.callerIs().");
    let out = '';
    try {
      const issuing = String(actor.realm || '') || table.currentId();
      const asked = Array.from(new Set([issuing, table.currentId()]));
      asked.forEach((id) => {
        const realm = table.get(id);
        if (!realm) {
          throw new Error('the realm of the caller is not here');
        }
        if (table.run(realm, () => this.deps.agents().actorIsAgent(actor))) {
          out = 'agent';
        }
      });
    } catch (e) {
      log.debug("Caught in AgentLimits.callerIs(): " +
        ((e && (e as Error).message) || e));
      out = 'unreadable';
    }
    log.debug("Leaving AgentLimits.callerIs(). " + out);
    return out;
  }

  /**
   * What a caller goes by in this realm: the person, the client, and every
   * client of the agents it is.
   *
   * @param actor - the caller
   * @returns the names and the groups of the person; it throws where a
   *   register cannot be read
   */
  private ownOf(actor: Json): Own {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.ownOf().");
    const out: Own = { here: !actor.realm ||
      String(actor.realm) === String(this.deps.realms.currentId()),
      names: new Set(), groups: new Set() };
    if (!out.here) {
      log.debug("Leaving AgentLimits.ownOf(). Another realm's.");
      return out;
    }
    const ldap = this.deps.directory();
    const stewards = this.deps.stewards();
    const add = function (name: unknown): void {
      const text = String(name || '').trim().toLowerCase();
      if (text) {
        out.names.add(text);
      }
    };
    [actor.name, actor.sub].filter(Boolean).forEach((name) => {
      add(name);
      const dn = String(ldap.groupsOfUser(name).dn || '');
      if (dn) {
        add(dn);
        add(AgentLimits.nameIn(dn));
        stewards.above(dn).forEach((_dn: string, key: string) =>
          out.groups.add(key));
      }
    });
    stewards.clientIdsOf(actor).forEach((client: string) => {
      add(client);
      ldap.applicationsNamed(client).forEach(function (one: Json): void {
        add(AgentLimits.nameIn(one.dn));
      });
    });
    log.debug("Leaving AgentLimits.ownOf(). " + out.names.size);
    return out;
  }

  // The value of a distinguished name's first part.
  private static nameIn(dn: string): string {
    return String(dn).replace(/^[^=]*=/, '').replace(/([^\\]),[^]*$/, '$1')
      .replace(/\\(.)/g, '$1');
  }

  // The keys of the groups a role names.
  private groupKeys(row: Json): string[] {
    const { dnKey } = this.deps.ownership();
    const ldap = this.deps.directory();
    return ((row && row.groups) || []).map((one: string) =>
      dnKey(/=/.test(one) ? one : ldap.groupDnFor(one)));
  }

  // Whether a role is held by, or conferred by, the caller.
  private holds(row: Json, own: Own): boolean {
    if (!row || !own.here) {
      return false;
    }
    return [].concat(row.users || [], row.applications || [],
      row.conferredBy || []).some((one) =>
      own.names.has(String(one).trim().toLowerCase())) ||
      this.groupKeys(row).some((key) => own.groups.has(key));
  }

  // The reasons something is protected, without an administrator's mark.
  private protection(kind: string, name: string): boolean {
    const ownership = this.deps.ownership();
    return ownership.protectionOf(kind, name).some((why: string) =>
      why !== ownership.MARKED);
  }

  /**
   * What a role is to the caller.
   *
   * @param name - the role
   * @param after - the record it would become, or null for a removal
   * @param own - what the caller goes by
   * @returns the words of `STATES`
   */
  private roleStates(name: string, after: Json, own: Own): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.roleStates().");
    const roles = this.deps.roles();
    const out: string[] = [];
    if (this.holds(roles.read(name), own) || this.holds(after, own)) {
      out.push(STATES.right);
    }
    const permissions = this.deps.ownership().protectedPermissions();
    if (this.protection('role', name) || ((after && after.permissions) ||
        []).some((one: string) => permissions.indexOf(one) >= 0)) {
      out.push(STATES.administrator);
    }
    log.debug("Leaving AgentLimits.roleStates(). " + out.join(' '));
    return out;
  }

  // Whether one of the groups is one whose members nobody acts for.
  private shielded(groups: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.shielded().");
    const policyOf = this.deps.delegation();
    const kept = new Set<string>(policyOf.protectedGroupKeys());
    const yes = policyOf.DelegationPolicy.groupKeys(groups.map((dn) =>
      ({ dn: dn, cn: AgentLimits.nameIn(dn) }))).some((key: string) =>
      kept.has(key));
    log.debug("Leaving AgentLimits.shielded(). " + yes);
    return yes;
  }

  /**
   * What a group is to the caller: a role it gives counts, and so does one
   * that a group above it gives.
   *
   * @param dn - the group
   * @param members - its members after the write, where they are known
   * @param own - what the caller goes by
   * @returns the words of `STATES`
   */
  private groupStates(dn: string, members: string[], own: Own): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.groupStates().");
    const roles = this.deps.roles();
    const { dnKey } = this.deps.ownership();
    const above: Map<string, string> = this.deps.stewards().above(dn);
    const given = roles.all().filter((row: Json) =>
      this.groupKeys(row).some((key) => above.has(key)));
    const joins = own.here && members.some((one) => {
      const key = dnKey(one);
      return own.groups.has(key) || own.names.has(String(one).toLowerCase());
    });
    const out: string[] = [];
    if (given.length && (joins || given.some((row: Json) =>
      this.holds(row, own)))) {
      out.push(STATES.right);
    }
    if (Array.from(above.values()).some((one) =>
      !!roles.roleGroupOf(AgentLimits.nameIn(one)) ||
      this.protection('group', AgentLimits.nameIn(one)))) {
      out.push(STATES.administrator);
    }
    if (this.shielded(Array.from(above.values()))) {
      out.push(STATES.shielded);
    }
    log.debug("Leaving AgentLimits.groupStates(). " + out.join(' '));
    return out;
  }

  /**
   * What a person or an application is to this service. An application
   * administers as a member of a role that does, or by conferring it, and
   * so does one of this service's own.
   *
   * @param kind - `directory-person` or `directory-application`
   * @param dn - the entry
   * @param clients - the client ids of an application
   * @returns the words of `STATES`
   */
  private holderStates(kind: string, dn: string, clients: string[]):
      string[] {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.holderStates(). " + kind);
    const admins = this.deps.roles().all().filter((row: Json) =>
      row.console || (row.permissions || []).some((one: string) =>
        /^admin:/.test(one)));
    let yes = false;
    if (kind === 'directory-person') {
      const above: Map<string, string> = this.deps.stewards().above(dn);
      // A group nested in the roster's makes one too.
      const names = new Set([dn.toLowerCase(),
        AgentLimits.nameIn(dn).toLowerCase()]);
      yes = this.deps.rbac().administers(dn).length > 0 ||
        admins.some((row: Json) => (row.users || []).some((one: string) =>
          names.has(String(one).toLowerCase())) ||
          this.groupKeys(row).some((key) => above.has(key)));
    } else {
      const names = new Set([AgentLimits.nameIn(dn)].concat(clients)
        .map((one) => one.toLowerCase()));
      yes = this.deps.applications().isInternalIdentifier(
        AgentLimits.nameIn(dn)) || admins.some((row: Json) =>
        [].concat(row.applications || [], row.conferredBy || []).some((one) =>
          names.has(String(one).toLowerCase())));
    }
    log.debug("Leaving AgentLimits.holderStates(). " + yes);
    return yes ? [STATES.administrator] : [];
  }

  /**
   * Evaluates the built-in policy.
   *
   * @param caller - `agent` or `unreadable`
   * @param facts - what is written, or null where it could not be read
   * @returns null for a Permit, and otherwise the refusal with its code
   */
  private decide(caller: string, facts: Facts | null): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.decide().");
    let answer: Json = null;
    try {
      const r = new AuthorizationRequest({ includeInResult: false });
      const env = function (id: string, values: unknown[], type?: string):
          void {
        r.environment(id, values, type || model.TYPE.STRING);
      };
      const known = facts || { write: '' };
      env(FACT.CALLER, [caller]);
      env(FACT.READ, [facts !== null], model.TYPE.BOOLEAN);
      env(FACT.WRITE, known.write ? [known.write] : []);
      env(FACT.SETTING, known.settings || []);
      env(FACT.AREA, known.area || []);
      env(FACT.OPERATION, known.operation || []);
      env(FACT.STATE, known.states || []);
      this.built = this.built || policy.build();
      answer = this.deps.pdp().evaluate(this.built, r.build(), {});
    } catch (e) {
      log.debug("Caught in AgentLimits.decide(): " +
        ((e && (e as Error).message) || e));
      answer = {};
    }
    const obligations: Json[] = (answer && answer.obligations) || [];
    if (answer && answer.decision === model.DECISION.PERMIT &&
        !obligations.length) {
      log.debug("Leaving AgentLimits.decide(). Permit.");
      return null;
    }
    const found = obligations.filter((one) =>
      one && one.id === policy.OBLIGATION)[0];
    const said = ((found && found.assignments) || []).filter((one: Json) =>
      one.attributeId === policy.REASON)[0];
    const reason = said ? String(said.lexical !== undefined ? said.lexical
      : said.value) : '';
    const [code, sentence] = REFUSALS[reason] || UNKNOWN;
    const out: Refusal = { ok: false, errors: [sentence] };
    log.info(errorCodes.tag(code) + 'agent limits: refusing an agent: ' +
             (reason || 'no reason was given') + '.');
    log.debug("Leaving AgentLimits.decide(). " + reason);
    return errorCodes.mark(out, code);
  }

  // One decision for each setting a write names, and the first refusal.
  private decideEach(caller: string, facts: Facts | null): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.decideEach().");
    const settings = (facts && facts.settings) || [];
    let refused = settings.length > MOST_SETTINGS
      ? this.decide(caller, null)
      : (settings.length < 2 ? this.decide(caller, facts) : null);
    for (let i = 0; settings.length > 1 && !refused && i < settings.length;
      i += 1) {
      refused = this.decide(caller, Object.assign({}, facts,
        { settings: [settings[i]] }));
    }
    log.debug("Leaving AgentLimits.decideEach(). " + !!refused);
    return refused;
  }

  /**
   * Whether a credential that is an agent's may be used where it would
   * administer SPIFFE, or be a person of the directory.
   *
   * @param kind - `spiffe` or `certificate`
   * @param ref - the reference, as the register of agents keeps it
   * @param write - `WRITES.trust` or `WRITES.bind`
   * @returns the refusal, or null; a credential no agent holds is not refused
   */
  credentialRefusal(kind: string, ref: string, write: string):
      Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.credentialRefusal(). " + kind);
    let caller = '';
    try {
      const held = this.deps.agents().agentForReference(kind, ref);
      caller = held.ok !== true || held.agentId ? 'agent' : '';
    } catch (e) {
      log.debug("Caught in AgentLimits.credentialRefusal(): " +
        ((e && (e as Error).message) || e));
      caller = 'unreadable';
    }
    const refused = caller ? this.decide(caller, { write: write }) : null;
    log.debug("Leaving AgentLimits.credentialRefusal(). " + !!refused);
    return refused;
  }

  /**
   * Asks about one write of one caller.
   *
   * @param actor - the caller
   * @param gather - reads the facts; one that throws is refused
   * @returns the refusal, or null; a caller that is no agent is not refused
   */
  private ask(actor: Json, gather: () => Facts): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.ask().");
    const caller = this.callerIs(actor);
    if (!caller) {
      log.debug("Leaving AgentLimits.ask(). Not an agent.");
      return null;
    }
    let facts: Facts | null = null;
    try {
      facts = gather();
    } catch (e) {
      log.debug("Caught in AgentLimits.ask(): " +
        ((e && (e as Error).message) || e));
      facts = null;
    }
    const refused = this.decideEach(caller, facts);
    log.debug("Leaving AgentLimits.ask(). " + !!refused);
    return refused;
  }

  /**
   * Every setting a body names: a member's name, or the value of `key`,
   * `keys` or `setting`, at any depth this reads.
   *
   * @param body - the parsed body
   * @returns the names; it throws for a body deeper than is read
   */
  static settingsIn(body: Json): string[] {
    log.debug("Entering AgentLimits.settingsIn().");
    const out = new Set<string>();
    const walk = function (value: Json, depth: number): void {
      if (!value || typeof value !== 'object') {
        return;
      }
      if (depth > BODY_DEPTH) {
        throw new Error('the body is deeper than is read');
      }
      Object.keys(value).forEach(function (name) {
        out.add(name.trim());
        if (name === 'key' || name === 'keys' || name === 'setting') {
          [].concat(value[name]).forEach(function (one) {
            out.add(String(one == null ? '' : one).trim());
          });
        }
        walk(value[name], depth + 1);
      });
    };
    walk(body, 0);
    log.debug("Leaving AgentLimits.settingsIn(). " + out.size);
    return Array.from(out).filter((one) => one.indexOf('.') > 0);
  }

  /**
   * Whether an agent may make one write of the management API.
   *
   * @param actor - the caller, with the `realm` that issued its token
   * @param path - the path under the API's base, as it was sent
   * @param body - the parsed body
   * @returns the refusal, or null
   */
  routeRefusal(actor: Json, path: string, body: Json): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.routeRefusal().");
    const refused = this.ask(actor, function (): Facts {
      // As express matches it: without case, and each part decoded.
      const at = String(path).split('/').map(decodeURIComponent).join('/')
        .toLowerCase().replace(/\/+$/, '');
      // Only the settings operations and a realm's carry a setting's name.
      return { write: WRITES.route, area: [at.split('/')[1] || ''],
        operation: [at], settings: /^\/(config|realms|token-lifetimes)\//
          .test(at) ? AgentLimits.settingsIn(body) : [] };
    });
    log.debug("Leaving AgentLimits.routeRefusal(). " + !!refused);
    return refused;
  }

  /**
   * Whether an agent may write one person, group or application, because of
   * the rights the entry has or gives.
   *
   * @param write - the caller, the entry's kind, its DN and the client ids
   *   of an application
   * @returns the refusal, or null
   */
  entryRefusal(write: { actor: Json, kind: string, dn: string,
      clients?: string[] }): Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.entryRefusal(). " + write.kind);
    const refused = this.ask(write.actor, (): Facts => ({
      write: WRITES.entry, states: write.kind === 'directory-group'
        ? this.groupStates(write.dn, [], this.ownOf(write.actor))
        : this.holderStates(write.kind, write.dn, write.clients || []) }));
    log.debug("Leaving AgentLimits.entryRefusal(). " + !!refused);
    return refused;
  }

  /**
   * What a door hands the stores with who is writing
   * (`ProtectedFields.limitRefusal()`).
   *
   * @param actor - the caller
   * @returns the question a store asks
   */
  guard(actor: Json): (asked: Asked) => Refusal | null {
    const { log } = this.deps;
    log.debug("Entering AgentLimits.guard().");
    log.debug("Leaving AgentLimits.guard().");
    return (asked) => this.ask(actor, (): Facts => {
      const { role, group } = asked;
      return { write: asked.write, settings: asked.settings,
        states: role ? this.roleStates(role.name, role.after,
          this.ownOf(actor))
          : (group ? this.groupStates(group.dn, group.members,
            this.ownOf(actor)) : []) };
    });
  }
}

const instance = new AgentLimits(AgentLimits.defaultDeps());

export = {
  AgentLimits: AgentLimits,
  routeRefusal: instance.routeRefusal.bind(instance),
  entryRefusal: instance.entryRefusal.bind(instance),
  credentialRefusal: instance.credentialRefusal.bind(instance),
  WRITES: WRITES,
  guard: instance.guard.bind(instance)
};
