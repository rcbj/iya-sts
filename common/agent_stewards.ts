// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_stewards.ts
//
// ===========================================================================
// AN AGENT DOES NOT CHANGE WHO ANSWERS FOR IT (#3028, rcbj 2026-12-23).
//
// An agent may hold a right to write people, groups and applications:
// SCIM's, or the management API's. With it, it writes everybody but
//
//   * its own owner, deputy, sponsor and operators;
//   * whoever may approve what it asks for, on any delegation it acts on;
//   * the owners and operators of the agent host its client runs on, who
//     lift a hold; and
//   * its own OAuth client, and one of an agent above it in a delegation.
//
// A group that is one of them is so for each of its members and for each
// group nested in it, at any depth, because writing any of those moves who
// is in it.
//
// THE FACTS ARE GATHERED HERE AND THE POLICY DECIDES
// (`xacml/agent_admin_rules.ts`, the kinds `directory-person`,
// `directory-group` and `directory-application`). It is asked about every such
// write an agent makes, and about nobody else's: a caller no part of whose
// credential is an agent is not this question.
//
// WHICH AGENT THE CALLER IS is every party its credential names, as
// `Agents.actorIsAgent()` reads them. An agent above it in a delegation
// chain that the token does not name is not one of them. An agent that
// cannot be told apart, and a register or a directory that cannot be read,
// are sent as a caller who cannot be read, and the policy refuses that.
//
// THE GROUPS ARE WALKED UPWARD from the entry written, through the
// directory's membership index, so the cost is the groups above one entry
// and never the members of a group. The delegations are the agent's own,
// through the index on who they are to.
//
// AN APPLICATION HAS MANY DOORS, so it is asked about twice: at the route,
// before an act has done anything, and where the directory writes the entry
// (`applicationGuard()`), for an act whose route names it some other way.
//
// A library (rule 3): it registers no route and reaches the registers when
// it is asked.
// ===========================================================================

import helpers = require('./helpers');

const { log } = helpers;

type Json = any;

/** What an entry is to the agent, as the policy's `object-state` says it. */
const STATES = Object.freeze({
  owner: 'owner-of-caller',
  deputy: 'deputy-of-caller',
  sponsor: 'sponsor-of-caller',
  operator: 'operator-of-caller',
  // Who may approve what it asks for, or give the approval back.
  approver: 'approver-of-caller',
  // Who holds and restores the agents on the host it runs on.
  host: 'host-steward-of-caller',
  // An OAuth client it holds, or the one its token was issued to.
  client: 'client-of-caller',
  // An OAuth client of an agent above it in a delegation.
  parent: 'client-of-parent'
});

type Kind = 'directory-person' | 'directory-group' | 'directory-application';

type Act = 'create' | 'update' | 'delete';

/** The names each word of `STATES` stands for: DNs, or client ids. */
type Named = Record<keyof typeof STATES, string[]>;

interface AgentStewardsDeps {
  log: typeof log;
  agents: () => Json;
  directory: () => Json;
  ownership: () => Json;
  administration: () => Json;
  delegations: () => Json;
  hosts: () => Json;
  limits: () => Json;
}

/** One write: who asks, and the entry as it is or would be named. */
interface Write {
  // `Agents.actorIsAgent()`'s actor.
  actor: Json;
  dn: string;
  kind: Kind;
  act: Act;
  door: string;
  // The client ids an application has, or would have.
  clients?: string[];
}

/**
 * Asks whether an agent may write one person, group or application.
 */
class AgentStewards {
  static readonly STATES = STATES;

  /**
   * Builds the module from its dependencies.
   *
   * @param deps - the logger and lazy reads of the registers
   */
  constructor(private readonly deps: AgentStewardsDeps) {
    deps.log.debug("Entering AgentStewards.constructor().");
    deps.log.debug("Leaving AgentStewards.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentStewardsDeps {
    log.debug("Entering AgentStewards.defaultDeps().");
    log.debug("Leaving AgentStewards.defaultDeps().");
    return {
      log: log,
      agents: function agents(): Json {
        log.debug("Entering agents().");
        log.debug("Leaving agents().");
        return require('./agents');
      },
      directory: function directory(): Json {
        log.debug("Entering directory().");
        log.debug("Leaving directory().");
        return require('../ldap/ldap_server');
      },
      ownership: function ownership(): Json {
        log.debug("Entering ownership().");
        log.debug("Leaving ownership().");
        return require('./ownership');
      },
      administration: function administration(): Json {
        log.debug("Entering administration().");
        log.debug("Leaving administration().");
        return require('./agent_administration');
      },
      delegations: function delegations(): Json {
        log.debug("Entering delegations().");
        log.debug("Leaving delegations().");
        return require('./agent_delegations');
      },
      hosts: function hosts(): Json {
        log.debug("Entering hosts().");
        log.debug("Leaving hosts().");
        return require('./agent_hosts');
      },
      limits: function limits(): Json {
        log.debug("Entering limits().");
        log.debug("Leaving limits().");
        return require('./agent_limits');
      }
    };
  }

  /**
   * Every group an entry is in, at any depth.
   *
   * @param dn - the entry
   * @returns the DN of the entry and of each group, by its key
   */
  above(dn: string): Map<string, string> {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.above().");
    const ldap = this.deps.directory();
    const { dnKey } = this.deps.ownership();
    const seen = new Map<string, string>([[dnKey(dn), dn]]);
    const waiting = [dn];
    while (waiting.length) {
      const found = ldap.groupsOfUser(waiting.pop());
      (found.groups || []).forEach(function (group: Json): void {
        const key = dnKey(group.dn);
        if (!seen.has(key)) {
          seen.set(key, String(group.dn));
          waiting.push(String(group.dn));
        }
      });
    }
    log.debug("Leaving AgentStewards.above(). " + seen.size);
    return seen;
  }

  /**
   * The client ids an agent holds.
   *
   * @param held - the agent, as the register reads it
   * @returns the ids; it throws where its credentials cannot be read
   */
  private clientsOf(held: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.clientsOf().");
    const bundle = held && this.deps.agents().Agents.bundle(held.records);
    if (!bundle) {
      throw new Error('the credentials of an agent could not be read');
    }
    // One with no client of its own has its hosts' (#3695).
    const out = bundle.credentials.concat(this.deps.agents()
      .inheritedOf(held)).filter(
      (cred: Json) => cred.kind === 'oauth-client').map(
      (cred: Json) => String(cred.ref));
    log.debug("Leaving AgentStewards.clientsOf(). " + out.length);
    return out;
  }

  /**
   * The client a caller's credential was issued to, and every client of the
   * agents it is.
   *
   * @param actor - `Agents.actorIsAgent()`'s actor
   * @returns the ids; it throws where an agent cannot be read
   */
  clientIdsOf(actor: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.clientIdsOf().");
    const agents = this.deps.agents();
    const out = [String(agents.Agents.actorHere(actor).clientId || '')];
    agents.agentsOf(actor).forEach((id: string) => {
      out.push(...this.clientsOf(agents.one(id)));
    });
    log.debug("Leaving AgentStewards.clientIdsOf(). " + out.length);
    return out.filter(Boolean);
  }

  /**
   * The delegations an agent acts on, each with those above it. They are
   * read through the delegate's index, and one that was revoked or has
   * expired is left out: nothing is approved on it.
   *
   * @param id - the agent
   * @returns the relationships, each once; it throws where one cannot be
   *   read
   */
  private linksOf(id: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.linksOf().");
    const engine = this.deps.delegations();
    const now = Date.now();
    const found = engine.delegatorsOf('urn:uuid:' + id);
    if (!found || found.ok !== true) {
      throw new Error('the delegations could not be read');
    }
    const out = new Map<string, Json>();
    found.relationships.forEach(function (row: Json): void {
      if (row.status === 'revoked' ||
          engine.AgentDelegations.past(row.expiresAt, now)) {
        return;
      }
      const chain = row.parent ? engine.chainOf(row.id) :
        { ok: true, rows: [row] };
      if (!chain || chain.ok !== true) {
        throw new Error('a delegation could not be read to its beginning');
      }
      chain.rows.forEach(function (one: Json): void {
        out.set(one.id, one);
      });
    });
    log.debug("Leaving AgentStewards.linksOf(). " + out.size);
    return Array.from(out.values());
  }

  /**
   * Who the delegations of an agent name.
   *
   * Whoever may approve is `agent_approvers.ts`'s: the person who
   * delegated, the sponsor, and the backup approver group. A delegator that
   * is a group or an application approves nothing by being one.
   *
   * @param id - the agent
   * @param named - where the names are added
   */
  private addDelegations(id: string, named: Named): void {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.addDelegations().");
    const party = this.deps.delegations().AgentDelegations.party;
    const self = this;
    this.linksOf(id).forEach(function (row): void {
      const from = party(row.delegator);
      if (!from) {
        throw new Error('a delegator could not be read');
      }
      if (from.kind === 'agent') {
        const above = from.identity.slice('agent:'.length);
        named.parent.push(...self.clientsOf(self.deps.agents().one(above)));
      } else if (from.kind === 'person') {
        named.approver.push(from.text);
      }
      named.approver.push(row.sponsor, row.backupApproverGroup);
    });
    log.debug("Leaving AgentStewards.addDelegations(). " +
      named.approver.length);
  }

  /**
   * Everybody and everything that is something to a caller.
   *
   * @param ids - the agents the caller is
   * @param clientId - the client its credential was issued to, or ''
   * @returns the names; it throws where a register cannot be read
   */
  private namesFor(ids: string[], clientId: string): Named {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.namesFor().");
    const agents = this.deps.agents();
    const hosts = this.deps.hosts();
    const named: Named = { owner: [], deputy: [], sponsor: [], operator: [],
      approver: [], host: [], client: [clientId], parent: [] };
    const self = this;
    ids.forEach(function (id): void {
      const held = agents.one(id);
      const who = agents.stewards(id);
      if (!held || !who) {
        throw new Error('the agent could not be read');
      }
      named.owner.push(...who.owner);
      named.deputy.push(...who.deputy);
      named.operator.push(...who.operator);
      // The person asked to take over from a sponsor who left is one too.
      const offer = held.governance.sponsorOffer ?
        JSON.parse(held.governance.sponsorOffer) : null;
      named.sponsor.push(held.sponsor,
        offer && offer.state === 'open' ? String(offer.to) : '');
      named.client.push(...self.clientsOf(held));
      self.addDelegations(id, named);
    });
    new Set(named.client.filter(Boolean)).forEach(function (client): void {
      hosts.hostsOfClient(client).forEach(function (id: string): void {
        const host = hosts.stewards(id);
        if (!host) {
          throw new Error('an agent host could not be read');
        }
        named.host.push(...host.owner, ...host.operator);
      });
    });
    log.debug("Leaving AgentStewards.namesFor().");
    return named;
  }

  /**
   * What an entry is to the agents a caller is.
   *
   * @param ids - the agents
   * @param write - the entry, and who asks
   * @returns the words of `STATES`; it throws where an agent or the
   *   directory cannot be read
   */
  private statesOf(ids: string[], write: Write): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.statesOf().");
    const { dnKey } = this.deps.ownership();
    const named = this.namesFor(ids, String(this.deps.agents().Agents
      .actorHere(write.actor).clientId || ''));
    const above = write.dn ? this.above(write.dn) :
      new Map<string, string>();
    const clients = new Set((write.clients || []).filter(Boolean));
    const out = (Object.keys(STATES) as (keyof typeof STATES)[]).filter(
      (one) => named[one].some((name) => !!name && (
        one === 'client' || one === 'parent' ? clients.has(name)
          : above.has(dnKey(name))))).map((one) => STATES[one]);
    log.debug("Leaving AgentStewards.statesOf(). " + out.join(' '));
    return out;
  }

  /**
   * Whether an agent is refused a write: because of who answers for it, or
   * because of the rights the entry has or gives (`agent_limits.ts`).
   *
   * @param write - the caller, the entry and the act
   * @returns null when it may be made, and otherwise the refusal
   */
  refusal(write: Write): { ok: false, errors: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.refusal().");
    const refused = this.answerRefusal(write) ||
      this.deps.limits().entryRefusal(write);
    log.debug("Leaving AgentStewards.refusal(). " + !!refused);
    return refused;
  }

  /**
   * Whether the policy refuses a write because of who asks and whose entry
   * it is.
   *
   * @param write - the caller, the entry and the act
   * @returns null when it may be made, and otherwise the refusal, with its
   *   error code marked on it
   */
  private answerRefusal(write: Write): { ok: false, errors: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.answerRefusal(). " + write.act);
    const agents = this.deps.agents();
    let kind = 'agent';
    // Whether the register answered and the caller cannot be decided, which
    // asking again does not change.
    let unknown = false;
    let state: string[] = [];
    try {
      if (!agents.actorIsAgent(write.actor)) {
        log.debug("Leaving AgentStewards.answerRefusal(). Not an agent.");
        return null;
      }
      const ids = agents.agentsOf(write.actor);
      if (!ids.length) {
        unknown = true;
        throw new Error('which agent asks is not known');
      }
      state = this.statesOf(ids, write);
    } catch (e) {
      log.debug("Caught in AgentStewards.answerRefusal(): " +
        ((e && (e as Error).message) || e));
      kind = 'unreadable';
      state = [];
    }
    const refused = this.deps.administration().decide({ kind: write.kind,
      id: write.dn, act: write.act, door: write.door, state: state,
      caller: { standing: ['none'], kind: kind, dn: '', keys: [],
        unknown: unknown,
        name: String(write.actor.name || write.actor.clientId || ''),
        realm: String(write.actor.realm || ''),
        sub: String(write.actor.sub || ''),
        door: write.door } });
    log.debug("Leaving AgentStewards.answerRefusal(). " + !!refused);
    return refused;
  }

  /**
   * Whether the policy refuses a write to the application a request names.
   * A name is an application's identifier or a client id of one, and the
   * two can be different entries: each is asked about.
   *
   * @param write - the caller, the act and the name
   * @returns null when it may be made, and otherwise the refusal
   */
  applicationRefusal(write: { actor: Json, name: string, act: Act,
      door: string }): { ok: false, errors: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.applicationRefusal(). " + write.act);
    let refused: ReturnType<AgentStewards['refusal']> = null;
    this.deps.directory().applicationsNamed(write.name).forEach(
      (one: { dn: string, clients: string[] }): void => {
        refused = refused || this.refusal({ actor: write.actor, dn: one.dn,
          clients: one.clients, act: write.act, door: write.door,
          kind: 'directory-application' });
      });
    log.debug("Leaving AgentStewards.applicationRefusal(). " + !!refused);
    return refused;
  }

  /**
   * What a door hands the directory with who is writing, so that an
   * application no route names is asked about where it is written
   * (`ProtectedFields.applicationRefusal()`).
   *
   * @param actor - `Agents.actorIsAgent()`'s actor
   * @param door - the door
   * @returns the question the directory asks
   */
  applicationGuard(actor: Json, door: string): (dn: string, act: Act,
      clients: string[]) => { ok: false, errors: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.applicationGuard().");
    log.debug("Leaving AgentStewards.applicationGuard().");
    return (dn, act, clients) => this.refusal({ actor: actor, dn: dn,
      act: act, clients: clients, kind: 'directory-application',
      door: door });
  }
}

const instance = new AgentStewards(AgentStewards.defaultDeps());

export = {
  AgentStewards: AgentStewards,
  above: instance.above.bind(instance),
  clientIdsOf: instance.clientIdsOf.bind(instance),
  refusal: instance.refusal.bind(instance),
  applicationRefusal: instance.applicationRefusal.bind(instance),
  applicationGuard: instance.applicationGuard.bind(instance)
};
