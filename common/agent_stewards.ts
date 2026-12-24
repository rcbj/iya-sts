// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_stewards.ts
//
// ===========================================================================
// AN AGENT DOES NOT CHANGE WHO ANSWERS FOR IT (#3028, rcbj 2026-12-23).
//
// An agent may hold a right to write people and groups: SCIM's, or the
// management API's. With it, it writes everybody but the people and groups
// that are its own owner, deputy, sponsor or operator. A group that is one
// of them is so for each of its members and for each group nested in it, at
// any depth, because writing any of those moves who is in it.
//
// THE FACTS ARE GATHERED HERE AND THE POLICY DECIDES
// (`xacml/agent_admin_rules.ts`, the kinds `directory-person` and
// `directory-group`). It is asked about every such write an agent makes,
// and about nobody else's: a caller no part of whose credential is an agent
// is not this question.
//
// WHICH AGENT THE CALLER IS is every party its credential names, as
// `Agents.actorIsAgent()` reads them. An agent above it in a delegation
// chain that the token does not name is not one of them. An agent that
// cannot be told apart, and a register or a directory that cannot be read,
// are sent as a caller who cannot be read, and the policy refuses that.
//
// THE GROUPS ARE WALKED UPWARD from the entry written, through the
// directory's membership index, so the cost is the groups above one entry
// and never the members of a group.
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
  operator: 'operator-of-caller'
});

interface AgentStewardsDeps {
  log: typeof log;
  agents: () => Json;
  directory: () => Json;
  ownership: () => Json;
  administration: () => Json;
}

/** One write: who asks, and the entry as it is or would be named. */
interface Write {
  // `Agents.actorIsAgent()`'s actor.
  actor: Json;
  dn: string;
  kind: 'directory-person' | 'directory-group';
  act: 'create' | 'update' | 'delete';
  door: string;
}

/**
 * Asks whether an agent may write one person or group.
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
      }
    };
  }

  /**
   * Every group an entry is in, at any depth.
   *
   * @param dn - the entry
   * @returns the entry's own key and each group's
   */
  private above(dn: string): Set<string> {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.above().");
    const ldap = this.deps.directory();
    const { dnKey } = this.deps.ownership();
    const seen = new Set<string>([dnKey(dn)]);
    const waiting = [dn];
    while (waiting.length) {
      const found = ldap.groupsOfUser(waiting.pop());
      (found.groups || []).forEach(function (group: Json): void {
        const key = dnKey(group.dn);
        if (!seen.has(key)) {
          seen.add(key);
          waiting.push(String(group.dn));
        }
      });
    }
    log.debug("Leaving AgentStewards.above(). " + seen.size);
    return seen;
  }

  /**
   * What an entry is to the agents a caller is.
   *
   * @param ids - the agents
   * @param dn - the entry
   * @returns the words of `STATES`; it throws where an agent or the
   *   directory cannot be read
   */
  private statesOf(ids: string[], dn: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.statesOf().");
    const agents = this.deps.agents();
    const { dnKey } = this.deps.ownership();
    const above = this.above(dn);
    const out: string[] = [];
    ids.forEach(function (id): void {
      const held = agents.one(id);
      const named = agents.stewards(id);
      if (!held || !named) {
        throw new Error('the agent could not be read');
      }
      const lists: Record<string, string[]> = { owner: named.owner,
        deputy: named.deputy, operator: named.operator,
        sponsor: [held.sponsor] };
      Object.keys(STATES).forEach(function (one): void {
        const word = STATES[one as keyof typeof STATES];
        if (out.indexOf(word) < 0 && (lists[one] || []).some(
          (steward) => !!steward && above.has(dnKey(steward)))) {
          out.push(word);
        }
      });
    });
    log.debug("Leaving AgentStewards.statesOf(). " + out.join(' '));
    return out;
  }

  /**
   * Whether the policy refuses a write because of who asks and whose entry
   * it is.
   *
   * @param write - the caller, the entry and the act
   * @returns null when it may be made, and otherwise the refusal, with its
   *   error code marked on it
   */
  refusal(write: Write): { ok: false, errors: string[] } | null {
    const { log } = this.deps;
    log.debug("Entering AgentStewards.refusal(). " + write.act);
    const agents = this.deps.agents();
    let kind = 'agent';
    let state: string[] = [];
    try {
      if (!agents.actorIsAgent(write.actor)) {
        log.debug("Leaving AgentStewards.refusal(). Not an agent.");
        return null;
      }
      const ids = agents.agentsOf(write.actor);
      if (!ids.length) {
        throw new Error('which agent asks is not known');
      }
      state = this.statesOf(ids, write.dn);
    } catch (e) {
      log.debug("Caught in AgentStewards.refusal(): " +
        ((e && (e as Error).message) || e));
      kind = 'unreadable';
      state = [];
    }
    const refused = this.deps.administration().decide({ kind: write.kind,
      id: write.dn, act: write.act, door: write.door, state: state,
      caller: { standing: ['none'], kind: kind, dn: '', keys: [],
        name: String(write.actor.name || write.actor.clientId || ''),
        door: write.door } });
    log.debug("Leaving AgentStewards.refusal(). " + !!refused);
    return refused;
  }
}

const instance = new AgentStewards(AgentStewards.defaultDeps());

export = {
  AgentStewards: AgentStewards,
  refusal: instance.refusal.bind(instance)
};
