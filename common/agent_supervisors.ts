// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_supervisors.ts
//
// ---------------------------------------------------------------------------
// WHO SUPERVISES THE REALM'S AGENTS (#3271), AND EACH HOST'S (#3523).
//
// An Agent Supervisor is a member of the group that
// `roles.agentSupervisorGroup` names in this realm, or a person or a member
// of a group that an agent host names among its own supervisors. This file
// says who supervises WHAT and never what they may do: that is the
// access-control policy's (`xacml/agent_admin_rules.ts`), which is sent the
// relation `supervisor` for the one agent, delegation or hold it is asked
// about (`agent_administration.ts`, `objectFacts()`).
//
// A HOST THAT NAMES SUPERVISORS REPLACES THE REALM'S FOR ITSELF (rcbj,
// 2026-12-28): its own supervise the agents on it, and the realm's do not.
// A host that names none keeps the realm's. An agent may run on several
// hosts (`agent_question.ts`, `hostsOf()`); somebody supervises it when they
// supervise ANY of them, each host by its own supervisors or else the
// realm's. An agent on no host is the realm's.
//
// THE GROUPS ARE READ AT EVERY QUESTION, the realm's and a host's alike: the
// caller's groups are read once per request (`describe()`), so somebody taken
// out of one, or off a host, may do nothing more at their next request,
// whatever token they hold.
//
// NO GROUP IS NAMED BY DEFAULT. An upgrade that brought a name with it would
// have made supervisors of the members of a group that already had it.
//
// THE LIST IS FOR TELLING PEOPLE. It holds the enabled people of the group,
// and is empty where the realm has none. A failure to read is thrown, so that
// the caller tells the administrators instead of nobody. `listFor()` is the
// same for one agent or one host: its hosts' own supervisors, and the realm's
// where one of them names none.
//
// A library. No route, and no state.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');
import roles = require('./roles');

type Json = any;

const SETTING = 'roles.agentSupervisorGroup';

interface SupervisorDeps {
  log: typeof helpers.log;
  group(): string;
  rolesOf(who: Json): string[];
  ldap(): Json;
  /** What a DN of the realm is: `{ kind, username }`. */
  person(dn: string): Json;
  disabledState(name: string): string;
  /** The agent hosts register (`agent_hosts.ts`). */
  hosts(): Json;
  /** The hosts an agent runs on; null when they cannot be read. */
  hostsOfAgent(id: string): string[] | null;
  /** The directory's comparison of a DN (`ownership.ts`). */
  dnKey(dn: string): string;
}

/** Who asks, as `agent_administration.ts` describes them. */
interface Supervising {
  keys: string[];
  /** Whether they are in the realm's group, read for this request. */
  realmSupervisor?: boolean;
}

/**
 * The realm's Agent Supervisors (#3271).
 */
class AgentSupervisors {
  /** The built-in role. */
  static readonly ROLE = 'AGENT_SUPERVISOR';

  /** The setting that names the group. */
  static readonly SETTING = SETTING;

  private readonly deps: SupervisorDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<SupervisorDeps>) {
    this.deps = Object.assign(AgentSupervisors.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentSupervisors.constructor().");
    this.deps.log.debug("Leaving AgentSupervisors.constructor().");
  }

  /**
   * The setting, the role register, the directory and the accounts.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): SupervisorDeps {
    helpers.log.debug("Entering AgentSupervisors.defaultDeps().");
    helpers.log.debug("Leaving AgentSupervisors.defaultDeps().");
    return {
      log: helpers.log,
      group: function (): string {
        return String(config.value(SETTING) || '').trim();
      },
      rolesOf: function (who: Json): string[] {
        return roles.rolesOf(who);
      },
      ldap: function (): Json {
        return require('../ldap/ldap_server');
      },
      person: function (dn: string): Json {
        return require('./agents').person(dn);
      },
      disabledState: function (name: string): string {
        return require('./account_state').disabledState(name);
      },
      hosts: function (): Json {
        return require('./agent_hosts');
      },
      hostsOfAgent: function (id: string): string[] | null {
        return require('./agent_question').hostsOf(id);
      },
      dnKey: function (dn: string): string {
        return require('./ownership').dnKey(dn);
      }
    };
  }

  /**
   * Whether somebody supervises one host: by its own supervisors where it
   * names any, and otherwise as one of the realm's.
   *
   * @param caller - who asks, with their keys and whether they are the
   *   realm's
   * @param hostId - the host
   * @returns true when they do
   */
  supervisesHost(caller: Supervising, hostId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.supervisesHost().");
    const own: string[] | null = this.deps.hosts().supervisorsOf(hostId);
    const yes = own && own.length ? own.some((dn) =>
      (caller.keys || []).indexOf(this.deps.dnKey(dn)) >= 0)
      : caller.realmSupervisor === true;
    log.debug("Leaving AgentSupervisors.supervisesHost(). " + yes);
    return yes;
  }

  /**
   * Whether somebody supervises one agent: any host it runs on, and the
   * realm's agent where it runs on none. Hosts that cannot be read make
   * them supervise nothing.
   *
   * @param caller - who asks
   * @param agentId - the agent
   * @returns true when they do
   */
  supervisesAgent(caller: Supervising, agentId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.supervisesAgent().");
    const hosts = agentId ? this.deps.hostsOfAgent(agentId) : null;
    const yes = !!hosts && (hosts.length ? hosts.some((one) =>
      this.supervisesHost(caller, one)) : caller.realmSupervisor === true);
    log.debug("Leaving AgentSupervisors.supervisesAgent(). " + yes);
    return yes;
  }

  /**
   * The hosts that name somebody among their own supervisors, from the
   * hosts' index.
   *
   * @param caller - who asks
   * @returns the ids
   */
  hostsSupervisedBy(caller: Supervising): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.hostsSupervisedBy().");
    const out: string[] = (caller.keys || []).length
      ? this.deps.hosts().supervisedBy(caller.keys) : [];
    log.debug("Leaving AgentSupervisors.hostsSupervisedBy(). " +
      out.length);
    return out;
  }

  /**
   * Whether somebody supervises anything at all: the realm's agents, or a
   * host's.
   *
   * @param caller - who asks
   * @returns true when they do
   */
  supervisesAny(caller: Supervising): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.supervisesAny().");
    const yes = caller.realmSupervisor === true ||
      this.hostsSupervisedBy(caller).length > 0;
    log.debug("Leaving AgentSupervisors.supervisesAny(). " + yes);
    return yes;
  }

  /**
   * Whether a person of the ambient realm is a supervisor now.
   *
   * @param username - the person
   * @param groups - the names of the groups they are in
   * @returns true when they hold the role
   */
  holds(username: string, groups: string[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.holds().");
    const yes = !!username && !!this.deps.group() &&
      this.deps.rolesOf({ kind: 'user', name: username, authenticated: true,
        groups: groups }).indexOf(AgentSupervisors.ROLE) >= 0;
    log.debug("Leaving AgentSupervisors.holds(). " + yes);
    return yes;
  }

  /**
   * The enabled supervisors of the ambient realm. Throws when the directory
   * cannot say.
   *
   * @param limit - the most to answer
   * @returns their usernames, and whether there were more
   */
  list(limit: number): { names: string[], more: boolean } {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.list().");
    const out = { names: [] as string[], more: false };
    const name = this.deps.group();
    const ldap = name ? this.deps.ldap() : null;
    const group = ldap ? ldap.readGroupEntry(ldap.groupDnFor(name)) : null;
    const members: Json[] = (group && group.members) || [];
    for (const one of members) {
      if (out.names.length >= limit) {
        out.more = true;
        break;
      }
      const found = one && one.present ? this.deps.person(one.dn) : null;
      const username = found && found.kind === 'person'
        ? String(found.username || '') : '';
      if (username && out.names.indexOf(username) < 0 &&
          this.deps.disabledState(username) === 'enabled') {
        out.names.push(username);
      }
    }
    log.debug("Leaving AgentSupervisors.list(). " + out.names.length);
    return out;
  }

  /**
   * The enabled supervisors of one agent or of one host: each host's own,
   * and the realm's where a host names none or the agent runs on none.
   * Throws when the directory or the hosts cannot say.
   *
   * @param where - `agent`, an agent's id, or `host`, a host's
   * @param limit - the most to answer
   * @returns their usernames, and whether there were more
   */
  listFor(where: { agent?: string, host?: string },
      limit: number): { names: string[], more: boolean } {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.listFor().");
    const hosts = where.host ? [String(where.host)]
      : (where.agent ? this.deps.hostsOfAgent(String(where.agent)) : []);
    if (hosts === null) {
      throw new Error('the hosts of the agent could not be read');
    }
    const named: string[] = [];
    let realm = !hosts.length;
    hosts.forEach((one) => {
      const own: string[] = this.deps.hosts().supervisorsOf(one) || [];
      if (own.length) {
        own.forEach((dn) => named.push(dn));
      } else {
        realm = true;
      }
    });
    const out = this.peopleIn(named, limit);
    if (realm && out.names.length < limit) {
      const more = this.list(limit);
      more.names.forEach(function (name) {
        if (out.names.length < limit && out.names.indexOf(name) < 0) {
          out.names.push(name);
        }
      });
      out.more = out.more || more.more;
    }
    log.debug("Leaving AgentSupervisors.listFor(). " + out.names.length);
    return out;
  }

  // The enabled people some DNs name: a person, or the members of a group.
  private peopleIn(dns: string[], limit: number):
      { names: string[], more: boolean } {
    const { log } = this.deps;
    log.debug("Entering AgentSupervisors.peopleIn().");
    const out = { names: [] as string[], more: false };
    const add = (dn: string): void => {
      const found = dn ? this.deps.person(dn) : null;
      const username = found && found.kind === 'person'
        ? String(found.username || '') : '';
      if (!username || out.names.indexOf(username) >= 0 ||
          this.deps.disabledState(username) !== 'enabled') {
        return;
      }
      if (out.names.length >= limit) {
        out.more = true;
      } else {
        out.names.push(username);
      }
    };
    const ldap = dns.length ? this.deps.ldap() : null;
    dns.forEach(function (dn) {
      const group = ldap.readGroupEntry(dn);
      if (group) {
        ((group.members || []) as Json[]).forEach(function (one) {
          if (one && one.present) {
            add(String(one.dn));
          }
        });
      } else {
        add(dn);
      }
    });
    log.debug("Leaving AgentSupervisors.peopleIn(). " + out.names.length);
    return out;
  }
}

const shared = new AgentSupervisors();

/**
 * Who supervises the realm's agents (#3271).
 *
 * @namespace
 */
const exported = {
  AgentSupervisors: AgentSupervisors,
  ROLE: AgentSupervisors.ROLE,
  SETTING: AgentSupervisors.SETTING,
  holds: shared.holds.bind(shared),
  list: shared.list.bind(shared),
  listFor: shared.listFor.bind(shared),
  supervisesHost: shared.supervisesHost.bind(shared),
  supervisesAgent: shared.supervisesAgent.bind(shared),
  supervisesAny: shared.supervisesAny.bind(shared),
  hostsSupervisedBy: shared.hostsSupervisedBy.bind(shared)
};

export = exported;
