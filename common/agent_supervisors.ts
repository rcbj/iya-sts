// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_supervisors.ts
//
// ---------------------------------------------------------------------------
// WHO SUPERVISES THE REALM'S AGENTS (#3271).
//
// An Agent Supervisor is a member of the group that
// `roles.agentSupervisorGroup` names in this realm. This file says who that
// is and never what they may do: that is the access-control policy's
// (`xacml/agent_admin_rules.ts`), which is sent the standing `supervisor`.
//
// THE GROUP IS READ AT EVERY QUESTION, so somebody taken out of it may do
// nothing more at their next request, whatever token they hold.
//
// NO GROUP IS NAMED BY DEFAULT. An upgrade that brought a name with it would
// have made supervisors of the members of a group that already had it.
//
// THE LIST IS FOR TELLING PEOPLE. It holds the enabled people of the group,
// and is empty where the realm has none. A failure to read is thrown, so that
// the caller tells the administrators instead of nobody.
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
      }
    };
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
  list: shared.list.bind(shared)
};

export = exported;
