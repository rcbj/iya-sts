// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_bound_hosts.ts
//
// ---------------------------------------------------------------------------
// THE HOSTS AN AGENT HAS BEEN ISSUED ON (#3028).
//
// An agent is on a host through its credentials: an OAuth client that an
// application on a host registers, or an outside platform whose
// registration names a host. Both mappings can change after a token is
// issued: an application can be deleted, or lose a client id, and a
// platform can name another host. A restriction hold is a hold at a host,
// so a token that was issued while its agent was on the host has to stay
// stopped by a hold there whatever the mapping says afterwards.
//
// SO EVERY HOST AN AGENT WAS ISSUED ON IS WRITTEN DOWN, AT ISSUANCE.
// `agent_issuance.ts` writes the hosts the agent's own credentials map to
// when a permit is issued to it (a host a door names is that door's, and is
// not written), and `agent_question.ts` reads them back beside the mapping
// at every door. Nothing else is decided by the row, and it
// never takes a host away: a hold at a host the agent has left still stops
// the tokens it was issued there.
//
// THE ROW IS ONE PER AGENT, A SET THAT ONLY GROWS. Two processes that add
// a host each give the union (`mergeRow`), whichever writes first, and a
// write that adds nothing is not made. A read is one key. It is bounded by
// the hosts the realm has had, and it goes with the realm. A merged row's
// hosts are in sorted order, so two processes settle on one row.
//
// A ROW THAT CANNOT BE READ IS NOT "NO HOST": `hostsOf()` throws, and the
// door refuses.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import AgentStore = require('./agent_store');

interface BoundRow {
  agent: string;
  hosts: string[];
}

/**
 * What two processes' copies of one row become: every host either has.
 *
 * @param mine - this process's copy
 * @param theirs - the other's
 * @returns the row
 */
function mergeBound(mine: BoundRow, theirs: BoundRow): BoundRow {
  helpers.log.debug("Entering mergeBound().");
  const out = { agent: mine.agent || theirs.agent,
                hosts: AgentStore.union(mine.hosts || [],
                                        theirs.hosts || []).sort() };
  helpers.log.debug("Leaving mergeBound().");
  return out;
}

const BOUND_ROWS = {
  persist: 'agents.boundHosts',
  mergeRow: mergeBound
};

const sharedBound = AgentStore.shared<BoundRow>(BOUND_ROWS);

interface BoundDeps {
  log: typeof helpers.log;
  rows: AgentStore<BoundRow>;
}

/**
 * The hosts each agent of the realm has been issued on (#3028).
 */
class AgentBoundHosts {
  /** The store's options, for a test that builds a local one. */
  static readonly BOUND_ROWS = BOUND_ROWS;

  private readonly deps: BoundDeps;

  /**
   * @param deps - the logger and the rows; omitted are the shared ones
   */
  constructor(deps?: Partial<BoundDeps>) {
    this.deps = Object.assign({ log: helpers.log, rows: sharedBound },
      deps || {});
    this.deps.log.debug("Entering AgentBoundHosts.constructor().");
    this.deps.log.debug("Leaving AgentBoundHosts.constructor().");
  }

  /**
   * Rows of their own, for a test.
   *
   * @returns a store no other instance sees
   */
  static localStore(): AgentStore<BoundRow> {
    helpers.log.debug("Entering AgentBoundHosts.localStore().");
    helpers.log.debug("Leaving AgentBoundHosts.localStore().");
    return AgentStore.local<BoundRow>(BOUND_ROWS);
  }

  /**
   * Adds hosts to the agent's row. One already there is not written again.
   *
   * @param agentId - the agent, by its urn
   * @param hostIds - the hosts it was issued on
   */
  record(agentId: string, hostIds: string[]): void {
    const { log, rows } = this.deps;
    log.debug("Entering AgentBoundHosts.record().");
    const key = AgentBoundHosts.keyOf(agentId);
    const ids = AgentBoundHosts.idsOf(hostIds);
    if (!key || !ids.length) {
      log.debug("Leaving AgentBoundHosts.record(). Nothing to add.");
      return;
    }
    const held = rows.get(key);
    const known = held && Array.isArray(held.hosts) ? held.hosts : [];
    const added = ids.filter((one) => known.indexOf(one) < 0);
    if (!added.length) {
      log.debug("Leaving AgentBoundHosts.record(). Known.");
      return;
    }
    if (!held) {
      rows.put(key, { agent: key, hosts: added });
    } else {
      // Beside the token, not part of what another request waits for: the
      // union is the same in whichever order two writes land.
      rows.touch(key, function (copy) {
        copy.hosts = AgentStore.union(Array.isArray(copy.hosts) ?
          copy.hosts : [], added);
      });
    }
    log.debug("Leaving AgentBoundHosts.record(). " + added.length);
  }

  /**
   * Every host the agent has been issued on. A row that is not one throws.
   *
   * @param agentId - the agent, by its urn
   * @returns the host ids, none for an agent never issued anything
   */
  hostsOf(agentId: string): string[] {
    const { log, rows } = this.deps;
    log.debug("Entering AgentBoundHosts.hostsOf().");
    const key = AgentBoundHosts.keyOf(agentId);
    const held = key ? rows.get(key) : null;
    if (held && !Array.isArray(held.hosts)) {
      log.debug("Leaving AgentBoundHosts.hostsOf(). Unreadable.");
      throw new Error('the hosts an agent was issued on could not be read');
    }
    const out = held ? held.hosts.slice() : [];
    log.debug("Leaving AgentBoundHosts.hostsOf(). " + out.length);
    return out;
  }

  // An agent by its urn, in one spelling.
  private static keyOf(agentId: string): string {
    helpers.log.debug("Entering AgentBoundHosts.keyOf().");
    const raw = String(agentId || '').trim().toLowerCase();
    const out = !raw ? '' : /^urn:/.test(raw) ? raw : 'urn:uuid:' + raw;
    helpers.log.debug("Leaving AgentBoundHosts.keyOf().");
    return out;
  }

  // Host ids in one spelling, each once.
  private static idsOf(hostIds: string[]): string[] {
    helpers.log.debug("Entering AgentBoundHosts.idsOf().");
    const out = (Array.isArray(hostIds) ? hostIds : [])
      .map((one) => String(one || '').trim().toLowerCase())
      .filter((one, i, all) => !!one && all.indexOf(one) === i);
    helpers.log.debug("Leaving AgentBoundHosts.idsOf(). " + out.length);
    return out;
  }
}

const agentBoundHosts = new AgentBoundHosts();

export = agentBoundHosts;
