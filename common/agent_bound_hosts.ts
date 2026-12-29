// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_bound_hosts.ts
//
// ---------------------------------------------------------------------------
// THE HOSTS AN AGENT, A CLIENT ID OR A PLATFORM HAS BEEN ON (#3028).
//
// An agent is on a host through its credentials: an OAuth client that an
// application on a host registers, or an outside platform whose
// registration names a host. Both mappings can change after a token is
// issued: an application can be deleted, or lose a client id, a host can
// name another application, and a platform can name another host or go. A
// restriction hold is a hold at a host, so a token issued while its agent
// was on the host has to stay stopped by a hold there whatever the mapping
// says afterwards.
//
// SO THE MAPPING IS WRITTEN DOWN BEFORE IT CHANGES, AND AT ISSUANCE.
//   * Before a client id leaves an application (the application deleted,
//     renamed or rewritten without it, at every door of the directory:
//     `ldap/ldap_server.js`), or a host names another application
//     (`agent_hosts.ts`), each client id's hosts are kept under that
//     client id (`keepClients()`, `keepClientHosts()`).
//   * A CLIENT ID HERE IS ANY NAME A CREDENTIAL CALLS AN APPLICATION BY
//     (#3586): an OAuth client id, the application's identifier, or a GNAP
//     instance identifier (`gnapInstanceId`), which is how an agent that
//     uses only GNAP is on its host. Each is kept under its own spelling
//     when it leaves or changes, and the application's identifier and
//     instance identifiers are kept when it is deleted, as a client id is.
//   * Before a platform registration names another host, issuer or tenant,
//     or is removed, its host is kept under that issuer and tenant
//     (`keepPlatform()`).
//   * When a permit is issued to an agent, the hosts its own credentials
//     map to are kept under the agent (`record()`; a host a door names is
//     that door's, and is not).
// `agent_question.ts` reads all three beside the mapping at every door.
// Nothing else is decided by them. A write that cannot be made refuses the
// change it comes before.
//
// THE ROW IS ONE PER AGENT, CLIENT ID OR PLATFORM, A SET THAT GROWS. Two
// processes that add a host each give the union (`mergeRow`), whichever
// writes first, and a write that adds nothing is not made. A read is one
// key, and one host read per host on the row.
//
// A HOST THAT IS GONE LEAVES THE ROW, ONCE IT CAN NEVER BE HELD AGAIN. A
// host id is never used again, and a host is not deleted while a hold is
// in force at it (`agent_hosts.ts`). A hold placed on another node as the
// delete was made can still arrive, so a deleted host with no hold in
// force is marked when a read first sees it gone, and is dropped by the
// first read after `AGENT_BOUND_GONE_GRACE_MS`. A hold in force keeps it.
// A copy that still has it from before brings it back, and the next read
// drops it again: the mark is only ever a reason to drop.
//
// A ROW THAT CANNOT BE READ IS NOT "NO HOST": a read throws, and the door
// refuses.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import AgentStore = require('./agent_store');
import CommonProperties = require('./properties');

interface BoundRow {
  agent: string;
  hosts: string[];
  /** When a read first saw each host gone, in epoch milliseconds. */
  goneAt?: Record<string, number>;
}

/**
 * What two processes' copies of one row become: every host either has, and
 * the earliest time either saw one of them gone.
 *
 * @param mine - this process's copy
 * @param theirs - the other's
 * @returns the row
 */
function mergeBound(mine: BoundRow, theirs: BoundRow): BoundRow {
  helpers.log.debug("Entering mergeBound().");
  const hosts = AgentStore.union(mine.hosts || [], theirs.hosts || []).sort();
  const goneAt: Record<string, number> = {};
  [mine.goneAt || {}, theirs.goneAt || {}].forEach(function (marks) {
    Object.keys(marks).forEach(function (id) {
      const at = Number(marks[id]) || 0;
      if (hosts.indexOf(id) >= 0 && at > 0 &&
          (!goneAt[id] || at < goneAt[id])) {
        goneAt[id] = at;
      }
    });
  });
  const out: BoundRow = { agent: mine.agent || theirs.agent, hosts: hosts };
  if (Object.keys(goneAt).length) {
    out.goneAt = goneAt;
  }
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
  /**
   * Whether a host is gone from the realm's register: true, false, or null
   * when the register cannot say.
   */
  gone(hostId: string): boolean | null;
  /** Whether a hold is in force at a host. A throw keeps the host. */
  heldAt(hostId: string): boolean;
  /**
   * The hosts of the applications this name calls: a client id, an
   * identifier or a GNAP instance identifier.
   */
  hostsOfClient(clientId: string): string[];
  now(): number;
}

/** The register's "no such host". */
const NO_HOST_CODE = 'STS-AGENT-0248';

/**
 * The hosts each agent, client id and platform of the realm has been on
 * (#3028).
 */
class AgentBoundHosts {
  /** The store's options, for a test that builds a local one. */
  static readonly BOUND_ROWS = BOUND_ROWS;

  /** How long a deleted host is kept for a hold that may still arrive. */
  static readonly GONE_GRACE_MS = CommonProperties.AGENT_BOUND_GONE_GRACE_MS;

  private readonly deps: BoundDeps;

  /**
   * @param deps - the logger, the rows and the registers; omitted are the
   *   shared ones
   */
  constructor(deps?: Partial<BoundDeps>) {
    this.deps = Object.assign(AgentBoundHosts.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentBoundHosts.constructor().");
    this.deps.log.debug("Leaving AgentBoundHosts.constructor().");
  }

  /**
   * The shared rows, and the registers each required when first asked.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): BoundDeps {
    helpers.log.debug("Entering AgentBoundHosts.defaultDeps().");
    helpers.log.debug("Leaving AgentBoundHosts.defaultDeps().");
    return {
      log: helpers.log,
      rows: sharedBound,
      gone: function (hostId: string): boolean | null {
        const got = require('./agent_hosts').get(hostId, false);
        if (got && got.ok === true) {
          return false;
        }
        return require('./error_codes').codeOf(got) === NO_HOST_CODE
          ? true : null;
      },
      heldAt: function (hostId: string): boolean {
        return require('./agent_holds').inForceAt(hostId);
      },
      hostsOfClient: function (clientId: string): string[] {
        return require('./agent_hosts').hostsOfClient(clientId);
      },
      now: function (): number {
        return Date.now();
      }
    };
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
   * @param hostIds - the hosts its credentials map to
   */
  record(agentId: string, hostIds: string[]): void {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.record().");
    this.add(AgentBoundHosts.agentKey(agentId), hostIds);
    log.debug("Leaving AgentBoundHosts.record().");
  }

  /**
   * Every host the agent has been issued on. A row that is not one throws.
   *
   * @param agentId - the agent, by its urn
   * @returns the host ids, none for an agent never issued anything
   */
  hostsOf(agentId: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.hostsOf().");
    const out = this.read(AgentBoundHosts.agentKey(agentId));
    log.debug("Leaving AgentBoundHosts.hostsOf(). " + out.length);
    return out;
  }

  /**
   * Keeps the hosts each client id is on now, before it leaves its
   * application. A client id is any name a credential calls the application
   * by: an OAuth client id, its identifier or a GNAP instance identifier. A
   * throw is a register that could not be read or written, and the caller
   * refuses the change.
   *
   * @param clientIds - the names
   */
  keepClients(clientIds: string[]): void {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.keepClients(). " + clientIds.length);
    clientIds.map((one) => String(one || '').trim()).filter((one, i, all) =>
      !!one && all.indexOf(one) === i).forEach((clientId) => {
      this.add(AgentBoundHosts.clientKey(clientId),
        this.deps.hostsOfClient(clientId));
    });
    log.debug("Leaving AgentBoundHosts.keepClients().");
  }

  /**
   * Keeps hosts as ones a client id was on, for a host that leaves the
   * application.
   *
   * @param clientId - the client id
   * @param hostIds - the hosts it was on
   */
  keepClientHosts(clientId: string, hostIds: string[]): void {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.keepClientHosts().");
    this.add(AgentBoundHosts.clientKey(clientId), hostIds);
    log.debug("Leaving AgentBoundHosts.keepClientHosts().");
  }

  /**
   * Every host a client id was on before it, or its host, moved.
   *
   * @param clientId - the client id
   * @returns the host ids
   */
  clientHostsOf(clientId: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.clientHostsOf().");
    const out = this.read(AgentBoundHosts.clientKey(clientId));
    log.debug("Leaving AgentBoundHosts.clientHostsOf(). " + out.length);
    return out;
  }

  /**
   * Keeps a platform registration's host before it changes or goes.
   *
   * @param issuer - its issuer
   * @param tenant - its tenant's value, or ''
   * @param hostId - its host
   */
  keepPlatform(issuer: string, tenant: string, hostId: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.keepPlatform().");
    this.add(AgentBoundHosts.platformKey(issuer, tenant), [hostId]);
    log.debug("Leaving AgentBoundHosts.keepPlatform().");
  }

  /**
   * Every host a platform's registration named before it changed or went.
   *
   * @param issuer - its issuer
   * @param tenant - its tenant's value, or ''
   * @returns the host ids
   */
  platformHostsOf(issuer: string, tenant: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.platformHostsOf().");
    const out = this.read(AgentBoundHosts.platformKey(issuer, tenant));
    log.debug("Leaving AgentBoundHosts.platformHostsOf(). " + out.length);
    return out;
  }

  // Adds hosts to one row. Beside the request that adds them, not part of
  // what another request waits for: the union is the same in whichever
  // order two writes land.
  private add(key: string, hostIds: string[]): void {
    const { log, rows } = this.deps;
    log.debug("Entering AgentBoundHosts.add().");
    const ids = AgentBoundHosts.idsOf(hostIds);
    if (!key || !ids.length) {
      log.debug("Leaving AgentBoundHosts.add(). Nothing to add.");
      return;
    }
    const held = rows.get(key);
    const known = held && Array.isArray(held.hosts) ? held.hosts : [];
    const added = ids.filter((one) => known.indexOf(one) < 0);
    if (!added.length) {
      log.debug("Leaving AgentBoundHosts.add(). Known.");
      return;
    }
    if (!held) {
      rows.put(key, { agent: key, hosts: added.sort() });
    } else {
      rows.touch(key, function (copy) {
        copy.hosts = AgentStore.union(Array.isArray(copy.hosts) ?
          copy.hosts : [], added).sort();
      });
    }
    log.debug("Leaving AgentBoundHosts.add(). " + added.length);
  }

  // One row's hosts, less those that are gone and can never be held again.
  private read(key: string): string[] {
    const { log, rows } = this.deps;
    log.debug("Entering AgentBoundHosts.read().");
    const held = key ? rows.get(key) : null;
    if (!held) {
      log.debug("Leaving AgentBoundHosts.read(). None.");
      return [];
    }
    if (!Array.isArray(held.hosts)) {
      log.debug("Leaving AgentBoundHosts.read(). Unreadable.");
      throw new Error('the hosts an agent was on could not be read');
    }
    const now = this.deps.now();
    const marks = held.goneAt || {};
    const mark: string[] = [];
    const drop: string[] = [];
    held.hosts.forEach((id) => {
      if (this.isGone(id) !== true || this.isHeld(id)) {
        return;
      }
      const since = Number(marks[id]) || 0;
      if (!since) {
        mark.push(id);
      } else if (now - since >= AgentBoundHosts.GONE_GRACE_MS) {
        drop.push(id);
      }
    });
    if (mark.length || drop.length) {
      rows.touch(key, function (copy) {
        const seen: Record<string, number> = Object.assign({},
          copy.goneAt || {});
        mark.forEach(function (id) {
          seen[id] = seen[id] || now;
        });
        copy.hosts = (Array.isArray(copy.hosts) ? copy.hosts : [])
          .filter((id) => drop.indexOf(id) < 0);
        drop.forEach(function (id) {
          delete seen[id];
        });
        copy.goneAt = seen;
      });
    }
    const out = held.hosts.filter((id) => drop.indexOf(id) < 0);
    log.debug("Leaving AgentBoundHosts.read(). " + out.length + " " +
      drop.length);
    return out;
  }

  // Whether a host is gone. A register that cannot say keeps it.
  private isGone(hostId: string): boolean | null {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.isGone().");
    let gone: boolean | null = null;
    try {
      gone = this.deps.gone(hostId);
    } catch (e) {
      log.debug("Caught in AgentBoundHosts.isGone(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentBoundHosts.isGone(). " + gone);
    return gone;
  }

  // Whether a hold is in force at a host. One that cannot be read is.
  private isHeld(hostId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentBoundHosts.isHeld().");
    let held = true;
    try {
      held = this.deps.heldAt(hostId) !== false;
    } catch (e) {
      log.debug("Caught in AgentBoundHosts.isHeld(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentBoundHosts.isHeld(). " + held);
    return held;
  }

  // An agent by its urn, in one spelling.
  private static agentKey(agentId: string): string {
    helpers.log.debug("Entering AgentBoundHosts.agentKey().");
    const raw = String(agentId || '').trim().toLowerCase();
    const out = !raw ? '' : /^urn:/.test(raw) ? raw : 'urn:uuid:' + raw;
    helpers.log.debug("Leaving AgentBoundHosts.agentKey().");
    return out;
  }

  // A client id, as it is spelled: two spellings are two clients.
  private static clientKey(clientId: string): string {
    helpers.log.debug("Entering AgentBoundHosts.clientKey().");
    const raw = String(clientId || '').trim();
    helpers.log.debug("Leaving AgentBoundHosts.clientKey().");
    return raw ? JSON.stringify(['client', raw]) : '';
  }

  // A platform by its issuer and tenant.
  private static platformKey(issuer: string, tenant: string): string {
    helpers.log.debug("Entering AgentBoundHosts.platformKey().");
    const raw = String(issuer || '');
    helpers.log.debug("Leaving AgentBoundHosts.platformKey().");
    return raw ? JSON.stringify(['platform', raw, String(tenant || '')]) : '';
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
