// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_inventory.ts
//
// ---------------------------------------------------------------------------
// WHAT A REALM'S AGENTS ARE, WHO ANSWERS FOR THEM AND WHAT THEY REACH (#3028,
// section 23).
//
// One row for each agent, put together from the registers. Two readers: the
// inventory of the reporting application (`report/agent_rows.ts`) and the
// accountability record (`agent_accountability.ts`), which signs the part of
// the row that `accountable()` gives.
//
// IT STATES AND DECIDES NOTHING. What the reach is, is what `liveById()`
// answers for each delegation, so an ended one, or one whose chain is
// stopped, is not in it. Which operations run alone is the policy's to say:
// the row gives each operation's classes and who would be asked.
//
// A REGISTER THAT CANNOT BE READ THROWS. A row with a delegation missing
// would be read as an agent that reaches less than it does.
//
// `each()` READS ONE AGENT AT A TIME and lets other work in between, so that
// a realm with many agents is not held in memory and does not stop the
// process.
//
// A library. It registers no route and keeps nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import operations = require('./agent_operations');
import governance = require('./agent_governance');

type Json = any;

/** One live delegation to an agent. */
interface Reach {
  id: string;
  from: string;
  sponsor: string;
  scopes: string[];
  audiences: string[];
  resources: string[];
  /** `operation=class`, with every class the operation has. */
  operations: string[];
  approval: string;
  /** Who is asked: a person's username, then a group's DN. */
  approvers: string[];
  depth: number;
  delegates: string[];
  expiresAt: string;
}

/** One agent. */
interface AgentRow {
  id: string;
  name: string;
  purpose: string;
  state: string;
  owner: string;
  ownerState: string;
  deputy: string;
  sponsor: string;
  sponsorState: string;
  operators: string[];
  autonomyLevel: string;
  validFrom: string;
  expiresAt: string;
  /** The credentials it can use, as `kind reference`. */
  runsAs: string[];
  hosts: string[];
  reach: Reach[];
  never: string[];
  pauseConditions: string[];
  pauseRules: string[];
  lastDrill: Json;
  lastReview: Json;
  reviewDue: string;
  lastSession: string;
}

/** Agents between two pauses of a walk. */
const AT_ONCE = 25;

interface InventoryDeps {
  log: typeof helpers.log;
  register(): Json;
  delegations(): Json;
  approvers(): Json;
  sessions(): Json;
  hosts(): Json;
  governance: typeof governance;
  operations: typeof operations;
  // The classes of a stored chain, the one resolver's over the hosts of its
  // agents (#3584), or null when they could not be read.
  chainClasses(asking: Json): Json[] | null;
}

/**
 * The agents of a realm, as a report and a signed record state them (#3028).
 */
class AgentInventory {
  private readonly deps: InventoryDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<InventoryDeps>) {
    this.deps = Object.assign(AgentInventory.defaultDeps(), deps || {});
  }

  /**
   * The registers, each required when it is first asked.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): InventoryDeps {
    return {
      log: helpers.log,
      register: (): Json => require('./agents'),
      delegations: (): Json => require('./agent_delegations'),
      approvers: (): Json => require('./agent_approvers'),
      sessions: (): Json => require('./agent_sessions'),
      hosts: (): Json => require('./agent_hosts'),
      governance: governance,
      operations: operations,
      chainClasses: (asking: Json): Json[] | null =>
        require('./agent_question').classesFor(asking)
    };
  }

  /**
   * The live delegations to an agent, by id.
   *
   * @param agentId - the agent's id
   * @param own - the agent's own classes, `operation=class`
   * @returns the delegations
   * @throws when the register cannot be read
   */
  reachOf(agentId: string, own: string[]): Reach[] {
    const { log, operations: lists } = this.deps;
    log.debug("Entering AgentInventory.reachOf().");
    const engine = this.deps.delegations();
    const stored = engine.delegatorsOf('urn:uuid:' + agentId);
    if (!stored || stored.ok !== true) {
      throw new Error('the delegations of the agent could not be read');
    }
    const out: Reach[] = [];
    stored.relationships.forEach((row: Json): void => {
      const live = row.status === 'active' ? engine.liveById(row.id) : null;
      if (!live || live.ok !== true) {
        return;
      }
      const one = live.relationship;
      // The chain's, the strictest of its hosts' over the realm's (#3584).
      const base = this.deps.chainClasses({ relationshipId: row.id,
                                            agentId: agentId });
      if (!base) {
        throw new Error('the classes of a delegation could not be read');
      }
      const classes = base.concat(lists.classesOf('agent', own),
        lists.classesOf(row.id, one.operationClasses || []));
      const asked = this.deps.approvers().of(row.id);
      out.push({ id: row.id, from: one.delegator, sponsor: one.sponsor || '',
        scopes: one.scopes.slice().sort(),
        audiences: one.audiences.slice().sort(),
        resources: one.resources.slice().sort(),
        operations: one.operations.map((name: string) => name + '=' +
          lists.wordsFor(classes, name).join('+')).sort(),
        approval: one.approval || '',
        approvers: [asked.person, asked.group].filter(Boolean),
        depth: Number(one.depth) || 0,
        delegates: (one.delegates || []).slice().sort(),
        expiresAt: one.expiresAt || '' });
    });
    out.sort((a, b) => a.id < b.id ? -1 : 1);
    log.debug("Leaving AgentInventory.reachOf(). " + out.length);
    return out;
  }

  // The names of the hosts an agent's own clients run on.
  private hostsOf(credentials: Json[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentInventory.hostsOf().");
    const register = this.deps.hosts();
    const ids = credentials.filter((one) => one.kind === 'oauth-client')
      .map((one) => String(register.hostForClient(one.ref) || ''))
      .filter(Boolean);
    const out = ids.filter((one, i) => ids.indexOf(one) === i)
      .map((id) => {
        const got = register.get(id);
        return got.ok === true ? got.host.displayName + ' (' + id + ')' : id;
      }).sort();
    log.debug("Leaving AgentInventory.hostsOf(). " + out.length);
    return out;
  }

  /**
   * One agent's row.
   *
   * @param held - the agent, as the register reads it
   * @returns the row
   * @throws when something it states cannot be read
   */
  rowOf(held: Json): AgentRow {
    const { log } = this.deps;
    log.debug("Entering AgentInventory.rowOf().");
    const view = this.deps.register().viewOf(held);
    // One with no client of its own runs as its hosts' (#3695).
    const usable = view.credentials.concat(this.deps.register()
      .inheritedOf(held)).filter((one: Json) => one.status === 'active');
    const opened = this.deps.sessions().forAgent('urn:uuid:' + view.id)
      .sessions.map((one: Json) => String(one.openedAt)).sort();
    const drill = view.lastDrill;
    const out: AgentRow = { id: view.id, name: view.displayName || '',
      purpose: view.purpose || '', state: view.effectiveLifecycle || '',
      owner: view.owner || '',
      ownerState: view.owner ? this.deps.governance.stateOf(view.owner) : '',
      deputy: view.deputy || '', sponsor: view.sponsor || '',
      sponsorState: view.sponsor ? this.deps.governance.stateOf(view.sponsor)
        : '',
      operators: view.operators.slice().sort(),
      autonomyLevel: view.autonomyLevel || '',
      validFrom: view.validFrom || '', expiresAt: view.expiresAt || '',
      runsAs: usable.map((one: Json) => one.kind + ' ' + one.ref).sort(),
      hosts: this.hostsOf(usable),
      reach: this.reachOf(view.id, view.operationClasses),
      never: view.forbiddenOperations.concat(view.forbiddenResources),
      pauseConditions: view.pauseConditions.slice(),
      pauseRules: view.pauseRules.slice(),
      lastDrill: drill ? { at: drill.at, by: drill.by, state: drill.state,
                           longestMs: drill.longestMs } : null,
      lastReview: view.review.last ? { at: view.review.last.at,
        by: view.review.last.by, answer: view.review.last.answer } : null,
      reviewDue: view.review.due || '',
      lastSession: opened.length ? opened[opened.length - 1] : '' };
    log.debug("Leaving AgentInventory.rowOf(). " + out.reach.length);
    return out;
  }

  /**
   * What the accountability record states of an agent: what somebody
   * decided, and not what changes with every use of it.
   *
   * @param row - the agent's row
   * @returns the members that are signed
   */
  static accountable(row: AgentRow): Json {
    helpers.log.debug("Entering AgentInventory.accountable().");
    helpers.log.debug("Leaving AgentInventory.accountable().");
    return { id: row.id, name: row.name, purpose: row.purpose,
      state: row.state, owner: row.owner, deputy: row.deputy,
      sponsor: row.sponsor, operators: row.operators,
      autonomyLevel: row.autonomyLevel, validFrom: row.validFrom,
      expiresAt: row.expiresAt, runsAs: row.runsAs, reach: row.reach,
      never: row.never, pauseConditions: row.pauseConditions,
      pauseRules: row.pauseRules, lastDrill: row.lastDrill,
      lastReview: row.lastReview };
  }

  /**
   * Hands every agent of the realm to a function, in the order of their
   * ids.
   *
   * @param visit - called with each agent; `false` ends the walk
   * @returns how many were handed over
   * @throws when an agent or the register cannot be read
   */
  async each(visit: (held: Json) => boolean | void | Promise<boolean | void>):
      Promise<number> {
    const { log } = this.deps;
    log.debug("Entering AgentInventory.each().");
    const register = this.deps.register();
    let seen = 0;
    for (const id of register.ids()) {
      const held = register.one(id);
      if (held) {
        seen += 1;
        if (await visit(held) === false) {
          break;
        }
        if (seen % AT_ONCE === 0) {
          await new Promise((resolve) => setImmediate(resolve));
        }
      }
    }
    log.debug("Leaving AgentInventory.each(). " + seen);
    return seen;
  }
}

const shared = new AgentInventory();

/**
 * The agents of a realm, as a report and a signed record state them (#3028).
 *
 * @namespace
 */
export = {
  AgentInventory: AgentInventory,
  accountable: AgentInventory.accountable,
  rowOf: (held: Json): AgentRow => shared.rowOf(held),
  each: (visit: (held: Json) => boolean | void | Promise<boolean | void>):
    Promise<number> => shared.each(visit)
};
