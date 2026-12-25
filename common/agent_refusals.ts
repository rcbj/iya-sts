// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_refusals.ts
//
// ---------------------------------------------------------------------------
// HOW OFTEN AN AGENT WAS REFUSED (#3028, section 23), for the pause rule
// `refusals=<count>/<seconds>` (`agent_pause_rules.ts`).
//
// A COUNT AND NOT THE DECISIONS. The recorded decisions are held up to a
// number the realm shares, so one agent's could push another's out, and
// reading them back costs more the more an agent is refused. Here an agent
// with such a rule has one row for each process that refused it, with at
// most 62 numbers in it: the period in sixtieths. An agent with no such rule
// has none.
//
// A refusal counts for up to a sixtieth of the period longer than the rule
// says, and never shorter.
//
// THE COUNT STARTS AGAIN when the lifecycle changes: what was refused before
// somebody resumed the agent does not stop it a second time.
//
// Only one process writes a row, so two that refuse at once lose nothing.
// Rows expire with their period.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import stsCrypto = require('./crypto');
import pauseRules = require('./agent_pause_rules');
import AgentStore = require('./agent_store');

type Json = any;

/** What one process refused one agent, under one period. */
interface RefusalRow {
  agentId: string;
  seconds: number;
  /** The lifecycle change these came after, in epoch milliseconds. */
  since: number;
  /** The start of each part of the period, and how many fell in it. */
  parts: [number, number][];
  expiresAt: number;
}

// Refusals that say a person has to approve. An agent that asks for an
// approval is doing what it should.
const ASKING = Object.freeze(['STS-AGENT-0353', 'STS-AGENT-0443',
  'STS-AGENT-0490', 'STS-AGENT-0711']);

const PARTS = 60;

const ROWS = {
  persist: 'agents.refusals',
  indexBy: function (row: RefusalRow): string[] {
    return [row.agentId + ' ' + row.seconds];
  },
  expiresAt: function (row: RefusalRow): number {
    return row.expiresAt;
  }
};

const sharedRows = AgentStore.shared<RefusalRow>(ROWS);

interface RefusalDeps {
  log: typeof helpers.log;
  store: AgentStore<RefusalRow>;
  register(): Json;
  now(): number;
  /** This process, in the key of its rows. */
  process: string;
}

/**
 * The refusals of agents that have a pause rule about them (#3028).
 */
class AgentRefusals {
  /** The store's options, for a test that builds a store of its own. */
  static readonly ROWS = ROWS;

  private readonly deps: RefusalDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<RefusalDeps>) {
    this.deps = Object.assign({
      log: helpers.log,
      store: sharedRows,
      register: function (): Json {
        return require('./agents');
      },
      now: Date.now,
      process: String(stsCrypto.randomUuid())
    }, deps || {});
  }

  // How long one part of a period is, in milliseconds.
  private static part(seconds: number): number {
    helpers.log.debug("Entering AgentRefusals.part().");
    helpers.log.debug("Leaving AgentRefusals.part().");
    return Math.ceil(seconds / PARTS) * 1000;
  }

  /**
   * When an agent's lifecycle last changed.
   *
   * @param held - the agent
   * @returns epoch milliseconds, or 0
   */
  static changed(held: Json): number {
    helpers.log.debug("Entering AgentRefusals.changed().");
    const change = JSON.parse(held.lifecycleChange || '{}');
    helpers.log.debug("Leaving AgentRefusals.changed().");
    return Date.parse(change.at) || 0;
  }

  /**
   * Counts one refusal, where the agent has a rule that needs it.
   *
   * @param agentUrn - the agent
   * @param code - the refusal's error code
   */
  note(agentUrn: string, code: string): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentRefusals.note().");
    const id = String(agentUrn || '').toLowerCase()
      .replace(/^urn:uuid:/, '');
    const held = !id || ASKING.indexOf(code) >= 0 ? null
      : this.deps.register().one(id);
    const lines: string[] = held ? held.governance.pauseRules : [];
    const periods = new Set(lines.map((one) => pauseRules.one(one))
      .filter((one) => !!one && one.when === 'refusals')
      .map((one) => one!.seconds));
    periods.forEach((seconds) => {
      const now = this.deps.now();
      const part = AgentRefusals.part(seconds);
      const start = Math.floor(now / part) * part;
      const since = AgentRefusals.changed(held);
      const key = [id, seconds, this.deps.process].join(' ');
      const old = store.get(key);
      const parts = (old && old.since === since ? old.parts : [])
        .filter((one) => one[0] + part > now - seconds * 1000)
        .map((one): [number, number] => [one[0], one[1]]);
      const last = parts[parts.length - 1];
      if (last && last[0] === start) {
        last[1] += 1;
      } else {
        parts.push([start, 1]);
      }
      store.put(key, { agentId: id, seconds: seconds, since: since,
        parts: parts, expiresAt: now + seconds * 1000 + part });
    });
    log.debug("Leaving AgentRefusals.note(). " + periods.size);
  }

  /**
   * How often an agent was refused in a period, by every process.
   *
   * @param held - the agent
   * @param seconds - the period of its rule
   * @returns the count
   */
  count(held: Json, seconds: number): number {
    const { log, store } = this.deps;
    log.debug("Entering AgentRefusals.count().");
    const from = this.deps.now() - seconds * 1000;
    const part = AgentRefusals.part(seconds);
    const since = AgentRefusals.changed(held);
    let out = 0;
    store.keys(held.identifier + ' ' + seconds).forEach(function (key): void {
      const row = store.get(key);
      if (row && row.since === since) {
        row.parts.forEach(function (one): void {
          out += one[0] + part > from ? one[1] : 0;
        });
      }
    });
    log.debug("Leaving AgentRefusals.count(). " + out);
    return out;
  }
}

const shared = new AgentRefusals();

/**
 * The refusals of agents that have a pause rule about them (#3028).
 *
 * @namespace
 */
export = {
  AgentRefusals: AgentRefusals,
  changed: AgentRefusals.changed,
  note: (agentUrn: string, code: string): void =>
    shared.note(agentUrn, code),
  count: (held: Json, seconds: number): number => shared.count(held, seconds)
};
