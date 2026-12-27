// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_events.ts
//
// ===========================================================================
// WHAT THIS SERVICE SEES OF AN AGENT ITSELF, SCORED (#3028, section 15).
//
// Two events: a credential of the agent was refused, and an execution session
// opened. Each is scored as a sign-in is (`risk_engine.ts`), from a score of 1
// and the realm's own factors, by the signals that mean something of a
// program: the address against the realm's lists, refusals of this agent in
// the last hour, and refusals from its network. A browser, a device and a
// person's habits do not.
//
// NO SIGNAL IS NOT AN ASSESSMENT. An agent about which nothing was seen stays
// one nobody assessed, so the realm's `agents.unassessedRisk` goes on
// applying.
//
// REFUSALS ALONE ARE NOT HIGH at the default factors. Anybody who knows a
// client id can cause them, and must not be able to stop the agent by it. So
// the address of a refused request is not the agent's either: only its count
// of refusals is, and an address counts once the agent has authenticated.
//
// A LOWER SCORE WAITS an hour from the last one, so that a quiet request does
// not take back what was seen a minute earlier.
//
// Nobody waits for any of this and nothing here rejects: the request has its
// answer. What is recorded is no part of its unit of work.
//
// A library: no route.
// ===========================================================================

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import RiskProperties = require('./properties');

type Json = any;

const HOUR_MS = RiskProperties.HOUR_MS;

/** The source these assessments name. */
const SOURCE = 'service';

interface EventsDeps {
  log: typeof helpers.log;
  errorCodes: { tag(code: string): string };
  now(): number;
  setting(key: string): unknown;
  realm(): string;
  address(): string;
  facts(): Json;
  failures(): Json;
  store(): Json;
  datasets(): Json;
  engine(): Json;
  independent(run: () => unknown): unknown;
}

/**
 * Scores what the doors see of a realm's agents (#3028).
 */
class AgentEvents {
  static readonly SOURCE = SOURCE;

  /**
   * @param deps - the logger, a clock, the settings and the risk modules
   */
  constructor(private readonly deps: EventsDeps) {
    deps.log.debug("Entering AgentEvents.constructor().");
    deps.log.debug("Leaving AgentEvents.constructor().");
  }

  /**
   * The real ones, each required when it is asked.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): EventsDeps {
    helpers.log.debug("Entering AgentEvents.defaultDeps().");
    helpers.log.debug("Leaving AgentEvents.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      now: Date.now,
      setting: function (key: string): unknown {
        return require('../common/config').value(key);
      },
      realm: function (): string {
        return String(require('../common/realms').currentId() || '');
      },
      address: function (): string {
        return String(require('../common/audit').currentAddress() || '');
      },
      facts: function (): Json {
        return require('./agent_facts');
      },
      failures: function (): Json {
        return require('./risk_failures');
      },
      store: function (): Json {
        return require('./risk_store');
      },
      datasets: function (): Json {
        return require('./risk_datasets');
      },
      engine: function (): Json {
        return require('./risk_engine');
      },
      independent: function (run: () => unknown): unknown {
        return require('../persistence/write_scope').independent(run);
      }
    };
  }

  // Runs one event's work after the request that caused it.
  private later(what: string, run: () => Promise<Json>): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentEvents.later(). " + what);
    const out = Promise.resolve(this.deps.independent(run))
      .catch((e: any): null => {
        log.warn(this.deps.errorCodes.tag('STS-AGENT-0541') + 'agent risk: ' +
          what + ' could not be scored: ' + ((e && e.message) || e));
        return null;
      });
    log.debug("Leaving AgentEvents.later().");
    return out;
  }

  /**
   * After a token request was answered. A refusal of the agent's own client
   * is kept and scored. A success is scored only where this service's own
   * last score is above 1, which it may lower.
   *
   * @param agentId - the agent whose client the request named, or ''
   * @param status - what the request was answered with
   * @param code - the refusal's error code
   * @returns a promise nobody has to wait for
   */
  answered(agentId: string, status: number, code?: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentEvents.answered(). " + status);
    let out: Promise<Json> = Promise.resolve(null);
    if (agentId && status === HttpStatus.UNAUTHORIZED) {
      out = this.later('a refused credential', async () => {
        const failures = this.deps.failures();
        await failures.recordFailure('', failures.AGENT_DOOR, String(code ||
          'STS-HTTP-0002'), 'urn:uuid:' + agentId);
        return this.score(agentId, 'a credential was refused', '', false);
      });
    } else if (agentId && status === HttpStatus.OK) {
      out = this.later('an accepted credential', async () => {
        const last = this.deps.facts().latestFrom(agentId, SOURCE);
        return last && last.score > 1
          ? this.score(agentId, 'a credential was accepted', '', true)
          : null;
      });
    }
    log.debug("Leaving AgentEvents.answered().");
    return out;
  }

  /**
   * After an execution session opened.
   *
   * @param agentId - its agent
   * @param sessionId - the session
   * @returns a promise nobody has to wait for
   */
  opened(agentId: string, sessionId: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentEvents.opened().");
    log.debug("Leaving AgentEvents.opened().");
    return this.later('an execution session', () =>
      this.score(agentId, 'an execution session opened', sessionId, true));
  }

  /**
   * The signals of an address and of the last hour, each at the realm's
   * factor.
   *
   * @param agentId - the agent
   * @param own - whether the address is the agent's: it authenticated
   * @returns a promise of their names and the score they make
   */
  private async signals(agentId: string, own: boolean):
      Promise<{ names: string[], score: number }> {
    const { log } = this.deps;
    log.debug("Entering AgentEvents.signals().");
    const realm = this.deps.realm();
    const address = own ? this.deps.address() : '';
    const engine = this.deps.engine();
    const store = this.deps.store();
    const sealing = this.deps.failures().sealing();
    const since = this.deps.now() - HOUR_MS;
    const found = address
      ? await this.deps.datasets().lookup(address, realm) : {};
    const names: string[] = !address ? []
      : engine.countedLists(found, address).map(
        (one: Json) => String(one.category));
    const count = async (about: Json): Promise<number> => Number((
      await store.listFailures(realm, Object.assign({ since: since,
        limit: 1 }, about), sealing)).total);
    if (await count({ subject: 'urn:uuid:' + agentId,
                      door: this.deps.failures().AGENT_DOOR }) >=
        Number(this.deps.setting('risk.accountFailureThreshold'))) {
      names.push('account-failures');
    }
    if (found.prefix && names.indexOf('operator-allow') < 0 &&
        await count({ prefix: found.prefix,
                      excludeDoor: engine.NOT_PASSWORD_DOORS }) >=
          Number(this.deps.setting('risk.networkFailureThreshold'))) {
      names.push('network-failures');
    }
    const factors = engine.factors().factors;
    const score = names.reduce((all, name) => all * Number(factors[name]), 1);
    log.debug("Leaving AgentEvents.signals(). " + names.join(' '));
    return { names: names, score: Math.min(score, 1000000) };
  }

  // Records what was seen, where it says something new.
  private async score(agentId: string, event: string, sessionId: string,
                      own: boolean): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentEvents.score(). " + event);
    if (this.deps.setting('risk.assessSignIns') === false) {
      log.debug("Leaving AgentEvents.score(). Switched off.");
      return null;
    }
    const seen = await this.signals(agentId, own);
    const facts = this.deps.facts();
    const last = facts.latestFrom(agentId, SOURCE);
    const raised = seen.score > (last ? last.score : 1);
    const lowered = !!last && seen.score < last.score &&
      last.at + HOUR_MS <= this.deps.now();
    const out = raised || lowered ? facts.record({ subject: agentId,
      score: seen.score, source: SOURCE, signals: seen.names, reason: event,
      sessionId: sessionId }) : null;
    log.debug("Leaving AgentEvents.score(). " + !!out);
    return out;
  }
}

/**
 * What the doors see of a realm's agents (#3028).
 *
 * @namespace
 */
const events = new AgentEvents(AgentEvents.defaultDeps());
export = events;
