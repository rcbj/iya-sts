// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_risk_response.ts
//
// ===========================================================================
// WHAT FOLLOWS WHEN SOMETHING IS RECORDED ABOUT AN AGENT'S RISK (#3028).
//
// `agent_facts.ts` calls this after every assessment and every mark, so no
// caller of `record()` can leave it out:
//
//   * an audit row, with the assessment's id;
//   * the realm's Shared Signals streams hear of a level that moved. It is
//     the level the policy is told, so an agent nobody assessed has one, and
//     a change of what THAT AGENT counts as is told too (`restated()`). A
//     change of the realm's `agents.unassessedRisk` is not: it would be one
//     event for every such agent, and a stream keeps `ssf.maxQueuedEvents`
//     and drops the oldest, which are other events about other people;
//   * each live execution session of an agent that is not LOW is put to the
//     realm's agent authorization policy, as the action `continue`. A DENY
//     ENDS THE SESSION, and with it every token issued in it. Nothing else
//     does: a policy that cannot be read ends nothing here, and refuses the
//     agent's next request all the same.
//
// A FAILURE HERE UNDOES NOTHING. The assessment is stored, and the next
// decision reads it.
//
// A library: no route. Everything it calls is required when it is needed.
// ===========================================================================

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');

type Json = any;

interface ResponseDeps {
  log: typeof helpers.log;
  errorCodes: { tag(code: string): string };
  audit(): Json;
  signals(): Json;
  sessions(): Json;
  question(): Json;
  verdicts(): Json;
}

/** Why a session this ended is over, as the session says it. */
const REASON = 'risk';

/**
 * Carries out what follows from an assessment (#3028).
 */
class AgentRiskResponse {
  /**
   * @param deps - the logger, the error codes and loaders of the rest
   */
  constructor(private readonly deps: ResponseDeps) {
    deps.log.debug("Entering AgentRiskResponse.constructor().");
    deps.log.debug("Leaving AgentRiskResponse.constructor().");
  }

  /**
   * The real ones.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): ResponseDeps {
    helpers.log.debug("Entering AgentRiskResponse.defaultDeps().");
    helpers.log.debug("Leaving AgentRiskResponse.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      audit: function (): Json {
        return require('../common/audit');
      },
      signals: function (): Json {
        return require('../ssf/agent_signals');
      },
      sessions: function (): Json {
        return require('../common/agent_sessions');
      },
      question: function (): Json {
        return require('../common/agent_question');
      },
      verdicts: function (): Json {
        return require('../xacml/agent_verdicts');
      }
    };
  }

  // Runs one consequence. What is recorded stands whatever becomes of it.
  private safely(what: string, run: () => void): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskResponse.safely(). " + what);
    try {
      run();
    } catch (e) {
      log.debug("Caught in AgentRiskResponse.safely(): " +
        ((e && (e as Error).message) || e));
      log.error(this.deps.errorCodes.tag('STS-AGENT-0536') + 'agent risk: ' +
        what + ' failed: ' + ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentRiskResponse.safely().");
  }

  // A level as CAEP names one, which has no word for an agent that is
  // refused outright: the strictest it has.
  private static named(level: string): string {
    helpers.log.debug("Entering AgentRiskResponse.named(). " + level);
    helpers.log.debug("Leaving AgentRiskResponse.named().");
    return level === 'REFUSE' ? 'HIGH' : level;
  }

  // Tells the streams, where the level moved.
  private tell(agentId: string, before: Json, after: Json,
               reason: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskResponse.tell().");
    const current = AgentRiskResponse.named(after.level);
    const previous = AgentRiskResponse.named(before.level);
    if (current !== previous) {
      this.safely('telling the streams', () => {
        this.deps.signals().emit({ type: 'risk-level', subject: agentId,
          current: current, previous: previous, reason: reason });
      });
    }
    log.debug("Leaving AgentRiskResponse.tell(). " + current);
  }

  /**
   * After somebody changed what one agent counts as while nobody has
   * assessed it. The register audits the change.
   *
   * @param agentId - the agent's bare id
   * @param before - how it stood
   * @param after - how it stands
   */
  restated(agentId: string, before: Json, after: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskResponse.restated(). " + after.level);
    if (after.level !== 'LOW' && after.level !== before.level) {
      this.safely('ending its sessions', () => {
        this.endSessions('urn:uuid:' + agentId);
      });
    }
    this.tell(agentId, before, after, 'unassessed');
    log.debug("Leaving AgentRiskResponse.restated().");
  }

  /**
   * After an assessment.
   *
   * @param agentId - the agent's bare id
   * @param before - how it stood
   * @param after - how it stands
   * @param row - the assessment
   */
  assessed(agentId: string, before: Json, after: Json, row: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskResponse.assessed(). " + after.level);
    const urn = 'urn:uuid:' + agentId;
    const previous = before.unassessed ? '' : before.level;
    let ended: string[] = [];
    if (after.level !== 'LOW') {
      this.safely('ending its sessions', () => {
        ended = this.endSessions(urn);
      });
    }
    this.safely('the audit row', () => {
      this.deps.audit().audit({ action: 'agent.risk.assessed',
        actor: row.by || row.source, protocol: 'Agents',
        channel: 'internal', target: urn, outcome: 'success',
        summary: 'The risk of an agent was assessed as ' + after.level +
          (previous && previous !== after.level ? ', from ' + previous : '') +
          '.',
        detail: { assessment: row.id, score: row.score, level: after.level,
          previous: previous || 'none', source: row.source,
          signals: row.signals.join(', '), reason: row.reason,
          session: row.sessionId, sessionsEnded: ended.join(', ') } });
    });
    this.tell(agentId, before, after,
              row.signals.join(', ') || row.source);
    log.debug("Leaving AgentRiskResponse.assessed(). " + ended.length);
  }

  /**
   * After a compromise mark was put on or taken off.
   *
   * @param agentId - the agent's bare id
   * @param marked - whether it was put on
   * @param given - `source`, `reason` and `by`
   */
  marked(agentId: string, marked: boolean, given: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentRiskResponse.marked(). " + marked);
    this.safely('the audit row', () => {
      this.deps.audit().audit({
        action: marked ? 'agent.risk.compromised' : 'agent.risk.cleared',
        actor: String(given.by || given.source || 'unnamed'),
        protocol: 'Agents', channel: 'internal',
        target: 'urn:uuid:' + agentId, outcome: 'success',
        summary: marked ? 'An agent was marked as compromised.'
          : 'The compromise mark of an agent was taken off.',
        detail: { source: String(given.source || ''),
                  reason: String(given.reason || '').slice(0, 256) } });
    });
    log.debug("Leaving AgentRiskResponse.marked().");
  }

  // The sessions the policy does not let go on, ended.
  private endSessions(urn: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentRiskResponse.endSessions().");
    const sessions = this.deps.sessions();
    const out = sessions.forAgent(urn).sessions.filter((one: Json) =>
      one.live && this.deps.verdicts().endsSession(
        this.deps.question().gather({ agentId: urn,
          relationshipId: one.delegationId, sessionId: one.id,
          audience: one.audience, door: 'risk' })))
      .map((one: Json) => String(one.id));
    out.forEach(function (id: string): void {
      sessions.terminate(id, REASON);
    });
    log.debug("Leaving AgentRiskResponse.endSessions(). " + out.length);
    return out;
  }
}

/**
 * What follows from an assessment of an agent (#3028).
 *
 * @namespace
 */
const agentRiskResponse = new AgentRiskResponse(
  AgentRiskResponse.defaultDeps());
export = agentRiskResponse;
