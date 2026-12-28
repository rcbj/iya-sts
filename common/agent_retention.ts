// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_retention.ts
//
// ---------------------------------------------------------------------------
// THE HOUSEKEEPING OF AGENT SESSIONS, EXCHANGES, CORRELATIONS, NOTICES AND
// RISK ASSESSMENTS (#3028).
//
// One scheduler job per realm asks each of the five stores for its own
// `sweep()`. NO ANSWER DEPENDS ON IT: a session is worked out at the read,
// an exchange binding outlives the token it is about, and each store makes
// room at the write. What it adds is that a session which died with nobody
// asking is written as ended, and that old rows go.
//
// A library: it registers its job when built, and no route.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');

type Json = any;

const JOB = 'agents.records-retention';

const COUNTS_JOB = 'agents.host-counters';

const HOUR_MS = 60 * 60 * 1000;

interface RetentionDeps {
  log: typeof helpers.log;
  scheduler(): Json;
  sessions(): Json;
  exchanges(): Json;
  correlation(): Json;
  hosts(): Json;
  notices(): Json;
  attention(): Json;
  risk(): Json;
  metrics(): Json;
}

/**
 * The retention job of the agent stores (#3028).
 */
class AgentRetention {
  /**
   * @param deps - the logger, the scheduler and the five stores
   */
  constructor(private readonly deps: RetentionDeps) {
    deps.log.debug("Entering AgentRetention.constructor().");
    deps.log.debug("Leaving AgentRetention.constructor().");
  }

  /**
   * The dependencies built from this module's own requires.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): RetentionDeps {
    helpers.log.debug("Entering AgentRetention.defaultDeps().");
    helpers.log.debug("Leaving AgentRetention.defaultDeps().");
    return {
      log: helpers.log,
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      sessions: function (): Json {
        return require('./agent_sessions');
      },
      exchanges: function (): Json {
        return require('./agent_projection');
      },
      correlation: function (): Json {
        return require('./agent_correlation');
      },
      hosts: function (): Json {
        return require('./agent_hosts');
      },
      attention: () => require('./attention'),
      notices: function (): Json {
        return require('./agent_notices');
      },
      risk: function (): Json {
        return require('../risk/agent_facts');
      },
      metrics: function (): Json {
        return require('./agent_metrics');
      }
    };
  }

  /**
   * Sweeps the ambient realm's five stores.
   *
   * @returns what was ended and what was deleted
   */
  sweep(): Json {
    const { log } = this.deps;
    log.debug("Entering AgentRetention.sweep().");
    const sessions = this.deps.sessions().sweep();
    const hosts = this.deps.hosts().sweep();
    const out = {
      sessionsEnded: sessions.ended,
      sessionsRemoved: sessions.removed,
      exchangesRemoved: this.deps.exchanges().sweep(),
      correlationsRemoved: this.deps.correlation().sweep().removed,
      hostSessionsEnded: hosts.ended,
      hostSessionsRemoved: hosts.removed,
      noticesRemoved: this.deps.notices().sweep(),
      attentionRemoved: this.deps.attention().sweep(),
      riskRemoved: this.deps.risk().sweep()
    };
    log.debug("Leaving AgentRetention.sweep().");
    return out;
  }

  /**
   * Registers the job, once.
   *
   * @returns whether it was registered by this call
   */
  registerJobs(): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentRetention.registerJobs().");
    const s = this.deps.scheduler();
    if (s.job(JOB)) {
      log.debug("Leaving AgentRetention.registerJobs(). Already there.");
      return false;
    }
    const self = this;
    s.register({
      id: COUNTS_JOB,
      title: 'Agent host counter retention',
      describe: 'In every process, for each realm: removes this process\'s ' +
                'own counter rows of agent hosts that were deleted and of ' +
                'host sessions that are no longer kept (#3028).',
      owner: 'common/agent_retention.ts',
      kind: 'per-process', scope: 'realm', quiet: true,
      everyMs: function (): number {
        return HOUR_MS;
      },
      manual: true,
      timeoutS: 60,
      run: function (): Json {
        return { rowsRemoved: self.deps.metrics().sweep() };
      }
    });
    s.register({
      id: JOB,
      title: 'Agent session retention',
      describe: 'Writes down the agent execution sessions that ended with ' +
                'their delegation, their agent or their time, and deletes ' +
                'ended sessions, exchange bindings, correlation rows, ' +
                'notices and superseded risk assessments past their ' +
                'retention (#3028).',
      owner: 'common/agent_retention.ts',
      kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return HOUR_MS;
      },
      manual: true,
      timeoutS: 300,
      run: function (): Json {
        return self.sweep();
      }
    });
    log.debug("Leaving AgentRetention.registerJobs().");
    return true;
  }
}

const slot = new InstanceSlot<AgentRetention>(
  'common/agent_retention',
  () => new AgentRetention(AgentRetention.defaultDeps()),
  function (instance: AgentRetention): void {
    instance.registerJobs();
    // The approval requests have a job of their own: an unanswered one goes
    // to a group within a minute of its time, not within the hour.
    require('./agent_approvals').registerJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The retention job of the agent stores (#3028).
 *
 * @namespace
 */
export = {
  AgentRetention: AgentRetention,
  installInstance: (instance: AgentRetention): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  JOB: JOB,
  sweep: slot.forward('sweep'),
  registerJobs: slot.forward('registerJobs')
};
