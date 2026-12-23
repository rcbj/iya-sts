// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authorization.ts
//
// ---------------------------------------------------------------------------
// THE AGENT AUTHORIZATION DECISION (#3028, section 10).
//
// TWO QUESTIONS, IN THIS ORDER, AND BOTH MUST SAY YES.
//
//   1. THE DELEGATION, here, in code. The relationship as it may be used
//      now has to name the operation and the resource. An empty list
//      delegates nothing. No policy is asked before this and none can add
//      to it, which is what lets anybody edit the policy without an edit
//      ever giving an agent more than a person gave it.
//   2. THE REALM'S POLICY (`agent_tool_policy.ts`), evaluated by the XACML
//      engine over the same question and the agent's facts.
//
// A CAPABILITY IS A DESCRIPTION. It is a fact a policy may read and it is
// never a grant: an operation the agent says it can do, and was not
// delegated, is the first refusal like any other.
//
// EVERY FACT IS REQUIRED BEFORE THE POLICY IS ASKED: who the agent is, its
// owner, sponsor and lifecycle, the delegation, how deep it is, the person
// it begins with, the execution session, the host, the risk level and the
// approval. A policy an administrator wrote may not mention one of them, so
// the policy alone could not refuse for its absence.
//
// It reads no register: `authzen/agent_decision.ts` does, and it hands over
// what it read. It writes nothing either; `agent_explanations.ts` keeps the
// answer.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import toolPolicy = require('./agent_tool_policy');

type Json = any;
type Facts = Parameters<typeof toolPolicy.judge>[0];
type Verdict = ReturnType<typeof toolPolicy.judge>;

// The facts that must be there, and what an administrator reads when one
// is not. `capabilities` and `workloads` may honestly be empty.
const REQUIRED: ReadonlyArray<[keyof Facts, string]> = Object.freeze([
  ['agentId', 'the agent'],
  ['operation', 'the operation'],
  ['resource', 'the resource'],
  ['relationshipId', 'the delegation'],
  ['delegator', 'the delegator'],
  ['principal', 'who the delegation begins with'],
  ['depth', 'the depth of the delegation'],
  ['owner', 'the owner of the agent'],
  ['sponsor', 'the sponsor of the agent'],
  ['lifecycle', 'the lifecycle state of the agent'],
  ['sessionId', 'the execution session'],
  ['hostIds', 'the agent host'],
  ['risk', 'the risk level'],
  ['approval', 'the approval']
]);

const NO_POLICY = Object.freeze({ name: '', id: '', revision: 0,
                                  digest: '' });

interface AuthorizationDeps {
  log: typeof helpers.log;
  policy: { judge(facts: Facts): Verdict };
}

/**
 * The agent authorization decision: the delegation, then the policy.
 */
class AgentAuthorization {
  /**
   * @param deps - the logger and the policy
   */
  constructor(private readonly deps: AuthorizationDeps) {
    deps.log.debug("Entering AgentAuthorization.constructor().");
    deps.log.debug("Leaving AgentAuthorization.constructor().");
  }

  /**
   * The real logger and policy.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AuthorizationDeps {
    helpers.log.debug("Entering AgentAuthorization.defaultDeps().");
    helpers.log.debug("Leaving AgentAuthorization.defaultDeps().");
    return { log: helpers.log, policy: toolPolicy };
  }

  /**
   * A refusal made before a policy was asked.
   *
   * @param code - the code to record
   * @param why - the administrator's sentence
   * @returns the verdict
   */
  static refused(code: string, why: string): Verdict {
    helpers.log.debug("Entering AgentAuthorization.refused(). " + code);
    helpers.log.debug("Leaving AgentAuthorization.refused().");
    return { permit: false, code: code, why: why,
             policy: Object.assign({}, NO_POLICY) };
  }

  /**
   * Whether a delegation names the operation and the resource.
   *
   * @param relationship - the relationship as it may be used now
   * @param operation - the operation asked about
   * @param resource - the resource asked about
   * @returns the refusal, or null
   */
  covers(relationship: Json, operation: string, resource: string):
      Verdict | null {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.covers().");
    const names = function (list: unknown, one: string): boolean {
      return Array.isArray(list) && !!one && list.indexOf(one) >= 0;
    };
    let out: Verdict | null = null;
    if (!relationship || typeof relationship !== 'object') {
      out = AgentAuthorization.refused('STS-AGENT-0124',
        'no live delegation to the agent covers the request');
    } else if (!names(relationship.operations, operation)) {
      out = AgentAuthorization.refused('STS-AGENT-0121',
        'the delegation does not name the operation');
    } else if (!names(relationship.resources, resource)) {
      out = AgentAuthorization.refused('STS-AGENT-0121',
        'the delegation does not name the resource');
    }
    log.debug("Leaving AgentAuthorization.covers(). " + !out);
    return out;
  }

  /**
   * Decides one action of an agent.
   *
   * @param relationship - the relationship as it may be used now
   * @param facts - the question and what the registers say about it
   * @returns whether it is permitted, with the code, the reason and the
   *   policy that decided
   */
  decide(relationship: Json, facts: Facts): Verdict {
    const { log } = this.deps;
    log.debug("Entering AgentAuthorization.decide().");
    const uncovered = this.covers(relationship, facts.operation,
                                  facts.resource);
    if (uncovered) {
      log.debug("Leaving AgentAuthorization.decide(). Not delegated.");
      return uncovered;
    }
    const absent = REQUIRED.filter(function (one) {
      const value = facts[one[0]];
      return Array.isArray(value) ? !value.length : !value;
    })[0];
    if (absent) {
      log.debug("Leaving AgentAuthorization.decide(). A fact is missing.");
      return AgentAuthorization.refused('STS-AGENT-0123',
        'this service does not know ' + absent[1]);
    }
    const out = this.deps.policy.judge(facts);
    log.debug("Leaving AgentAuthorization.decide(). " + out.permit);
    return out;
  }
}

const shared = new AgentAuthorization(AgentAuthorization.defaultDeps());

/**
 * The agent authorization decision (#3028).
 *
 * @namespace
 */
export = {
  AgentAuthorization: AgentAuthorization,
  refused: AgentAuthorization.refused,
  covers: (relationship: Json, operation: string, resource: string):
    Verdict | null => shared.covers(relationship, operation, resource),
  decide: (relationship: Json, facts: Facts): Verdict =>
    shared.decide(relationship, facts)
};
