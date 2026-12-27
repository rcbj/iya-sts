// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_tool_policy.ts
//
// ---------------------------------------------------------------------------
// THE POLICY AN AGENT'S ACTION IS DECIDED BY (#3028, section 10).
//
// The realm's `agent-authorization` entry in `ou=policies`, evaluated by the
// XACML engine. It is read from the directory for every question, so an edit
// made on any node changes the next decision on every node, and nothing here
// remembers a policy.
//
// IT CAN ONLY REFUSE. `agent_verdicts.ts` has already held the question
// against the delegation when this is asked, so a policy that permits
// everything gives an agent exactly what it was delegated.
//
// ONLY A PERMIT WITH NOTHING ATTACHED PERMITS. A Deny, NotApplicable, an
// Indeterminate, a Permit with an obligation (nothing here can discharge
// one), a policy that is missing, disabled or will not load, and an engine
// that throws are each a refusal with a code of its own.
//
// THERE IS NO BUILT-IN POLICY TO FALL BACK TO, unlike `access-control` and
// its siblings: a policy an administrator removed must not be replaced by
// one they did not write. So the realm is given one when its first agent is
// registered (`seed()`), as an ordinary entry anybody may edit, and one that
// was deleted while the realm has agents is not put back.
//
// A LIBRARY: it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import model = require('./xacml_model');
import templates = require('./xacml_templates');
import xacmlRequest = require('./xacml_request');
import AgentClassRule = require('./agent_class_rule');

const { AuthorizationRequest } = xacmlRequest;

type Json = any;

const AGENT = templates.AGENT_ATTRIBUTE;

// The directory entry's name, and the template that builds the seeded one.
const POLICY_NAME = 'agent-authorization';

/** What the policy is asked about. Every value is this service's own. */
interface Facts {
  agentId: string;
  owner: string;
  sponsor: string;
  lifecycle: string;
  capabilities: string[];
  workloads: string[];
  presented?: string[];
  operation: string;
  resource: string;
  relationshipId: string;
  delegator: string;
  principal: string;
  depth: number;
  sessionId: string;
  hostIds: string[];
  risk: string;
  approval: string;
  // What is asked and where, for a door that says (`agent_verdicts.ts`).
  action?: string;
  scope?: string;
  audience?: string;
  door?: string;
  grant?: string;
  principalKind?: string;
  approvalKind?: string;
  unattended?: boolean;
  // The classes of the operation, what is asked for and what was approved.
  // Not `approvedFor`: a caller that passes `AgentFacts` whole has one, of
  // another shape.
  operationClasses?: string[];
  asksFor?: string[];
  approvedActs?: string[];
  // The schedule or the run of a standing approval that is asked about.
  repeat?: Repeat | null;
}

/** What is asked of a standing approval. See `AGENT_ATTRIBUTE.REPEAT_*`. */
interface Repeat {
  days: number;
  runs: number;
  chosenBy: string;
  newError: boolean;
}

/** One advice of the policy: its id, and its values by attribute. */
interface Advice {
  id: string;
  values: Record<string, string>;
}

/** Which document decided. The digest names it whatever its number is. */
interface PolicyRef {
  name: string;
  id: string;
  revision: number;
  digest: string;
}

/** One entry as it was read, or why it cannot decide. */
interface Loaded {
  policy: Json;
  ref: PolicyRef;
  code: string;
  why: string;
}

interface Verdict {
  permit: boolean;
  code: string;
  // `class-approval` where a person could approve it, `workload-evidence`
  // where the agent has to present its workload, else `policy`.
  reason: string;
  why: string;
  policy: PolicyRef;
  // The policy's obligation to have a person approve it, or null.
  approval: Json;
  // What came with the decision. Nothing is permitted by it.
  advice: Advice[];
}

interface PolicyDeps {
  log: typeof helpers.log;
  errorCodes: { tag(code: string): string };
  store(): Json;
  pdp(): Json;
  pip(): Json;
  // Whether the realm has an agent.
  hasAgents(): boolean;
}

/**
 * The realm's agent authorization policy, and the engine's answer to it.
 */
class AgentToolPolicy {
  /** The name of the entry in `ou=policies` that decides. */
  static readonly POLICY_NAME = POLICY_NAME;

  /**
   * @param deps - the logger, the error codes, the policy repository, the
   *   engine, its attribute resolver and whether the realm has an agent
   */
  constructor(private readonly deps: PolicyDeps) {
    deps.log.debug("Entering AgentToolPolicy.constructor().");
    deps.log.debug("Leaving AgentToolPolicy.constructor().");
  }

  /**
   * The real modules, required when they are first used.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): PolicyDeps {
    helpers.log.debug("Entering AgentToolPolicy.defaultDeps().");
    helpers.log.debug("Leaving AgentToolPolicy.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      store: function (): Json {
        return require('./xacml_store');
      },
      pdp: function (): Json {
        return require('./xacml_pdp');
      },
      pip: function (): Json {
        return require('./xacml_pip');
      },
      hasAgents: function (): boolean {
        return require('../common/agents').anyAgent();
      }
    };
  }

  /**
   * Gives the realm its policy, where it has none and no agent yet. Called
   * before the first agent is stored.
   *
   * Two nodes registering a first agent at once write the same document.
   *
   * @returns whether this call wrote it
   */
  seed(): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.seed().");
    let written: Json = null;
    try {
      const store = this.deps.store();
      if (store.read(POLICY_NAME) || this.deps.hasAgents()) {
        log.debug("Leaving AgentToolPolicy.seed(). Not needed.");
        return false;
      }
      const built = templates.build(POLICY_NAME, {}, { name: POLICY_NAME });
      written = built.ok ? store.write(POLICY_NAME,
        require('./xacml_xml').writePolicy(built.policy),
        { enabled: true, isRoot: false,
          description: 'What an agent may do with a delegation it holds.' })
        : built;
    } catch (e) {
      log.debug("Caught in AgentToolPolicy.seed(): " +
        ((e && (e as Error).message) || e));
      written = { ok: false, why: String((e && (e as Error).message) || e) };
    }
    if (written.ok !== true) {
      // The agent is still registered; until the policy exists every
      // decision about it is a refusal that says so.
      log.warn(this.deps.errorCodes.tag('STS-AGENT-0445') +
        'agents: the realm\'s agent authorization policy could not be ' +
        'written: ' + written.why);
    }
    log.debug("Leaving AgentToolPolicy.seed(). " + (written.ok === true));
    return written.ok === true;
  }

  /**
   * The policy as the directory holds it now.
   *
   * @param name - the entry, when it is not the realm's own
   * @returns the parsed policy and which document it is, or why none can
   *   decide
   */
  load(name: string = POLICY_NAME): Loaded {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.load().");
    const ref: PolicyRef = { name: name, id: '', revision: 0,
                             digest: '' };
    const out = { policy: null as Json, ref: ref, code: '', why: '' };
    try {
      const store = this.deps.store();
      const row = store.read(name);
      if (!row) {
        out.code = 'STS-AGENT-0430';
        out.why = 'there is no policy ' + name;
      } else {
        const digest = String(store.contentDigestOf(row) || '');
        ref.id = String(row.id || '');
        ref.digest = digest;
        // A document changed and not yet numbered has no revision, rather
        // than the number of the document before it.
        ref.revision = row.revisionDigest === digest
          ? Number(row.revision || 0) : 0;
        if (row.enabled !== true) {
          out.code = 'STS-AGENT-0431';
          out.why = 'the policy ' + name + ' is disabled';
        } else {
          out.policy = store.parseDocument(row.document);
        }
      }
    } catch (e) {
      log.debug("Caught in AgentToolPolicy.load(): " +
        ((e && (e as Error).message) || e));
      out.policy = null;
      out.code = 'STS-AGENT-0432';
      out.why = 'the policy ' + name + ' does not load: ' +
        String((e && (e as Error).message) || e);
    }
    if (!out.policy && !out.code) {
      out.code = 'STS-AGENT-0432';
      out.why = 'the policy ' + name + ' does not load';
    }
    log.debug("Leaving AgentToolPolicy.load(). " + (out.code || 'Loaded.'));
    return out;
  }

  /**
   * The XACML request for one question. A fact that is empty is an empty
   * bag, which the seeded policy's designators refuse.
   *
   * @param facts - the question and what the registers say about it
   * @returns the request
   */
  buildRequest(facts: Facts): Json {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.buildRequest().");
    const one = function (value: string): string[] {
      return value ? [value] : [];
    };
    const request = new AuthorizationRequest({ includeInResult: false })
      .principal(facts.agentId)
      .subject(AGENT.OWNER, one(facts.owner))
      .subject(AGENT.SPONSOR, one(facts.sponsor))
      .subject(AGENT.LIFECYCLE, one(facts.lifecycle))
      .subject(AGENT.CAPABILITY, facts.capabilities)
      .subject(AGENT.WORKLOAD, facts.workloads)
      .target(facts.resource)
      .requestedAction(facts.operation)
      .environment(AGENT.DELEGATION, one(facts.relationshipId))
      .environment(AGENT.DELEGATOR, one(facts.delegator))
      .environment(AGENT.PRINCIPAL, one(facts.principal))
      // None, for an agent that acts for itself with no action named: an
      // older question, which had to have a delegation.
      .environment(AGENT.DEPTH, facts.depth > 0 || facts.action
        ? [facts.depth] : [], model.TYPE.INTEGER)
      .environment(AGENT.SESSION, one(facts.sessionId))
      .environment(AGENT.HOST, facts.hostIds)
      .environment(AGENT.RISK, one(facts.risk))
      .environment(AGENT.APPROVAL, one(facts.approval))
      .action(AGENT.ACTION, one(facts.action || ''))
      .resource(AGENT.SCOPE, one(facts.scope || ''))
      .resource(AGENT.AUDIENCE, one(facts.audience || ''))
      .environment(AGENT.DOOR, one(facts.door || ''))
      .environment(AGENT.GRANT, one(facts.grant || ''))
      .environment(AGENT.PRINCIPAL_KIND, one(facts.principalKind || ''))
      .environment(AGENT.APPROVAL_KIND, one(facts.approvalKind || ''))
      .environment(AGENT.NOBODY_PRESENT, [facts.unattended === true],
                   model.TYPE.BOOLEAN)
      .environment(AgentClassRule.ATTRIBUTE.PRESENTED, facts.presented || [])
      .action(AGENT.OPERATION_CLASS, facts.operationClasses || [])
      .environment(AGENT.ASKS_FOR, facts.asksFor || [])
      .environment(AGENT.APPROVED_FOR, facts.approvedActs || []);
    if (facts.repeat) {
      const { days, runs, chosenBy, newError } = facts.repeat;
      request.environment(AGENT.REPEAT_DAYS, [days], model.TYPE.INTEGER)
        .environment(AGENT.REPEAT_RUNS, [runs], model.TYPE.INTEGER)
        .environment(AGENT.REPEAT_CHOSEN_BY, one(chosenBy))
        .environment(AGENT.REPEAT_NEW_ERROR, [newError],
                     model.TYPE.BOOLEAN);
    }
    log.debug("Leaving AgentToolPolicy.buildRequest().");
    return request.build();
  }

  /**
   * The advice of an answer, each value as text.
   *
   * @param answer - the engine's result
   * @returns the advice, in the engine's order
   */
  private advised(answer: Json): Advice[] {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.advised().");
    const out = [].concat((answer && answer.advice) || []).map(
      function (one: Json): Advice {
        const values: Record<string, string> = {};
        [].concat(one.assignments || []).forEach(function (said: Json) {
          values[String(said.attributeId)] = String(
            said.lexical !== undefined ? said.lexical : said.value);
        });
        return { id: String(one.id), values: values };
      });
    log.debug("Leaving AgentToolPolicy.advised(). " + out.length);
    return out;
  }

  // Whether a Deny gives this one reason, as "a person could approve it".
  // Another rule that denied as well has attached nothing or something else;
  // then it is a no. That a person can approve it, said beside the reason for
  // an enforcement point, is no other reason.
  private says(attached: Json[], reason: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.says().");
    const obligations = attached.filter(function (one: Json): boolean {
      return one.id !== AgentClassRule.APPROVAL;
    });
    const yes = obligations.length === 1 &&
      obligations[0].id === AgentClassRule.OBLIGATION &&
      (obligations[0].assignments || []).some(function (one: Json) {
        return String(one.lexical !== undefined ? one.lexical : one.value) ===
          reason;
      });
    log.debug("Leaving AgentToolPolicy.says(). " + yes);
    return yes;
  }

  /**
   * What the engine's answer means here.
   *
   * @param answer - the engine's result, or null when it threw
   * @returns the code and the administrator's sentence; no code permits
   */
  private read(answer: Json): { code: string, why: string,
                               reason: string } {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.read().");
    const decision = answer && answer.decision;
    const obligations = (answer && answer.obligations) || [];
    let out = { code: '', why: 'the policy permitted it', reason: '' };
    if (decision === model.DECISION.DENY) {
      out = this.says(obligations, AgentClassRule.EVIDENCE)
        ? { code: 'STS-AGENT-0795', reason: AgentClassRule.EVIDENCE,
            why: 'the policy needs the workload credential of the agent, ' +
              'presented in this run, for an operation of this class' }
        : this.says(obligations, AgentClassRule.REASON)
        ? { code: 'STS-AGENT-0711', reason: AgentClassRule.REASON,
            why: 'the policy asks for an approval of an operation of this ' +
              'class' }
        : { code: 'STS-AGENT-0122', why: 'the policy denied it',
            reason: 'policy' };
    } else if (decision === model.DECISION.NOT_APPLICABLE) {
      out = { code: 'STS-AGENT-0433', why: 'no rule of the policy applies',
              reason: 'policy' };
    } else if (decision !== model.DECISION.PERMIT) {
      const status = (answer && answer.status) || {};
      out = { code: 'STS-AGENT-0434', reason: 'policy',
        why: 'the policy could not be ' +
        'evaluated: ' + String(status.message || status.code ||
          'the engine gave no reason') };
    } else if (obligations.length) {
      out = { code: 'STS-AGENT-0435', reason: 'policy',
        why: 'the policy permitted it with an ' +
        'obligation, which nothing here can carry out' };
    }
    log.debug("Leaving AgentToolPolicy.read(). " + (out.code || 'Permit.'));
    return out;
  }

  /**
   * Asks the realm's policy one question.
   *
   * @param facts - the question and what the registers say about it
   * @returns whether it permits, with the code, the reason and the document
   */
  judge(facts: Facts): Verdict {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.judge().");
    const out = this.judgeWith(this.load(), facts);
    log.debug("Leaving AgentToolPolicy.judge(). " + out.permit);
    return out;
  }

  /**
   * Asks one entry one question. A door that asks several reads it once.
   *
   * @param loaded - what `load()` answered
   * @param facts - the question and what the registers say about it
   * @returns whether it permits, with the code, the reason and the document
   */
  judgeWith(loaded: Loaded, facts: Facts): Verdict {
    const { log } = this.deps;
    log.debug("Entering AgentToolPolicy.judgeWith().");
    if (!loaded.policy) {
      log.debug("Leaving AgentToolPolicy.judgeWith(). No policy.");
      return { permit: false, code: loaded.code, why: loaded.why,
               reason: 'policy', policy: loaded.ref, approval: null,
               advice: [] };
    }
    let answer: Json = null;
    try {
      const request = this.buildRequest(facts);
      // One stored before the rule about the classes of operations does not
      // have it, so it is asked by itself first.
      if (loaded.ref.name === POLICY_NAME &&
          !AgentClassRule.heldBy(loaded.policy)) {
        answer = this.deps.pdp().evaluate(
          AgentClassRule.policy(templates.PolicyBuilders), request, {});
      }
      if (!answer || answer.decision === model.DECISION.PERMIT) {
        answer = this.deps.pdp().evaluate(loaded.policy, request, {
          repository: this.deps.store().repository(),
          resolver: this.deps.pip().resolverFor(request) });
      }
    } catch (e) {
      log.debug("Caught in AgentToolPolicy.judgeWith(): " +
        ((e && (e as Error).message) || e));
      answer = { status: { message: String((e && (e as Error).message) ||
        e) } };
    }
    const read = this.read(answer);
    log.debug("Leaving AgentToolPolicy.judgeWith(). " +
              (read.code || 'Permitted.'));
    return { permit: !read.code, code: read.code, why: read.why,
             reason: read.reason,
             approval: read.reason === AgentClassRule.REASON
               ? AgentClassRule.approvalIn(answer) : null,
             policy: loaded.ref, advice: this.advised(answer) };
  }
}

const shared = new AgentToolPolicy(AgentToolPolicy.defaultDeps());

/**
 * The policy an agent's action is decided by (#3028).
 *
 * @namespace
 */
export = {
  AgentToolPolicy: AgentToolPolicy,
  POLICY_NAME: POLICY_NAME,
  seed: (): boolean => shared.seed(),
  buildRequest: (facts: Facts): Json => shared.buildRequest(facts),
  judge: (facts: Facts): Verdict => shared.judge(facts),
  load: (name?: string): Loaded => shared.load(name),
  judgeWith: (loaded: Loaded, facts: Facts): Verdict =>
    shared.judgeWith(loaded, facts)
};
