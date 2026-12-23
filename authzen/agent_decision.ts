// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_decision.ts
//
// ---------------------------------------------------------------------------
// AN AUTHZEN QUESTION ABOUT AN AGENT (#3028, section 10).
//
// `authzen.ts` asks this of every evaluation before anything else decides
// it. It says whether the subject is an agent, finds the delegation and the
// execution session the question is about, reads what every register knows,
// and asks `xacml/agent_authorization.ts`. It decides nothing by a rule of
// its own and opens, spends and changes nothing.
//
// WHO IS AN AGENT. `subject.type` "agent" with a UUID, the `urn:uuid:` of a
// registered agent, a DN directly under `ou=agents`, or the client id of an
// agent's OAuth client unless the type says it is a person. A subject that
// says it is an agent and is not one is refused; it is never decided as
// somebody else. A register that cannot be read refuses.
//
// WHICH DELEGATION. An agent may hold several, from several people, and one
// must never lend its authority to another. The question may name one, by
// the execution session or the delegation, in `context.sts_agent`. Named or
// not, it is read from the register, must be the agent's, and must be live.
// With none named, exactly one live delegation has to cover the operation
// and the resource. Two that do are a refusal: choosing would record one
// person's authority for what may be the other's work.
//
// WHICH SESSION. The one named, or the newest live session of the delegation
// being decided, and never one of another delegation. NONE IS OPENED: a
// session says what an agent did, and a question is not something it did.
//
// WHAT THE REQUEST MAY SAY. Which delegation, which session, and which
// transaction an approval is claimed for. Each is looked up, so a wrong one
// finds nothing. Owner, lifecycle, depth, risk, host and approval in a
// request are not read.
//
// THE RESTRICTION HOLD is asked for every host the agent's own OAuth clients
// run on, and the caller's own where the caller is one. A gateway asking
// over mutual TLS is not the agent's host and must not have to be. No known
// host is a refusal, because a hold there could not be known either.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import authorization = require('../xacml/agent_authorization');

type Json = any;
type Facts = Parameters<typeof authorization.decide>[1];
type Verdict = ReturnType<typeof authorization.decide>;

const URN = 'urn:uuid:';

const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// The `subject.type` words that say a client id is not meant.
const PEOPLE = Object.freeze(['user', 'person', 'identity']);

const TYPE = 'agent';

/** One answer about an agent, and what was known when it was made. */
interface AgentAnswer {
  verdict: Verdict;
  facts: Partial<Facts>;
}

/** The registers, each required when a question about an agent arrives. */
interface DecisionDeps {
  log: typeof helpers.log;
  errorCodes: { codeOf(target: unknown): string, tag(code: string): string };
  authorization: {
    refused(code: string, why: string): Verdict;
    covers(relationship: Json, operation: string, resource: string):
      Verdict | null;
    decide(relationship: Json, facts: Facts): Verdict;
  };
  realm(): string;
  agents(): Json;
  delegations(): Json;
  sessions(): Json;
  hosts(): Json;
  renewal(): Json;
  approvals(): Json;
  risk(): Json;
  // Whether the realm has an agent at all.
  hasAgents(): boolean;
}

/** A refusal on its way out of a lookup. */
class Refusal extends Error {
  /**
   * @param code - the code to record
   * @param message - the administrator's sentence
   */
  constructor(readonly code: string, message: string) {
    helpers.log.debug("Entering Refusal.constructor(). " + code);
    super(message);
    helpers.log.debug("Leaving Refusal.constructor().");
  }
}

/**
 * Gathers what this service knows about an agent's question, and asks.
 */
class AgentDecision {
  /**
   * @param deps - the logger, the decision and the registers
   */
  constructor(private readonly deps: DecisionDeps) {
    deps.log.debug("Entering AgentDecision.constructor().");
    deps.log.debug("Leaving AgentDecision.constructor().");
  }

  /**
   * The real registers.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): DecisionDeps {
    helpers.log.debug("Entering AgentDecision.defaultDeps().");
    helpers.log.debug("Leaving AgentDecision.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      authorization: authorization,
      realm: function (): string {
        return String(realms.currentId() || '');
      },
      agents: function (): Json {
        return require('../common/agents');
      },
      delegations: function (): Json {
        return require('../common/agent_delegations');
      },
      sessions: function (): Json {
        return require('../common/agent_sessions');
      },
      hosts: function (): Json {
        return require('../common/agent_hosts');
      },
      renewal: function (): Json {
        return require('../oauth-oidc/agent_renewal');
      },
      approvals: function (): Json {
        return require('../common/agent_approvals');
      },
      risk: function (): Json {
        return require('../risk/agent_facts');
      },
      hasAgents: function (): boolean {
        return require('../common/credentials')
          .agentStore('hasAgentEntries', []) === true;
      }
    };
  }

  /**
   * THE RISK LEVEL OF AN AGENT, AND THE ONE PLACE ITS DEFAULT IS DECIDED:
   * an agent nobody has reported a risk for is LOW. A store that answers
   * with a refusal, or with no level, is not that case, and has none.
   *
   * @param answer - what the risk store said
   * @returns `LOW`, `HIGH`, or '' when it is not known
   */
  static riskLevel(answer: Json): string {
    helpers.log.debug("Entering AgentDecision.riskLevel().");
    const level = !answer || answer.ok !== true ? ''
      : (answer.sequence === null ? 'LOW' : String(answer.level || ''));
    helpers.log.debug("Leaving AgentDecision.riskLevel(). " + level);
    return level;
  }

  /**
   * The uuid an agent's name holds: a bare one, its urn, or a DN directly
   * under `ou=agents`.
   *
   * @param text - the name
   * @returns the uuid in lower case, or ''
   */
  private uuidOf(text: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.uuidOf().");
    const bare = text.trim().toLowerCase();
    const party = UUID.test(bare) ? null
      : this.deps.delegations().AgentDelegations.party(text);
    const identity = party && party.kind === 'agent'
      ? String(party.identity) : '';
    const named = UUID.test(bare) ? bare : identity.replace(/^agent:/, '');
    log.debug("Leaving AgentDecision.uuidOf().");
    return UUID.test(named) ? named : '';
  }

  /**
   * Which agent a subject is.
   *
   * @param subject - `{ type, id }` as the question names it
   * @returns the register's record, or null when it is not an agent
   */
  private agentOf(subject: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.agentOf().");
    const text = String((subject && subject.id) || '').trim();
    const type = String((subject && subject.type) || '').trim()
      .toLowerCase();
    const party = this.deps.delegations().AgentDelegations.party(text);
    const urn = text.toLowerCase().indexOf(URN) === 0;
    // A DN under ou=agents names an agent whether or not one is there; a
    // urn may be a person's as well.
    const says = type === TYPE || (!urn && !!party && party.kind === TYPE);
    const id = says || urn ? this.uuidOf(text) : '';
    let held = id ? this.deps.agents().one(id) : null;
    if (!held && !urn && !party && PEOPLE.indexOf(type) < 0) {
      const owner = this.deps.agents().agentForOauthClient(text);
      if (!owner || owner.ok !== true) {
        throw new Refusal('STS-AGENT-0446',
          'the client belongs to more than one agent');
      }
      held = owner.agentId ? this.deps.agents().one(
        this.uuidOf(String(owner.agentId))) : null;
    }
    // A realm with no agent never had this feature: a subject type of its own
    // called "agent" stays what it was.
    if (!held && says && this.deps.hasAgents()) {
      throw new Refusal('STS-AGENT-0446',
        'the subject is not an agent of this realm');
    }
    log.debug("Leaving AgentDecision.agentOf(). " + !!held);
    return held;
  }

  /**
   * Whether a subject would be decided as an agent.
   *
   * @param subject - `{ type, id }`
   * @returns true when it is one, or when that cannot be told
   */
  names(subject: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.names().");
    let out = true;
    try {
      out = !!this.agentOf(subject);
    } catch (e) {
      log.debug("Caught in AgentDecision.names(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentDecision.names(). " + out);
    return out;
  }

  /**
   * What an edge PDP needs to know to send every agent here (#3028): whether
   * the realm has one, and the subject types whose plain id `agentOf()` never
   * reads as a client's. An edge that is told nothing else can only ask about
   * more than the agents, never about fewer.
   *
   * @returns `held`, true as well when that cannot be read, and `personTypes`
   */
  forEdge(): { held: boolean, personTypes: string[] } {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AgentDecision.forEdge().");
    let held = true;
    try {
      held = this.deps.hasAgents();
    } catch (e) {
      log.warn(errorCodes.tag('STS-AGENT-0442') + 'authzen: whether the ' +
        'realm has an agent could not be read, so an edge PDP is told that ' +
        'it has: ' + ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentDecision.forEdge(). " + held);
    return { held: held, personTypes: PEOPLE.slice() };
  }

  /**
   * A relationship by its id, as it may be used now, when it is this
   * agent's.
   *
   * @param id - the relationship id
   * @param uuid - the agent
   * @returns the relationship, or null
   */
  private liveRow(id: string, uuid: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.liveRow().");
    const live = id ? this.deps.delegations().liveById(id) : null;
    const row = live && live.ok === true ? live.relationship : null;
    const out = row && this.uuidOf(String(row.delegate)) === uuid ? row
      : null;
    log.debug("Leaving AgentDecision.liveRow(). " + !!out);
    return out;
  }

  /**
   * The delegation the question is about, and the session it names.
   *
   * @param uuid - the agent
   * @param named - `context.sts_agent`
   * @param facts - the question
   * @returns the relationship, and the named session or null
   */
  private standing(uuid: string, named: Json, facts: Partial<Facts>):
      { relationship: Json, session: Json } {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.standing().");
    let session: Json = null;
    let id = String(named.delegation || '');
    if (named.session) {
      const held = this.deps.sessions().get(String(named.session));
      session = held && held.ok === true ? held.session : null;
      if (!session || session.live !== true ||
          this.uuidOf(String(session.agentId)) !== uuid ||
          (id && session.delegationId !== id)) {
        throw new Refusal('STS-AGENT-0440', 'the session named is not a ' +
          'live session of this agent on this delegation');
      }
      id = String(session.delegationId);
    }
    const relationship = id ? this.liveRow(id, uuid)
      : this.onlyCovering(uuid, facts);
    if (!relationship) {
      throw id ? new Refusal('STS-AGENT-0439', 'the delegation named is ' +
          'not a live delegation to this agent')
        : new Refusal('STS-AGENT-0124', 'no live delegation to the agent ' +
          'covers the request');
    }
    log.debug("Leaving AgentDecision.standing().");
    return { relationship: relationship, session: session };
  }

  /**
   * The one live delegation that covers the question. It reads the agent's
   * own rows through the register's index, and stops at the second.
   *
   * @param uuid - the agent
   * @param facts - the question
   * @returns the relationship, or null when none covers it
   */
  private onlyCovering(uuid: string, facts: Partial<Facts>): Json {
    const { log, authorization } = this.deps;
    log.debug("Entering AgentDecision.onlyCovering().");
    const listed = this.deps.delegations().delegatorsOf(URN + uuid);
    if (!listed || listed.ok !== true) {
      throw new Refusal('STS-AGENT-0442',
        'the delegations of the agent could not be read');
    }
    const self = this;
    const covers = function (row: Json): boolean {
      return !authorization.covers(row, String(facts.operation),
                                   String(facts.resource));
    };
    let found: Json = null;
    (listed.relationships || []).forEach(function (row: Json): void {
      if (row.status !== 'active' || !covers(row)) {
        return;
      }
      const live = self.liveRow(String(row.id), uuid);
      if (!live || !covers(live)) {
        return;
      }
      if (found) {
        throw new Refusal('STS-AGENT-0438', 'more than one delegation ' +
          'covers the request and it names neither');
      }
      found = live;
    });
    log.debug("Leaving AgentDecision.onlyCovering(). " + !!found);
    return found;
  }

  /**
   * How many delegations a chain has, and who granted the first.
   *
   * @param relationship - the last link
   * @returns the count and the first delegator; '' when a link is missing
   */
  private chain(relationship: Json): { depth: number, principal: string } {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.chain().");
    const delegations = this.deps.delegations();
    const most = delegations.AgentDelegations.DEPTH_MAX;
    let row = relationship;
    let depth = 1;
    while (row && row.parent && depth <= most) {
      const above = delegations.read(String(row.parent));
      row = above && above.ok === true ? above.relationship : null;
      depth += 1;
    }
    const out = { depth: depth, principal: row && !row.parent
      ? String(row.delegator || '') : '' };
    log.debug("Leaving AgentDecision.chain(). " + depth);
    return out;
  }

  /**
   * The newest live session of one delegation.
   *
   * @param uuid - the agent
   * @param relationshipId - the delegation
   * @returns the session
   */
  private sessionOf(uuid: string, relationshipId: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.sessionOf().");
    const listed = this.deps.sessions().forAgent(URN + uuid);
    const live = ((listed && listed.sessions) || []).filter(
      function (one: Json): boolean {
        return one.live === true && one.delegationId === relationshipId;
      });
    if (!live.length) {
      throw new Refusal('STS-AGENT-0441',
        'the agent has no live session on the delegation');
    }
    log.debug("Leaving AgentDecision.sessionOf().");
    return live[live.length - 1];
  }

  /**
   * The hosts whose holds this question is under.
   *
   * @param credentials - the agent's credentials
   * @param caller - the authenticated enforcement point
   * @returns the host ids
   */
  private hostsOf(credentials: Json[], caller: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.hostsOf().");
    const hosts = this.deps.hosts();
    const clients = credentials.filter(function (one): boolean {
      return one.kind === 'oauth-client' && one.status === 'active';
    }).map(function (one): string {
      return String(one.ref);
    });
    if (caller && caller.clientId) {
      clients.push(String(caller.clientId));
    }
    const out: string[] = [];
    clients.forEach(function (client): void {
      const id = String(hosts.hostForClient(client) || '');
      if (id && out.indexOf(id) < 0) {
        out.push(id);
      }
    });
    log.debug("Leaving AgentDecision.hostsOf(). " + out.length);
    return out;
  }

  /**
   * Whether a register refuses the agent on this delegation: its lifecycle
   * and its chain's, its workload evidence, and a restriction hold.
   *
   * @param relationship - the delegation
   * @param facts - the agent and its hosts
   */
  private refuseStopped(relationship: Json, facts: Partial<Facts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.refuseStopped().");
    const agent = String(facts.agentId);
    const id = String(relationship.id);
    const renewal = this.deps.renewal();
    let refused = this.deps.agents().issuanceRefusal(agent, relationship);
    const hosts = (facts.hostIds as string[]).length ? facts.hostIds as
      string[] : [''];
    hosts.forEach(function (host): void {
      refused = refused || renewal.hold(agent, id, host);
    });
    if (refused) {
      throw new Refusal(
        String(this.deps.errorCodes.codeOf(refused) || 'STS-AGENT-0442'),
        String((refused.errors && refused.errors[0]) ||
          'the agent may not act now'));
    }
    log.debug("Leaving AgentDecision.refuseStopped().");
  }

  /**
   * What the delegation's approval says of this question. It looks and does
   * not spend: the token exchange that follows is what spends one.
   *
   * @param relationship - the delegation
   * @param sessionId - the execution session
   * @param named - `context.sts_agent`
   * @param agentId - the agent
   * @returns `not-required` or `approved`
   */
  private approvalOf(relationship: Json, sessionId: string, named: Json,
      agentId: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.approvalOf().");
    const approvals = this.deps.approvals();
    if (!approvals.requiresApproval(relationship)) {
      log.debug("Leaving AgentDecision.approvalOf(). Not required.");
      return 'not-required';
    }
    const read = approvals.readTransaction(named.transaction);
    const hash = read && read.transaction ? approvals.transactionHash({
      agentId: agentId, relationshipId: String(relationship.id),
      sessionId: sessionId, scopes: named.scopes || [],
      audiences: named.audiences || [], transaction: read.transaction }) : '';
    if (!hash || approvals.isApproved({ agentId: agentId,
        relationshipId: String(relationship.id),
        transactionHash: hash }) !== true) {
      throw new Refusal('STS-AGENT-0443', 'the delegation asks for an ' +
        'approval and this transaction has none');
    }
    log.debug("Leaving AgentDecision.approvalOf(). Approved.");
    return 'approved';
  }

  /**
   * Reads every register about one question and asks the decision.
   *
   * @param held - the agent's record
   * @param named - `context.sts_agent`
   * @param caller - the authenticated enforcement point
   * @param facts - the question; what is read is added to it, so a refusal
   *   on the way leaves what was known
   * @returns the verdict
   */
  private ask(held: Json, named: Json, caller: Json,
      facts: Partial<Facts>): Verdict {
    const { log, authorization } = this.deps;
    log.debug("Entering AgentDecision.ask().");
    const agents = this.deps.agents();
    const uuid = String(held.identifier).toLowerCase();
    const bundle = agents.Agents.bundle(held.records);
    if (!bundle) {
      throw new Refusal('STS-AGENT-0442',
        'the credentials of the agent could not be read');
    }
    Object.assign(facts, {
      owner: String(held.owner || ''), sponsor: String(held.sponsor || ''),
      lifecycle: String(agents.lifecycleOf(facts.agentId) || ''),
      capabilities: held.capabilities || [],
      workloads: bundle.credentials.filter(function (one: Json): boolean {
        return one.kind === 'spiffe' && one.status === 'active';
      }).map(function (one: Json): string {
        return String(one.ref);
      }),
      hostIds: this.hostsOf(bundle.credentials, caller)
    });
    const standing = this.standing(uuid, named, facts);
    const relationship = standing.relationship;
    const chain = this.chain(relationship);
    Object.assign(facts, { relationshipId: String(relationship.id),
      delegator: String(relationship.delegator),
      principal: chain.principal, depth: chain.depth });
    this.refuseStopped(relationship, facts);
    const session = standing.session ||
      this.sessionOf(uuid, String(relationship.id));
    facts.sessionId = String(session.id);
    facts.risk = AgentDecision.riskLevel(this.deps.risk().evaluate({
      subject: facts.agentId, relationshipId: facts.relationshipId,
      sessionId: facts.sessionId, realm: this.deps.realm() }));
    if (!facts.risk) {
      throw new Refusal('STS-AGENT-0436',
        'the risk of the agent could not be read');
    }
    facts.approval = this.approvalOf(relationship, facts.sessionId, named,
                                     String(facts.agentId));
    const out = authorization.decide(relationship, facts as Facts);
    log.debug("Leaving AgentDecision.ask(). " + out.permit);
    return out;
  }

  /**
   * Decides one evaluation when its subject is an agent.
   *
   * @param evaluation - the evaluation as `authzen_map.ts` read it
   * @param caller - the authenticated enforcement point
   * @returns the answer, or null when the subject is not an agent
   */
  decide(evaluation: Json, caller: Json): AgentAnswer | null {
    const { log, authorization } = this.deps;
    log.debug("Entering AgentDecision.decide().");
    const facts: Partial<Facts> = {
      agentId: String(evaluation.subject.id),
      operation: String(evaluation.action.name),
      resource: String(evaluation.resource.id)
    };
    let verdict: Verdict;
    try {
      const held = this.agentOf(evaluation.subject);
      if (!held) {
        log.debug("Leaving AgentDecision.decide(). Not an agent.");
        return null;
      }
      facts.agentId = URN + String(held.identifier).toLowerCase();
      verdict = this.ask(held, evaluation.agent || {}, caller, facts);
    } catch (e) {
      log.debug("Caught in AgentDecision.decide(): " +
        ((e && (e as Error).message) || e));
      // A register that threw is a refusal, whichever it was: what it
      // would have said is not known.
      verdict = e instanceof Refusal
        ? authorization.refused(e.code, e.message)
        : authorization.refused('STS-AGENT-0442', 'a register could not ' +
          'be read: ' + String((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentDecision.decide(). " + verdict.permit);
    return { verdict: verdict, facts: facts };
  }
}

const shared = new AgentDecision(AgentDecision.defaultDeps());

/**
 * An AuthZEN question about an agent (#3028).
 *
 * @namespace
 */
export = {
  AgentDecision: AgentDecision,
  riskLevel: AgentDecision.riskLevel,
  names: (subject: Json): boolean => shared.names(subject),
  forEdge: (): { held: boolean, personTypes: string[] } => shared.forEdge(),
  decide: (evaluation: Json, caller: Json): AgentAnswer | null =>
    shared.decide(evaluation, caller)
};
