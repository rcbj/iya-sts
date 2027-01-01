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
// and asks `xacml/agent_verdicts.ts`. It decides nothing by a rule of its
// own and opens, spends and changes nothing.
//
// WHO IS AN AGENT. `subject.type` "agent" with a UUID, the `urn:uuid:` of a
// registered agent, a DN directly under `ou=agents`, or the client id of an
// agent's OAuth client unless the type says it is a person. So are the names a
// token and a connection give an agent: `urn:sts:client:` of such a client, a
// SPIFFE ID, a certificate's fingerprint (type `certificate`) and an outside
// platform's issuer and subject (type `workload`). A subject that
// says it is an agent and is not one is refused; it is never decided as
// somebody else. A register that cannot be read refuses.
//
// A QUESTION ABOUT AN AGENT'S WORK THAT NAMES SOMEBODY ELSE. A gateway in
// front of an agent is an application, and a token it exchanged as the
// agent's stand-in names the gateway's client as its actor. A question
// whose subject is such a gateway (a client, or its application, that an
// agent's application names in `oauthDownstreamDelegationActor`), or whose
// `context.sts_agent` names a delegation, a session, a transaction or a
// client, is about an agent's work whatever its subject's type says. It is
// decided as the agent of the delegation it names, with that delegation, its
// chain and its holds, and the realm's own policy still decides the subject
// as well. One that names no delegation, or one of an agent the gateway does
// not stand in front of, is refused (STS-AGENT-1075). The realm's own policy
// alone never answers it. A plain id of a person's type with no
// `context.sts_agent` is a person's, as it is for an edge PDP (`forEdge()`).
// A gateway counts only while the listing counts (`agentsOf()`).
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
// WHAT AN APPROVAL WOULD CHANGE. Where the policy's Deny has the obligation
// to have a person approve the action, the same question is asked once more
// as if this very action were approved. Only a Permit there makes the denial
// one that a person can lift, and only then does the answer say so. Any other
// denial says nothing, because approving would not help.
//
// AN EXCHANGED TOKEN'S APPROVAL. A gateway that exchanges the approved token
// gives the service another audience, other scopes and a session that goes on
// from the agent's. A spent approval is then found by its transaction
// (`spentOn()`), in the session asked about or the one it goes on from, and
// the answer names it in `spends`: whoever says yes on it claims it first, so
// one approval is one yes (`authzen.ts`, `claimed()`). A gateway carries an
// approval to a service with an audience of its own only where the realm names
// that service for the gateway, and only that service's question finds it
// (`carries()`).
//
// AN APPROVAL CARRIED OVER TO A GATEWAY'S AGENT (#3585). Where the agent
// asked about is a gateway also registered as an agent, directly below the
// agent a person approved the transaction for, `agent_carry_over.ts` says
// whether that approval counts for it, and the answer names both agents
// (`carried`). Only a spent one counts: one that no token exchange has spent
// is still missing here. It is claimed where every other is, by the same
// `spends` and the same claim of its id (`heldOnce()`), so it is one yes
// whichever of the two agents is asked about; with no asker it is not found
// spent, as `spentOn()` is not asked. A carry-over it refuses gives the
// refusal its own code.
//
// WHAT THE REQUEST MAY SAY. Which delegation, which session, and which
// transaction an approval is claimed for. Each is looked up, so a wrong one
// finds nothing, and an approval counts only for the operation and the
// resource it was given for. Owner, lifecycle, depth, risk, host and approval in a
// request are not read.
//
// THE RESTRICTION HOLD is asked for every host the agent's own OAuth clients
// run on, and the caller's own where the caller is one. A gateway asking
// over mutual TLS is not the agent's host and must not have to be. No known
// host is a refusal, because a hold there could not be known either.
// `context.sts_agent.client` names the client whose token the enforcement
// point was shown. Its hosts are asked for holds AS WELL, and never count as
// the agent's host, so naming one can only refuse more. It has to be the
// agent's own client or a gateway the agent's application names (#3683,
// `presentedBy()`), which can only refuse more too.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import agentQuestion = require('../common/agent_question');
import verdicts = require('../xacml/agent_verdicts');
import model = require('../xacml/xacml_model');
import SubjectUrn = require('../common/subject_urn');

type Json = any;

/** What was known, and what was asked. */
type Facts = Extract<ReturnType<typeof agentQuestion.gather>,
  { ok: true }>['facts'] & { operation: string, resource: string };

interface Verdict {
  permit: boolean;
  code: string;
  why: string;
  // A refusal because it could not be decided: a register that could not be
  // read, or a policy that answered neither Permit nor Deny.
  undecided?: boolean;
  policy: ReturnType<typeof verdicts.ask>['policy'];
}

// WHAT IS A FAULT AND NOT AN ANSWER. A door that says which of the two it was
// answers these with "not now"; every other refusal is a decision. The words
// are the reasons of `agent_verdicts.ts`, which gives one code to a word or
// to a policy that did not load or could not be evaluated. The last codes
// are the registers' own for "it could not be read", including a proof
// whose register did not answer (STS-AGENT-1044, #3597).
const FAULT_REASONS: ReadonlyArray<string> = Object.freeze(['unknown',
  'unreadable', 'risk-unknown']);
const UNREADABLE = 'STS-AGENT-0442';
const FAULT_CODES: ReadonlyArray<string> = Object.freeze([UNREADABLE,
  'STS-AGENT-0432', 'STS-AGENT-0434', 'STS-AGENT-0436', 'STS-AGENT-0330',
  'STS-AGENT-0350', 'STS-AGENT-1044']);

const URN = 'urn:uuid:';

const CLIENT_URN = 'urn:sts:client:';

// An application's name, as a client certificate's SAN URI carries it;
// the one spelling of the form is `common/subject_urn.ts`'s (#1827).
const APPLICATION_URN = SubjectUrn.APPLICATION;

const SPIFFE = 'spiffe://';

const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// The `subject.type` words that say a client id is not meant.
const PEOPLE = Object.freeze(['user', 'person', 'identity']);

const TYPE = 'agent';

// THE SPENDS A DOOR READ FROM THE CLAIM STORE BEFORE IT ASKED (#3730), by the
// approval row's key. The claim store is asked asynchronously and a decision
// is not, so `withHeldSpends()` holds them for the synchronous run of one
// set of questions, on this thread, and puts them away after it. Nothing a
// caller sends is ever put here.
let heldSpends: Map<string, boolean> | null = null;

// The refusal of a question about an agent's work whose delegation could not
// be identified.
const UNIDENTIFIED = 'STS-AGENT-1075';

// The lifecycles an agent never comes back from.
const ENDED = Object.freeze(['expired', 'revoked', 'terminated']);

// The members of `context.sts_agent` that say a question is an agent's work.
const WORK = Object.freeze(['delegation', 'session', 'transaction',
  'client']);

/** One answer about an agent, and what was known when it was made. */
interface AgentAnswer {
  verdict: Verdict;
  // The policy's obligation to have a person approve it, with who and how
  // added. Null for every other answer.
  approval: Json;
  facts: Partial<Facts>;
  // The spent approval a permit rests on, found by its transaction. The
  // permit counts once: a door claims it before it answers.
  spends: Spends | null;
  // The approval the answer rests on, where it is another agent's carried
  // over to this one as its gateway (#3585). Null for every other answer.
  carried: Carry | null;
}

/** An approval carried over: from whom, to whom, and which one. */
interface Carry {
  from: string;
  to: string;
  approvalId: string;
}

/** A spent approval, and until when it is good. */
interface Spends {
  approvalId: string;
  goodUntil: number;
}

/** Who asks: the application asked about, and the caller's own names. */
interface Asker {
  application: string;
  own: string[];
}

/** The registers, each required when a question about an agent arrives. */
interface DecisionDeps {
  log: typeof helpers.log;
  errorCodes: { codeOf(target: unknown): string, tag(code: string): string };
  verdicts: { ask(asked: Json): Json; ACTION: Json };
  question: { gather(asking: Json): Json };
  agents(): Json;
  delegations(): Json;
  sessions(): Json;
  hosts(): Json;
  approvals(): Json;
  // Scopes of a token for these audiences, as a delegation spells them.
  spelled(scopes: string[], audiences: string[]): string[];
  approvers(): Json;
  // The one application these audiences are the address of, or ''.
  applicationAt(audiences: string[]): string;
  // The applications the realm names behind this one.
  behind(application: string): string[];
  // Those of these applications that a transaction's resource is at.
  servicesOf(resource: string, operation: string, among: string[]): string[];
  // Whether another agent's approval counts for this one (#3585).
  carryOver(): Json;
  // Whether the realm has an agent at all.
  hasAgents(): boolean;
  // Whether a token of this realm's was revoked, by its `jti` (#3730).
  revoked(jti: string): boolean;
  // The spends still held in the claim store, by the row's key, as the door
  // read them before this question (#3730), or null where it read none.
  heldSpends(): Map<string, boolean> | null;
  // The applications that name this client, or this application, in
  // `oauthDownstreamDelegationActor`.
  gatewaysOf(named: string): Json[];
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
      verdicts: verdicts,
      question: agentQuestion,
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
      approvals: function (): Json {
        return require('../common/agent_approvals');
      },
      spelled: function (scopes: string[], audiences: string[]): string[] {
        return require('../oauth-oidc/agent_renewal')
          .identifiers(scopes, audiences);
      },
      approvers: function (): Json {
        return require('../common/agent_approvers');
      },
      applicationAt: AgentDecision.applicationAt,
      behind: AgentDecision.behind,
      servicesOf: AgentDecision.servicesOf,
      carryOver: function (): Json {
        return require('../common/agent_carry_over');
      },
      hasAgents: function (): boolean {
        return require('../common/agents').anyAgent();
      },
      revoked: function (jti: string): boolean {
        return require('../common/admin_stats').isRevoked(jti) === true;
      },
      heldSpends: function (): Map<string, boolean> | null {
        return heldSpends;
      },
      gatewaysOf: AgentDecision.gatewaysOf
    };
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
   * The agent that holds an OAuth client. `agentForOauthClient()` answers
   * "no agent" for one whose credential was suspended or revoked, which here
   * would decide the agent as anybody, so that is a refusal.
   *
   * @param client - the client id
   * @returns `{ ok, agentId }`, `agentId` empty when no agent has it
   */
  private clientOf(client: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.clientOf().");
    const agents = this.deps.agents();
    const owner = agents.agentForOauthClient(client);
    const stopped = !!owner && owner.ok === true && !owner.agentId
      ? agents.oauthClientBlock(client) : null;
    log.debug("Leaving AgentDecision.clientOf(). " + !!stopped);
    return stopped || owner;
  }

  /**
   * The agent a credential names, for the names that are a credential
   * whatever the subject's type says, and for the two types that say one.
   *
   * @param text - the subject's id
   * @param type - the subject's type, in lower case
   * @returns what the register answers, or null when it is no such name
   */
  private credentialOf(text: string, type: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.credentialOf().");
    const lower = text.toLowerCase();
    let out: Json = null;
    if (lower.indexOf(CLIENT_URN) === 0) {
      out = this.clientOf(text.slice(CLIENT_URN.length));
    } else if (lower.indexOf(APPLICATION_URN) === 0) {
      // The SAN URI of an agent client's certificate: its application, which
      // answers to the identifier as to each client_id.
      out = this.clientOf(text.slice(APPLICATION_URN.length));
    } else if (lower.indexOf(SPIFFE) === 0) {
      out = this.deps.agents().agentForReference('spiffe', text);
    } else if (type === 'certificate' ||
               (type === 'workload' && text.charAt(0) === '[')) {
      out = this.deps.agents().agentForReference(type, text);
    }
    log.debug("Leaving AgentDecision.credentialOf(). " + !!out);
    return out;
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
    const person = PEOPLE.indexOf(type) >= 0;
    const id = says || urn || !person ? this.uuidOf(text) : '';
    let held = id ? this.deps.agents().one(id) : null;
    const named = held ? null : this.credentialOf(text, type);
    if (named || (!held && !urn && !party && !person)) {
      const owner = named || this.clientOf(text);
      if (owner && owner.ok !== true && AgentDecision.faulty({
        code: this.deps.errorCodes.codeOf(owner) })) {
        throw new Refusal(UNREADABLE, 'the agents could not be read');
      }
      if (!owner || owner.ok !== true) {
        throw new Refusal('STS-AGENT-0446', 'the credential is not in ' +
          'use, or belongs to more than one agent');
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
   * Whether a question would be decided as an agent's: its subject is one,
   * or it is about an agent's work (`onBehalf()`).
   *
   * @param subject - `{ type, id }`
   * @param named - `context.sts_agent`, where the question has one
   * @returns true when it is one, or when that cannot be told
   */
  names(subject: Json, named?: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.names().");
    let out = true;
    try {
      out = !!this.agentOf(subject) || !!this.onBehalf(subject, named || {});
    } catch (e) {
      log.debug("Caught in AgentDecision.names(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentDecision.names(). " + out);
    return out;
  }

  /**
   * The applications that name a client, or an application, as a gateway
   * in front of an agent: by its client_id, its `urn:sts:client:`, and the
   * identifier of each application registered for it; by an identifier, and
   * the client_ids that application lists. Each is one lookup of the kept
   * listing's index.
   *
   * @param named - a client_id or an application identifier
   * @returns the applications' views, each once
   */
  static gatewaysOf(named: string): Json[] {
    helpers.log.debug("Entering AgentDecision.gatewaysOf().");
    const applications = require('../common/applications');
    const names: string[] = [];
    const add = function (one: unknown): void {
      helpers.log.debug("Entering add().");
      const text = String(one == null ? '' : one).trim();
      if (text && names.indexOf(text) < 0) {
        names.push(text);
      }
      helpers.log.debug("Leaving add().");
    };
    const client = function (id: unknown): void {
      helpers.log.debug("Entering client().");
      add(id);
      add(CLIENT_URN + String(id == null ? '' : id).trim());
      helpers.log.debug("Leaving client().");
    };
    client(named);
    applications.registeredForClientId(named).forEach(function (app: Json) {
      add(app.identifier);
    });
    const own = applications.get(named);
    ([] as unknown[]).concat(((own || {}).fields || {}).oauthClientId || [])
      .forEach(client);
    const out: Json[] = [];
    const seen: string[] = [];
    names.forEach(function (one: string): void {
      applications.namingAgentGateway(one).forEach(function (app: Json) {
        const id = String(app.identifier);
        if (seen.indexOf(id) < 0) {
          seen.push(id);
          out.push(app);
        }
      });
    });
    helpers.log.debug("Leaving AgentDecision.gatewaysOf(). " + out.length);
    return out;
  }

  /**
   * The client or application a subject names where it is not an agent and
   * may be a gateway: the client of a `urn:sts:client:`, the application
   * of a `urn:sts:application:` and a SPIFFE ID whatever the type, and any
   * id of a type that is no person's, whatever its shape. A client id may
   * be a uuid or a urn; whether it names a gateway is the listing's to say
   * (`gatewaysOf()`). Any other id of a person's type is a person's.
   *
   * @param subject - `{ type, id }`
   * @returns the client_id or identifier, or ''
   */
  private gatewayName(subject: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.gatewayName().");
    const text = String((subject && subject.id) || '').trim();
    const type = String((subject && subject.type) || '').trim()
      .toLowerCase();
    const lower = text.toLowerCase();
    const prefix = [CLIENT_URN, APPLICATION_URN].filter(function (one) {
      return lower.indexOf(one) === 0;
    })[0];
    const out = prefix ? text.slice(prefix.length).trim()
      : (PEOPLE.indexOf(type) < 0 || lower.indexOf(SPIFFE) === 0 ? text : '');
    log.debug("Leaving AgentDecision.gatewayName(). " + !!out);
    return out;
  }

  /**
   * The agents whose OAuth clients an application lists, each one that has
   * not expired, been revoked or been terminated, holding the client under
   * a credential that is not revoked. The client is found as every door
   * finds it, under any name of its application entry
   * (`Agents.clientStanding()`). Any other client is
   * none, so a listing left behind names no agent. An agent that is
   * suspended, and with it its credentials, still counts: it may resume. A
   * register that cannot be read refuses, as undecided.
   *
   * @param app - the application's view
   * @returns the agents' uuids
   */
  private agentsOf(app: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.agentsOf().");
    const agents = this.deps.agents();
    const out: string[] = [];
    ([] as unknown[]).concat(((app || {}).fields || {}).oauthClientId || [])
      .forEach(function (one: unknown): void {
        const standing = agents.clientStanding(String(one).trim());
        const uuid = String((standing && standing.agentId) || '')
          .toLowerCase();
        if (uuid && standing.kept && out.indexOf(uuid) < 0 &&
            ENDED.indexOf(String(agents.lifecycleOf('urn:uuid:' + uuid))) <
              0) {
          out.push(uuid);
        }
      });
    log.debug("Leaving AgentDecision.agentsOf(). " + out.length);
    return out;
  }

  /**
   * The agent a question is about where its subject is not one: a gateway
   * in front of an agent, or a question whose `context.sts_agent` names an
   * agent's work. It is the delegate of the delegation the question names,
   * by itself or by its session, and a gateway has to be one that agent's
   * application names. A realm with no agent has none.
   *
   * @param subject - `{ type, id }`
   * @param named - `context.sts_agent`
   * @param binding - the token-exchange binding's requesting party (#1181),
   *   a party tuple, which carries no `context.sts_agent`: this service's
   *   own token exchange decides the delegation, so a gateway is no agent's
   *   question there
   * @returns the agent's record, or null when the question is no agent's
   */
  private onBehalf(subject: Json, named: Json, binding?: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.onBehalf().");
    const said = !!named && typeof named === 'object' &&
      WORK.some(function (one: string): boolean {
        return !!named[one];
      });
    const gateway = binding ? '' : this.gatewayName(subject);
    if (!said && !gateway) {
      log.debug("Leaving AgentDecision.onBehalf(). Nobody's work.");
      return null;
    }
    if (!this.deps.hasAgents()) {
      log.debug("Leaving AgentDecision.onBehalf(). No agents.");
      return null;
    }
    const self = this;
    // A listing names the agents behind it, each live. With no applications
    // store the listing is empty, and so is every
    // `oauthDownstreamDelegationActor` the token
    // exchange reads (`exchangeIntermediary()`): no gateway could have stood
    // in for an agent, so none is missed here.
    const fronts = (gateway ? this.deps.gatewaysOf(gateway) : [])
      .map(function (app: Json): string[] {
        return self.agentsOf(app);
      }).filter(function (agents: string[]): boolean {
        return agents.length > 0;
      });
    if (!said && !fronts.length) {
      log.debug("Leaving AgentDecision.onBehalf(). No gateway.");
      return null;
    }
    const id = named && (named.delegation || named.session)
      ? this.namedIn(named) : '';
    if (!id) {
      throw new Refusal(UNIDENTIFIED, 'the question is about an agent\'s ' +
        'work and names no delegation it is on');
    }
    const read = this.deps.delegations().read(id);
    if (read && read.ok !== true && AgentDecision.faulty({
      code: this.deps.errorCodes.codeOf(read) })) {
      throw new Refusal(UNREADABLE, 'the delegation could not be read');
    }
    const uuid = read && read.ok === true
      ? this.uuidOf(String(read.relationship.delegate || '')) : '';
    const held = uuid ? this.deps.agents().one(uuid) : null;
    if (!held) {
      throw new Refusal(UNIDENTIFIED, 'the delegation named is not one ' +
        'to an agent of this realm');
    }
    if (fronts.length && !fronts.some(function (agents: string[]): boolean {
      return agents.indexOf(uuid) >= 0;
    })) {
      throw new Refusal(UNIDENTIFIED, 'the subject is not a downstream ' +
        'delegation actor of the agent of the delegation named');
    }
    log.debug("Leaving AgentDecision.onBehalf().");
    return held;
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
   * The delegation the question names, by itself or by its session. Whether
   * either is live, or this agent's, is for the policy to say.
   *
   * @param named - `context.sts_agent`
   * @returns the relationship id, or '' when neither is named
   */
  private namedIn(named: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.namedIn().");
    let id = String(named.delegation || '');
    if (named.session) {
      const held = this.deps.sessions().stored(String(named.session), []);
      if (!held || (id && held.delegationId !== id)) {
        throw new Refusal('STS-AGENT-0440', 'the session named is not a ' +
          'session of this agent on this delegation');
      }
      id = String(held.delegationId);
    }
    log.debug("Leaving AgentDecision.namedIn(). " + !!id);
    return id;
  }

  /**
   * The one delegation that covers the question. It reads the agent's own
   * rows through the register's index, asks the policy about each, and stops
   * at the second.
   *
   * @param uuid - the agent
   * @param facts - the question
   * @returns the relationship's id
   */
  private onlyCovering(uuid: string, facts: Partial<Facts>): string {
    const { log, question } = this.deps;
    log.debug("Entering AgentDecision.onlyCovering().");
    const listed = this.deps.delegations().delegatorsOf(URN + uuid);
    if (!listed || listed.ok !== true) {
      throw new Refusal(UNREADABLE,
        'the delegations of the agent could not be read');
    }
    const asks = this.deps.verdicts;
    let found = '';
    (listed.relationships || []).forEach(function (row: Json): void {
      const id = String(row.id);
      if (row.status !== 'active') {
        return;
      }
      // A call on it decides it, and asks of those above only whether they
      // are live (#3689), as `ask()` does.
      const about = question.gather({ relationshipId: id, only: 'chain',
                                      leafOnly: true });
      if (about.ok !== true && AgentDecision.faulty(about)) {
        throw new Refusal(UNREADABLE, String(about.why));
      }
      const stands = asks.ask({ action: asks.ACTION.STAND, about: about,
        questions: [{ operation: facts.operation,
                      resource: facts.resource }] });
      if (stands.ok !== true) {
        // One that cannot be decided may cover the call as well, so another
        // that does is not known to be the only one.
        if (AgentDecision.faulty(stands.refused)) {
          throw new Refusal(UNREADABLE, String(stands.refused.why));
        }
        return;
      }
      if (found) {
        throw new Refusal('STS-AGENT-0438', 'more than one delegation ' +
          'covers the request and it names neither');
      }
      found = id;
    });
    if (!found) {
      throw new Refusal('STS-AGENT-0124', 'no live delegation to the agent ' +
        'covers the request');
    }
    log.debug("Leaving AgentDecision.onlyCovering().");
    return found;
  }

  /**
   * The approval the token the enforcement point was shown was spent on
   * (#3730), where the question names that token's `jti`
   * (`context.sts_agent.jti`). It counts only where every one of these holds:
   *
   * - a call is asked about (`asker`), by a caller that may ask about the
   *   application the token was issued to: the one its audiences are the
   *   address of;
   * - the row names this token, and is spent and still good for this agent,
   *   this delegation and this session (`AgentApprovals.byToken()`);
   * - the spend's claim still stands in the claim store, as the door read it
   *   before the question (`heldSpends()`): a spend its operation gave back,
   *   and one this node has not heard of, answer nothing;
   * - the token was not revoked.
   *
   * It is a yes as often as it is asked while the token lives, and spends
   * nothing (`spends` null): the approval was spent once, on the one token.
   * Anything else, or nothing named, is null, and the question is decided
   * as before.
   *
   * @param relationship - the live delegation
   * @param sessionId - the session asked about
   * @param named - `context.sts_agent`
   * @param agentId - the agent asked about
   * @param asker - who asks, or null
   * @param asked - the operation and the resource asked about
   * @returns `approvalOf()`'s answer, or null
   */
  private approvalByToken(relationship: Json, sessionId: string, named: Json,
      agentId: string, asker: Asker | null, asked: Json):
      { approved: { operation: string, resource: string } | null,
        spends: Spends | null, carried: Json } | null {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.approvalByToken().");
    const jti = named && typeof named.jti === 'string' ? named.jti : '';
    const held = this.deps.heldSpends();
    if (!jti || !asker || !held) {
      log.debug("Leaving AgentDecision.approvalByToken(). None named.");
      return null;
    }
    const found = this.deps.approvals().byToken({ jti: jti,
      ath: named && typeof named.ath === 'string' ? named.ath : '',
      agentId: agentId, relationshipId: String(relationship.id),
      sessionId: sessionId });
    const evidence = found ? found.evidence : null;
    const gateway = evidence
      ? this.deps.applicationAt([].concat(evidence.audiences || [])) : '';
    const transaction = evidence ? evidence.transaction : null;
    const ok = !!evidence && held.get(String(found.key)) === true &&
      !this.deps.revoked(jti) && !!gateway &&
      (asker.application === gateway || asker.own.indexOf(gateway) >= 0) &&
      !!transaction && Array.isArray(transaction.actions) &&
      transaction.actions.length === 1 && !!transaction.identifier &&
      // Only for what the token was approved for: anything else asked beside
      // its `jti` is looked up as it would be without it.
      !!asked && String(transaction.actions[0]) === String(asked.operation) &&
      String(transaction.identifier) === String(asked.resource);
    log.debug("Leaving AgentDecision.approvalByToken(). " + ok);
    return ok ? { approved: { operation: String(transaction.actions[0]),
      resource: String(transaction.identifier) }, spends: null,
      carried: null } : null;
  }

  /**
   * What the delegation's approval says of this question. It looks and does
   * not spend: the token exchange that follows is what spends one.
   *
   * @param relationship - the delegation
   * @param sessionId - the execution session
   * @param named - `context.sts_agent`
   * @param agentId - the agent
   * @param asker - who asks, or null where a call is not what is asked about
   * @param asked - the operation and the resource asked about, which a
   *   token's approval has to be for (#3730)
   * @returns the operation and the resource that were approved, with the
   *   spent approval where it was found by its transaction and the
   *   carry-over's answer where it was asked (#3585), or null
   */
  private approvalOf(relationship: Json, sessionId: string, named: Json,
      agentId: string, asker: Asker | null, asked?: Json):
      { approved: { operation: string, resource: string } | null,
        spends: Spends | null, carried: Json } | null {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.approvalOf().");
    const byToken = this.approvalByToken(relationship, sessionId, named,
                                         agentId, asker, asked || null);
    if (byToken) {
      log.debug("Leaving AgentDecision.approvalOf(). By its token.");
      return byToken;
    }
    const approvals = this.deps.approvals();
    // An operation's class can ask for one where the delegation does not, so
    // a transaction that is named is always looked up.
    if (!approvals.requiresApproval(relationship) && !named.transaction) {
      log.debug("Leaving AgentDecision.approvalOf(). None named.");
      return null;
    }
    const read = approvals.readTransaction(named.transaction);
    // The caller read a token, where a permission of the token's one API is a
    // bare name. The approval has the scopes as they were asked for, which is
    // the permission's identifier. Both name the same right.
    const audiences = named.audiences || [];
    const scopes = named.scopes || [];
    const stands = function (one: string[], at: string[],
        session: string): boolean {
      const hash = approvals.transactionHash({
        agentId: agentId, relationshipId: String(relationship.id),
        sessionId: session, scopes: one, audiences: at,
        transaction: read.transaction });
      return !!hash && approvals.isApproved({ agentId: agentId,
        relationshipId: String(relationship.id),
        transactionHash: hash }) === true;
    };
    const approved = !!read && !!read.transaction && [scopes,
      this.deps.spelled(scopes, audiences)].some(function (one): boolean {
      return stands(one, audiences, sessionId);
    });
    const spends = !approved && asker && read && read.transaction
      ? this.spentOn(relationship, sessionId, read.transaction, audiences,
                     agentId, asker, stands) : null;
    const carried = approved || spends || !read || !read.transaction ? null
      : this.carriedOf(relationship, read.transaction, audiences, agentId,
                       asker);
    const counts = approved || !!spends || (!!carried && carried.ok === true);
    const out = counts || carried ? { approved: counts ? {
      operation: String(read.transaction.actions[0]),
      resource: String(read.transaction.identifier) } : null,
      spends: spends || (carried && carried.ok === true ? carried.spends
        : null),
      carried: carried } : null;
    log.debug("Leaving AgentDecision.approvalOf(). " + !!out);
    return out;
  }

  /**
   * The approval of the agent above, where it counts for this one as that
   * agent's gateway (#3585). It looks and spends nothing, as `approvalOf()`
   * does. A row that no longer stands is no approval, nor is one that no
   * token exchange has spent. A spent one counts only where `spentOn()`
   * would have found it: with an asker, at the service the approval is
   * carried to (`carries()`), and then it is what the yes claims
   * (`spends`), so it is claimed once whichever agent the question is
   * about.
   *
   * @param relationship - the delegation asked about
   * @param transaction - what the question says was approved
   * @param audiences - the audiences the question says the token has
   * @param agentId - the agent asked about
   * @param asker - who asks, or null
   * @returns the carry-over with its row and `spends`, a refusal, or null
   */
  private carriedOf(relationship: Json, transaction: Json,
      audiences: string[], agentId: string, asker: Asker | null): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.carriedOf().");
    const got = this.deps.carryOver().carried({ agentId: agentId,
      relationshipId: String(relationship.id), transaction: transaction,
      audiences: audiences });
    if (!got || got.ok !== true) {
      log.debug("Leaving AgentDecision.carriedOf(). " + !!got);
      return got;
    }
    const row = got.row;
    if (!this.deps.approvals().stands(row)) {
      log.debug("Leaving AgentDecision.carriedOf(). It does not stand.");
      return null;
    }
    // Approved and not yet spent: only a token exchange spends it
    // (`settle()`), so no decision door counts it. Counted here, every
    // question about the gateway's agent would be a yes nobody claims, until
    // the approval's lifetime ends. The answer stays "a person has to
    // approve", with its obligation, as for any approval that is missing.
    if (row.state !== 'spent') {
      log.debug("Leaving AgentDecision.carriedOf(). Not spent.");
      return null;
    }
    const at = asker && this.carries(String(transaction.identifier),
      String(transaction.actions[0]), [].concat(row.audiences || []),
      audiences, asker);
    log.debug("Leaving AgentDecision.carriedOf(). " + !!at);
    return at ? Object.assign({}, got, { spends: {
      approvalId: String(row.id), goodUntil: Number(row.goodUntil) } })
      : null;
  }

  /**
   * The spent approval of a transaction, for a token a gateway exchanged the
   * approved one for. That token has an audience and scopes of its own, and
   * its session goes on from the agent's. Every member of the transaction is
   * compared, with the agent and the delegation, and the approval has to be
   * of the session asked about or of the one that goes on from. The service
   * has to be the approved one (`carries()`).
   *
   * @param relationship - the delegation
   * @param sessionId - the session asked about
   * @param transaction - what the question says was approved
   * @param audiences - the audiences the question says the token has
   * @param agentId - the agent
   * @param asker - who asks
   * @param stands - whether these scopes, audiences and session were
   *   approved with the transaction
   * @returns the approval, or null
   */
  private spentOn(relationship: Json, sessionId: string, transaction: Json,
      audiences: string[], agentId: string, asker: Asker,
      stands: (scopes: string[], audiences: string[], session: string) =>
        boolean): Spends | null {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.spentOn().");
    const approvals = this.deps.approvals();
    const held = this.deps.sessions().get(sessionId);
    const from = held && held.ok === true ? String(held.session.from || '')
      : '';
    let out: Spends | null = null;
    for (const session of [sessionId, from]) {
      const spent = session && !out ? approvals.evidence({ agentId: agentId,
        relationshipId: String(relationship.id), sessionId: session,
        transactionId: transaction.transaction_id }) : null;
      if (spent && stands(spent.scopes, spent.audiences, session) &&
          this.carries(String(transaction.identifier),
            String(transaction.actions[0]), spent.audiences, audiences,
            asker)) {
        out = { approvalId: String(spent.approvalId),
                goodUntil: Number(spent.goodUntil) };
      }
    }
    log.debug("Leaving AgentDecision.spentOn(). " + !!out);
    return out;
  }

  /**
   * Whether an approval given for one application's token counts at the
   * service that asks. The approved token's one audience is the gateway's, or
   * the service's own. Where the service is another application, the realm
   * has to name it for the gateway (`appAllowedToDelegateTo`); nothing is
   * taken from a likeness of addresses or names. It has to be the service the
   * approved resource is at: where neither the resource's address nor a
   * service's gateway rules say which of several that is, it is none. Only
   * that service's question finds the approval, asked by its own application
   * or by an enforcement point the realm lets ask about it, and never by the
   * gateway.
   *
   * @param resource - the approved resource
   * @param operation - the approved operation
   * @param approvedAt - the approved token's audiences
   * @param audiences - the audiences the question says the token has
   * @param asker - who asks
   * @returns whether it counts
   */
  private carries(resource: string, operation: string, approvedAt: string[],
      audiences: string[], asker: Asker): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.carries().");
    const gateway = this.deps.applicationAt(approvedAt);
    const service = this.deps.applicationAt(audiences);
    const asks = !!gateway && !!service &&
      (asker.application === service || asker.own.indexOf(service) >= 0) &&
      (gateway === service || asker.own.indexOf(gateway) < 0);
    const among = !asks ? []
      : (gateway === service ? [service] : this.deps.behind(gateway));
    if (among.indexOf(service) < 0) {
      log.debug("Leaving AgentDecision.carries(). Not named, or not it.");
      return false;
    }
    const at = this.deps.servicesOf(resource, operation, among)
      .filter(function (one: string): boolean {
        return one !== gateway || gateway === service;
      });
    const out = at.length ? at.length === 1 && at[0] === service
      : among.length === 1;
    log.debug("Leaving AgentDecision.carries(). " + out);
    return out;
  }

  /**
   * The one application that audiences are the address of: its audience, its
   * client_id or identifier, or its permissions' base.
   *
   * @param audiences - the audiences
   * @returns its identifier, or '' for none and for several
   */
  static applicationAt(audiences: string[]): string {
    helpers.log.debug("Entering AgentDecision.applicationAt().");
    const policy = require('../common/delegation_policy');
    const applications = require('../common/applications');
    const found = ([] as string[]).concat(audiences || [])
      .map(function (one: string): string {
        const named = policy.resolveTarget(String(one), 'audience');
        const based = applications.forPermissionBase(String(one));
        const base = based ? String(based.identifier) : '';
        return named && base && named !== base ? '' : named || base;
      });
    const out = found.length && found.every(function (one): boolean {
      return one === found[0];
    }) ? found[0] : '';
    helpers.log.debug("Leaving AgentDecision.applicationAt(). " + out);
    return out;
  }

  /**
   * The applications the realm names for a gateway to get tokens for
   * (`appAllowedToDelegateTo`), each once.
   *
   * @param application - the gateway's application
   * @returns their identifiers
   */
  static behind(application: string): string[] {
    helpers.log.debug("Entering AgentDecision.behind().");
    const policy = require('../common/delegation_policy');
    const app = require('../common/applications').get(application);
    const out: string[] = [];
    ([] as string[]).concat(((app || {}).fields || {})
      .appAllowedToDelegateTo || []).forEach(function (one: string): void {
      const id = String(policy.resolveTarget(String(one), 'audience') ||
        policy.resolveTarget(String(one), 'appliesTo') || one);
      if (id && out.indexOf(id) < 0) {
        out.push(id);
      }
    });
    helpers.log.debug("Leaving AgentDecision.behind(). " + out.length);
    return out;
  }

  /**
   * The applications an approved resource is at. An address is at the
   * application of the nearest address over it, whether that is one of
   * `among` or not. A name is at each of `among` whose gateway rules give it
   * that operation.
   *
   * @param resource - the approved resource
   * @param operation - the approved operation
   * @param among - the applications it may be at
   * @returns their identifiers
   */
  static servicesOf(resource: string, operation: string, among: string[]):
      string[] {
    helpers.log.debug("Entering AgentDecision.servicesOf().");
    const server = require('../oauth-oidc/oauth2').OAuth2Server;
    const applications = require('../common/applications');
    const out = server.addressed(resource)
      ? [AgentDecision.applicationAt([server.transactionService(resource)])]
        .filter(Boolean)
      : among.filter(function (one: string): boolean {
        return server.definesNamed(applications.get(one), resource,
                                   operation);
      });
    helpers.log.debug("Leaving AgentDecision.servicesOf(). " + out.length);
    return out;
  }

  /**
   * The one service behind a gateway that a transaction's resource is at,
   * by what the realm says and nothing else: the gateway's application has
   * to list it (`appAllowedToDelegateTo`). An address nobody registered is
   * at no service, and a name two of them define is at neither.
   *
   * @param gateway - the gateway's application
   * @param resource - the transaction's resource
   * @param operation - the transaction's operation
   * @returns its identifier, or ''
   */
  static serviceBehind(gateway: string, resource: string,
      operation: string): string {
    helpers.log.debug("Entering AgentDecision.serviceBehind().");
    const among = AgentDecision.behind(gateway);
    const at = !gateway || !among.length ? []
      : AgentDecision.servicesOf(resource, operation, among);
    const out = at.length === 1 && at[0] !== gateway &&
      among.indexOf(at[0]) >= 0 ? at[0] : '';
    helpers.log.debug("Leaving AgentDecision.serviceBehind(). " + !!out);
    return out;
  }

  /**
   * THE CLIENT THE TOKEN CAME THROUGH (#3683). Where the question names it
   * (`context.sts_agent.client`), it has to be one of the agent's own OAuth
   * clients, or a gateway registered as an application that the agent's
   * application names in `oauthDownstreamDelegationActor`
   * (`agent_carry_over.ts`,
   * `presents()`). A token about an agent's delegation that arrived through
   * any other client is refused (STS-AGENT-1054), whoever the question says
   * the agent is.
   *
   * @param uuid - the agent asked about
   * @param named - `context.sts_agent`
   * @throws Refusal when the client may not present it, or the agent's
   *   credentials could not be read
   */
  private presentedBy(uuid: string, named: Json): void {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.presentedBy().");
    const client = String((named && named.client) || '').trim();
    if (!client) {
      log.debug("Leaving AgentDecision.presentedBy(). None named.");
      return;
    }
    let may = false;
    try {
      may = this.deps.carryOver().presents(uuid, client);
    } catch (e) {
      log.debug("Caught in AgentDecision.presentedBy(): " +
                ((e && (e as Error).message) || e));
      throw new Refusal(UNREADABLE, 'the agents could not be read');
    }
    if (!may) {
      log.debug("Leaving AgentDecision.presentedBy(). Refused.");
      throw new Refusal('STS-AGENT-1054', 'the token came through a client ' +
        'that is neither the agent\'s nor a downstream delegation actor ' +
        'its application names');
    }
    log.debug("Leaving AgentDecision.presentedBy().");
  }

  /**
   * Reads every register about one question and asks the decision.
   *
   * @param held - the agent's record
   * @param named - `context.sts_agent`
   * @param caller - the authenticated enforcement point
   * @param asker - who asks, or null
   * @param facts - the question; what is read is added to it, so a refusal
   *   on the way leaves what was known
   * @returns the verdict, and what a person's approval would change
   */
  private ask(held: Json, named: Json, caller: Json,
      facts: Partial<Facts>, asker: Asker | null):
      Pick<AgentAnswer, 'verdict' | 'approval' | 'spends' | 'carried'> {
    const { log, question } = this.deps;
    log.debug("Entering AgentDecision.ask().");
    const uuid = String(held.identifier).toLowerCase();
    this.presentedBy(uuid, named);
    const id = this.namedIn(named) || this.onlyCovering(uuid, facts);
    const read = this.deps.delegations().read(id);
    if (read && read.ok !== true && AgentDecision.faulty({
      code: this.deps.errorCodes.codeOf(read) })) {
      throw new Refusal(UNREADABLE, 'the delegation could not be read');
    }
    if (!read || read.ok !== true) {
      throw new Refusal('STS-AGENT-0439', 'the delegation named is not a ' +
        'live delegation to this agent');
    }
    const sessionId = String(named.session ||
      this.deps.sessions().newestOf(URN + uuid, id));
    // The enforcement point's own host as well, where it is on one.
    const host = caller && caller.clientId ? String(
      this.deps.hosts().hostForClient(String(caller.clientId)) || '') : '';
    // A call made on the delegation decides it in full, and asks of every
    // delegation above it only whether it is live (rcbj, 2026-12-30,
    // #3689): each was decided when its hop was made.
    const asking = { agentId: facts.agentId, leafOnly: true,
      relationshipId: id, sessionId: sessionId, door: 'authzen',
      sessionGuessed: !named.session,
      hostIds: host ? [host] : undefined,
      holdClientIds: named.client ? [String(named.client)] : undefined };
    const had = this.approvalOf(read.relationship, sessionId, named,
      String(facts.agentId), asker,
      { operation: facts.operation, resource: facts.resource });
    const about = question.gather(Object.assign({}, asking, {
      approval: had && had.approved ? had.approved : null }));
    const asked = { operation: facts.operation, resource: facts.resource };
    Object.assign(facts, about.facts, asked);
    const verdict = this.deps.verdicts.ask({ about: about,
      action: this.deps.verdicts.ACTION.ACT, questions: [asked] });
    const out = verdict.ok
      ? { permit: true, code: '', why: 'the policy permitted it',
          policy: verdict.policy }
      : { permit: false,
          // The question named a session, so that is what is not the agent's.
          code: verdict.refused.reason === 'not-delegate' && named.session &&
            !named.delegation ? 'STS-AGENT-0440' : verdict.refused.code,
          undecided: AgentDecision.faulty(verdict.refused) ||
            (about.ok !== true && about.reason === 'attestation'),
          why: verdict.refused.why, policy: verdict.policy };
    const missing = verdict.ok ? null : verdict.refused.approval;
    // No approval, where one would have carried over but was refused: the
    // carry-over's code says why (#3585).
    const refusedCarry = had && had.carried && had.carried.ok === false
      ? had.carried : null;
    if (missing && refusedCarry) {
      Object.assign(out, { code: refusedCarry.code,
        why: String(refusedCarry.why),
        undecided: refusedCarry.fault === true || out.undecided });
    }
    const approval = missing && this.deps.verdicts.ask({
      about: question.gather(Object.assign({}, asking, { approval: asked })),
      action: this.deps.verdicts.ACTION.ACT, questions: [asked] }).ok === true
      ? this.approvable(missing, read.relationship) : null;
    log.debug("Leaving AgentDecision.ask(). " + out.permit);
    // Of another operation, or on another resource, it is not what permits.
    const spends = out.permit && had && had.spends && had.approved &&
      had.approved.operation === asked.operation &&
      had.approved.resource === asked.resource ? had.spends : null;
    const carry = had && had.carried && had.carried.ok === true ? had.carried
      : null;
    const used = carry && out.permit ? { from: String(carry.from),
      to: String(carry.to), approvalId: String(carry.row.id) } : null;
    if (used) {
      out.why = out.why + ', on the approval given for ' + used.from +
        ', carried over to its downstream delegation actor ' + used.to;
    }
    return { verdict: out, approval: approval, spends: spends,
             carried: used };
  }

  /**
   * The policy's obligation with what the register says of it: how the
   * delegation has the person asked, and who that is. A person is named as
   * the subject of their tokens. No `approver` is a group that is asked.
   *
   * @param obligation - as the engine answered it
   * @param relationship - the delegation
   * @returns the obligation, or null where nobody could be asked
   */
  private approvable(obligation: Json, relationship: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.approvable().");
    const approvers = this.deps.approvers();
    const who = approvers.of(String(relationship.id));
    const person = who.person && approvers.available(who.person)
      ? String(helpers.subjectForName(who.person) || '') : '';
    if (!person && !who.group) {
      log.debug("Leaving AgentDecision.approvable(). Nobody.");
      return null;
    }
    const say = function (name: string, value: string): Json {
      return { attributeId: 'urn:sts:xacml:agent:' + name,
               type: model.TYPE.STRING, value: value };
    };
    const out = Object.assign({}, obligation, {
      assignments: [].concat(obligation.assignments || [], [
        say('approval', this.deps.approvals().requiresApproval(relationship)
          ? String(relationship.approval) : 'ciba')],
      person ? [say('approver', person)] : []) });
    log.debug("Leaving AgentDecision.approvable(). " + !!person);
    return out;
  }

  /**
   * Whether a refusal is a fault: nothing was decided. The evidence of the
   * agent has one word for "it is not current", which is the policy's, and
   * "it could not be read", so `ask()` tells those two apart.
   *
   * @param refused - its `reason` and its `code`
   * @returns whether it is one
   */
  private static faulty(refused: { reason?: string, code?: string }):
      boolean {
    helpers.log.debug("Entering AgentDecision.faulty().");
    helpers.log.debug("Leaving AgentDecision.faulty().");
    return FAULT_REASONS.indexOf(String(refused.reason || '')) >= 0 ||
      FAULT_CODES.indexOf(String(refused.code || '')) >= 0;
  }

  // A refusal made before a policy was asked.
  private static refused(code: string, why: string): Verdict {
    return { permit: false, code: code, why: why,
             undecided: AgentDecision.faulty({ code: code }),
             policy: { name: '', id: '', revision: 0, digest: '' } };
  }

  /**
   * Decides one evaluation when its subject is an agent.
   *
   * @param evaluation - the evaluation as `authzen_map.ts` read it
   * @param caller - the authenticated enforcement point
   * @param asker - the application asked about and the caller's own names;
   *   without it no approval of an exchanged token's is looked for
   * @param binding - the token-exchange binding's requesting party (#1181),
   *   a party tuple
   * @returns the answer, or null when the subject is not an agent
   */
  decide(evaluation: Json, caller: Json, asker?: Asker | null,
      binding?: boolean): AgentAnswer | null {
    const { log } = this.deps;
    log.debug("Entering AgentDecision.decide().");
    const facts: Partial<Facts> = {
      agentId: String(evaluation.subject.id),
      operation: String(evaluation.action.name),
      resource: String(evaluation.resource.id)
    };
    let verdict: Verdict;
    let approval: Json = null;
    let spends: Spends | null = null;
    let carried: Carry | null = null;
    try {
      const held = this.agentOf(evaluation.subject) ||
        this.onBehalf(evaluation.subject, evaluation.agent || {}, binding);
      if (!held) {
        log.debug("Leaving AgentDecision.decide(). Not an agent.");
        return null;
      }
      facts.agentId = URN + String(held.identifier).toLowerCase();
      ({ verdict, approval, spends, carried } = this.ask(held,
        evaluation.agent || {}, caller, facts, asker || null));
    } catch (e) {
      log.debug("Caught in AgentDecision.decide(): " +
        ((e && (e as Error).message) || e));
      // A register that threw is a refusal, whichever it was: what it
      // would have said is not known.
      verdict = e instanceof Refusal
        ? AgentDecision.refused(e.code, e.message)
        : AgentDecision.refused('STS-AGENT-0442', 'a register could not ' +
          'be read: ' + String((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentDecision.decide(). " + verdict.permit);
    return { verdict: verdict, approval: approval, facts: facts,
             spends: spends, carried: carried };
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
  names: (subject: Json, named?: Json): boolean =>
    shared.names(subject, named),
  forEdge: (): { held: boolean, personTypes: string[] } => shared.forEdge(),
  decide: (evaluation: Json, caller: Json, asker?: Asker | null,
    binding?: boolean): AgentAnswer | null =>
    shared.decide(evaluation, caller, asker, binding),
  /**
   * Runs `run` with the spends a door read from the claim store (#3730),
   * and puts them away after it, whatever it did. `run` is synchronous.
   *
   * @param spends - by the approval row's key, whether its spend is held
   * @param run - the questions
   * @returns what `run` returned
   */
  withHeldSpends: function <T>(spends: Map<string, boolean>,
      run: () => T): T {
    helpers.log.debug("Entering withHeldSpends(). " + spends.size);
    const before = heldSpends;
    heldSpends = spends;
    let out: T;
    try {
      out = run();
    } finally {
      heldSpends = before;
    }
    helpers.log.debug("Leaving withHeldSpends().");
    return out;
  }
};
