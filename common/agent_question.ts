// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_question.ts
//
// ---------------------------------------------------------------------------
// WHAT THIS SERVICE KNOWS ABOUT AN AGENT'S REQUEST (#3028), read once.
//
// Every door that issues to an agent, renews for one or takes a token from
// one calls `gather()`, and hands the answer to `xacml/agent_verdicts.ts`.
// The registers are read here and nowhere else on the way: the agent and
// every agent above it, each link of the delegation, the parties the links
// are from and what the first of them holds, the holds at the agent's hosts,
// its workload evidence, its risk and the execution session.
//
// A HOLD AND A COMPROMISE REACH DOWN THE CHAIN (rcbj, 2026-12-29). The holds
// at the hosts of every agent above this one, for the person the chain
// begins with, are counted as `holdsAbove`, and whether any of them is marked
// as compromised as `compromisedAbove`. A gateway that is an agent, below the
// calling agent's delegation, is stopped by a hold on the calling agent's
// host as the calling agent is, whatever token it already holds. The agents
// above are the parties of the chain this realm stored, read from the
// delegation the token was issued on, and never a chain a request presents.
// Each costs several indexed reads (its entry, the hosts of each of its
// credentials, a hold check per host and its compromise mark), so the cost
// is linear in the depth of the chain, which DEPTH_MAX (64) bounds.
//
// THE CLASSES OF AN OPERATION ARE THE STRICTEST OF THE CHAIN'S HOSTS (#3584,
// rcbj 2026-12-29). The same walk gives every agent of the stored chain its
// hosts: those of every OAuth client and platform it has a credential of,
// whatever its status, and for the agent that asks the hosts the door named
// too. Each host is read once per question, for its holds and its own
// operation classes alike, and `AgentOperations.forChain()` puts the layers
// together. A HOST'S CLASSES REACH ONLY THE AGENTS HOLDING AN ACTIVE
// CREDENTIAL ON IT THAT THEY WERE SET FOR (#3589, rcbj 2026-12-29): those
// are its layer (`placeOf()`). Every other host, the door's and those of a
// revoked or suspended credential included, only adds: it can make an
// operation need more, never less. The holds still count every credential,
// whatever its status. A host that cannot be read, or whose classes are not
// ones, refuses. `classesFor()` is the same walk for a door that has a
// delegation and no question to ask.
//
// A USE DECIDES THE DELEGATION THE TOKEN WAS ISSUED ON, AND ASKS ONLY
// WHETHER THE ONES ABOVE IT ARE LIVE (rcbj, 2026-12-30, #3689). Every hop
// was decided in full when it was created, at the exchange or the issuance
// that made it, and those doors still read the whole stored chain as they
// always did. A door that takes a token somebody presents (`mayUse()`,
// AuthZEN, Envoy's ext_authz, introspection) asks with `leafOnly`: the leaf
// is put to the policies whole, with what its delegator holds where that is
// a person, a group or an application; each link above it is passed on only
// for its status, its dates, its sponsor, the standing of the party it is
// from, the lifecycle of its agent and the holds and compromise marks at
// that agent's hosts. Its lists, its never lists, its unattended flag, its
// operation classes and its hosts' classes are not read again, so narrowing
// an earlier delegation takes effect at the next exchange, while ending it,
// holding it or suspending a party on it refuses the next call as before.
//
// FACTS, AND NO DECISION. A link is passed on with its status and its dates
// and is never called live, and a value is never called covered: the policy
// says both. What the request itself says is not a fact. A door passes the
// agent it authenticated, and the delegation and the session are looked up.
//
// WHAT CANNOT BE READ REFUSES, before any policy is asked. A register that
// throws, a chain with a link missing, a host the store does not return and
// a risk store with no answer are each `ok: false` with a reason
// `agent_verdicts.ts` has a code for, or the store's own code. What was read
// before that is still on `facts`, for the record of the refusal.
//
// A LIBRARY (rule 3): it registers no route and changes nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import operations = require('./agent_operations');
import pauseRules = require('./agent_pause_rules');
import cellPeople = require('./cell_people');

type Json = any;

/** One link of a chain, as the register stores it. */
interface Link {
  id: string;
  status: string;
  expiresAt: string;
  notBefore: string;
  depth: number;
  approval: string;
  from: string;
  to: string;
  delegates: string[];
  scopes: string[];
  audiences: string[];
  resources: string[];
  operations: string[];
  // Whether it lists any operation.
  operationsListed: boolean;
  // `operation=class`, as stored.
  operationClasses: string[];
  // Whether it lets its agent run with nobody present.
  unattended: boolean;
}

/** What somebody passes on. A list left out is not a limit of theirs. */
interface Holder {
  id: string;
  scopes?: string[];
  audiences?: string[];
  resources?: string[];
  operations?: string[];
}

/** Everything the two policies are asked about. */
interface AgentFacts {
  agentId: string;
  actor: string;
  owner: string;
  sponsor: string;
  lifecycle: string;
  capabilities: string[];
  workloads: string[];
  // The SPIFFE ID the agent the work began with presented in this run, while
  // it has not run out and is still that agent's. Never a recorded one.
  presented: string[];
  basis: string;
  // Whether nobody is present: the agent asked as itself, on a delegation,
  // now or when its session was opened.
  unattended: boolean;
  // Of an agent that asks for itself: whether it was ever let act on such a
  // delegation instead.
  hasUnattended: boolean;
  // Whether the chain begins with the sponsor of its first agent, where a
  // link lets one run with nobody present.
  bySponsor: boolean;
  door: string;
  grant: string;
  relationshipId: string;
  delegator: string;
  principal: string;
  principalKind: string;
  depth: number;
  // The leaf first.
  chain: Link[];
  // Whether only the leaf is decided in full, and every link above it is
  // asked only whether it is live (a use; rcbj, 2026-12-30).
  leafOnly: boolean;
  holders: Holder[];
  parties: string[];
  standing: string[];
  // How each sponsor stands: of every link, and of the agent.
  sponsors: string[];
  lifecycles: string[];
  // Of the agent that would delegate, for a question about a grant; '' where
  // a person delegates.
  delegatorLifecycle: string;
  hostIds: string[];
  // Carried from `hosts()` to `gather()`, which takes it off the facts.
  credentialHosts?: string[];
  hostCount: number;
  holds: number;
  // The holds in force for this person at the hosts of every agent ABOVE
  // this one on its chain, as the realm recorded the chain.
  holdsAbove: number;
  attestation: string;
  attestationRequired: boolean;
  risk: string;
  // The assessment that gives the risk, or '' where nobody made one.
  assessmentId: string;
  // What the agent's entry says of an agent nobody assessed, or ''.
  unassessedRisk: string;
  // Whether its entry says it is compromised: `risk/agent_facts.ts` reads it
  // where the shared records have no mark.
  notedCompromised: boolean;
  compromised: boolean;
  // Whether an agent above this one on its chain is marked as compromised.
  compromisedAbove: boolean;
  clientAgents: string[];
  sessionId: string;
  session: Json;
  audience: string;
  semantics: string[];
  allowedSemantics: string[];
  approval: string;
  approvalKind: string;
  // The one operation on the one resource the approval is of, or null.
  approvedFor: Approved | null;
  // The kind an approval was given as and the kinds asked for, where the
  // question is about that approval alone.
  approvalGiven?: string;
  approvalNeeded?: string[];
  // The never lists of the realm and of every agent of the chain.
  forbidden: ReturnType<typeof operations.forbiddenOf>;
  // Every class the realm, those agents and the links give an operation.
  classes: ReturnType<typeof operations.classesOf>;
  // What the scheduler job asks about, `agent_watch.ts`'s alone.
  pause?: PauseFacts;
  // The schedule or the run of a standing approval, or null.
  repeat: Repeat | null;
  // The status of the credential the agent is known by at this door, where
  // the door named one, and whether a platform may have an agent made.
  credential?: string;
  firstUse?: boolean;
}

/** The conditions of an agent's pause rules, and where each stands. */
interface PauseFacts {
  pauseRisk?: string[];
  risk?: string;
  refusalLimit?: number;
  refusals?: number;
  reviewDue?: string;
  drillDue?: string;
}

/** What is asked of a standing approval (`AGENT_ATTRIBUTE.REPEAT_*`). */
interface Repeat {
  days: number;
  runs: number;
  chosenBy: string;
  newError: boolean;
}

/** What somebody approved. */
interface Approved {
  operation: string;
  resource: string;
}

/** What a door says. Everything but the agent is optional. */
interface Asking {
  // The agent, as a urn or a DN.
  agentId?: string;
  // The delegation it acts on. Left out, it acts for itself.
  relationshipId?: string;
  // The rows of the chain, the leaf first, where the caller has them.
  rows?: Json[];
  // `chain` stops at the delegation, `agent` at the agent and its chain.
  only?: 'chain' | 'agent';
  // A use of a token issued on the delegation: the leaf is decided in full
  // and the links above it only for whether they are live (#3689).
  leafOnly?: boolean;
  // Whether it asks if the first row may be granted: how the agent that
  // delegates stands is read then, and at no other time.
  grants?: boolean;
  sessionId?: string;
  // Whether the caller chose that session and the request did not name it.
  sessionGuessed?: boolean;
  // The session of another agent's token the request came with, and the
  // workload credential the agent presented, as the door verified it.
  fromSessionId?: string;
  workload?: { spiffeId: string, expiresAt: number };
  audience?: string;
  // The names of the client that authenticated, and the hosts the door
  // already found for it.
  clientIds?: string[];
  hostIds?: unknown[];
  // Clients whose hosts are asked for holds and count as nobody's host: a
  // name a door was told and did not authenticate can only refuse more.
  holdClientIds?: string[];
  // Asks whether the client's own credential may still be used.
  credentials?: boolean;
  door?: string;
  grant?: string;
  // What the request does that a delegation has to allow by name:
  // `impersonation`.
  semantics?: string[];
  // Who else limits what is asked, beside the delegation: a platform's
  // registration, and the assertion it signed.
  limits?: Holder[];
  // The status of the agent's credential the door found it by, and whether
  // the registration lets a first use make an agent.
  credential?: string;
  firstUse?: boolean;
  // Who answers for an agent that is not made yet, for the question whether
  // it would be let do this once it was. `rows` has the delegation proposed.
  proposed?: { owner: string, sponsor: string };
  // What was approved, once it was. The boundary compares it with what is
  // asked, so an approval of one action is none of another.
  approval?: Approved | null;
  // The schedule or the run, for `let-repeat` and `repeat`.
  repeat?: Repeat | null;
}

// `credentialHosts` are the hosts the agent's own credentials map to now,
// which an issuance writes down (`agent_bound_hosts.ts`); not a fact.
type Gathered = { ok: true, facts: AgentFacts, credentialHosts?: string[] } |
  { ok: false, reason: string, code: string, why: string,
    facts: Partial<AgentFacts> };

interface QuestionDeps {
  log: typeof helpers.log;
  errorCodes: { codeOf(target: unknown): string };
  agents(): Json;
  delegations(): Json;
  authority(): Json;
  sessions(): Json;
  hosts(): Json;
  holds(): Json;
  /** The hosts each agent was issued on (`agent_bound_hosts.ts`). */
  bound(): Json;
  risk(): Json;
  // The realm's never list and classes: the realm's table, which the hosts
  // of the chain are layered over (#3584).
  limits(): ReturnType<typeof operations.ofRealm>;
}

/** What `classesFor()` walks: a stored chain, and an agent beside it. */
interface ClassesAsking {
  relationshipId?: string;
  // The stored rows, the leaf first, where the caller has them.
  rows?: Json[];
  // An agent besides the chain's, by its id or urn: the one that asks.
  agentId?: string;
  // The hosts the door names, or the clients it was asked by (#3589):
  // their classes only add, as at `gather()`.
  hostIds?: string[];
  clientIds?: string[];
}

/** The hosts read for one question, each once (#3584). */
type HostsRead = Map<string, Json>;

/**
 * One agent of a chain, for its classes (#3589): the hosts it holds an
 * ACTIVE credential on, whose classes are its layer, and every other host
 * the question knows of for it (the door's, a revoked or suspended
 * credential's), whose classes only add (`AgentOperations.forChain()`).
 */
interface Place {
  full: string[];
  adding: string[];
}

/** A refusal on its way out of a lookup. */
class Unanswered extends Error {
  /**
   * @param reason - the word `agent_verdicts.ts` has a code for
   * @param message - the administrator's sentence
   * @param code - the store's own code, or ''
   */
  constructor(readonly reason: string, message: string,
      readonly code: string = '') {
    super(message);
  }
}

const HELD_CODE = 'STS-AGENT-0223';

// The host register's "no such host".
const NO_HOST_CODE = 'STS-AGENT-0248';

// A credential that works, or works again once somebody activates it.
const STANDING = ['active', 'suspended'];

/**
 * Reads what the registers say about one agent's request.
 */
class AgentQuestion {
  /**
   * @param deps - the logger, the error codes and the registers
   */
  constructor(private readonly deps: QuestionDeps) {
  }

  /**
   * The real registers, each required when it is first asked.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): QuestionDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      agents: function (): Json {
        return require('./agents');
      },
      delegations: function (): Json {
        return require('./agent_delegations');
      },
      authority: function (): Json {
        return require('./delegator_authority');
      },
      sessions: function (): Json {
        return require('./agent_sessions');
      },
      hosts: function (): Json {
        return require('./agent_hosts');
      },
      holds: function (): Json {
        return require('./agent_holds');
      },
      bound: function (): Json {
        return require('./agent_bound_hosts');
      },
      risk: function (): Json {
        return require('../risk/agent_facts');
      },
      limits: operations.ofRealm
    };
  }

  // A store's refusal as this module's, with the code it was marked with.
  private refusedBy(answer: Json, reason: string): Unanswered {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.refusedBy(). " + reason);
    const out = new Unanswered(reason, String((answer && answer.errors &&
      answer.errors[0]) || 'a register refused to answer'),
    String(this.deps.errorCodes.codeOf(answer) || ''));
    log.debug("Leaving AgentQuestion.refusedBy().");
    return out;
  }

  // Who an agent, a person or a client is, in one spelling.
  private identity(party: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.identity().");
    const named = this.deps.delegations().AgentDelegations.party(party);
    log.debug("Leaving AgentQuestion.identity(). " + !!named);
    return named ? String(named.identity) : '';
  }

  /**
   * The links, who is on them, and what the first delegator holds now of
   * what the last link lists. For a use (`leafOnly`) every link is passed on
   * for whether it is live, and only the leaf for what it covers: above it,
   * what the delegator holds is what the leaf lists, since the hop that
   * granted it was decided then and is not decided again (#3689).
   *
   * @param rows - the stored rows, the leaf first
   * @param facts - filled in
   */
  private chain(rows: Json[], facts: Partial<AgentFacts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.chain(). " + rows.length);
    const self = this;
    const delegations = this.deps.delegations();
    const party = delegations.AgentDelegations.party;
    const leaf = rows[0];
    // A row from before there was a limit can be read and ended. Its lists
    // are not put to a policy.
    if (rows.some((row) => delegations.AgentDelegations.oversized(row))) {
      throw new Unanswered('oversized', 'a delegation of the chain has a ' +
        'list that is too long');
    }
    const first = party(rows[rows.length - 1].delegator);
    const links = rows.map(function (row): Link {
      return { id: String(row.id), status: String(row.status || ''),
        expiresAt: String(row.expiresAt || ''),
        notBefore: String(row.notBefore || ''), depth: Number(row.depth),
        approval: String(row.approval || ''),
        from: self.identity(row.delegator), to: self.identity(row.delegate),
        delegates: [].concat(row.delegates || []).map(function (one) {
          return self.identity(one);
        }),
        scopes: [].concat(row.scopes || []).map(String),
        audiences: [].concat(row.audiences || []).map(String),
        resources: [].concat(row.resources || []).map(String),
        operations: [].concat(row.operations || []).map(String),
        operationsListed: Array.isArray(row.operations) &&
          row.operations.some((one: unknown) => !!String(one || '').trim()),
        operationClasses: row.operationClasses || [],
        // `yes` as it is stored, true as it is shown.
        unattended: row.unattended === true || row.unattended === 'yes'
      };
    });
    // The links decided in full: every one, or for a use the leaf alone.
    const ruled = facts.leafOnly ? links.slice(0, 1) : links;
    const whole = ruled.length === links.length;
    Object.assign(facts, { basis: 'delegation', chain: links,
      relationshipId: String(leaf.id), delegator: String(leaf.delegator),
      principal: first ? String(rows[rows.length - 1].delegator) : '',
      principalKind: first ? String(first.kind) : '', depth: rows.length,
      parties: links.map((one) => one.to).concat(
        links.map((one) => one.from)[links.length - 1]).filter((one) =>
          one.indexOf('agent:') === 0),
      approvalKind: links[0].approval,
      allowedSemantics: [].concat(leaf.semantics || []).map(String) });
    if (ruled.some((one) => one.unattended)) {
      const top = links[links.length - 1].to.replace(/^agent:/, '');
      const held = this.deps.agents().one(top);
      facts.bySponsor = !!first && !!held &&
        this.identity(held.sponsor) === first.identity;
    }
    const authority = this.deps.authority();
    this.sponsored(rows.map((row) => row.sponsor), facts);
    let held: Json = null;
    facts.standing = rows.map(function (row, i): string {
      const from = party(row.delegator);
      if (!from || from.kind === 'agent') {
        return '';
      }
      // Whether they stand is asked of everybody. What they hold is asked
      // only of the first, where its link is decided.
      const last = i === rows.length - 1 && whole;
      const got = last ? authority.holding(from, links[0].scopes,
        links[0].operations, { audiences: links[0].audiences,
                               resources: links[0].resources })
        : authority.holding(from, [], []);
      held = last ? got : held;
      return got && got.stands === true ? 'stands' : 'gone';
    }).filter(Boolean);
    this.homesAnswered();
    if (!whole) {
      held = { scopes: links[0].scopes, audiences: links[0].audiences,
               resources: links[0].resources,
               operations: links[0].operations };
    }
    facts.holders = (ruled as Holder[]).concat([{ id: 'held',
      scopes: (held && held.scopes) || [],
      audiences: (held && held.audiences) || [],
      resources: (held && held.resources) || [],
      operations: (held && held.operations) || [] }]);
    log.debug("Leaving AgentQuestion.chain().");
  }

  // Whether the home cell of everybody read so far said how they stand
  // (#3259). Nobody is `gone` because their home did not say.
  private homesAnswered(): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.homesAnswered().");
    const code = cellPeople.unanswered();
    if (code) {
      log.debug("Leaving AgentQuestion.homesAnswered(). No.");
      throw new Unanswered('home', 'the home cell of somebody the agent ' +
        'depends on did not say whether they stand', code);
    }
    log.debug("Leaving AgentQuestion.homesAnswered().");
  }

  /**
   * The never lists and the classes that count: those of every agent of the
   * chain, and the classes of every link. The realm's and the hosts' are
   * layered later, once the hosts are known (`layered()`). A list that is
   * not understood refuses.
   *
   * @param facts - `actor`, `parties` and `chain` are read
   * @returns the realm's table of classes
   */
  private limits(facts: Partial<AgentFacts>): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.limits().");
    const agents = this.deps.agents();
    const all = this.deps.limits();
    const forbidden = { operations: all.forbidden.operations.slice(),
                        resources: all.forbidden.resources.slice() };
    const classes: Json[] = [];
    // For a use, those of the leaf's agent and of the leaf alone (#3689).
    const ruled = (facts.chain || []).slice(0, facts.leafOnly ? 1 : undefined);
    const named = facts.leafOnly ? ruled.map((one) => one.to)
      .filter((one) => one.indexOf('agent:') === 0) : (facts.parties || []);
    [facts.actor as string].concat(named).filter(
      (one, i, some) => some.indexOf(one) === i).forEach(function (party) {
      const held = agents.one(party.replace(/^agent:/, ''));
      // One that is not there is refused for its lifecycle.
      const said = held && held.governance;
      if (said) {
        // One nobody can read would never stop the agent.
        pauseRules.read(said.pauseRules);
        const more = operations.forbiddenOf(said.forbiddenOperations,
                                            said.forbiddenResources);
        forbidden.operations.push(...more.operations);
        forbidden.resources.push(...more.resources);
        classes.push(...operations.classesOf(party, said.operationClasses));
      }
    });
    ruled.forEach(function (link) {
      classes.push(...operations.classesOf(link.id, link.operationClasses));
    });
    facts.forbidden = forbidden;
    facts.classes = classes;
    log.debug("Leaving AgentQuestion.limits(). " + classes.length);
    return all.classes;
  }

  /**
   * THE CLASSES OF THE CHAIN'S HOSTS (#3584): the realm's table layered with
   * the classes of the hosts of every agent of the chain, through the one
   * resolver, put before the agents' and the links' own.
   *
   * @param facts - `classes` is added to
   * @param places - the hosts of each agent of the chain
   * @param realm - the realm's table
   * @param seen - the hosts read for this question
   */
  private layered(facts: Partial<AgentFacts>, places: Place[],
      realm: Json[], seen: HostsRead): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.layered(). " + places.length);
    const base = this.resolved(places, realm, seen);
    facts.classes = base.concat(facts.classes || []);
    log.debug("Leaving AgentQuestion.layered(). " + base.length);
  }

  // The resolver asked about these hosts, each read once. What cannot be
  // read refuses, with the code it was marked with. A host that is one
  // agent's layer only adds for no other (`forChain()`'s union does that).
  private resolved(places: Place[], realm: Json[] | undefined,
      seen: HostsRead): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.resolved().");
    const table = (id: string): Json => {
      const got = this.hostRow(id, seen);
      return { id: String(got.host.id),
               classes: got.host.operationClasses || [] };
    };
    const tables = places.map((place) => place.full.map(table));
    const full = new Set(tables.reduce((all: string[], one: Json[]) =>
      all.concat(one.map((host) => String(host.id))), []));
    const adding = AgentQuestion.unique(places.reduce((all: string[],
      place: Place) => all.concat(place.adding), []))
      .map(table).filter((host) => !full.has(String(host.id)));
    let out: Json[];
    try {
      out = operations.forChain(tables, realm, adding);
    } catch (e) {
      log.debug("Caught in AgentQuestion.resolved(): " +
        ((e && (e as Error).message) || e));
      throw new Unanswered('unreadable', String((e && (e as Error).message) ||
        'the operation classes could not be read'),
      String(this.deps.errorCodes.codeOf(e) || ''));
    }
    log.debug("Leaving AgentQuestion.resolved(). " + out.length);
    return out;
  }

  // One host, read once for a question. One the store does not return
  // refuses.
  private hostRow(id: string, seen: HostsRead): Json {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.hostRow().");
    const key = String(id);
    if (!seen.has(key)) {
      // Without its counters, which are read from every session it has.
      const got = this.deps.hosts().get(key, false);
      if (!got || got.ok !== true || !got.host) {
        throw this.refusedBy(got, 'unreadable');
      }
      seen.set(key, got);
    }
    log.debug("Leaving AgentQuestion.hostRow().");
    return seen.get(key);
  }

  /**
   * THE CLASSES OF A STORED CHAIN, FOR A DOOR WITH NO QUESTION (#3584): the
   * resolver asked about the hosts of every agent of the chain the realm
   * stored for this delegation, and of the agent beside it, by the same walk
   * as `gather()`'s. A token that is narrowed to one transaction, a scope
   * judged by its operation, and a page about one agent read it.
   *
   * @param asking - the delegation, its rows, or an agent
   * @returns the classes, or null when something could not be read
   */
  classesFor(asking: ClassesAsking): Json[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.classesFor().");
    let out: Json[] | null = null;
    try {
      let rows = asking.rows || [];
      if (!asking.rows && asking.relationshipId) {
        const got = this.deps.delegations().chainOf(asking.relationshipId);
        if (!got || got.ok !== true) {
          throw this.refusedBy(got, 'direction');
        }
        rows = got.rows;
      }
      const named = asking.agentId ? this.identity(/^urn:/i.test(
        asking.agentId) ? asking.agentId : 'urn:uuid:' + asking.agentId) : '';
      const parties = (named ? [named] : []).concat(
        rows.length ? this.partiesOf(rows) : []).filter((one, i, all) =>
        one.indexOf('agent:') === 0 && all.indexOf(one) === i);
      const seen: HostsRead = new Map();
      // The hosts each was issued on only add (#3586), as at `hosts()`.
      const places = parties.map((party) => {
        const held = this.credentialsOf(party);
        const urn = 'urn:uuid:' + party.slice('agent:'.length);
        return this.placeOf(held, this.standing(this.issuedOn(urn, held),
          seen), party, seen);
      });
      // The door's hosts only add, as at `gather()` (`hosts()`): beside the
      // first agent's place, never a place of their own, which would be
      // the realm's layer and undo a host the agents are on.
      const door = this.doorHosts(asking.hostIds, asking.clientIds);
      if (!places.length) {
        places.push({ full: [], adding: [] });
      }
      places[0].adding = places[0].adding.concat(door);
      out = this.resolved(places, this.deps.limits().classes, seen);
    } catch (e) {
      log.debug("Caught in AgentQuestion.classesFor(): " +
        ((e && (e as Error).message) || e));
      out = null;
    }
    log.debug("Leaving AgentQuestion.classesFor(). " + (out && out.length));
    return out;
  }

  /**
   * One agent's place (#3589). A host's classes are its layer only where it
   * holds an ACTIVE OAuth client credential on that host and the host's
   * classes were set for that client and this agent (`AgentHosts.
   * reaches()`): a name added to the host's application later, or a client
   * bound to the agent since, was not what a Security Administrator
   * approved. A host with no classes of its own is the realm's either way.
   * Every other host the question knows of for it only adds: one of a
   * revoked or suspended credential, an outside platform's, and the ones
   * given. So a credential relaxes nothing it was not approved for.
   *
   * @param credentials - the agent's credentials
   * @param known - other hosts the question knows of for it
   * @param agent - the agent, by its urn or `agent:` party
   * @param seen - the hosts read for this question
   * @returns the place
   */
  private placeOf(credentials: Json[], known: string[], agent: string,
      seen: HostsRead): Place {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.placeOf().");
    const hosts = this.deps.hosts();
    const full: string[] = [];
    for (const ref of AgentQuestion.clientsIn(credentials)) {
      const on = AgentQuestion.unique([hosts.hostForClient(ref)]
        .concat(hosts.hostsOfClient(ref)));
      for (const id of on) {
        const classed = (this.hostRow(id, seen).host.operationClasses ||
          []).length > 0;
        if (!classed || hosts.reaches(id, ref, agent)) {
          full.push(id);
        }
      }
    }
    // An outside platform's host with no classes is the realm's as well.
    for (const id of AgentQuestion.unique(this.platformHosts(credentials))) {
      if (!(this.hostRow(id, seen).host.operationClasses || []).length) {
        full.push(id);
      }
    }
    const layer = AgentQuestion.unique(full);
    const adding = AgentQuestion.unique(known.concat(
      this.clientHosts(credentials))).filter((one) => layer.indexOf(one) < 0);
    log.debug("Leaving AgentQuestion.placeOf(). " + layer.length + " " +
      adding.length);
    return { full: layer, adding: adding };
  }

  // The hosts a door names, or those of the clients it was asked by.
  private doorHosts(hostIds?: string[], clientIds?: string[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.doorHosts().");
    const hosts = this.deps.hosts();
    const given = AgentQuestion.unique(hostIds || []);
    const out = given.length ? given : AgentQuestion.unique(
      (clientIds || []).map((one) => String(hosts.hostForClient(one) || ''))
        .concat(...(clientIds || []).map((one): string[] =>
          hosts.hostsOfClient(one))));
    log.debug("Leaving AgentQuestion.doorHosts(). " + out.length);
    return out;
  }

  // The agents a stored chain is between, the leaf's first: who each link
  // is to, and who the first is from.
  private partiesOf(rows: Json[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.partiesOf(). " + rows.length);
    const to = rows.map((row) => this.identity(row.delegate));
    const out = to.concat(this.identity(rows[rows.length - 1].delegator))
      .filter((one) => one.indexOf('agent:') === 0);
    log.debug("Leaving AgentQuestion.partiesOf(). " + out.length);
    return out;
  }

  // How each of these sponsors stands. One sponsor is read once.
  private sponsored(names: unknown[], facts: Partial<AgentFacts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.sponsored().");
    const party = this.deps.delegations().AgentDelegations.party;
    const authority = this.deps.authority();
    const known = new Map<string, string>();
    facts.sponsors = (facts.sponsors || []).concat(names.map((name) => {
      const who = party(name);
      const key = who ? String(who.identity) : '';
      const state = known.get(key) || authority.standing(who);
      known.set(key, state);
      return state;
    }));
    this.homesAnswered();
    log.debug("Leaving AgentQuestion.sponsored().");
  }

  /**
   * The agent's own record, and the lifecycle of everybody on its chain.
   *
   * @param facts - `agentId` and `parties` are read, the rest filled in
   */
  private agent(facts: Partial<AgentFacts>): Json {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.agent().");
    const agents = this.deps.agents();
    facts.actor = this.identity(facts.agentId);
    facts.lifecycle = String(agents.lifecycleOf(facts.agentId) || 'missing');
    facts.lifecycles = [facts.lifecycle].concat((facts.parties || [])
      .filter((one) => one !== facts.actor).map((one) =>
        String(agents.lifecycleOf('urn:uuid:' + one.slice(6)) || 'missing')));
    const held = agents.one(facts.actor.replace(/^agent:/, ''));
    if (!held) {
      // Every rule about its lifecycle refuses; there is nothing to read.
      Object.assign(facts, { owner: '', sponsor: '', capabilities: [],
        workloads: [], attestation: 'none', attestationRequired: true,
        unassessedRisk: '', notedCompromised: false });
      log.debug("Leaving AgentQuestion.agent(). None.");
      return { credentials: [] };
    }
    this.sponsored([held.sponsor], facts);
    const evidence = agents.evidenceOf(held);
    if (!evidence) {
      throw new Unanswered('attestation',
        'the credentials of the agent could not be read');
    }
    Object.assign(facts, { owner: String(held.owner || ''),
      unassessedRisk: String(held.unassessedRisk || ''),
      notedCompromised: !!held.compromised,
      sponsor: String(held.sponsor || ''),
      capabilities: held.capabilities || [],
      attestation: evidence.state, attestationRequired: evidence.required,
      workloads: evidence.credentials.filter((one: Json) =>
        one.kind === 'spiffe' && one.status === 'active').map((one: Json) =>
        String(one.ref)) });
    log.debug("Leaving AgentQuestion.agent().");
    return evidence;
  }

  /**
   * An agent as it will be once it is made: active, with nothing recorded
   * for it yet. Where the realm requires workload evidence, it has none.
   *
   * @param answers - its owner and its sponsor
   * @param facts - `agentId` is read, the rest filled in
   * @returns its credentials, which are none
   */
  private proposed(answers: { owner: string, sponsor: string },
      facts: Partial<AgentFacts>): Json {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.proposed().");
    const required = this.deps.agents().attestationRequired();
    if (typeof required !== 'boolean') {
      throw this.refusedBy(required, 'attestation');
    }
    this.sponsored([answers.sponsor], facts);
    Object.assign(facts, { actor: this.identity(facts.agentId),
      lifecycle: 'active', lifecycles: ['active'], owner: answers.owner,
      sponsor: answers.sponsor, capabilities: [], workloads: [],
      unassessedRisk: '', notedCompromised: false,
      attestation: 'none', attestationRequired: required });
    log.debug("Leaving AgentQuestion.proposed().");
    return { credentials: [] };
  }

  /**
   * The hosts the agent runs on and the holds there. Every active OAuth
   * client of the agent counts, and not only the one that asks, so a hold at
   * any of its hosts is found at every door. Whether there is a host at all
   * is asked of the client that asks, where there is one. A client on two
   * hosts has no host by that question, and a hold at either is still found.
   *
   * @param credentials - the agent's credentials
   * @param asking - the door's names for the client and its hosts
   * @param facts - filled in
   * @param seen - the hosts read for this question
   * @returns its place for its classes (#3589): the hosts of its active
   *   credentials, and the others these name, which only add
   */
  private hosts(credentials: Json[], asking: Asking,
      facts: Partial<AgentFacts>, seen: HostsRead): Place {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.hosts().");
    const hosts = this.deps.hosts();
    const ids = function (names: unknown[]): string[] {
      return names.map((one) => String(one || '').trim()).filter((one, i,
        all) => !!one && all.indexOf(one) === i);
    };
    const forClient = (one: string): string =>
      String(hosts.hostForClient(one) || '');
    const given = asking.hostIds || (asking.clientIds ?
      asking.clientIds.map(forClient) : null);
    const refs = AgentQuestion.clientsIn(credentials);
    const own = ids(refs.map(forClient)
      .concat(this.platformHosts(credentials)));
    // A door that names the host has said which of them the client is on. An
    // empty list names none: the client may be on two.
    const every = refs.concat(ids(asking.hostIds || []).length ? [] :
      asking.clientIds || [], asking.holdClientIds || []).map(
      (one): string[] => hosts.hostsOfClient(one));
    const from = given ? ids(given) : own;
    facts.hostIds = ids(from.concat(own, ...every));
    facts.hostCount = from.length;
    // A hold is asked at every host the agent was issued on as well, so an
    // application deleted, or a client id or a platform's host changed,
    // does not take a token out of a hold (`agent_bound_hosts.ts`).
    // What the agent's own credentials map to, which an issuance writes
    // down; a host the door names is the door's, and is not.
    facts.credentialHosts = ids(own.concat(...refs.map(
      (one): string[] => hosts.hostsOfClient(one))));
    const agentId = String(facts.agentId || '');
    const issued = this.issuedOn(agentId, credentials);
    facts.holds = this.heldAt(agentId, ids(facts.hostIds.concat(issued)),
      String(facts.principal || ''), seen, issued);
    // The classes are those of the hosts there are: one the agent was
    // issued on that is gone holds, and classes nothing (#3589). One still
    // there that the agent's names have left only adds, as a hold there
    // still stops it (#3586).
    const out = this.placeOf(credentials, facts.hostIds.concat(
      this.standing(issued, seen)), agentId, seen);
    log.debug("Leaving AgentQuestion.hosts(). " + facts.holds);
    return out;
  }

  /**
   * The holds at the hosts of every agent above this one on its chain, and
   * whether any of them is marked as compromised. The agents are the parties
   * of the stored chain (`chain()`); the hosts of each are those of every
   * OAuth client and outside platform it has a credential of, whatever the
   * credential's status. A hold is the person's the chain begins with. What
   * cannot be read refuses.
   *
   * @param facts - `actor`, `parties` and `principal` are read;
   *   `holdsAbove` and `compromisedAbove` filled in
   * @param seen - the hosts read for this question
   * @returns the place of each of those agents, for their classes (#3589)
   */
  private above(facts: Partial<AgentFacts>, seen: HostsRead): Place[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.above().");
    facts.holdsAbove = 0;
    facts.compromisedAbove = false;
    const upper = (facts.parties || []).filter((one, i, all) =>
      one !== facts.actor && one.indexOf('agent:') === 0 &&
      all.indexOf(one) === i);
    const places: Place[] = [];
    for (const party of upper) {
      const urn = 'urn:uuid:' + party.slice('agent:'.length);
      const credentials = this.credentialsOf(party);
      const issued = this.issuedOn(urn, credentials);
      places.push(this.placeOf(credentials, this.standing(issued, seen),
        party, seen));
      facts.holdsAbove += this.heldAt(urn, AgentQuestion.unique(
        this.clientHosts(credentials).concat(issued)),
      String(facts.principal || ''), seen, issued);
      facts.compromisedAbove = facts.compromisedAbove ||
        this.markedAbove(urn);
    }
    log.debug("Leaving AgentQuestion.above(). " + facts.holdsAbove + " " +
      facts.compromisedAbove);
    return places;
  }

  // The credentials of an agent above the one that asks. One that is not in
  // the register has none, and its lifecycle (`missing`) refuses it.
  private credentialsOf(party: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.credentialsOf().");
    const agents = this.deps.agents();
    const held = agents.one(party.slice('agent:'.length));
    if (!held) {
      log.debug("Leaving AgentQuestion.credentialsOf(). None.");
      return [];
    }
    const evidence = agents.evidenceOf(held);
    if (!evidence) {
      throw new Unanswered('unreadable', 'the credentials of an agent above ' +
        'it could not be read');
    }
    log.debug("Leaving AgentQuestion.credentialsOf().");
    return evidence.credentials;
  }

  // Every host an agent above has run on: those of each OAuth client and
  // platform it has a credential of, whatever that credential's status. The
  // token below it rests on the agent's authority, not on its credential,
  // so a credential revoked after a hold does not take the host out of it.
  // An agent keeps at most AGENT_CREDENTIAL_MAX credentials.
  // `states` names the statuses counted (#3589): a credential's classes
  // are its active ones', while a hold counts every one.
  private clientHosts(credentials: Json[],
      states: string[] | null = null): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.clientHosts().");
    const hosts = this.deps.hosts();
    const refs = AgentQuestion.clientsIn(credentials, states);
    const out = refs.map((one) => String(hosts.hostForClient(one) || ''))
      .concat(this.platformHosts(credentials, states), ...refs.map(
        (one): string[] => hosts.hostsOfClient(one)));
    log.debug("Leaving AgentQuestion.clientHosts(). " + out.length);
    return out;
  }

  // The hosts an agent was issued on, and those each of its client ids and
  // platforms was on before it moved, whatever they map to now; a
  // credential of any status counts. What cannot be read refuses.
  private issuedOn(agentId: string, credentials: Json[]): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.issuedOn().");
    let out: string[];
    try {
      const bound = this.deps.bound();
      out = bound.hostsOf(agentId);
      credentials.forEach((one: Json): void => {
        if (one.kind === 'oauth-client') {
          out = out.concat(bound.clientHostsOf(String(one.ref || '')));
        } else if (one.kind === 'workload') {
          out = out.concat(bound.platformHostsOf(String(one.issuer || ''),
            String(one.tenant || '')));
        }
      });
    } catch (e) {
      log.debug("Caught in AgentQuestion.issuedOn(): " +
        ((e && (e as Error).message) || e));
      throw new Unanswered('unreadable', 'the hosts an agent was issued on ' +
        'could not be read');
    }
    log.debug("Leaving AgentQuestion.issuedOn(). " + out.length);
    return out;
  }

  /**
   * THE HOSTS AN AGENT WAS ISSUED ON THAT ARE STILL THERE (#3586), for their
   * classes, which only add. An application's name that leaves it, or the
   * application deleted (and made again), takes the agent off the host its
   * credential found, and a hold there still stops it
   * (`agent_bound_hosts.ts`); so a stricter class there still counts, and a
   * laxer one relaxes nothing. A host since deleted classes nothing. A
   * store that cannot be read throws, and the question refuses.
   *
   * @param ids - the hosts it was issued on
   * @param seen - the hosts read for this question
   * @returns those that exist
   */
  private standing(ids: string[], seen: HostsRead): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.standing().");
    const hosts = this.deps.hosts();
    const out = AgentQuestion.unique(ids).filter((id) => {
      if (seen.has(id)) {
        return true;
      }
      const got = hosts.get(id, false);
      if (got && got.ok === true && got.host) {
        seen.set(id, got);
        return true;
      }
      return false;
    });
    log.debug("Leaving AgentQuestion.standing(). " + out.length);
    return out;
  }

  // Each name once, and no empty one.
  private static unique(names: unknown[]): string[] {
    helpers.log.debug("Entering AgentQuestion.unique().");
    const out = names.map((one) => String(one || '').trim()).filter(
      (one, i, all) => !!one && all.indexOf(one) === i);
    helpers.log.debug("Leaving AgentQuestion.unique(). " + out.length);
    return out;
  }

  /**
   * How many of these hosts hold this person's agents.
   *
   * @param agentId - the agent asked about, by its urn
   * @param ids - the hosts
   * @param principal - the person
   * @param seen - the hosts read for this question
   * @param written - hosts the agent was issued on, which may be gone
   * @returns the number of hosts with a hold in force
   */
  private heldAt(agentId: string, ids: string[], principal: string,
      seen: HostsRead, written: string[] = []): number {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.heldAt(). " + ids.length);
    let count = 0;
    for (const id of ids) {
      // A host the agent was issued on that is gone is asked by its id: a
      // hold that still names it holds. Any other unknown host refuses. A
      // host read is read once per question, for its classes too.
      let known: string;
      if (seen.has(String(id))) {
        known = String(seen.get(String(id)).host.id);
      } else {
        // Without its counters, which are read from every session it has.
        const got = this.deps.hosts().get(id, false);
        const gone = !!got && got.ok !== true &&
          written.indexOf(id) >= 0 &&
          this.deps.errorCodes.codeOf(got) === NO_HOST_CODE;
        if (!gone && (!got || got.ok !== true || !got.host)) {
          throw this.refusedBy(got, 'unreadable');
        }
        if (!gone) {
          seen.set(String(id), got);
        }
        known = gone ? id : String(got.host.id);
      }
      const answer = this.deps.holds().check({ agentId: agentId,
        userId: principal, hostId: known, hosts: [{ id: known }] });
      if (!answer || answer.ok !== true) {
        if (this.deps.errorCodes.codeOf(answer) !== HELD_CODE) {
          throw this.refusedBy(answer, 'unreadable');
        }
        count += 1;
      }
    }
    log.debug("Leaving AgentQuestion.heldAt(). " + count);
    return count;
  }

  // Whether an agent above the one that asks is marked as compromised. A
  // mark that cannot be read is not a "no".
  private markedAbove(urn: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.markedAbove().");
    let marked: boolean;
    try {
      marked = this.deps.risk().compromised(urn) === true;
    } catch (e) {
      log.debug("Caught in AgentQuestion.markedAbove(): " +
        ((e && (e as Error).message) || e));
      throw new Unanswered('risk-unknown', 'whether an agent above it is ' +
        'compromised could not be read');
    }
    log.debug("Leaving AgentQuestion.markedAbove(). " + marked);
    return marked;
  }

  // The OAuth clients an agent authenticates as now, or would again.
  // `null` is every status, a revoked one included.
  private static clientsIn(credentials: Json[],
      states: string[] | null = ['active']): string[] {
    helpers.log.debug("Entering AgentQuestion.clientsIn().");
    const out = credentials.filter((one) => one.kind === 'oauth-client' &&
      (!states || states.indexOf(one.status) >= 0))
      .map((one) => String(one.ref));
    helpers.log.debug("Leaving AgentQuestion.clientsIn(). " + out.length);
    return out;
  }

  /**
   * Every host a hold stops this agent at, whichever door it comes to: the
   * hosts `hosts()` asks about for a request that names none, and those of a
   * suspended credential, where the agent runs again once it is activated.
   * For a page and a list. Nothing is decided by it: `hosts()` counts an
   * active credential alone.
   *
   * @param agentId - the agent, by its id or its urn
   * @returns the ids of the hosts, or null when they could not be read
   */
  hostsOf(agentId: string): string[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.hostsOf().");
    let out: string[] | null = null;
    try {
      // A party is an agent by its urn only; a bare id would be nobody, and
      // so at no host.
      const urn = /^urn:/i.test(agentId) ? agentId : 'urn:uuid:' + agentId;
      const facts: Partial<AgentFacts> = { agentId: urn, parties: [] };
      const credentials = this.agent(facts).credentials;
      const at = this.platformHosts(credentials, STANDING).concat(
        ...AgentQuestion.clientsIn(credentials, STANDING)
          .map((one): string[] => this.deps.hosts().hostsOfClient(one)));
      out = Array.from(new Set(at.filter((one) => !!one)));
    } catch (e) {
      log.debug("Caught in AgentQuestion.hostsOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentQuestion.hostsOf(). " + (out && out.length));
    return out;
  }

  /**
   * Where an agent runs, credential by credential: each OAuth client and
   * each outside platform it has a credential of, active or suspended, and
   * the hosts registered for it. No host is an empty list, and not being
   * able to read them is null. For a page: nothing is decided by it.
   *
   * @param agentId - the agent, by its id
   * @returns the credentials and their hosts, or null
   */
  placesOf(agentId: string): Json[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.placesOf().");
    let out: Json[] | null = null;
    try {
      const hosts = this.deps.hosts();
      const facts: Partial<AgentFacts> = { agentId: 'urn:uuid:' + agentId,
        parties: [] };
      out = (this.agent(facts).credentials as Json[]).filter((one) =>
        STANDING.indexOf(one.status) >= 0 &&
        ['oauth-client', 'workload'].indexOf(one.kind) >= 0)
        .map((one: Json): Json => {
          const client = one.kind === 'oauth-client';
          const ids: string[] = client ? hosts.hostsOfClient(one.ref)
            : this.platformHosts([one], STANDING);
          return { credential: String(one.id), kind: String(one.kind),
            ref: String(client ? one.ref : one.issuer),
            hosts: ids.map((id) => hosts.get(id, false))
              .filter((got: Json) => got && got.ok === true)
              .map((got: Json) => ({ id: String(got.host.id),
                displayName: String(got.host.displayName || '') })) };
        });
    } catch (e) {
      log.debug("Caught in AgentQuestion.placesOf(): " +
        ((e && (e as Error).message) || e));
      out = null;
    }
    log.debug("Leaving AgentQuestion.placesOf(). " + (out && out.length));
    return out;
  }

  // Where an outside platform runs the agent: the host its registration names.
  // `states` is read twice, for the credential's status and the
  // registration's (`AgentPlatforms.hostFor()`): active only to act, active
  // and suspended to stand. `null` is every status, a revoked credential
  // included.
  private platformHosts(credentials: Json[],
      states: string[] | null = ['active']): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.platformHosts().");
    const known = credentials.filter((one) =>
      one.kind === 'workload' && (!states || states.indexOf(one.status) >= 0));
    const out = known.length ? known.map((one) => String(
      require('./agent_platforms').hostFor(one.issuer, one.tenant,
        states))) : [];
    log.debug("Leaving AgentQuestion.platformHosts(). " + out.length);
    return out;
  }

  // Which agents the client's names belong to, and whether the credential
  // that names the client may be used.
  private clients(asking: Asking, facts: Partial<AgentFacts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.clients().");
    const agents = this.deps.agents();
    facts.clientAgents = [];
    for (const name of asking.clientIds || []) {
      const blocked = asking.credentials ? agents.oauthClientBlock(name)
        : null;
      if (blocked) {
        throw this.refusedBy(blocked, 'other-client');
      }
      const owner = agents.agentForOauthClient(name);
      if (!owner || owner.ok !== true) {
        throw new Unanswered('other-client',
          'the client belongs to more than one agent');
      }
      if (owner.agentId) {
        facts.clientAgents.push(this.identity(owner.agentId));
      }
    }
    log.debug("Leaving AgentQuestion.clients().");
  }

  // The risk, the assessment that gives it, and the compromise mark. What an
  // agent nobody assessed counts as is `risk/agent_facts.ts`'s to say.
  private riskOf(facts: Partial<AgentFacts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.riskOf().");
    const risk = this.deps.risk();
    const answer = risk.evaluate({ subject: facts.agentId,
      own: facts.unassessedRisk, noted: facts.notedCompromised,
      relationshipId: facts.relationshipId || facts.basis,
      sessionId: facts.sessionId || facts.basis });
    const known = !!answer && answer.ok === true;
    facts.risk = known ? String(answer.level || '') : '';
    facts.assessmentId = known ? String(answer.assessmentId || '') : '';
    if (!facts.risk || typeof answer.compromised !== 'boolean') {
      throw new Unanswered('risk-unknown',
        'the risk of the agent could not be read');
    }
    facts.compromised = answer.compromised;
    log.debug("Leaving AgentQuestion.riskOf(). " + facts.risk);
  }

  // The execution session as it is stored.
  private sessionOf(id: string, rows: Json[],
      facts: Partial<AgentFacts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.sessionOf().");
    facts.sessionId = id;
    facts.session = null;
    if (id) {
      facts.session = this.deps.sessions().stored(id, rows);
      if (!facts.session) {
        throw new Unanswered('session-ended', 'there is no such session');
      }
    }
    log.debug("Leaving AgentQuestion.sessionOf(). " + !!facts.session);
  }

  /**
   * The workload credential this run rests on. A token that came from another
   * agent brings that agent's, and nothing the presenter shows replaces it.
   *
   * @param asking - the request
   * @param facts - `agentId` is read, `presented` filled in
   */
  private evidenceOf(asking: Asking, facts: Partial<AgentFacts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.evidenceOf().");
    const sessions = this.deps.sessions();
    const named = String(asking.sessionId || '');
    const onward = asking.fromSessionId || (named &&
      sessions.wentOn(named) ? named : '');
    const shown = asking.workload && !onward ? {
      agentId: facts.agentId, spiffeId: asking.workload.spiffeId }
      : (asking.sessionGuessed ? null : sessions.evidence(onward || named));
    facts.presented = shown && this.deps.agents().workload(shown.agentId,
      shown.spiffeId).ok === true ? [shown.spiffeId] : [];
    log.debug("Leaving AgentQuestion.evidenceOf(). " +
      facts.presented.length);
  }

  // Fills `facts` in, in the order a later fact needs an earlier one.
  private read(asking: Asking, facts: Partial<AgentFacts>): void {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.read().");
    let rows = asking.rows || [];
    if (!asking.rows && asking.relationshipId) {
      const got = this.deps.delegations().chainOf(asking.relationshipId);
      if (got.ok !== true) {
        throw this.refusedBy(got, 'direction');
      }
      rows = got.rows;
    }
    if (rows.length) {
      this.chain(rows, facts);
    }
    facts.agentId = facts.agentId || String((rows[0] && rows[0].delegate) ||
      '');
    if (asking.grants && rows.length) {
      facts.delegatorLifecycle = String(
        this.deps.agents().lifecycleOf(rows[0].delegator) || '');
    }
    if (asking.only === 'chain') {
      log.debug("Leaving AgentQuestion.read(). The chain.");
      return;
    }
    const evidence = asking.proposed ? this.proposed(asking.proposed, facts)
      : this.agent(facts);
    if (!rows.length) {
      // For itself: whose agent it is, is its owner.
      Object.assign(facts, { principal: facts.owner, delegator: '',
        relationshipId: '', depth: 0, chain: [], holders: [], standing: [],
        principalKind: facts.owner ? 'person' : '', approvalKind: 'none',
        hasUnattended: !asking.proposed &&
          this.deps.delegations().hadUnattended(facts.agentId) });
    }
    if (asking.only === 'agent') {
      log.debug("Leaving AgentQuestion.read(). The agent.");
      return;
    }
    const realm = this.limits(facts);
    this.sessionOf(String(asking.sessionId || ''), rows, facts);
    facts.unattended = rows.length > 0 &&
      (facts.grant === 'client_credentials' ||
       (!!facts.session && facts.session.unattended === true));
    if (rows.length) {
      this.evidenceOf(asking, facts);
    }
    this.clients(asking, facts);
    const seen: HostsRead = new Map();
    const own = this.hosts(evidence.credentials, asking, facts, seen);
    // The holds and the compromise marks above are asked for a use as well;
    // the classes of those agents' hosts are not (#3689).
    const upper = this.above(facts, seen);
    this.layered(facts, [own].concat(facts.leafOnly ? [] : upper), realm,
                 seen);
    this.riskOf(facts);
    facts.approvedFor = asking.approval || null;
    facts.approval = facts.approvalKind === 'none' ? 'not-required'
      : (facts.approvedFor ? 'approved' : 'required');
    log.debug("Leaving AgentQuestion.read().");
  }

  /**
   * Reads every register about one request.
   *
   * @param asking - the agent and what it acts on
   * @returns the facts, or why they could not be read
   */
  gather(asking: Asking): Gathered {
    const { log } = this.deps;
    log.debug("Entering AgentQuestion.gather().");
    const facts: Partial<AgentFacts> = {
      delegatorLifecycle: '',
      agentId: String(asking.agentId || ''), basis: 'itself',
      leafOnly: asking.leafOnly === true,
      door: String(asking.door || ''), grant: String(asking.grant || ''),
      audience: String(asking.audience || ''),
      semantics: asking.semantics || [],
      allowedSemantics: [], repeat: asking.repeat || null,
      credential: asking.credential, firstUse: asking.firstUse,
      unattended: false, hasUnattended: false, bySponsor: false,
      presented: [],
      chain: [], holders: [], parties: [], standing: [],
      forbidden: { operations: [], resources: [] }, classes: [] };
    let out: Gathered;
    try {
      this.read(asking, facts);
      facts.holders = (facts.holders || []).concat(asking.limits || []);
      const credentialHosts = facts.credentialHosts || [];
      delete facts.credentialHosts;
      out = { ok: true, facts: facts as AgentFacts,
              credentialHosts: credentialHosts };
    } catch (e) {
      delete facts.credentialHosts;
      log.debug("Caught in AgentQuestion.gather(): " +
        ((e && (e as Error).message) || e));
      out = { ok: false, facts: facts,
        reason: e instanceof Unanswered ? e.reason : 'unreadable',
        code: e instanceof Unanswered ? e.code : '',
        why: e instanceof Unanswered ? e.message : 'a register could not ' +
          'be read: ' + String((e && (e as Error).message) || e) };
    }
    log.debug("Leaving AgentQuestion.gather(). " + out.ok);
    return out;
  }
}

const shared = new AgentQuestion(AgentQuestion.defaultDeps());

/**
 * What this service knows about an agent's request (#3028).
 *
 * @namespace
 */
const api = {
  AgentQuestion: AgentQuestion,
  gather: (asking: Asking): Gathered => shared.gather(asking),
  hostsOf: (agentId: string): string[] | null => shared.hostsOf(agentId),
  placesOf: (agentId: string): Json[] | null => shared.placesOf(agentId),
  classesFor: (asking: ClassesAsking): Json[] | null =>
    shared.classesFor(asking)
};

export = api;
