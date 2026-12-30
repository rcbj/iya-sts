// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_supervision.ts — WHAT AN AGENT SUPERVISOR SEES AND DOES
// (#3271).
//
// `/portal/agent-supervision`, for a person in the group that
// `roles.agentSupervisorGroup` names, or whom an agent host names among its
// own supervisors (#3523). Three operations: what waits for somebody, one
// agent with its delegations and hosts, and one act.
//
// WHO MAY DO WHAT IS THE ACCESS-CONTROL POLICY'S, asked here for each act and
// again by the register that carries it out (`xacml/agent_admin_rules.ts`,
// the relation `supervisor`, which `agent_administration.ts` gathers for the
// one agent, delegation or hold asked about). `may` in an answer is the same
// question asked as a preview: it decides which buttons are drawn and
// nothing else.
//
// WHAT WAITS IS READ FROM INDEXES, a page at a time: agents by the word they
// are filed under (`Agents.waiting()`), and holds by their state. Nothing
// here walks a register, and so an agent is found by its id or by a person it
// belongs to, never by a part of its name.
//
// A HOST'S OWN SUPERVISORS SEE ITS AGENTS AND NO OTHER'S (#3523), and the
// realm's no longer see those of a host that names its own. `scopeOf()` says
// which is whose, from the hosts' index (the hosts that name somebody, and
// the hosts that name anybody). WHAT KEEPS A PAGE BOUNDED:
//   * somebody who is only a host's supervisor reads the index of what waits
//     under a word and runs through the clients and platforms of the hosts
//     they supervise (`Agents.waitingOn()`), at most `HOSTS_MAX` hosts, a
//     page of it; and the holds of those hosts, off the holds' own index;
//   * one of the realm's reads the realm's index a page at a time, as
//     before, and leaves out of the page an agent no host of it that they
//     supervise runs, which costs the page's own agents and their hosts. A
//     page may then hold fewer rows than `PER_PAGE`, and its counts are the
//     index's; holds at another's hosts are left out of the holds' index.
//     Where no host names supervisors nothing is left out and nothing more
//     is read.
//
// TWO AT ONCE. An act carries `seen`, a mark of the state its page was drawn
// from. The acts on one agent or one delegation are done one at a time in the
// whole service, each on what the one before it stored. Where the mark no
// longer fits, nothing is done and the answer says who did what, and when.
// Two who lift one hold are told apart by the hold's own claim.
//
// Requiring this file registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import HttpStatus = require('../common/http_status');
import PortalProperties = require('./properties');
import AgentDoor = require('../mgmt-api/agent_door');
import PortalAgentDoor = require('./portal_agent_door');

type Json = any;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;
type AccountOperation = import('../types/account-api').AccountOperation;

const PER_PAGE = 20;

/** The delegations of one agent an answer holds; the rest are counted. */
const DELEGATIONS_MAX = 200;

/** The hosts of one agent an answer holds. */
const HOSTS_MAX = 50;

/** What waits, in the order it is shown. */
const WAITING = Object.freeze(['quarantined', 'held', 'overdue',
  'suspended']);

const LOCK = 'agents.supervision';

const AGENT_ACTS = Object.freeze(['suspend', 'resume', 'quarantine',
  'releaseQuarantine', 'review']);

/** From where an act leads on; one that repeats itself is not offered. */
const FROM: Record<string, string[]> = {
  suspend: ['active', 'restricted'],
  resume: ['suspended'],
  quarantine: ['active', 'restricted', 'suspended'],
  releaseQuarantine: ['quarantined'],
  review: ['active', 'restricted', 'suspended']
};

/** An agent in one of these is not stopped as a whole. */
const RUNNING = Object.freeze(['active', 'restricted']);

const DELEGATION_ACTS = Object.freeze(['suspend', 'resume']);

const HOLD_ACTS = Object.freeze(['place', 'restore']);

const MOVED = 'Somebody changed this while you were looking at it. Nothing ' +
  'was done.';

const BUSY = 'Somebody else is changing this now. Send it again.';

const NO_ACT = 'That is not something a supervisor does here.';

const NOT_ONE: [string, string] = ['STS-AGENT-0886',
  'This is for Agent Supervisors.'];

const UNREAD = 'The agents could not be read. Ask again.';

const LIFTED = Object.freeze(['STS-AGENT-0466', 'STS-AGENT-0467']);
// The registration statuses an outside platform's agents stand on its host
// in: a suspended registration's agents are still listed there
// (`AgentPlatforms.hostFor()`).
const STANDING = ['active', 'suspended'];

interface SupervisionDeps {
  log: typeof helpers.log;
  errorCodes: Json;
  agents(): Json;
  governance(): Json;
  administration(): Json;
  delegations(): Json;
  authority(): Json;
  holds(): Json;
  hosts(): Json;
  hostsOf(id: string): string[] | null;
  /** Who supervises what (`agent_supervisors.ts`). */
  supervisors(): Json;
  /** The outside platforms (`agent_platforms.ts`). */
  platforms(): Json;
  audit(): Json;
  /** Runs an act while no other of the same name runs in the service. */
  alone(name: string, act: () => Json): Promise<Json>;
  wait(ms: number): Promise<void>;
}

/**
 * The supervision of a realm's agents, in the user portal (#3271).
 */
class PortalAgentSupervision {
  /**
   * @param deps - the registers, the policy's gatherer and the logger
   */
  constructor(private readonly deps: SupervisionDeps) {
    deps.log.debug("Entering PortalAgentSupervision.constructor().");
    deps.log.debug("Leaving PortalAgentSupervision.constructor().");
  }

  /**
   * The registers, each required when it is first asked.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): SupervisionDeps {
    helpers.log.debug("Entering PortalAgentSupervision.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentSupervision.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: require('../common/error_codes'),
      agents: (): Json => require('../common/agents'),
      governance: (): Json => require('../common/agent_governance'),
      administration: (): Json => require('../common/agent_administration'),
      delegations: (): Json => require('../common/agent_delegations'),
      authority: (): Json => require('../common/delegator_authority'),
      holds: (): Json => require('../common/agent_holds'),
      hosts: (): Json => require('../common/agent_hosts'),
      hostsOf: (id: string): string[] | null =>
        require('../common/agent_question').hostsOf(id),
      supervisors: (): Json => require('../common/agent_supervisors'),
      platforms: (): Json => require('../common/agent_platforms'),
      audit: (): Json => require('../common/audit'),
      alone: (name: string, act: () => Json): Promise<Json> =>
        require('../common/registration_lock').withLock(name,
          (lock: Json): Json => lock.caughtUp ? act() : { locked: 'store' },
          LOCK),
      wait: (ms: number): Promise<void> => new Promise((go) => {
        setTimeout(go, ms);
      })
    };
  }

  // -------------------------------------------------------------------------
  // WHAT AN ANSWER HOLDS.
  // -------------------------------------------------------------------------
  /**
   * The name in a DN, for a person who is shown another's.
   *
   * @param dn - the DN
   * @returns its first value, or the text
   */
  static nameIn(dn: string): string {
    helpers.log.debug("Entering PortalAgentSupervision.nameIn().");
    const found = /^[A-Za-z]+=((?:\\.|[^,\\+])+)/.exec(String(dn || ''));
    helpers.log.debug("Leaving PortalAgentSupervision.nameIn().");
    return found ? found[1].replace(/\\(.)/g, '$1') : String(dn || '');
  }

  /**
   * The mark of the state something is in.
   *
   * @param state - its state
   * @param at - when it came into it
   * @returns the mark
   */
  static markOf(state: string, at: string): string {
    helpers.log.debug("Entering PortalAgentSupervision.markOf().");
    helpers.log.debug("Leaving PortalAgentSupervision.markOf().");
    return String(state || '') + '@' + String(at || '');
  }

  // Asks the policy without doing anything.
  private may(person: Json, kind: string, id: string, act: string,
      facts: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.may(). " + act);
    const yes = !this.deps.administration().decide({ kind: kind, id: id,
      act: act, caller: person, relations: facts.relations,
      state: facts.state, preview: true });
    log.debug("Leaving PortalAgentSupervision.may(). " + yes);
    return yes;
  }

  /**
   * The credentials of an agent that are suspended. A resume of the agent
   * activates none of them.
   *
   * @param held - the agent
   * @returns `{ id, ref, by, at }` of each
   */
  private suspendedCredentials(held: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.suspendedCredentials().");
    const out = this.deps.agents().credentialViews(held)
      .filter((one: Json) => one.status === 'suspended')
      .map((one: Json) => {
        const last = one.history[one.history.length - 1] || {};
        return { id: one.id, ref: String(one.ref || ''),
          by: PortalAgentSupervision.nameIn(last.actor || ''),
          at: String(last.at || '') };
      });
    log.debug("Leaving PortalAgentSupervision.suspendedCredentials(). " +
      out.length);
    return out;
  }

  // The delegations to an agent that are not over, or those it passed on.
  private liveDelegations(id: string, passedOn?: boolean): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.liveDelegations().");
    const engine = this.deps.delegations();
    const read = passedOn ? engine.delegatesOf('urn:uuid:' + id)
      : engine.delegatorsOf('urn:uuid:' + id);
    if (!read || read.ok !== true) {
      throw new Error('the delegations of the agent could not be read');
    }
    const out = read.relationships.filter((row: Json) =>
      row.status !== 'revoked' &&
      !(Date.parse(row.expiresAt) <= Date.now()));
    log.debug("Leaving PortalAgentSupervision.liveDelegations(). " +
      out.length);
    return out;
  }

  /**
   * What of an agent is still suspended although the agent is not: its state
   * alone would say that all of it works.
   *
   * @param held - the agent
   * @param live - its delegations that are not over, where they were read
   * @returns the credentials, how many delegations to it, and the agents it
   *   passed one on to; all empty for an agent that is itself stopped
   */
  private stillSuspended(held: Json, live?: Json[]): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.stillSuspended().");
    const runs = RUNNING.indexOf(held.lifecycle) >= 0;
    const out = { credentials: runs ? this.suspendedCredentials(held) : [],
      delegations: runs ? (live || this.liveDelegations(held.identifier))
        .filter((row) => row.status === 'suspended').length : 0,
      passedOn: runs ? this.liveDelegations(held.identifier, true)
        .filter((row) => row.status === 'suspended')
        .map((row) => this.passedTo(row)) : [] };
    log.debug("Leaving PortalAgentSupervision.stillSuspended().");
    return out;
  }

  // The id of the agent a delegation was given to, or ''.
  private delegateOf(row: Json): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.delegateOf().");
    const party = this.deps.delegations().AgentDelegations
      .party(row.delegate);
    log.debug("Leaving PortalAgentSupervision.delegateOf().");
    return party && party.kind === 'agent'
      ? String(party.identity).slice('agent:'.length) : '';
  }

  // The agent a delegation was passed on to: its page resumes it.
  private passedTo(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.passedTo().");
    const id = this.delegateOf(row);
    const held = this.deps.agents().one(id);
    log.debug("Leaving PortalAgentSupervision.passedTo().");
    return { id: id, name: (held && held.displayName) || id };
  }

  // Who brings a suspended delegation back, where this person does not.
  private static resumedBy(state: string[]): string {
    helpers.log.debug("Entering PortalAgentSupervision.resumedBy().");
    const out = state.indexOf('sponsor-stands') < 0 ? 'sponsor'
      : (state.indexOf('suspended-in-portal') >= 0 ? 'delegator' : 'another');
    helpers.log.debug("Leaving PortalAgentSupervision.resumedBy(). " + out);
    return out;
  }

  // An agent as a row, and who put it in the state it is in.
  private rowOf(held: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.rowOf().");
    const rules = this.deps.governance();
    const change = this.deps.agents().Agents
      .changeView(held.lifecycleChange) || {};
    const review = rules.reviewOf(held.governance);
    log.debug("Leaving PortalAgentSupervision.rowOf().");
    return { kind: 'agent', id: held.identifier,
      name: held.displayName || held.identifier, state: held.lifecycle,
      by: PortalAgentSupervision.nameIn(change.actor || ''),
      at: change.at || '', reason: change.reason || '',
      owner: PortalAgentSupervision.nameIn(held.owner),
      sponsor: PortalAgentSupervision.nameIn(held.sponsor),
      reviewDue: rules.dueOf(review),
      seen: PortalAgentSupervision.markOf(held.lifecycle, change.at) };
  }

  // An instant as text. A hold's events count milliseconds, where an agent's
  // and a delegation's are written out already.
  private static when(at: string | number | undefined): string {
    helpers.log.debug("Entering PortalAgentSupervision.when().");
    helpers.log.debug("Leaving PortalAgentSupervision.when().");
    return typeof at === 'number' ? new Date(at).toISOString()
      : String(at || '');
  }

  // A hold as a row.
  private holdRow(person: Json, hold: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.holdRow().");
    const got = this.deps.hosts().get(hold.hostId, false);
    const last = (hold.events || [])[(hold.events || []).length - 1] || {};
    log.debug("Leaving PortalAgentSupervision.holdRow().");
    return { kind: 'hold', id: hold.id,
      name: PortalAgentSupervision.nameIn(hold.userId), state: hold.status,
      by: PortalAgentSupervision.nameIn(last.actor || ''),
      at: PortalAgentSupervision.when(last.at),
      reason: last.reason || '', host: hold.hostId,
      hostName: got && got.ok === true
        ? String(got.host.displayName || '') : '',
      mayRestore: hold.status === 'held' && this.may(person, 'agent-hold',
        hold.hostId, 'restore', this.holdFacts(person, hold)) };
  }

  // What the person is to a hold and to its host. A name the directory does
  // not answer for cannot be said to be somebody else's.
  private holdFacts(person: Json, hold: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.holdFacts().");
    const facts = this.deps.administration().objectFacts(person,
      'agent-hold', hold.hostId);
    let own = true;
    try {
      const rules = this.deps.governance();
      const on = this.deps.agents().person(hold.userId);
      own = rules.keyOf((on && on.dn) || hold.userId) ===
        rules.keyOf(person.dn);
    } catch (e) {
      log.debug("Caught in PortalAgentSupervision.holdFacts(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving PortalAgentSupervision.holdFacts(). " + own);
    return { relations: facts.relations.concat(own ? ['held-person'] : []),
             state: facts.state };
  }

  // -------------------------------------------------------------------------
  // THE THREE OPERATIONS.
  // -------------------------------------------------------------------------
  /**
   * What of the realm a person supervises (#3523): the hosts that name them,
   * whether they are the realm's, and the hosts whose own supervisors are
   * somebody else, each from the hosts' index.
   *
   * @param person - the caller, as the policy is asked about them
   * @returns `{ realm, hosts, except, refs }`: `refs` are the clients and
   *   platforms of `hosts`, read only for one who is not the realm's
   */
  scopeOf(person: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.scopeOf().");
    const supervisors = this.deps.supervisors();
    const named: string[] = supervisors.hostsSupervisedBy(person || {});
    const realm = !!person && person.realmSupervisor === true;
    const except = realm ? this.deps.hosts().withOwnSupervisors()
      .filter((one: string) => named.indexOf(one) < 0) : [];
    const hosts = named.slice(0, HOSTS_MAX);
    const out = { realm: realm, hosts: hosts, except: except,
      refs: realm ? [] : this.refsOf(hosts) };
    log.debug("Leaving PortalAgentSupervision.scopeOf(). " + realm + ' ' +
      hosts.length + ' ' + except.length);
    return out;
  }

  // What the agents of some hosts run through: each client of a host's
  // application and each outside platform registered to run there, as
  // `mgmt-api/agent_hosts_api.ts` lists the agents on one host.
  private refsOf(hosts: string[]): string[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.refsOf().");
    const out = new Set<string>();
    if (hosts.length) {
      const register = this.deps.hosts();
      const agents = this.deps.agents();
      const platforms = this.deps.platforms();
      const listed: Json[] = platforms.list();
      hosts.forEach((id) => {
        const got = register.get(id, false);
        if (!got || got.ok !== true) {
          return;
        }
        register.clientIdsOf(got.host).forEach((one: string) =>
          out.add(agents.clientRef(one)));
        listed.filter((one: Json) => one.host === id &&
          platforms.hostFor(one.issuer, one.tenantValue,
            STANDING) === id)
          .forEach((one: Json) => out.add(agents.platformRef(one.issuer,
            one.tenantValue)));
      });
    }
    log.debug("Leaving PortalAgentSupervision.refsOf(). " + out.size);
    return Array.from(out);
  }

  // The holds a scope reads: every held one but those at another's hosts, or
  // those at the hosts somebody supervises.
  private static heldIn(scope: Json): Json {
    helpers.log.debug("Entering PortalAgentSupervision.heldIn().");
    helpers.log.debug("Leaving PortalAgentSupervision.heldIn().");
    return { hosts: scope.realm ? null : scope.hosts, userId: '',
      state: 'held', exceptHosts: scope.realm ? scope.except : [] };
  }

  // A page of the agents that wait under a word, in a scope.
  private waitingIn(person: Json, scope: Json, word: string, from: number,
      per: number): { rows: Json[], total: number } {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.waitingIn(). " + word);
    const agents = this.deps.agents();
    let out: { rows: Json[], total: number };
    if (!scope.realm) {
      out = agents.waitingOn(word, scope.refs, from, per);
    } else {
      out = agents.waiting(word, from, per);
      if (scope.except.length) {
        out = { total: out.total, rows: out.rows.filter((one: Json) =>
          this.supervises(person, one.identifier)) };
      }
    }
    log.debug("Leaving PortalAgentSupervision.waitingIn(). " + out.total);
    return out;
  }

  // Whether the person supervises one agent, as the policy is told it.
  private supervises(person: Json, id: string): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.supervises().");
    const yes = this.deps.administration().supervision(person, 'agent',
      id).length > 0;
    log.debug("Leaving PortalAgentSupervision.supervises(). " + yes);
    return yes;
  }

  /**
   * How many there are of each kind, of what the person supervises.
   *
   * @param person - the caller, as the policy is asked about them
   * @param scope - `scopeOf()`'s, where it was read already
   * @returns `{ show, count }` of each, in the order of the page
   */
  waiting(person: Json, scope?: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.waiting().");
    const where = scope || this.scopeOf(person);
    const out = WAITING.map((word) => ({ show: word,
      count: word === 'held' ? this.deps.holds()
        .list(PortalAgentSupervision.heldIn(where), 0, 1).total
        : (where.realm ? this.deps.agents().waiting(word, 0, 1).total
          : this.deps.agents().waitingOn(word, where.refs, 0, 1).total) }));
    log.debug("Leaving PortalAgentSupervision.waiting().");
    return out;
  }

  /**
   * What waits for somebody, one kind at a time, or the agents of a person.
   *
   * @param person - the caller, as the policy is asked about them
   * @param query - `show`, one of the kinds; `find`, a person or an agent's
   *   id; and `page`
   * @returns the view
   */
  view(person: Json, query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.view().");
    const asked = query || {};
    const holds = this.deps.holds();
    const scope = this.scopeOf(person);
    const held = PortalAgentSupervision.heldIn(scope);
    const counts: Record<string, number> = {};
    const waiting = this.waiting(person, scope);
    waiting.forEach(function (one) {
      counts[one.show] = one.count;
    });
    const find = String(asked.find || '').trim();
    // The first thing that waits, where nothing was chosen.
    const show = find ? 'found' : (WAITING.indexOf(asked.show) >= 0
      ? asked.show : (WAITING.find((word) => counts[word] > 0) ||
        WAITING[0]));
    const found: Json[] = find ? this.found(find).filter((one: Json) =>
      this.supervises(person, one.identifier)) : [];
    const total = find ? found.length : counts[show];
    const pages = Math.max(1, Math.ceil(total / PER_PAGE));
    const wanted = Math.floor(Number(asked.page));
    const at = Math.min(pages, wanted >= 1 ? wanted : 1);
    const from = (at - 1) * PER_PAGE;
    let rows: Json[] = [];
    if (show === 'held') {
      rows = holds.list(held, from, PER_PAGE).holds
        .map((one: Json) => this.holdRow(person, one));
    } else {
      rows = (find ? found.slice(from, from + PER_PAGE)
        : this.waitingIn(person, scope, show, from, PER_PAGE).rows)
        .map((one: Json) => Object.assign(this.rowOf(one),
          { stillSuspended: this.stillSuspended(one) }));
    }
    log.debug("Leaving PortalAgentSupervision.view(). " + total);
    return { kind: 'supervision', show: show, find: find,
      waiting: waiting, rows: rows,
      paging: { page: at, pages: pages, per: PER_PAGE, total: total } };
  }

  // The agents a text names: one by its id, or those of a person.
  private found(text: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.found().");
    const agents = this.deps.agents();
    const one = agents.one(text.replace(/^urn:uuid:/i, ''));
    const who = one ? null : agents.person(text);
    const key = who && who.dn ? this.deps.governance().keyOf(who.dn) : '';
    const all = new Map<string, Json>();
    (one ? [one] : (key ? agents.stewardedBy([key])
      .concat(agents.holders('sponsor', key)) : []))
      .forEach((held: Json) => all.set(held.identifier, held));
    log.debug("Leaving PortalAgentSupervision.found(). " + all.size);
    return Array.from(all.values());
  }

  /**
   * One agent, what acts for whom through it, and what this person may do.
   *
   * @param person - the caller, as the policy is asked about them
   * @param id - the agent
   * @returns the view, or null for no such agent
   */
  one(person: Json, id: string): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.one().");
    const held = this.deps.agents().one(id);
    if (!held) {
      log.debug("Leaving PortalAgentSupervision.one(). None.");
      return null;
    }
    const facts = this.deps.administration().objectFacts(person, 'agent',
                                                         id);
    const may: Record<string, boolean> = {};
    AGENT_ACTS.forEach((act) => {
      may[act] = FROM[act].indexOf(held.lifecycle) >= 0 &&
        this.may(person, 'agent', id, act, facts);
    });
    const live = this.liveDelegations(id);
    const hosts = this.deps.hostsOf(id);
    if (hosts === null) {
      throw new Error('the hosts of the agent could not be read');
    }
    const out = { kind: 'agent', agent: Object.assign(this.rowOf(held),
      { purpose: held.purpose || '',
        stillSuspended: this.stillSuspended(held, live) }), may: may,
    // Theirs in some way: what they stop, somebody else lets go on. That
    // they supervise it is not that (#3523).
    own: facts.relations.some((one: string) => one !== 'supervisor'),
    delegations: live.slice(0, DELEGATIONS_MAX).map((row: Json) => {
      const about = this.delegationFacts(person, row);
      const mayResume = row.status === 'suspended' && this.may(person,
        'agent-delegation', row.id, 'resume', about);
      return { id: row.id,
        delegator: PortalAgentSupervision.nameIn(row.delegator),
        status: row.status, operations: row.operations || [],
        audiences: row.audiences || [],
        seen: this.delegationMark(row),
        maySuspend: row.status === 'active' && this.may(person,
          'agent-delegation', row.id, 'suspend', about),
        mayResume: mayResume,
        resumedBy: row.status !== 'suspended' ? '' : (mayResume ? 'you'
          : PortalAgentSupervision.resumedBy(about.state)) };
    }),
    delegationsTotal: live.length,
    hosts: hosts.slice(0, HOSTS_MAX).map((host: string) => {
      const got = this.deps.hosts().get(host, false);
      return { id: host, name: got && got.ok === true
        ? String(got.host.displayName || host) : host,
      mayPlace: this.may(person, 'agent-hold', host, 'place',
        this.deps.administration().objectFacts(person, 'agent-hold',
                                                host)) };
    }) };
    log.debug("Leaving PortalAgentSupervision.one().");
    return out;
  }

  private delegationMark(row: Json): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.delegationMark().");
    const history = row.history || [];
    log.debug("Leaving PortalAgentSupervision.delegationMark().");
    return PortalAgentSupervision.markOf(row.status,
      String((history[history.length - 1] || {}).at || ''));
  }

  // What the person is to a delegation and to its agent, and what a resume
  // of it depends on.
  private delegationFacts(person: Json, row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.delegationFacts().");
    const engine = this.deps.delegations();
    const administration = this.deps.administration();
    const agent = this.delegateOf(row);
    const from = this.deps.agents().person(String(row.delegator || ''));
    const sponsor = engine.AgentDelegations.party(row.sponsor);
    const state = [String(row.status)];
    if (engine.suspendedThrough(row) === 'portal') {
      state.push('suspended-in-portal');
    }
    if (sponsor && this.deps.authority().holding(sponsor, [], [])
      .stands === true) {
      state.push('sponsor-stands');
    }
    const relations = administration.relations(person, {
      delegator: (from && from.dn) || row.delegator, sponsor: row.sponsor })
      .concat(administration.objectFacts(person, 'agent', agent).relations);
    log.debug("Leaving PortalAgentSupervision.delegationFacts().");
    return { relations: Array.from(new Set(relations)), state: state };
  }

  // -------------------------------------------------------------------------
  // ONE ACT.
  // -------------------------------------------------------------------------
  private refused(code: string, sentence: string, more: Json = {}): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentSupervision.refused(). " + code);
    const out = Object.assign({ ok: false, errors: [sentence] }, more);
    errorCodes.mark(out, code);
    log.debug("Leaving PortalAgentSupervision.refused().");
    return out;
  }

  // Nothing was done, and what somebody else did.
  private moved(state: string, by: string, at: string | number): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.moved().");
    log.debug("Leaving PortalAgentSupervision.moved().");
    return this.refused('STS-AGENT-0882', MOVED, { changed: { state: state,
      by: PortalAgentSupervision.nameIn(by),
      at: PortalAgentSupervision.when(at) } });
  }

  // A review's answers, each sent as `<answer>:<delegation>`.
  private answers(body: Json): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.answers().");
    log.debug("Leaving PortalAgentSupervision.answers().");
    return ([] as Json[]).concat(body.delegations || []).map(
      (one: Json): Json => {
        const at = String(one).indexOf(':');
        return { answer: String(one).slice(0, Math.max(0, at)),
                 id: String(one).slice(at + 1) };
      });
  }

  private onAgent(person: Json, body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.onAgent(). " + body.act);
    const agents = this.deps.agents();
    const held = agents.one(String(body.id));
    const change = held ? agents.Agents.changeView(held.lifecycleChange) ||
      {} : {};
    const out = held && PortalAgentSupervision.markOf(held.lifecycle,
      change.at) !== String(body.seen || '')
      ? this.moved(held.lifecycle, change.actor || '', change.at || '')
      : agents.act(body.act, { id: String(body.id),
        reason: AgentDoor.reasonOf(body) || undefined, answer: body.answer,
        note: AgentDoor.reasonOf(body) || '',
        delegations: this.answers(body) }, person);
    log.debug("Leaving PortalAgentSupervision.onAgent().");
    return out;
  }

  private onDelegation(person: Json, body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.onDelegation(). " + body.act);
    const engine = this.deps.delegations();
    const read = engine.read(String(body.id));
    if (!read || read.ok !== true) {
      log.debug("Leaving PortalAgentSupervision.onDelegation(). None.");
      return read;
    }
    const row = read.relationship;
    const barred = this.deps.administration().decide(Object.assign({
      kind: 'agent-delegation', id: row.id, act: body.act, caller: person },
    this.delegationFacts(person, row)));
    const last = (row.history || [])[(row.history || []).length - 1] || {};
    const out = barred || (this.delegationMark(row) !==
      String(body.seen || '') ? this.moved(row.status, last.actor || '',
        last.at || '') : engine[body.act](row.id,
        { actor: person.name, through: 'supervision' }));
    log.debug("Leaving PortalAgentSupervision.onDelegation().");
    return out;
  }

  private async onHold(person: Json, body: Json): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentSupervision.onHold(). " + body.act);
    const holds = this.deps.holds();
    const restore = body.act === 'restore';
    const got = restore ? holds.get(String(body.id)) : null;
    if (restore && (!got || got.ok !== true)) {
      log.debug("Leaving PortalAgentSupervision.onHold(). None.");
      return got;
    }
    const host = String(restore ? got.hold.hostId : body.host || '')
      .trim().toLowerCase();
    const who = restore ? null
      : this.deps.agents().person(String(body.person || '').trim());
    const barred = this.deps.administration().decide(Object.assign({
      kind: 'agent-hold', id: host, act: body.act, caller: person },
    restore ? this.holdFacts(person, got.hold)
      : this.deps.administration().objectFacts(person, 'agent-hold', host)));
    let out = barred;
    if (!out && !restore && !(who && who.kind === 'person')) {
      out = this.refused('STS-AGENT-0312', 'No such user.');
    }
    if (!out) {
      const known = this.deps.hosts().get(host, false);
      const hosts = known && known.ok === true ? [{ id: known.host.id }] : [];
      const reason = AgentDoor.reasonOf(body);
      out = await (restore ? holds.restore({ holdId: got.hold.id,
        hosts: hosts, reason: reason }, person.name) : holds.place({
        userId: who.dn, hostId: host, hosts: hosts, reason: reason },
      person.name));
      if (restore && out.ok !== true &&
          LIFTED.indexOf(errorCodes.codeOf(out)) >= 0) {
        const now = holds.get(got.hold.id);
        const events = (now && now.ok === true && now.hold.events) || [];
        const last = events[events.length - 1] || {};
        out = this.moved(now && now.ok === true ? now.hold.status : '',
                         last.actor || '', last.at || '');
      }
    }
    log.debug("Leaving PortalAgentSupervision.onHold().");
    return out;
  }

  // One act on one thing at a time. The later one waits for the other to end,
  // and then sees what it did.
  private async inTurn(name: string, act: () => Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.inTurn().");
    let out = await this.deps.alone(name, act);
    for (let i = 1; i < PortalProperties.TURN_TRIES && out &&
         out.locked === 'busy'; i += 1) {
      await this.deps.wait(PortalProperties.TURN_WAIT_MS);
      out = await this.deps.alone(name, act);
    }
    if (out && out.locked) {
      out = out.locked === 'busy' ? this.refused('STS-AGENT-0884', BUSY)
        : this.refused('STS-AGENT-0885', UNREAD);
    }
    log.debug("Leaving PortalAgentSupervision.inTurn().");
    return out;
  }

  /**
   * Does one act. The policy decides it; what it was done to is judged as
   * it is now.
   *
   * @param person - the caller, as the policy is asked about them
   * @param body - `on`, `agent`, `delegation` or `hold`; `act`; `id`, or
   *   `person` and `host` for a hold that is placed; `seen`; and `reason`
   * @returns `{ ok: true }`, or the refusal, with `changed` where somebody
   *   else was first
   */
  async act(person: Json, body: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.act(). " + body.on);
    const acts = ({ agent: AGENT_ACTS, delegation: DELEGATION_ACTS,
                    hold: HOLD_ACTS } as Json)[String(body.on)] || [];
    let out: Json;
    if (acts.indexOf(body.act) < 0) {
      out = this.refused('STS-AGENT-0883', NO_ACT);
    } else if (AgentDoor.reasonOf(body) === null) {
      out = this.refused('STS-AGENT-0742', AgentDoor.REASON);
    } else if (body.on === 'hold') {
      out = await this.onHold(person, body);
    } else {
      out = await this.inTurn(body.on + ':' + String(body.id),
        () => body.on === 'agent' ? this.onAgent(person, body)
          : this.onDelegation(person, body));
    }
    if (out && out.ok === true) {
      this.recorded(person.name, body, out);
    }
    log.debug("Leaving PortalAgentSupervision.act(). " + !!(out && out.ok));
    return out;
  }

  // The audit row that says a supervisor did it, beside the register's own.
  private recorded(actor: string, body: Json, result: Json): void {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.recorded().");
    this.deps.audit().audit({ action: 'agent.supervision', actor: actor,
      outcome: 'success', protocol: 'User portal', channel: 'portal',
      target: String((result.hold && result.hold.id) || body.id || ''),
      summary: 'An Agent Supervisor acted: ' + body.act + ' on ' +
        (body.on === 'agent' ? 'an agent' : 'a ' + body.on),
      detail: { on: body.on, act: body.act, as: 'AGENT_SUPERVISOR',
        reason: AgentDoor.reasonOf(body) || '',
        answer: body.act === 'review' ? String(body.answer || '') : '' } });
    log.debug("Leaving PortalAgentSupervision.recorded().");
  }

  // Whether this person reads agents here. The refusal is sent already.
  private admitted(ctx: AccountContext, res: Json, person: Json,
      id: string): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSupervision.admitted().");
    // Not an owner's door: the pages of what is theirs are others. Only
    // whether they supervise it is told (#3523): the pages themselves for no
    // id, and that one agent for one.
    const yes = PortalAgentDoor.admit(ctx, res, { kind: 'agent', id: id,
      act: 'read', caller: person,
      relations: this.deps.administration().supervision(person, 'agent', id),
      state: [],
      codes: { 'not-theirs': NOT_ONE, 'needs-write': NOT_ONE } });
    log.debug("Leaving PortalAgentSupervision.admitted(). " + yes);
    return yes;
  }

  // One request, a register that throws being a refusal and not a fault.
  private async answered(ctx: AccountContext, res: Json,
      work: () => Promise<unknown> | unknown): Promise<unknown> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentSupervision.answered().");
    let out: unknown;
    try {
      out = await work();
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0885') + 'agents: a ' +
        'supervisor\'s request could not be carried out: ' +
        ((e && (e as Error).message) || e));
      out = ctx.refuse(res, HttpStatus.SERVICE_UNAVAILABLE,
        'STS-AGENT-0885', UNREAD);
    }
    log.debug("Leaving PortalAgentSupervision.answered().");
    return out;
  }

  private async handle(ctx: AccountContext, res: Json,
      caller: AccountCaller | null, body: Json): Promise<unknown> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentSupervision.handle().");
    const person = PortalAgentDoor.who(caller);
    if (!this.admitted(ctx, res, person, '')) {
      log.debug("Leaving PortalAgentSupervision.handle(). Not admitted.");
      return undefined;
    }
    const said = ctx.translatorFor(person.name);
    const result = await this.act(person, body);
    if (!result || result.ok !== true) {
      const code = errorCodes.codeOf(result || {}) || 'STS-AGENT-0885';
      const changed = result && result.changed;
      log.debug("Leaving PortalAgentSupervision.handle(). " + code);
      return ctx.refuse(res, STATUS[code] || HttpStatus.BAD_REQUEST, code,
        (result && result.errors) || [UNREAD],
        changed ? { changed: changed } : undefined);
    }
    log.debug("Leaving PortalAgentSupervision.handle().");
    return ctx.json(res, 200, { ok: true,
      message: said.text('portalAgents.supervision.done') });
  }

  /**
   * The operations, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentSupervision.accountOperations().");
    const at = '/agent-supervision';
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + at,
        operationId: 'getAgentSupervision', tag: 'Agent supervision',
        access: 'person', mirrors: 'GET ' + ctx.PORTAL + at,
        query: ModelZod.query('account', 'getAgentSupervision'),
        handler: function (_req, res, caller, input): unknown {
          const person = PortalAgentDoor.who(caller);
          return self.answered(ctx, res, () =>
            self.admitted(ctx, res, person, '') ? ctx.json(res, 200,
              self.view(person, (input && input.query) || {})) : undefined);
        } },
      { method: 'GET', path: ctx.BASE + at + '/agent',
        operationId: 'getSupervisedAgent', tag: 'Agent supervision',
        access: 'person', mirrors: 'GET ' + ctx.PORTAL + at + '/agent',
        query: ModelZod.query('account', 'getSupervisedAgent'),
        handler: function (_req, res, caller, input): unknown {
          const person = PortalAgentDoor.who(caller);
          const id = String(((input && input.query) || {}).id || '');
          return self.answered(ctx, res, function (): unknown {
            if (!self.admitted(ctx, res, person, id)) {
              return undefined;
            }
            const view = self.one(person, id);
            return view ? ctx.json(res, 200, view) : ctx.refuse(res,
              HttpStatus.NOT_FOUND, 'STS-AGENT-0005', 'No such agent.');
          });
        } },
      { method: 'POST', path: ctx.BASE + at,
        operationId: 'superviseAgent', tag: 'Agent supervision',
        access: 'person', mirrors: 'POST ' + ctx.PORTAL + at,
        body: ModelZod.body('account', 'superviseAgent'),
        recentAuthRefused: true,
        // What lets an agent act again; stopping one is never waited for.
        recentAuthFor: function (body): boolean {
          const act = String((body || {}).act || '');
          return ['resume', 'releaseQuarantine', 'restore'].indexOf(act) >= 0 ||
            (act === 'review' && ((body || {}).answer === 'confirm' ||
              ([] as Json[]).concat((body || {}).delegations || [])
                .some((one: Json) => /^confirm:/.test(String(one)))));
        },
        handler: function (_req, res, caller, input): unknown {
          return self.answered(ctx, res, () =>
            self.handle(ctx, res, caller, input.body));
        } }
    ];
    log.debug("Leaving PortalAgentSupervision.accountOperations().");
    return rows;
  }
}

/** What a refusal is answered with; anything else is a 400. */
const STATUS: Record<string, number> = Object.freeze({
  'STS-AGENT-0005': HttpStatus.NOT_FOUND,
  'STS-AGENT-0411': HttpStatus.NOT_FOUND,
  'STS-AGENT-0071': HttpStatus.FORBIDDEN,
  'STS-AGENT-0413': HttpStatus.FORBIDDEN,
  'STS-AGENT-0471': HttpStatus.FORBIDDEN,
  'STS-AGENT-0518': HttpStatus.FORBIDDEN,
  'STS-AGENT-0519': HttpStatus.FORBIDDEN,
  'STS-AGENT-0720': HttpStatus.FORBIDDEN,
  'STS-AGENT-0880': HttpStatus.FORBIDDEN,
  'STS-AGENT-0882': HttpStatus.CONFLICT,
  'STS-AGENT-0884': HttpStatus.CONFLICT,
  'STS-AGENT-0723': HttpStatus.CONFLICT,
  'STS-AGENT-0468': HttpStatus.SERVICE_UNAVAILABLE,
  'STS-AGENT-0885': HttpStatus.SERVICE_UNAVAILABLE });

const slot = new InstanceSlot<PortalAgentSupervision>(
  'portal/portal_agent_supervision',
  () => new PortalAgentSupervision(PortalAgentSupervision.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The supervision of a realm's agents, in the user portal (#3271).
 * @namespace
 */
export = {
  PortalAgentSupervision: PortalAgentSupervision,
  installInstance: (instance: PortalAgentSupervision): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  waiting: slot.forward('waiting'),
  accountOperations: slot.forward('accountOperations')
};
