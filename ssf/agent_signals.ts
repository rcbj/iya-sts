// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf/agent_signals.ts
//
// ===========================================================================
// WHAT HAPPENS TO AN AI AGENT, AS SHARED SIGNALS EVENTS (#3028, section 16).
//
// A register that changed something about an agent calls `emit()` once the
// change is stored, and this file says which event that is and whom it is
// about. The TRANSMITTER is `ssf.ts`, the one every other CAEP and RISC event
// of this service leaves by: the realm's streams, their subjects, their
// queues, their retries. Nothing is queued, kept or retried here.
//
// **A SIGNAL DECIDES NOTHING.** The registers are read again at every token
// use and every evaluation, so an event nobody received, or no stream took,
// leaves the next use refused all the same. That is also why a failure here
// is logged and never undoes, or refuses, the act it was about.
//
// A CAEP TYPE WHERE ONE FITS: a credential's life is `credential-change`, an
// execution session's end is `session-revoked`, a risk level is
// `risk-level-change`, and each is held to `caep.autoEmitTypes` like the
// same act of a person's. The rest are this service's own types
// (`models/ssf/ssf_events.tsp`, `agent-*`).
//
// THE SUBJECT is complex: `agent`, a `uri` holding the agent's `urn:uuid:`,
// with the execution session where there is one. A hold is about a person on
// an agent host, so its members are `user` and `agent_host`.
//
// WHOSE APPLICATION HEARS: `covers()`, which `application_sessions.ts` asks
// for an application's own stream, as it asks about a person's sessions. An
// application hears about an agent when it is the agent's own client, or is
// what a delegation to that agent is for; and about a hold when it is that
// host's client, or what a delegation of that person is for.
//
// A library: it registers no route. `ssf.ts` and the registers are required
// when an event arrives, so no caller of this file loads them early, and an
// event is sent whether or not anything has loaded them before.
// ===========================================================================

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import SsfProperties = require('./properties');

type Json = any;

/** What a register says happened. */
interface AgentEvent {
  // One of `AgentSignals.TYPES`.
  type: string;
  // What it happened to: the agent, or the delegation, hold or approval.
  subject: string;
  // The agent, where `subject` is not it: its `urn:uuid:`, DN or bare id.
  agent?: string;
  [member: string]: unknown;
}

interface AgentSignalsDeps {
  log: typeof helpers.log;
  errorCodes: { tag(code: string): string };
  subjectForName(name: string): string;
  nameForSubject(sub: string): string;
  // Each required when an event arrives.
  ssf(): Json;
  caep(): Json;
  subjects(): Json;
  delegations(): Json;
  agents(): Json;
  hosts(): Json;
  applicationOf(target: string): string;
  // A person's DN or name as `{ dn, username }`, or null.
  person(name: string): Json;
  // A DN, a URN or a bare id of an agent as its uuid, or ''.
  agentId(value: string): string;
}

/** What one type is sent as. */
interface Told {
  // A CAEP type and the act of `caep.autoEmitTypes` that lets it go, or one
  // of this service's own types, which no act holds back.
  caep?: string;
  act?: string;
  own?: string;
  values(event: AgentEvent): Json;
  reason?: string;
}

const URN = 'urn:uuid:';

// A credential's kind here, as the type CAEP section 3.3.1 names one, where
// it names one. Any other kind is sent under its own name, which the section
// allows between parties that agreed on it.
const CREDENTIAL_TYPES: Record<string, string> = {
  certificate: 'x509'
};

const credential = function (change: string, verb: string): Told {
  helpers.log.debug("Entering credential(). " + change);
  helpers.log.debug("Leaving credential().");
  return { caep: 'credential-change', act: 'credential',
           reason: 'A credential of an AI agent was ' + verb + '.',
           values: (event) => ({ change_type: change,
             credential_type: CREDENTIAL_TYPES[String(event.kind)] ||
                              String(event.kind || 'app') }) };
};

const delegation = function (change: string): Told {
  helpers.log.debug("Entering delegation(). " + change);
  helpers.log.debug("Leaving delegation().");
  return { own: 'agent-delegation-changed',
           values: (event) => ({ delegation_id: event.subject,
                                 change: change }) };
};

const hold = function (change: string): Told {
  helpers.log.debug("Entering hold(). " + change);
  helpers.log.debug("Leaving hold().");
  return { own: 'agent-hold-changed',
           values: (event) => ({ hold_id: event.holdId, change: change }) };
};

// EVERY ONE IS CAUSED BY A REGISTER'S OWN ACT, and
// `tests/protocol/sts_agent_signals.js` causes each through its door.
const TOLD: Record<string, Told> = {
  'credential-issued': credential('create', 'issued'),
  'credential-rotated': credential('update', 'rotated'),
  'credential-activated': credential('update', 'activated'),
  'credential-suspended': credential('update', 'suspended'),
  'credential-revoked': credential('revoke', 'revoked'),
  'session-ended': { caep: 'session-revoked', act: 'revoked',
    reason: 'An execution session of an AI agent ended.',
    values: () => ({}) },
  'risk-level': { caep: 'risk-level-change', act: 'risk',
    reason: 'The risk level of an AI agent changed.',
    // CAEP section 3.8 names no agent among its principals and lets the
    // parties agree on others.
    values: (event) => ({ principal: 'AGENT', current_level: event.current,
      previous_level: event.previous, risk_reason: event.reason }) },
  'agent-status': { own: 'agent-status-changed',
    values: (event) => ({ current_status: event.current,
                          previous_status: event.previous }) },
  'agent-owner': { own: 'agent-ownership-changed',
    values: () => ({ role: 'owner' }) },
  'agent-sponsor': { own: 'agent-ownership-changed',
    values: () => ({ role: 'sponsor' }) },
  'delegation-created': delegation('granted'),
  'delegation-suspended': delegation('suspended'),
  'delegation-resumed': delegation('resumed'),
  'delegation-revoked': delegation('revoked'),
  'hold-placed': hold('placed'),
  'hold-restored': hold('restored'),
  'approval-revoked': { own: 'agent-approval-revoked',
    values: (event) => ({ approval_id: event.subject }) },
  'runtime-compromise': { own: 'agent-runtime-compromised',
    values: () => ({}) }
};

/**
 * Turns what a register did to an agent into a Shared Signals event and
 * hands it to the service's transmitter.
 */
class AgentSignals {
  /**
   * The names `emit()` takes.
   */
  static readonly TYPES = Object.freeze(Object.keys(TOLD));

  // subject key -> the applications it concerns, for the rest of this turn:
  // one event is offered to every stream of the realm.
  private concerned: Map<string, Set<string>> = new Map();

  /**
   * @param deps - the logger, and what is required when an event arrives
   */
  constructor(private readonly deps: AgentSignalsDeps) {
    deps.log.debug("Entering AgentSignals.constructor().");
    deps.log.debug("Leaving AgentSignals.constructor().");
  }

  /**
   * The real modules, each behind a loader.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): AgentSignalsDeps {
    helpers.log.debug("Entering AgentSignals.defaultDeps().");
    helpers.log.debug("Leaving AgentSignals.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      subjectForName: helpers.subjectForName,
      nameForSubject: helpers.nameForSubject,
      ssf: () => require('./ssf'),
      caep: () => require('./caep'),
      subjects: () => require('./ssf_subjects'),
      delegations: () => require('../common/agent_delegations'),
      agents: () => require('../common/agents'),
      hosts: () => require('../common/agent_hosts'),
      applicationOf: (target) =>
        require('../common/delegator_authority').applicationOf(target),
      person: (name) => {
        const facts = require('../common/credentials')
          .delegationFactsFor(name);
        return facts && facts.found && facts.person === true ? facts : null;
      },
      agentId: (value) => {
        const index = require('../common/agent_delegation_index');
        const text = String(value || '').trim();
        const party = index.party(text) || index.party(URN + text);
        return party && party.kind === 'agent' &&
          party.identity.indexOf('agent:') === 0
          ? party.identity.slice('agent:'.length) : '';
      }
    };
  }

  /**
   * Whom an event is about: the agent and its execution session, or for a
   * hold the person and the agent host.
   *
   * @param event - what happened
   * @returns the complex subject, or null when it names nobody
   */
  subjectOf(event: AgentEvent): Json {
    const { log } = this.deps;
    log.debug("Entering AgentSignals.subjectOf(). " + event.type);
    const subjects = this.deps.subjects();
    if (event.type === 'hold-placed' || event.type === 'hold-restored') {
      const person = this.deps.person(String(event.subject || ''));
      const sub = person
        ? String(this.deps.subjectForName(person.username) || '') : '';
      log.debug("Leaving AgentSignals.subjectOf(). A hold.");
      return sub && event.hostId ? subjects.complexSubject({
        user: { format: 'iss_sub', iss: this.deps.ssf().issuerFor(null),
                sub: sub },
        agent_host: { format: 'opaque', id: String(event.hostId) } }) : null;
    }
    const id = this.deps.agentId(String(event.agent || event.subject || ''));
    log.debug("Leaving AgentSignals.subjectOf(). " + !!id);
    return id ? subjects.complexSubject({
      agent: { format: 'uri', uri: URN + id },
      session: event.session
        ? { format: 'opaque', id: String(event.session) } : null }) : null;
  }

  /**
   * Sends one event to the realm's streams that take it. The change it is
   * about is already stored.
   *
   * @param event - what happened
   * @returns a promise of the transmitter's `{ sent, streams, why }`; it
   *   never rejects
   */
  async announce(event: AgentEvent): Promise<Json> {
    const { log, errorCodes } = this.deps;
    const type = String((event && event.type) || '');
    log.debug("Entering AgentSignals.announce(). " + type);
    try {
      const told = Object.prototype.hasOwnProperty.call(TOLD, type)
        ? TOLD[type] : null;
      if (!told) {
        throw new Error('there is no such event type');
      }
      if (told.act &&
          this.deps.caep().autoEmitActs().indexOf(told.act) < 0) {
        log.debug("Leaving AgentSignals.announce(). Not an emitted act.");
        return { sent: 0, streams: 0, why: 'not emitted' };
      }
      const subject = this.subjectOf(event);
      if (!subject) {
        throw new Error('it names nobody');
      }
      const ssf = this.deps.ssf();
      const asked = { protocol: 'AI agents', subject: subject,
                      values: told.values(event), type: told.caep || told.own,
                      initiatingEntity: 'system', reasonAdmin: told.reason };
      log.debug("Leaving AgentSignals.announce(). Sending.");
      return await (told.caep ? ssf.emitProtocolEvent(asked)
                              : ssf.emitOwnEvent(asked));
    } catch (e) {
      // The act stands, and the next use of the agent reads the register.
      log.error(errorCodes.tag('STS-AGENT-0560') + 'ssf: the event "' + type +
                '" about an AI agent was not sent: ' +
                ((e && (e as Error).message) || e));
      log.debug("Leaving AgentSignals.announce(). Failed.");
      return { sent: 0, streams: 0, why: String((e && (e as Error).message) ||
                                                e) };
    }
  }

  /**
   * `announce()` for a register, which waits for nothing: no receiver may
   * hold up, or fail, the act that was signalled.
   *
   * @param event - what happened
   */
  emit(event: AgentEvent): void {
    const { log } = this.deps;
    log.debug("Entering AgentSignals.emit().");
    require('../common/agent_correlation').signalled(event);
    void this.announce(event);
    log.debug("Leaving AgentSignals.emit().");
  }

  /**
   * Whether a subject is one of this file's, so `covers()` decides it.
   *
   * @param subject - the event's subject
   * @returns true for a subject with an `agent` or an `agent_host`
   */
  isAbout(subject: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSignals.isAbout().");
    const yes = !!subject && subject.format === 'complex' &&
      !!(subject.agent || subject.agent_host);
    log.debug("Leaving AgentSignals.isAbout(). " + yes);
    return yes;
  }

  /**
   * Whether an application's own stream may carry an event about an agent
   * or a hold. A register that cannot be read throws, and the caller
   * withholds the event.
   *
   * @param names - the names the application answers to
   * @param subject - the event's subject
   * @returns true when the application is concerned
   */
  covers(names: string[], subject: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentSignals.covers().");
    const key = this.deps.subjects().subjectKey(subject);
    let whom = this.concerned.get(key);
    if (!whom) {
      whom = subject.agent ? this.ofAgent(subject.agent)
                           : this.ofHold(subject);
      if (!this.concerned.size) {
        // Emptied when this turn's work is done. A microtask, not a timer.
        void Promise.resolve().then(() => {
          this.concerned.clear();
        });
      }
      this.concerned.set(key, whom);
    }
    const yes = names.some((one) => whom.has(one));
    log.debug("Leaving AgentSignals.covers(). " + yes);
    return yes;
  }

  // The agent's own clients, and what its delegations are for.
  private ofAgent(member: Json): Set<string> {
    const { log } = this.deps;
    log.debug("Entering AgentSignals.ofAgent().");
    const urn = String(member.uri || '');
    const out = this.targetsOf(this.deps.delegations().delegatorsOf(urn));
    this.deps.agents().clientsOf(this.deps.agentId(urn),
      Date.now() - SsfProperties.ENDED_GRACE_MS)
      .forEach((one: string) => out.add(one));
    log.debug("Leaving AgentSignals.ofAgent(). " + out.size);
    return out;
  }

  // The host's client, and what the person's delegations are for.
  private ofHold(subject: Json): Set<string> {
    const { log } = this.deps;
    log.debug("Entering AgentSignals.ofHold().");
    const username = String(this.deps.nameForSubject(
      String((subject.user && subject.user.sub) || '')) || '');
    const person = username ? this.deps.person(username) : null;
    const out = person
      ? this.targetsOf(this.deps.delegations().delegatesOf(person.dn))
      : new Set<string>();
    const got = this.deps.hosts().get(String(subject.agent_host.id || ''));
    if (got && got.ok && got.host.clientId) {
      out.add(String(got.host.clientId));
    }
    log.debug("Leaving AgentSignals.ofHold(). " + out.size);
    return out;
  }

  // The applications a list of delegations is for. One that ended is still
  // counted for as long as the events that ended it may take to be built.
  private targetsOf(listed: Json): Set<string> {
    const { log } = this.deps;
    log.debug("Entering AgentSignals.targetsOf().");
    if (!listed || listed.ok !== true) {
      throw new Error('the delegations could not be read');
    }
    const out = new Set<string>();
    const since = Date.now() - SsfProperties.ENDED_GRACE_MS;
    listed.relationships.forEach((row: Json): void => {
      const last = (row.history || []).slice(-1)[0];
      if (row.status === 'revoked' &&
          !(last && Date.parse(last.at) > since)) {
        return;
      }
      (row.audiences || []).concat(row.resources || [])
        .forEach((target: string): void => {
          const id = this.deps.applicationOf(target);
          if (id) {
            out.add(id);
          }
        });
    });
    log.debug("Leaving AgentSignals.targetsOf(). " + out.size);
    return out;
  }
}

const shared = new AgentSignals(AgentSignals.defaultDeps());

/**
 * The events about AI agents, and which applications hear them.
 *
 * @namespace
 */
export = {
  AgentSignals: AgentSignals,
  TYPES: AgentSignals.TYPES,
  emit: (event: AgentEvent): void => shared.emit(event),
  announce: (event: AgentEvent): Promise<Json> => shared.announce(event),
  isAbout: (subject: Json): boolean => shared.isAbout(subject),
  covers: (names: string[], subject: Json): boolean =>
    shared.covers(names, subject)
};
