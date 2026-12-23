// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_decision.ts
//
// ---------------------------------------------------------------------------
// AN AUTHZEN QUESTION ABOUT AN AGENT (#3028, sections 10 and 15).
//
// A later route calls `decide`. `registerRoutes` registers nothing:
// requiring this module adds no route, and protocol_stack does not
// load it yet. The route passes the AuthZEN request as the first
// argument and the server context as the second.
//
// The question is the request's subject, action, and resource. The
// subject may be `urn:uuid:` of an agent, or `{ id }` of that URN, or
// a DN whose second RDN is exactly `ou=agents`. `subject.type` is not
// read. No AuthZEN subject type is registered for an agent, and the
// type string grants nothing. A client id, `urn:sts:client:`, a
// username, a bare uuid, and any other DN are not an agent subject.
// `agents.one` is not called for those, and it is called only with
// the uuid, and only when `agent` does not already name the entry.
//
// A SUBJECT THAT IS NOT AN AGENT is decided from the facts the route
// already loaded onto the second argument: `relationship`, `session`,
// `risk`, `policy`, `capabilities`, and `realm`. The request's
// `context` and `subject.properties` are not read. A context that
// says the session is live does not make a missing session live.
// This path does not read a store.
//
// AN AGENT SUBJECT ignores relationship, session, policy, and risk on
// the request, and ignores those loose fields on the second argument
// when the store that owns them is present. The relationship is
// `delegations.read`. A missing id is not a relationship. A row that
// is not live — not `active`, expired, or not yet in force — is not
// treated as live. The session is `sessions.get`. A missing id, or a
// session the store does not report live, is a refusal before the
// PDP, so it is not recorded as a permit. With no session store, only
// a server object that already says `live: true` counts. A lookup
// that throws is that same refusal: it is not decided as a non-agent,
// which would read the loaded facts and could permit.
//
// THE RISK LEVEL IS THE STORED SCORE. `evaluate` on `facts`,
// `agentFacts`, `riskFacts`, or `risk` returns the level `AgentFacts`
// derived. HIGH is the instance's line (`highScore`, 10 by default).
// A `level` on the request, or beside the store, is not read. When
// the call carries a policy, HIGH adds a deny for this operation and
// resource on a copy of that policy, so the explicit deny wins and
// the object that was passed is left as it was. When the call carries
// no policy, `judge` is told that the level is HIGH and this module
// does not edit a policy document. A low level does not remove a deny
// and does not stand in for a missing or revoked delegation.
//
// A capability is a description. The list handed to the decision is
// the agent entry's, or the server context's when the entry has no
// list. The request's list is not that argument. The decision denies
// when one of them is not in the relationship (STS-AGENT-0120).
// Permit still requires the operation and the resource to be in the
// relationship (STS-AGENT-0121). A relationship argument that is not
// a relationship is STS-AGENT-0124. An explicit deny on the policy
// used for this call is STS-AGENT-0122.
//
// NO POLICY ON THE SERVER CONTEXT is how the AuthZEN route asks.
// `agentServerFacts` does not set `policy`. The decision is then
// `xacml/agent_tool_policy.ts`'s `judge`, not `decide` with an empty
// policy and not a policy read from the request, from `context`, or
// from `subject.properties`. `judge` is given the relationship id
// `relationshipIdOf` already resolved, the capability list, the
// realm, and `high` true only when the stored level is HIGH. It
// loads the relationship itself. A throw from `judge` is the closed
// refusal a store throw already is, the session refusal: the subject
// is not decided as a non-agent, which would read the loaded facts
// and could permit.
//
// A missing session id or a missing risk level is STS-AGENT-0123,
// before the decision is asked. A missing subject, action name,
// resource id, or relationship is the same code from that decision.
// An empty string is missing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import authorization = require('../xacml/agent_authorization');
import toolPolicy = require('../xacml/agent_tool_policy');

const MISSING = 'STS-AGENT-0123';

const NAME_SESSION = 'Name the session.';

const NAME_RISK = 'Name the risk.';

const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const URN_PREFIX = 'urn:uuid:';

const AGENT_OU = 'ou=agents';

interface Denied {
  ok: false;
  errors: string[];
  decision: 'deny';
}

interface AgentHit {
  entry: { [key: string]: unknown };
  uuid: string;
  subjectText: string;
}

type AgentLookup =
  { kind: 'none' } |
  { kind: 'closed' } |
  { kind: 'agent'; hit: AgentHit };

interface Called {
  state: 'missing' | 'thrown' | 'value';
  value: unknown;
}

type Facts = { [key: string]: unknown };

type Decision = Denied | ReturnType<typeof authorization.decide>;

/**
 * The AuthZEN question for an agent, decided by the agent PDP.
 *
 * One instance. It holds no store of its own. A call that brings a
 * policy records the explanation in `agent_authorization`. A call
 * with no policy records it in `agent_tool_policy`, under the
 * repository revision. The stores, when the subject is an agent,
 * are the ones on the call.
 */
class AgentDecision {
  /**
   * Builds the adapter. There is nothing to inject. A passed policy
   * is decided by agent authorization, and no policy by the stored
   * tool policy.
   */
  constructor() {
    const { log } = helpers;
    log.debug("Entering AgentDecision.constructor().");
    log.debug("Leaving AgentDecision.constructor().");
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentDecision.text().");
    return out;
  }

  /**
   * A plain object, or null. An array is not a record, and neither
   * is a string.
   *
   * @param value - the caller's value
   * @returns the object, or null
   */
  private asObject(value: unknown): Facts | null {
    const { log } = helpers;
    log.debug("Entering AgentDecision.asObject().");
    let out: Facts | null = null;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out = value as Facts;
    }
    log.debug("Leaving AgentDecision.asObject().");
    return out;
  }

  /**
   * A string value as itself, otherwise one field of an object.
   * Anything else is empty, which the caller treats as missing.
   *
   * @param value - a string, or an object that may hold `key`
   * @param key - `id`, `name`, or `level`
   * @returns the trimmed text, or ''
   */
  private named(value: unknown, key: string): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.named().");
    let out = this.text(value);
    if (!out) {
      const row = this.asObject(value);
      if (row) {
        out = this.text(row[key]);
      }
    }
    log.debug("Leaving AgentDecision.named().");
    return out;
  }

  /**
   * A denial this module makes before the PDP is asked. The code is
   * marked on the result and is not one of its fields. Nothing is
   * recorded as a permit.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors, decision: 'deny' }`
   */
  private refuse(code: string, sentence: string): Denied {
    const { log } = helpers;
    log.debug("Entering AgentDecision.refuse().");
    const out: Denied = {
      ok: false,
      errors: [sentence],
      decision: 'deny'
    };
    errorCodes.mark(out, code);
    log.warn(errorCodes.tag(code) + 'agent decision: ' + sentence);
    log.debug("Leaving AgentDecision.refuse().");
    return out;
  }

  /**
   * One method on a store. A missing method is not a throw. A throw
   * is not a successful read: the caller fails closed.
   *
   * @param holder - the store, or anything else
   * @param name - the method
   * @param arg - the one argument
   * @returns whether it was called, and the value when it was
   */
  private invoke(holder: unknown, name: string, arg: unknown): Called {
    const { log } = helpers;
    log.debug("Entering AgentDecision.invoke().");
    const row = this.asObject(holder);
    const fn = row ? row[name] : undefined;
    let out: Called = { state: 'missing', value: undefined };
    if (typeof fn === 'function') {
      try {
        out = {
          state: 'value',
          value: (fn as (one: unknown) => unknown).call(holder, arg)
        };
      } catch (e) {
        // The store did not answer. The caller refuses. It does not
        // switch to the loaded-facts path, and it does not treat the
        // session or the relationship as live.
        const err = e as { message?: string };
        log.debug("Caught in AgentDecision.invoke(): " +
          ((err && err.message) || e));
        out = { state: 'thrown', value: undefined };
      }
    }
    log.debug("Leaving AgentDecision.invoke().");
    return out;
  }

  /**
   * The uuid an agent subject names, or empty when the text is not
   * one. `urn:uuid:` and a DN whose immediate parent RDN is exactly
   * `ou=agents` are the only two shapes. A client id, another URN, a
   * username, a bare uuid, `ou=agentsmith`, and a DN whose parent is
   * some other OU are empty, so `agents.one` is not asked about them.
   *
   * @param value - the subject text
   * @returns the uuid, lower case, or ''
   */
  private agentUuid(value: string): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.agentUuid().");
    const text = value.trim();
    const lower = text.toLowerCase();
    let uuid = '';
    if (lower.indexOf(URN_PREFIX) === 0) {
      const id = lower.slice(URN_PREFIX.length);
      if (UUID.test(id)) {
        uuid = id;
      }
    } else if (lower.indexOf('urn:') !== 0 && text.indexOf('=') >= 0 &&
        text.indexOf(',') >= 0) {
      const parts = text.split(',');
      const second = parts.length >= 2 ?
        parts[1].trim().toLowerCase() : '';
      if (second === AGENT_OU) {
        const first = parts[0].trim();
        const eq = first.indexOf('=');
        const cn = eq < 0 ? '' : first.slice(eq + 1).trim();
        if (UUID.test(cn)) {
          uuid = cn.toLowerCase();
        }
      }
    }
    log.debug("Leaving AgentDecision.agentUuid().");
    return uuid;
  }

  /**
   * Whether this entry is the subject. The id, the entryUUID, the DN,
   * or `subject` may say so, as the urn, the uuid, or the DN. A
   * different entry is not this subject.
   *
   * @param entry - the server's agent object
   * @param subjectText - the subject, as the request named it
   * @param uuid - the uuid `agentUuid` took from that text
   * @returns true when the entry is that agent
   */
  private sameAgent(entry: unknown, subjectText: string,
      uuid: string): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.sameAgent().");
    const row = this.asObject(entry);
    const want = uuid.toLowerCase();
    const forms = [
      subjectText.toLowerCase(),
      URN_PREFIX + want,
      want
    ];
    const keys = ['id', 'entryUUID', 'dn', 'subject'];
    let matched = false;
    if (row) {
      for (let i = 0; i < keys.length; i += 1) {
        const value = this.text(row[keys[i]]);
        if (value) {
          const lower = value.toLowerCase();
          if (forms.indexOf(lower) >= 0) {
            matched = true;
          }
          const named = this.agentUuid(value);
          if (named && named === want) {
            matched = true;
          }
        }
      }
    }
    log.debug("Leaving AgentDecision.sameAgent().");
    return matched;
  }

  /**
   * The agent entry for this subject, or none. `agent` on the server
   * context wins when it matches, and `agents.one` is then not called.
   * `one` is called with the uuid only. A throw is `closed`: the
   * subject is not handed to the loaded-facts path.
   *
   * @param subject - the request's subject
   * @param facts - the server context, or null
   * @returns none, closed, or the entry
   */
  private agentEntry(subject: unknown, facts: Facts | null): AgentLookup {
    const { log } = helpers;
    log.debug("Entering AgentDecision.agentEntry().");
    const subjectText = this.named(subject, 'id');
    const uuid = subjectText ? this.agentUuid(subjectText) : '';
    let lookup: AgentLookup = { kind: 'none' };
    if (uuid && facts) {
      if (this.sameAgent(facts.agent, subjectText, uuid)) {
        const entry = this.asObject(facts.agent);
        if (entry) {
          lookup = {
            kind: 'agent',
            hit: {
              entry: entry,
              uuid: uuid,
              subjectText: subjectText
            }
          };
        }
      } else {
        const looked = this.invoke(facts.agents, 'one', uuid);
        if (looked.state === 'thrown') {
          lookup = { kind: 'closed' };
        } else if (looked.state === 'value' &&
            this.sameAgent(looked.value, subjectText, uuid)) {
          const entry = this.asObject(looked.value);
          if (entry) {
            lookup = {
              kind: 'agent',
              hit: {
                entry: entry,
                uuid: uuid,
                subjectText: subjectText
              }
            };
          }
        }
      }
    }
    log.debug("Leaving AgentDecision.agentEntry().");
    return lookup;
  }

  /**
   * The relationship id the server named. The request is not a
   * source. A record with no id is not an id.
   *
   * @param facts - the server context
   * @returns the id, or ''
   */
  private relationshipIdOf(facts: Facts): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.relationshipIdOf().");
    let out = this.text(facts.relationshipId);
    if (!out) {
      out = this.named(facts.relationship, 'id');
    }
    log.debug("Leaving AgentDecision.relationshipIdOf().");
    return out;
  }

  /**
   * The session id the server named. The request is not a source.
   *
   * @param facts - the server context
   * @returns the id, or ''
   */
  private sessionIdOf(facts: Facts): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.sessionIdOf().");
    let out = this.text(facts.sessionId);
    if (!out) {
      out = this.named(facts.session, 'id');
    }
    log.debug("Leaving AgentDecision.sessionIdOf().");
    return out;
  }

  /**
   * Whether `expiresAt` has passed. A missing bound is not expired.
   * A bound that does not parse is expired: fail closed.
   *
   * @param value - the stored instant
   * @returns true when the row must not be used
   */
  private expired(value: unknown): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.expired().");
    const text = this.text(value);
    let dead = false;
    if (text) {
      const at = Date.parse(text);
      dead = !Number.isFinite(at) || at <= Date.now();
    }
    log.debug("Leaving AgentDecision.expired().");
    return dead;
  }

  /**
   * Whether `notBefore` is still ahead. A missing bound is not a
   * wait. A bound that does not parse is a wait: fail closed.
   *
   * @param value - the stored instant
   * @returns true when the row must not be used yet
   */
  private waiting(value: unknown): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.waiting().");
    const text = this.text(value);
    let waits = false;
    if (text) {
      const at = Date.parse(text);
      waits = !Number.isFinite(at) || at > Date.now();
    }
    log.debug("Leaving AgentDecision.waiting().");
    return waits;
  }

  /**
   * Whether the stored relationship may be decided as itself. Any
   * other status, an expiry, or a future `notBefore` is not live.
   * An absent status is the record the server already loaded.
   *
   * @param row - the relationship object
   * @returns true when the lists on it may be used
   */
  private relationshipLive(row: Facts): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.relationshipLive().");
    const status = this.text(row.status);
    let live = true;
    if (status && status !== 'active') {
      live = false;
    }
    if (this.expired(row.expiresAt) || this.waiting(row.notBefore)) {
      live = false;
    }
    log.debug("Leaving AgentDecision.relationshipLive().");
    return live;
  }

  /**
   * The relationship `read` returned. An unknown id is not a
   * relationship. A row that is not live keeps neither list, so the
   * operation is not delegated.
   *
   * @param id - the id that was read
   * @param loaded - the store's answer
   * @returns the argument `decide` will see
   */
  private relationshipFromRead(id: string, loaded: unknown): unknown {
    const { log } = helpers;
    log.debug("Entering AgentDecision.relationshipFromRead().");
    const row = this.asObject(loaded);
    const rel = row ? this.asObject(row.relationship) : null;
    let out: unknown = { id: id };
    if (row && row.ok === true && rel) {
      if (this.relationshipLive(rel)) {
        out = rel;
      } else {
        out = { operations: [], resources: [] };
      }
    }
    log.debug("Leaving AgentDecision.relationshipFromRead().");
    return out;
  }

  /**
   * The relationship object on the server context, when no
   * `delegations.read` exists. A record with no lists is not a
   * relationship. One that is not live keeps neither list.
   *
   * @param facts - the server context
   * @param id - the id being decided
   * @returns the argument `decide` will see
   */
  private relationshipSupplied(facts: Facts, id: string): unknown {
    const { log } = helpers;
    log.debug("Entering AgentDecision.relationshipSupplied().");
    const rel = this.asObject(facts.relationship);
    const relId = rel ? this.text(rel.id) : '';
    const lists = !!(rel && (Array.isArray(rel.operations) ||
      Array.isArray(rel.resources)));
    let out: unknown = { id: id };
    if (rel && lists && (!relId || relId === id)) {
      if (this.relationshipLive(rel)) {
        out = rel;
      } else {
        out = { operations: [], resources: [] };
      }
    }
    log.debug("Leaving AgentDecision.relationshipSupplied().");
    return out;
  }

  /**
   * The relationship for this id. `delegations.read` is authoritative
   * when it exists, including when it throws. The request's
   * relationship is not consulted.
   *
   * @param facts - the server context
   * @param id - the relationship id
   * @returns the argument `decide` will see
   */
  private relationshipFor(facts: Facts, id: string): unknown {
    const { log } = helpers;
    log.debug("Entering AgentDecision.relationshipFor().");
    const looked = this.invoke(facts.delegations, 'read', id);
    let out: unknown;
    if (looked.state === 'thrown') {
      out = { id: id };
    } else if (looked.state === 'value') {
      out = this.relationshipFromRead(id, looked.value);
    } else {
      out = this.relationshipSupplied(facts, id);
    }
    log.debug("Leaving AgentDecision.relationshipFor().");
    return out;
  }

  /**
   * Whether a session id names this subject. The urn, the uuid, and
   * an `ou=agents` DN of that uuid are the same agent.
   *
   * @param value - the session's agent id
   * @param hit - the subject
   * @returns true when the session is this agent's
   */
  private namesSubject(value: string, hit: AgentHit): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.namesSubject().");
    const lower = value.toLowerCase();
    const want = hit.uuid.toLowerCase();
    let named = lower === hit.subjectText.toLowerCase() ||
      lower === URN_PREFIX + want || lower === want;
    if (!named) {
      const fromDn = this.agentUuid(value);
      named = !!fromDn && fromDn === want;
    }
    log.debug("Leaving AgentDecision.namesSubject().");
    return named;
  }

  /**
   * Whether the session row is live for this subject and, when both
   * ids are present, this relationship. A row with no agent id does
   * not fail that check.
   *
   * @param session - the session object
   * @param sessionId - the id that was asked for
   * @param hit - the subject
   * @param relationshipId - the relationship id, or ''
   * @returns true when the row may be used
   */
  private sessionOwns(session: Facts, sessionId: string, hit: AgentHit,
      relationshipId: string): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.sessionOwns().");
    const id = this.text(session.id);
    const agentId = this.text(session.agentId);
    const delegationId = this.text(session.delegationId);
    let owns = session.live === true;
    if (id && id !== sessionId) {
      owns = false;
    }
    if (agentId && !this.namesSubject(agentId, hit)) {
      owns = false;
    }
    if (delegationId && relationshipId &&
        delegationId !== relationshipId) {
      owns = false;
    }
    log.debug("Leaving AgentDecision.sessionOwns().");
    return owns;
  }

  /**
   * Whether `sessions.get` says this id is live. A refusal, a throw,
   * or `live` other than true is not live.
   *
   * @param loaded - the store's answer
   * @param sessionId - the id that was asked for
   * @param hit - the subject
   * @param relationshipId - the relationship id, or ''
   * @returns true when the stored session is live
   */
  private sessionFromGet(loaded: unknown, sessionId: string,
      hit: AgentHit, relationshipId: string): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.sessionFromGet().");
    const row = this.asObject(loaded);
    const session = row ? this.asObject(row.session) : null;
    let live = false;
    if (row && row.ok === true && session) {
      live = this.sessionOwns(session, sessionId, hit, relationshipId);
    }
    log.debug("Leaving AgentDecision.sessionFromGet().");
    return live;
  }

  /**
   * Whether the server context already holds a live session, used
   * only when there is no `sessions.get`. An id string, or an object
   * that does not say `live: true`, is not live.
   *
   * @param facts - the server context
   * @param sessionId - the id being decided
   * @param hit - the subject
   * @param relationshipId - the relationship id, or ''
   * @returns true when that object is a live session
   */
  private sessionSupplied(facts: Facts, sessionId: string, hit: AgentHit,
      relationshipId: string): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.sessionSupplied().");
    const session = this.asObject(facts.session);
    let live = false;
    if (session && this.text(session.id) === sessionId) {
      live = this.sessionOwns(session, sessionId, hit, relationshipId);
    }
    log.debug("Leaving AgentDecision.sessionSupplied().");
    return live;
  }

  /**
   * Whether the session id is live. The store wins when it has
   * `get`. The request's session is not consulted.
   *
   * @param facts - the server context
   * @param sessionId - the id being decided
   * @param hit - the subject
   * @param relationshipId - the relationship id, or ''
   * @returns true when the session may be used
   */
  private sessionLive(facts: Facts, sessionId: string, hit: AgentHit,
      relationshipId: string): boolean {
    const { log } = helpers;
    log.debug("Entering AgentDecision.sessionLive().");
    const looked = this.invoke(facts.sessions, 'get', sessionId);
    let live = false;
    if (looked.state === 'value') {
      live = this.sessionFromGet(looked.value, sessionId, hit,
        relationshipId);
    } else if (looked.state === 'missing') {
      live = this.sessionSupplied(facts, sessionId, hit, relationshipId);
    }
    log.debug("Leaving AgentDecision.sessionLive().");
    return live;
  }

  /**
   * The fact store on the server context. A `{ level }` object has
   * no `evaluate` and is not a store. The request is not a source.
   *
   * @param facts - the server context
   * @returns the store, or null
   */
  private riskStore(facts: Facts): unknown {
    const { log } = helpers;
    log.debug("Entering AgentDecision.riskStore().");
    const keys = ['facts', 'agentFacts', 'riskFacts', 'risk'];
    let found: unknown = null;
    for (let i = 0; i < keys.length; i += 1) {
      const holder = facts[keys[i]];
      const row = this.asObject(holder);
      if (!found && row && typeof row.evaluate === 'function') {
        found = holder;
      }
    }
    log.debug("Leaving AgentDecision.riskStore().");
    return found;
  }

  /**
   * The level `evaluate` derived from the stored score. HIGH and LOW
   * are the only answers. A missing store, a throw, or any other
   * word is empty, which the caller refuses. `risk.level` is not read.
   *
   * @param facts - the server context
   * @param subjectText - the subject, as the request named it
   * @param relationshipId - the relationship id
   * @param sessionId - the session id
   * @returns `HIGH`, `LOW`, or ''
   */
  private riskLevel(facts: Facts, subjectText: string,
      relationshipId: string, sessionId: string): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.riskLevel().");
    const store = this.riskStore(facts);
    let level = '';
    if (store) {
      const looked = this.invoke(store, 'evaluate', {
        subject: subjectText,
        relationshipId: relationshipId,
        sessionId: sessionId,
        realm: this.text(facts.realm)
      });
      const row = looked.state === 'value' ?
        this.asObject(looked.value) : null;
      const word = row ? this.text(row.level) : '';
      if (row && row.ok === true &&
          (word === 'HIGH' || word === 'LOW')) {
        level = word;
      }
    }
    log.debug("Leaving AgentDecision.riskLevel().");
    return level;
  }

  /**
   * The policy for this call. HIGH appends a deny for the operation
   * and the resource on a copy. The server's policy object, and its
   * deny list, are not modified. A level that is not HIGH passes the
   * server policy through, denies included.
   *
   * @param policy - the server policy
   * @param operation - the operation being decided
   * @param resource - the resource being decided
   * @param high - whether the stored level is HIGH
   * @returns the policy argument
   */
  private policyFor(policy: unknown, operation: string, resource: string,
      high: boolean): unknown {
    const { log } = helpers;
    log.debug("Entering AgentDecision.policyFor().");
    let out: unknown = policy;
    if (high) {
      const base = this.asObject(policy);
      const deny: unknown[] = [];
      if (base && Array.isArray(base.deny)) {
        const list = base.deny as unknown[];
        for (let i = 0; i < list.length; i += 1) {
          deny.push(list[i]);
        }
      }
      deny.push({ operation: operation, resource: resource });
      const copy: Facts = {};
      if (base) {
        const keys = Object.keys(base);
        for (let i = 0; i < keys.length; i += 1) {
          const key = keys[i];
          if (key !== 'deny') {
            copy[key] = base[key];
          }
        }
      }
      copy.deny = deny;
      out = copy;
    }
    log.debug("Leaving AgentDecision.policyFor().");
    return out;
  }

  /**
   * The capability list the PDP is given. The entry's list wins,
   * including an empty one. Otherwise the server context's list.
   * The request's list is not read.
   *
   * @param entry - the agent entry
   * @param facts - the server context
   * @returns the list, or an empty list
   */
  private capabilityList(entry: Facts, facts: Facts): unknown {
    const { log } = helpers;
    log.debug("Entering AgentDecision.capabilityList().");
    let list: unknown = [];
    if (Array.isArray(entry.capabilities)) {
      list = entry.capabilities;
    } else if (Array.isArray(facts.capabilities)) {
      list = facts.capabilities;
    }
    log.debug("Leaving AgentDecision.capabilityList().");
    return list;
  }

  /**
   * Asks the decision. A policy on the server context is decided as
   * before: `high` restricts a permit by an explicit deny on a copy
   * of that policy. No policy is the stored tool policy, judged by
   * the relationship id already resolved. The request is not a
   * source of either.
   *
   * @param asked - the request object, or null
   * @param facts - the server context
   * @param hit - the agent entry
   * @param relationship - the stored relationship, used only when a
   *   policy was passed
   * @param high - whether the stored level is HIGH
   * @returns the permit or the denial
   */
  private authorize(asked: Facts | null, facts: Facts, hit: AgentHit,
      relationship: unknown, high: boolean): Decision {
    const { log } = helpers;
    log.debug("Entering AgentDecision.authorize().");
    const action = asked ? asked.action : undefined;
    const resource = asked ? asked.resource : undefined;
    const operation = this.named(action, 'name');
    const resourceId = this.named(resource, 'id');
    const capabilities = this.capabilityList(hit.entry, facts);
    let result: Decision;
    if (facts.policy === undefined || facts.policy === null) {
      try {
        result = toolPolicy.judge({
          subject: asked ? asked.subject : undefined,
          operation: operation,
          resource: resourceId,
          relationshipId: this.relationshipIdOf(facts),
          capabilities: capabilities,
          realm: facts.realm,
          high: high
        });
      } catch (e) {
        // The stored policy did not answer. Deciding this subject as
        // a non-agent would read the loaded facts and could permit,
        // which is why a store throw is already a closed refusal.
        const err = e as { message?: string };
        log.debug("Caught in AgentDecision.authorize(): " +
          ((err && err.message) || e));
        result = this.refuse(MISSING, NAME_SESSION);
      }
    } else {
      result = authorization.decide({
        subject: asked ? asked.subject : undefined,
        operation: operation,
        resource: resourceId,
        relationship: relationship,
        capabilities: capabilities,
        policy: this.policyFor(facts.policy, operation, resourceId,
          high),
        realm: facts.realm
      });
    }
    log.debug("Leaving AgentDecision.authorize().");
    return result;
  }

  /**
   * Decides an agent subject from the stores on the server context.
   * A missing or not-live session is refused before the PDP. A
   * missing relationship id is the PDP's missing-relationship denial.
   * The level is the stored score. The request's facts are not read.
   *
   * @param asked - the request object, or null
   * @param facts - the server context
   * @param hit - the agent entry
   * @returns a permit, or a denial with one sentence
   */
  private decideAgent(asked: Facts | null, facts: Facts,
      hit: AgentHit): Decision {
    const { log } = helpers;
    log.debug("Entering AgentDecision.decideAgent().");
    const sessionId = this.sessionIdOf(facts);
    const relationshipId = this.relationshipIdOf(facts);
    let result: Decision;
    if (!sessionId ||
        !this.sessionLive(facts, sessionId, hit, relationshipId)) {
      result = this.refuse(MISSING, NAME_SESSION);
    } else if (!relationshipId) {
      result = this.authorize(asked, facts, hit, undefined, false);
    } else {
      const level = this.riskLevel(facts, hit.subjectText,
        relationshipId, sessionId);
      if (!level) {
        result = this.refuse(MISSING, NAME_RISK);
      } else {
        const relationship = this.relationshipFor(facts, relationshipId);
        result = this.authorize(asked, facts, hit, relationship,
          level === 'HIGH');
      }
    }
    log.debug("Leaving AgentDecision.decideAgent().");
    return result;
  }

  /**
   * Decides a subject that is not an agent. The second argument is
   * the facts the route loaded. Context is not read.
   *
   * @param request - the AuthZEN question
   * @param supplied - the loaded facts
   * @returns a permit, or a denial with one sentence
   */
  private decideSupplied(request: unknown, supplied: unknown): Decision {
    const { log } = helpers;
    log.debug("Entering AgentDecision.decideSupplied().");
    const facts = this.asObject(supplied);
    const session = facts ? facts.session : undefined;
    const risk = facts ? facts.risk : undefined;
    let result: Decision;
    if (!this.named(session, 'id')) {
      result = this.refuse(MISSING, NAME_SESSION);
    } else if (!this.named(risk, 'level')) {
      result = this.refuse(MISSING, NAME_RISK);
    } else {
      const asked = this.asObject(request);
      const subject = asked ? asked.subject : undefined;
      const action = asked ? asked.action : undefined;
      const resource = asked ? asked.resource : undefined;
      result = authorization.decide({
        subject: subject,
        operation: this.named(action, 'name'),
        resource: this.named(resource, 'id'),
        relationship: facts ? facts.relationship : undefined,
        capabilities: facts ? facts.capabilities : undefined,
        policy: facts ? facts.policy : undefined,
        realm: facts ? facts.realm : undefined
      });
    }
    log.debug("Leaving AgentDecision.decideSupplied().");
    return result;
  }

  /**
   * Decides one AuthZEN evaluation.
   *
   * `request` is `{ subject, action, resource, context }`. `action`
   * is `{ name }` or the operation string. `resource` is `{ id }` or
   * the resource string. `supplied` is the server context. For a
   * subject that is not an agent it is the loaded `relationship`,
   * `session` (`{ id }` or the id), `risk` (`{ level }` or the
   * level), `policy`, `capabilities`, and `realm`. For an agent it
   * is the entry and the stores. Context is not read.
   *
   * @param request - the AuthZEN question
   * @param supplied - the server context
   * @returns a permit, or a denial with one sentence
   */
  decide(request: unknown, supplied: unknown): Decision {
    const { log } = helpers;
    log.debug("Entering AgentDecision.decide().");
    const facts = this.asObject(supplied);
    const asked = this.asObject(request);
    const subject = asked ? asked.subject : undefined;
    const lookup = this.agentEntry(subject, facts);
    let result: Decision;
    if (lookup.kind === 'closed') {
      result = this.refuse(MISSING, NAME_SESSION);
    } else if (lookup.kind === 'agent' && facts) {
      result = this.decideAgent(asked, facts, lookup.hit);
    } else {
      result = this.decideSupplied(request, supplied);
    }
    log.debug("Leaving AgentDecision.decide().");
    return result;
  }

  /**
   * Registers no route. A later change is what puts `decide` on a
   * route. The argument is accepted so that call site does not
   * change shape, and it is not used.
   *
   * @param _app - the express app, unused until a route exists
   */
  registerRoutes(_app: unknown): void {
    const { log } = helpers;
    log.debug("Entering AgentDecision.registerRoutes().");
    log.debug("Leaving AgentDecision.registerRoutes().");
  }
}

const agentDecision = new AgentDecision();

export = agentDecision;
