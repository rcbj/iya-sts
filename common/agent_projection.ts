// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_projection.ts
//
// ---------------------------------------------------------------------------
// TOKEN ISSUANCE IS A PROJECTION (#3028, section 9).
//
// The relationship is the grant. OAuth token exchange, a workload
// grant and WS-Trust OnBehalfOf project it; they do not enlarge it.
// The caller passes the relationship. This module does not load the
// delegation register, and it does not decide that a relationship
// exists. A missing one, one that is not active, and one that has
// expired are the same refusal.
//
// THE ISSUED SET IS THE INTERSECTION. A scope, audience, resource or
// operation is issued only when the request names it and the
// relationship names it, as the whole string. `payroll.pay` is not
// inside `payroll.read`. An empty intersection is a refusal. It is
// not filled back in from the request, and it is not filled in from
// the relationship either.
//
// AN EXCHANGE REMEMBERS THE AGENT, THE SESSION AND THE AUDIENCE. A
// later accept of that id with a different one of those is a
// different call and is refused. The store holds 10000 succeeded
// exchanges, not 256: the 257th still succeeds, and so does the one
// that arrives when the store is full of finished rows. The oldest
// expired row is dropped first, and otherwise the oldest finished
// row. A new exchange is not refused because finished rows are
// using the slots.
//
// THE `act` CHAIN IS NOT THE GRANT. The presenter is the agent id
// the caller passes. The innermost act is not read as that id, and
// a chain that names the agent does not become authority.
//
// A human token is not a credential at the tool. Each tool names
// its own audience. A token for another audience is refused.
// OnBehalfOf is impersonation, so a relationship that does not say
// so is refused. A workload grant issues the intersection of the
// requested scope and the relationship, not the scope that was
// asked for.
//
// `delegate` is `urn:uuid:` of the agent id, or a distinguished name
// whose parent RDN is exactly `ou=agents`. A name under any other OU,
// including one whose name merely contains "agents", is not an agent.
// The rows are fields of this instance. A library (rule 3). It
// registers no route.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('./error_codes');

const NO_RELATIONSHIP = 'Name the relationship.';

const NOT_ACTIVE = 'The relationship is not active.';

const EXPIRED = 'The relationship has expired.';

const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';

const NAME_AGENT = 'Name the agent.';

const NOT_DELEGATE = 'That agent is not the delegate.';

const WRONG_AGENT = 'That agent is not the agent of this exchange.';

const NAME_SESSION = 'Name the session.';

const WRONG_SESSION =
  'That session is not the session of this exchange.';

const NAME_AUDIENCE = 'Name the audience.';

const WRONG_AUDIENCE =
  'That audience is not the audience of this exchange.';

const ACT = 'The act chain is not the grant.';

const HUMAN = 'A human token is not accepted at the tool.';

const ON_BEHALF = 'OnBehalfOf requires impersonation.';

const SCOPE = 'The requested scope is outside the relationship.';

const URN_PREFIX = 'urn:uuid:';

const AGENTS_OU = 'agents';

interface ProjectionLog {
  debug(message: string): void;
  warn(message: string): void;
}

interface ProjectionCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface ProjectionDeps {
  log: ProjectionLog;
  errorCodes: ProjectionCodes;
  now(): number;
}

interface Refused {
  ok: false;
  errors: string[];
}

interface Granted {
  ok: true;
  scopes: string[];
  audiences: string[];
  resources: string[];
  operations: string[];
}

interface ScopeGranted {
  ok: true;
  scopes: string[];
}

interface Allowed {
  ok: true;
}

interface ExchangeRow {
  id: string;
  agentId: string;
  sessionId: string;
  audience: string;
  expiresAt: number;
  finished: boolean;
}

interface LiveRel {
  ok: true;
  body: Record<string, unknown>;
  expiresAt: number;
}

interface DeadRel {
  ok: false;
  sentence: string;
}

interface Narrowed {
  issued: string[];
  blocked: boolean;
}

interface Ava {
  attribute: string;
  value: string;
}

interface ExpiryNone {
  kind: 'none';
}

interface ExpiryBad {
  kind: 'bad';
}

interface ExpiryAt {
  kind: 'at';
  at: number;
}

type ExpiryRead = ExpiryNone | ExpiryBad | ExpiryAt;

const logger = bunyan.createLogger({
  name: 'sts-agent-projection',
  level: process.env.LOG_LEVEL || 'info'
});

/**
 * The projection of a delegation relationship onto a token (#3028).
 *
 * The instance the module exports is the one a caller uses. A second
 * instance has an exchange store of its own. Nothing here reads the
 * delegation register.
 */
class AgentProjection {
  /** Succeeded exchanges kept, finished and expired together. */
  static readonly CAP = 10000;

  private readonly exchanges = new Map<string, ExchangeRow>();

  private readonly deps: ProjectionDeps;

  /**
   * Builds a projection. Each instance has its own exchange store.
   *
   * @param deps - the logger, the error-code table and the clock;
   *   omitted uses this module's own
   */
  constructor(deps?: ProjectionDeps) {
    const resolved = deps || AgentProjection.defaultDeps();
    this.deps = resolved;
    resolved.log.debug("Entering AgentProjection.constructor().");
    resolved.log.debug("Leaving AgentProjection.constructor().");
  }

  /**
   * The logger, the error-code table and the clock.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): ProjectionDeps {
    logger.debug("Entering AgentProjection.defaultDeps().");
    const deps = {
      log: logger,
      errorCodes: errorCodes,
      now: function (): number {
        return Date.now();
      }
    };
    logger.debug("Leaving AgentProjection.defaultDeps().");
    return deps;
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentProjection.text().");
    return out;
  }

  /**
   * A refusal. The code is marked on the result and is not a field a
   * client can read back by enumerating it.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refused {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentProjection.refuse(). " + code);
    const out: Refused = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'agent projection: ' + sentence);
    log.debug("Leaving AgentProjection.refuse().");
    return out;
  }

  /**
   * The clock, in milliseconds.
   *
   * @returns the current instant
   */
  private now(): number {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.now().");
    const at = this.deps.now();
    log.debug("Leaving AgentProjection.now().");
    return at;
  }

  /**
   * The argument as a record. An array is not one.
   *
   * @param input - the caller's argument
   * @returns the record, or null
   */
  private record(input: unknown): Record<string, unknown> | null {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.record().");
    let out: Record<string, unknown> | null = null;
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      out = input as Record<string, unknown>;
    }
    log.debug("Leaving AgentProjection.record().");
    return out;
  }

  /**
   * The string members of an array, trimmed, in order, without
   * duplicates. Anything that is not an array is no members.
   *
   * @param value - the caller's list
   * @returns the strings
   */
  private strings(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.strings().");
    const out: string[] = [];
    if (Array.isArray(value)) {
      let i = 0;
      while (i < value.length) {
        const item = this.text(value[i]);
        if (item && out.indexOf(item) < 0) {
          out.push(item);
        }
        i += 1;
      }
    }
    log.debug("Leaving AgentProjection.strings(). " + out.length);
    return out;
  }

  /**
   * A scope list. An array is its strings. A string is the
   * whitespace-separated scopes, which is how a grant names one
   * scope or several.
   *
   * @param value - the requested scope
   * @returns the scopes
   */
  private scopeList(value: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.scopeList().");
    let out: string[] = [];
    if (Array.isArray(value)) {
      out = this.strings(value);
    } else {
      const text = this.text(value);
      if (text) {
        out = this.strings(text.split(/\s+/));
      }
    }
    log.debug("Leaving AgentProjection.scopeList(). " + out.length);
    return out;
  }

  /**
   * Whether `expiresAt` is absent, unreadable, or an instant.
   *
   * A number at or above 1e12 is milliseconds. A smaller finite
   * number is seconds. An empty value does not expire.
   *
   * @param value - the relationship's expiry
   * @returns the reading
   */
  private expiryOf(value: unknown): ExpiryRead {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.expiryOf().");
    let out: ExpiryRead = { kind: 'bad' };
    if (value === undefined || value === null || value === '') {
      out = { kind: 'none' };
    } else if (typeof value === 'number' && isFinite(value)) {
      const at = value >= 1e12 ? value : value * 1000;
      out = { kind: 'at', at: at };
    } else if (typeof value === 'string') {
      const at = Date.parse(value.trim());
      if (isFinite(at)) {
        out = { kind: 'at', at: at };
      }
    }
    log.debug("Leaving AgentProjection.expiryOf(). " + out.kind);
    return out;
  }

  /**
   * The relationship when it can still be projected.
   *
   * Missing, not an object, not `active`, or already expired are
   * refusals. The sentence says which. The code is the caller's.
   *
   * @param input - the relationship the caller passed
   * @returns the body and its expiry, or the sentence
   */
  private live(input: unknown): LiveRel | DeadRel {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.live().");
    const body = this.record(input);
    if (!body) {
      const missing: DeadRel = { ok: false, sentence: NO_RELATIONSHIP };
      log.debug("Leaving AgentProjection.live(). Missing.");
      return missing;
    }
    if (this.text(body.status) !== 'active') {
      const idle: DeadRel = { ok: false, sentence: NOT_ACTIVE };
      log.debug("Leaving AgentProjection.live(). Not active.");
      return idle;
    }
    const read = this.expiryOf(body.expiresAt);
    if (read.kind === 'bad') {
      const bad: DeadRel = { ok: false, sentence: EXPIRED };
      log.debug("Leaving AgentProjection.live(). Bad expiry.");
      return bad;
    }
    let expiresAt = 0;
    if (read.kind === 'at') {
      if (read.at <= this.now()) {
        const past: DeadRel = { ok: false, sentence: EXPIRED };
        log.debug("Leaving AgentProjection.live(). Expired.");
        return past;
      }
      expiresAt = read.at;
    }
    const out: LiveRel = { ok: true, body: body, expiresAt: expiresAt };
    log.debug("Leaving AgentProjection.live().");
    return out;
  }

  /**
   * The id carried by `urn:uuid:`, or empty when this is not one.
   *
   * @param value - a trimmed identity
   * @returns the id, or ''
   */
  private urnId(value: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.urnId().");
    let id = '';
    if (value.length > URN_PREFIX.length &&
        value.slice(0, URN_PREFIX.length).toLowerCase() === URN_PREFIX) {
      id = value.slice(URN_PREFIX.length).trim();
    }
    log.debug("Leaving AgentProjection.urnId().");
    return id;
  }

  /**
   * One escape sequence's next character stays with the current
   * piece, so a comma or a plus inside a value is not a separator.
   *
   * @param text - the distinguished name or one RDN
   * @param mark - the separator
   * @returns the pieces, leaf first for a DN
   */
  private splitMark(text: string, mark: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.splitMark().");
    const out: string[] = [];
    let current = '';
    let i = 0;
    while (i < text.length) {
      const ch = text.charAt(i);
      if (ch === '\\' && i + 1 < text.length) {
        current += ch + text.charAt(i + 1);
        i += 2;
      } else if (ch === mark) {
        const trimmed = current.trim();
        if (trimmed) {
          out.push(trimmed);
        }
        current = '';
        i += 1;
      } else {
        current += ch;
        i += 1;
      }
    }
    const tail = current.trim();
    if (tail) {
      out.push(tail);
    }
    log.debug("Leaving AgentProjection.splitMark(). " + out.length);
    return out;
  }

  /**
   * RFC 4514's backslash as the escape. A hex pair is left to the
   * one-character form this service's own directory uses.
   *
   * @param value - one RDN value, still escaped
   * @returns the value
   */
  private unescapeDn(value: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.unescapeDn().");
    const out = value.replace(/\\(.)/g, '$1');
    log.debug("Leaving AgentProjection.unescapeDn().");
    return out;
  }

  /**
   * The attribute-value pairs of one RDN. The type is compared
   * folded; the value is not, except by the caller that asks.
   *
   * @param rdn - one RDN
   * @returns the pairs
   */
  private avas(rdn: string): Ava[] {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.avas().");
    const parts = this.splitMark(rdn, '+');
    const out: Ava[] = [];
    let i = 0;
    while (i < parts.length) {
      const part = parts[i];
      const at = part.indexOf('=');
      if (at > 0) {
        const attribute = part.slice(0, at).trim().toLowerCase();
        const value = this.unescapeDn(part.slice(at + 1).trim()).trim();
        if (attribute && value) {
          out.push({ attribute: attribute, value: value });
        }
      }
      i += 1;
    }
    log.debug("Leaving AgentProjection.avas(). " + out.length);
    return out;
  }

  /**
   * The naming value of an agent DN, or empty.
   *
   * The parent RDN has to be the single pair `ou=agents`. A parent
   * whose value only contains that word is a different OU. An
   * ancestor further up the name is not the parent. The leaf's `cn`
   * is the id when the RDN has several pairs, and otherwise the one
   * value is.
   *
   * @param dn - a distinguished name
   * @returns the agent id, or ''
   */
  private agentLeaf(dn: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.agentLeaf().");
    let value = '';
    const rdns = this.splitMark(dn, ',');
    if (rdns.length >= 2) {
      const parent = this.avas(rdns[1]);
      const ou = parent.length === 1 &&
        parent[0].attribute === 'ou' &&
        parent[0].value.toLowerCase() === AGENTS_OU;
      if (ou) {
        value = this.leafValue(rdns[0]);
      }
    }
    log.debug("Leaving AgentProjection.agentLeaf().");
    return value;
  }

  /**
   * The id a leaf RDN names. `cn` wins when the RDN has several
   * pairs; otherwise the first value does.
   *
   * @param rdn - the leaf RDN
   * @returns the value, or ''
   */
  private leafValue(rdn: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.leafValue().");
    const leaf = this.avas(rdn);
    let value = '';
    let i = 0;
    while (i < leaf.length) {
      const ava = leaf[i];
      if (!value && ava.value) {
        value = ava.value;
      }
      if (ava.attribute === 'cn' && ava.value) {
        value = ava.value;
      }
      i += 1;
    }
    log.debug("Leaving AgentProjection.leafValue().");
    return value;
  }

  /**
   * The delegate's agent id, when the delegate is an agent.
   *
   * `urn:uuid:` of the id is one. A DN parented by `ou=agents` is
   * the other. A bare id is not, and neither is a DN under an OU
   * that only contains the word.
   *
   * @param value - the relationship's delegate
   * @returns the id, or ''
   */
  private delegateId(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.delegateId().");
    const text = this.text(value);
    let id = this.urnId(text);
    if (!id) {
      id = this.agentLeaf(text);
    }
    log.debug("Leaving AgentProjection.delegateId().");
    return id;
  }

  /**
   * The agent id a caller named, for comparison with the delegate.
   *
   * A URN and an agent DN contribute the id they carry. Any other
   * string is compared as itself, which is how a caller passes the
   * id without wrapping it.
   *
   * @param agentId - the trimmed agent id
   * @returns the comparable id
   */
  private canonical(agentId: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.canonical().");
    let id = this.urnId(agentId);
    if (!id) {
      id = this.agentLeaf(agentId);
    }
    if (!id) {
      id = agentId;
    }
    log.debug("Leaving AgentProjection.canonical().");
    return id;
  }

  /**
   * Whether this caller is the delegate.
   *
   * @param agentId - the trimmed agent id
   * @param delegate - the delegate's agent id
   * @returns true when they are the same agent
   */
  private sameAgent(agentId: string, delegate: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.sameAgent().");
    const same = this.canonical(agentId) === delegate;
    log.debug("Leaving AgentProjection.sameAgent(). " + same);
    return same;
  }

  /**
   * The members of `asked` that `allowed` also names, in the order
   * asked. The comparison is the whole string.
   *
   * A non-empty ask that hits nothing is blocked. An empty ask is
   * not blocked and issues nothing: the relationship's list is not
   * copied in its place.
   *
   * @param asked - what was requested
   * @param allowed - what the relationship names
   * @returns the intersection, and whether a non-empty ask missed
   */
  private narrow(asked: string[], allowed: string[]): Narrowed {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.narrow().");
    const issued: string[] = [];
    let i = 0;
    while (i < asked.length) {
      const item = asked[i];
      if (allowed.indexOf(item) >= 0 && issued.indexOf(item) < 0) {
        issued.push(item);
      }
      i += 1;
    }
    const blocked = asked.length > 0 && issued.length === 0;
    log.debug("Leaving AgentProjection.narrow(). " + issued.length);
    return { issued: issued, blocked: blocked };
  }

  /**
   * The intersection of the request and the relationship.
   *
   * The exchange audience is part of the ask when the request names
   * no audiences, and it has to be one of the audiences issued. A
   * dimension that was asked and missed blocks the whole projection.
   * So does an intersection that issued nothing.
   *
   * @param body - the live relationship
   * @param requested - the caller's requested sets
   * @param audience - the exchange audience
   * @returns the four issued lists, or null when nothing may be
   */
  private project(body: Record<string, unknown>, requested: unknown,
      audience: string): Granted | null {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.project().");
    const asked = this.record(requested) || {};
    const scopes = this.narrow(this.strings(asked.scopes),
      this.strings(body.scopes));
    let audienceAsk = this.strings(asked.audiences);
    if (audienceAsk.length === 0) {
      audienceAsk = [audience];
    }
    const audiences = this.narrow(audienceAsk,
      this.strings(body.audiences));
    const resources = this.narrow(this.strings(asked.resources),
      this.strings(body.resources));
    const operations = this.narrow(this.strings(asked.operations),
      this.strings(body.operations));
    let blocked = scopes.blocked || audiences.blocked ||
      resources.blocked || operations.blocked;
    if (audiences.issued.indexOf(audience) < 0) {
      blocked = true;
    }
    const any = scopes.issued.length + audiences.issued.length +
      resources.issued.length + operations.issued.length;
    let out: Granted | null = null;
    if (!blocked && any > 0) {
      out = {
        ok: true,
        scopes: scopes.issued,
        audiences: audiences.issued,
        resources: resources.issued,
        operations: operations.issued
      };
    }
    log.debug("Leaving AgentProjection.project(). " + (out ? 'Yes.' :
      'Empty.'));
    return out;
  }

  /**
   * The agent id the caller passed beside an act chain.
   *
   * Only `agentId` is read. `presentedAct`, `act` and `sub` are not
   * an agent id, including the innermost one.
   *
   * @param presented - the caller's argument
   * @returns the id, or ''
   */
  private presenter(presented: unknown): string {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.presenter().");
    const body = this.record(presented);
    let id = '';
    if (body) {
      id = this.text(body.agentId);
    }
    log.debug("Leaving AgentProjection.presenter().");
    return id;
  }

  /**
   * The stored exchange, or null.
   *
   * @param exchangeId - the trimmed id; empty looks up nothing
   * @returns the row, or null
   */
  private exchange(exchangeId: string): ExchangeRow | null {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.exchange().");
    let row: ExchangeRow | null = null;
    if (exchangeId) {
      row = this.exchanges.get(exchangeId) || null;
    }
    log.debug("Leaving AgentProjection.exchange().");
    return row;
  }

  /**
   * A substitution of the agent, the session or the audience.
   *
   * The first difference wins, in that order. The same three strings
   * are not a substitution.
   *
   * @param prior - the stored exchange
   * @param agentId - the agent id on this call
   * @param sessionId - the session id on this call
   * @param audience - the audience on this call
   * @returns the refusal, or null when the three match
   */
  private substituted(prior: ExchangeRow, agentId: string,
      sessionId: string, audience: string): Refused | null {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.substituted().");
    let out: Refused | null = null;
    if (prior.agentId !== agentId) {
      out = this.refuse('STS-AGENT-0107', WRONG_AGENT);
    } else if (prior.sessionId !== sessionId) {
      out = this.refuse('STS-AGENT-0108', WRONG_SESSION);
    } else if (prior.audience !== audience) {
      out = this.refuse('STS-AGENT-0109', WRONG_AUDIENCE);
    }
    log.debug("Leaving AgentProjection.substituted().");
    return out;
  }

  /**
   * Drops the oldest expired row, or else the oldest finished row.
   *
   * Map order is insertion order. A succeeded exchange is finished,
   * so a store of them always has a row this can drop.
   *
   * @returns true when a row was dropped
   */
  private evictOne(): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.evictOne().");
    const at = this.now();
    let drop = '';
    for (const row of this.exchanges.values()) {
      if (row.expiresAt > 0 && row.expiresAt <= at) {
        drop = row.id;
        break;
      }
    }
    if (!drop) {
      for (const row of this.exchanges.values()) {
        if (row.finished) {
          drop = row.id;
          break;
        }
      }
    }
    if (drop) {
      this.exchanges.delete(drop);
    }
    log.debug("Leaving AgentProjection.evictOne(). " + (drop ? 'Yes.' :
      'No.'));
    return drop !== '';
  }

  /**
   * Keeps a succeeded exchange. An id already stored keeps its place
   * and its three bindings; only the expiry is refreshed.
   *
   * At the cap, an expired row is dropped, then a finished one.
   * Finished rows are why a full store does not refuse the next
   * exchange. A row that is neither is not dropped, and the new id
   * is then left unstored rather than growing past the cap. Every
   * success is finished, so that branch is the one this store does
   * not take.
   *
   * @param row - the exchange that just succeeded
   */
  private remember(row: ExchangeRow): void {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.remember().");
    const existing = this.exchanges.get(row.id);
    if (existing) {
      existing.expiresAt = row.expiresAt;
      existing.finished = true;
      log.debug("Leaving AgentProjection.remember(). Kept.");
      return;
    }
    let room = this.exchanges.size < AgentProjection.CAP;
    while (!room) {
      const freed = this.evictOne();
      if (!freed) {
        break;
      }
      room = this.exchanges.size < AgentProjection.CAP;
    }
    if (room) {
      this.exchanges.set(row.id, row);
    }
    log.debug("Leaving AgentProjection.remember(). " +
      (room ? 'Stored.' : 'Unstored.'));
  }

  /**
   * Projects one accept onto the relationship.
   *
   * `exchangeId` keys the agent, the session and the audience. A
   * blank id is not a shared key: unrelated calls must not look like
   * substitutions of each other. The issued lists are the
   * intersection. `payroll.pay` against `payroll.read` is empty and
   * is refused.
   *
   * @param input - `exchangeId`, `agentId`, `sessionId`, `audience`,
   *   `relationship` and `requested`
   * @returns the intersection, or a refusal
   */
  accept(input: unknown): Granted | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.accept().");
    const body = this.record(input) || {};
    const lived = this.live(body.relationship);
    if (lived.ok === false) {
      const refused = this.refuse('STS-AGENT-0105', lived.sentence);
      log.debug("Leaving AgentProjection.accept(). Relationship.");
      return refused;
    }
    const agentId = this.text(body.agentId);
    if (!agentId) {
      const refused = this.refuse('STS-AGENT-0107', NAME_AGENT);
      log.debug("Leaving AgentProjection.accept(). No agent.");
      return refused;
    }
    const sessionId = this.text(body.sessionId);
    if (!sessionId) {
      const refused = this.refuse('STS-AGENT-0108', NAME_SESSION);
      log.debug("Leaving AgentProjection.accept(). No session.");
      return refused;
    }
    const audience = this.text(body.audience);
    if (!audience) {
      const refused = this.refuse('STS-AGENT-0109', NAME_AUDIENCE);
      log.debug("Leaving AgentProjection.accept(). No audience.");
      return refused;
    }
    const prior = this.exchange(this.text(body.exchangeId));
    if (prior) {
      const changed = this.substituted(prior, agentId, sessionId,
        audience);
      if (changed) {
        log.debug("Leaving AgentProjection.accept(). Substituted.");
        return changed;
      }
    }
    const delegate = this.delegateId(lived.body.delegate);
    if (!delegate || !this.sameAgent(agentId, delegate)) {
      const refused = this.refuse('STS-AGENT-0107', NOT_DELEGATE);
      log.debug("Leaving AgentProjection.accept(). Not the delegate.");
      return refused;
    }
    const projected = this.project(lived.body, body.requested, audience);
    if (!projected) {
      const refused = this.refuse('STS-AGENT-0106', EMPTY);
      log.debug("Leaving AgentProjection.accept(). Empty.");
      return refused;
    }
    const exchangeId = this.text(body.exchangeId);
    if (exchangeId) {
      this.remember({
        id: exchangeId,
        agentId: agentId,
        sessionId: sessionId,
        audience: audience,
        expiresAt: lived.expiresAt,
        finished: true
      });
    }
    log.debug("Leaving AgentProjection.accept().");
    return projected;
  }

  /**
   * Refuses to treat an `act` chain as the grant.
   *
   * The presenter is `agentId` on the argument. The chain is not
   * walked for an agent, and naming the presenter does not make the
   * chain authority.
   *
   * @param presented - `presentedAct` and the caller's `agentId`
   * @returns the refusal
   */
  actChainIsAuthority(presented: unknown): Refused {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.actChainIsAuthority().");
    const agentId = this.presenter(presented);
    const refused = this.refuse('STS-AGENT-0110', ACT);
    log.debug("Leaving AgentProjection.actChainIsAuthority(). " +
      (agentId ? 'Presenter named.' : 'No presenter.'));
    return refused;
  }

  /**
   * Accepts a token at a tool, except a human one, and only for
   * the audience that tool names.
   *
   * `presentedKind` of `human` is the human's token. It is not a
   * credential the tool may take, even when the audience matches
   * and even when it does not. Any other kind is not that token.
   * A tool that names no audience still accepts it. A tool that
   * names one reads `audience`, and reads `aud` only when
   * `audience` is not a property of the argument, even when
   * `audience` is blank. A string is compared after trim, exactly,
   * and is not folded. An array matches when one trimmed element
   * is that audience; a non-string is ignored. No audience string
   * is missing. A different audience is refused. A match is
   * acceptance at the tool, not a grant.
   *
   * @param input - `presentedKind`, `toolAudience`, and `audience`
   *   or `aud`
   * @returns a refusal for a human token or the wrong audience,
   *   otherwise `{ ok: true }`
   */
  toolAccept(input: unknown): Allowed | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.toolAccept().");
    const body = this.record(input);
    const kind = body ? this.text(body.presentedKind) : '';
    if (kind === 'human') {
      const refused = this.refuse('STS-AGENT-0111', HUMAN);
      log.debug("Leaving AgentProjection.toolAccept(). Human.");
      return refused;
    }
    const toolAudience = body ? this.text(body.toolAudience) : '';
    if (!toolAudience) {
      const out: Allowed = { ok: true };
      log.debug("Leaving AgentProjection.toolAccept(). " +
        "No tool audience.");
      return out;
    }
    // `audience` wins even when it is blank or wrong. `aud` is
    // read only when that property is not on the argument.
    let present = false;
    let raw: unknown = '';
    if (body) {
      if (Object.prototype.hasOwnProperty.call(body, 'audience')) {
        raw = body.audience;
        present = true;
      } else if (Object.prototype.hasOwnProperty.call(body, 'aud')) {
        raw = body.aud;
        present = true;
      }
    }
    let named = false;
    let matched = false;
    if (present && typeof raw === 'string') {
      const audience = this.text(raw);
      if (audience) {
        named = true;
        matched = audience === toolAudience;
      }
    } else if (present && Array.isArray(raw)) {
      let i = 0;
      while (i < raw.length) {
        const item = this.text(raw[i]);
        if (item) {
          named = true;
          if (item === toolAudience) {
            matched = true;
          }
        }
        i += 1;
      }
    }
    if (!named) {
      const refused = this.refuse('STS-AGENT-0109', NAME_AUDIENCE);
      log.debug("Leaving AgentProjection.toolAccept(). " +
        "No audience.");
      return refused;
    }
    if (!matched) {
      const refused = this.refuse('STS-AGENT-0109', WRONG_AUDIENCE);
      log.debug("Leaving AgentProjection.toolAccept(). " +
        "Wrong audience.");
      return refused;
    }
    const out: Allowed = { ok: true };
    log.debug("Leaving AgentProjection.toolAccept().");
    return out;
  }

  /**
   * Allows OnBehalfOf only when the relationship says impersonation.
   *
   * Delegation without that semantic is not OnBehalfOf. A missing,
   * inactive or expired relationship is refused before the semantic
   * is read.
   *
   * @param input - `relationship`
   * @returns `{ ok: true }`, or a refusal
   */
  onBehalfOf(input: unknown): Allowed | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.onBehalfOf().");
    const body = this.record(input) || {};
    const lived = this.live(body.relationship);
    if (lived.ok === false) {
      const refused = this.refuse('STS-AGENT-0105', lived.sentence);
      log.debug("Leaving AgentProjection.onBehalfOf(). Relationship.");
      return refused;
    }
    const semantics = this.strings(lived.body.semantics);
    if (semantics.indexOf('impersonation') < 0) {
      const refused = this.refuse('STS-AGENT-0112', ON_BEHALF);
      log.debug("Leaving AgentProjection.onBehalfOf(). Semantic.");
      return refused;
    }
    const out: Allowed = { ok: true };
    log.debug("Leaving AgentProjection.onBehalfOf().");
    return out;
  }

  /**
   * The workload grant's scope, which is the intersection.
   *
   * `write` against `read` is empty and is refused. A wider request
   * issues only the overlap. The requested scope is not copied out
   * as the grant, and neither is the relationship's whole list.
   *
   * @param input - `relationship` and `requestedScope`
   * @returns the issued scopes, or a refusal
   */
  workloadGrant(input: unknown): ScopeGranted | Refused {
    const { log } = this.deps;
    log.debug("Entering AgentProjection.workloadGrant().");
    const body = this.record(input) || {};
    const lived = this.live(body.relationship);
    if (lived.ok === false) {
      const refused = this.refuse('STS-AGENT-0105', lived.sentence);
      log.debug("Leaving AgentProjection.workloadGrant(). " +
        "Relationship.");
      return refused;
    }
    const asked = this.scopeList(body.requestedScope);
    const allowed = this.strings(lived.body.scopes);
    const issued = this.narrow(asked, allowed);
    if (issued.blocked || issued.issued.length === 0) {
      const refused = this.refuse('STS-AGENT-0113', SCOPE);
      log.debug("Leaving AgentProjection.workloadGrant(). Scope.");
      return refused;
    }
    const out: ScopeGranted = { ok: true, scopes: issued.issued };
    log.debug("Leaving AgentProjection.workloadGrant().");
    return out;
  }
}

const agentProjection = new AgentProjection();

export = agentProjection;
