// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing.ts
//
// ---------------------------------------------------------------------------
// STANDING APPROVAL OF ONE RECURRING ACTIVITY (#3028, section 13).
//
// One transaction is spent once, in agent_approvals.ts. This module
// is the other binding: the same agent, relationship, operation,
// resource and limits may run again. The hash is those five. A
// session and a transaction are not in it, so a later matching run
// matches. The run does not spend the approval. It counts.
//
// OFF UNTIL A SECURITY ADMINISTRATOR TURNS IT ON. The default is
// false, per realm. setEnabled(actor, true) is the only way on, and
// only when actor.role is exactly `security-administrator`. A realm
// administrator is refused, and so is any other role. A body field
// named enabled does not turn it on. Passing anything other than
// the boolean true does not turn it on.
//
// THE BOUNDS ARE THE REALM'S, NOT THE REQUEST'S. An omitted end is
// 90 days from this module's clock. A later end is refused. An
// omitted run limit is 100. A larger one is refused. The first
// error class that was not already recorded for that approval ends
// it. Risk level HIGH ends it. LOW and MEDIUM do not. HIGH is the
// level risk/agent_facts.ts derives; a level on the body is not
// read. Revoking stops the next matching run. A run outside the
// stored limits is refused, and the sentence says a one-transaction
// approval is required. This module does not create that approval.
// Leaving a limit field off the run, or sending one that would turn
// a stored limit off, does not change the stored limit.
//
// chosenBy IS actor.name. A chosenBy on the body is not read.
//
// THE COUNT IS A CLAIM PER RUN NUMBER. cluster_claims.claim is
// called with scope `agent-standing` and value
// `approvalId + ':' + n` for n = 1, 2, … up to the stored maximum.
// The first n the claim store accepts is this run. Two calls at
// once cannot both be given the same n, and the call that finds
// every n taken is refused. The number on the row moves only after
// that answer, and only forward. A `store` answer refuses the run
// and does not invent a number. The claim's own ceiling may be
// shorter than 90 days; the value asked for is the time left on
// the approval.
//
// The rows live on the instance, the same way agent_approvals.ts
// keeps its list. The cap is 10000. At the cap, expired, revoked
// and ended rows are dropped so a new grant is not refused forever.
// Error classes are capped the same way: 64 names for one pair, and
// 10000 pairs. Past either cap the approval ends closed rather than
// growing or pretending the class was not new.
//
// Codes STS-AGENT-0201 through STS-AGENT-0214 are marked. They are
// not registered in common/error_codes.js by this change. A library
// (rule 3). It registers no route.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('./config');
import errorCodes = require('./error_codes');
import stsCrypto = require('./crypto');
import realms = require('./realms');
import claims = require('../cluster/cluster_claims');
import agentFacts = require('../risk/agent_facts');

const log = bunyan.createLogger({ name: 'sts-agent-standing' });
config.registerLogger(log);

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const SECURITY = 'security-administrator';

const OFF = 'Standing approval is off.';
const ROLE = 'Only a security administrator can set standing ' +
  'approval.';
const SAY_ON = 'Standing approval is set with true or false.';
const NAME_CALLER = 'Name the caller.';
const NAME_APPROVAL = 'Name the approval.';
const NAME_AGENT = 'Name the agent.';
const NAME_RELATIONSHIP = 'Name the relationship.';
const NAME_OPERATION = 'Name the operation.';
const NAME_RESOURCE = 'Name the resource.';
const NAME_CLASS = 'Name the error class.';
const NAME_PAYEE = 'Name the payee.';
const LONG = 'The schedule is longer than 90 days.';
const BAD_END = 'The end must be an ISO-8601 instant in UTC, ' +
  'and it must be after now.';
const EXISTS = 'That standing approval already exists.';
const NO_APPROVAL = 'No such standing approval.';
const FULL = 'The list of standing approvals is full.';
const OUTSIDE = 'That run is outside the standing approval. ' +
  'A one-transaction approval is required.';
const RUNS = 'That run is past the run limit. ' +
  'A one-transaction approval is required.';
const PAST = 'That run is past the end of the standing approval. ' +
  'A one-transaction approval is required.';
const NEW_CLASS = 'A new error class ended the standing approval.';
const CLASS_FULL = 'The error class record is full.';
const HIGH = 'Risk level HIGH ended the standing approval.';
const NO_RISK = 'The risk level could not be read.';
const REVOKED = 'The standing approval was revoked.';
const UNCOUNTED = 'The run could not be counted.';
const WIDEN = 'A stored limit cannot be turned off or raised.';
const BAD_AMOUNT = 'The amount limit must be a finite number ' +
  'that is zero or more.';

interface Refusal {
  ok: false;
  errors: string[];
}

interface EnabledOk {
  ok: true;
  enabled: boolean;
}

interface GrantOk {
  ok: true;
  approvalId: string;
  chosenBy: string;
  endsAt: number;
  hash: string;
  maxRuns: number;
  realm: string;
}

interface RunOk {
  ok: true;
  run: number;
}

interface Noted {
  ok: true;
}

interface Limits {
  maxRuns: number;
  endsAt: number;
  maxAmount: string | null;
  payee: string | null;
}

interface StandingRow {
  approvalId: string;
  realm: string;
  agentId: string;
  relationshipId: string;
  operation: string;
  resource: string;
  chosenBy: string;
  hash: string;
  limits: Limits;
  knownClasses: string[];
  overflow: boolean;
  classesLost: boolean;
  taken: number;
  status: 'active' | 'revoked' | 'ended';
  endedReason: 'error' | 'risk' | null;
}

interface ClassBucket {
  names: string[];
  overflow: boolean;
}

interface ClaimAnswer {
  ok?: boolean;
  reason?: string;
}

interface ClaimStore {
  claim(opts: {
    scope: string;
    value: string;
    ttlMs: number;
    realm: string;
  }): Promise<ClaimAnswer>;
}

interface FactAnswer {
  ok?: boolean;
  level?: string;
}

interface FactLookup {
  evaluate(body: {
    subject: string;
    relationshipId: string;
    sessionId: string;
    realm: string;
  }): FactAnswer | null;
}

interface StandingDeps {
  log: {
    debug(message: string): void;
    warn(message: string): void;
  };
  errorCodes: {
    mark(target: object, code: string): object;
    tag(code: string): string;
  };
  crypto: {
    digest(algorithm: string, data: string, encoding: string): string;
  };
  realms: {
    currentId(): string;
  };
  claims: ClaimStore;
  facts: FactLookup;
  now(): number;
}

interface GrantReady {
  ok: true;
  realm: string;
  approvalId: string;
  agentId: string;
  relationshipId: string;
  operation: string;
  resource: string;
  chosenBy: string;
  limits: Limits;
}

interface RunReady {
  ok: true;
  row: StandingRow;
  input: Record<string, unknown>;
}

interface EndOmit {
  kind: 'omit';
}

interface EndBad {
  kind: 'bad';
}

interface EndLong {
  kind: 'long';
}

interface EndAt {
  kind: 'at';
  at: number;
}

type EndRead = EndOmit | EndBad | EndLong | EndAt;

/**
 * Standing approval of one recurring activity (#3028).
 *
 * The instance this module exports is the process's. Another
 * instance has its own rows and its own enabled flag, and the
 * same claim store.
 */
class AgentStanding {
  /** How many approval rows this instance keeps. */
  static readonly ROW_CAP = 10000;

  /** How many error-class names one agent and relationship keep. */
  static readonly CLASS_CAP = 64;

  /** How many agent and relationship pairs keep error classes. */
  static readonly CLASS_KEYS = 10000;

  /** The longest schedule, in days, from the server clock. */
  static readonly MAX_DAYS = 90;

  /** One day. The 90-day bound is this times MAX_DAYS. */
  static readonly DAY_MS = 24 * 60 * 60 * 1000;

  /** Matching runs that proceed. The next one is refused. */
  static readonly MAX_RUNS = 100;

  /** cluster_claims scope for one run number. */
  static readonly CLAIM_SCOPE = 'agent-standing';

  static readonly CODE_OFF = 'STS-AGENT-0201';
  static readonly CODE_ROLE = 'STS-AGENT-0202';
  static readonly CODE_NAME = 'STS-AGENT-0203';
  static readonly CODE_LONG = 'STS-AGENT-0204';
  static readonly CODE_END = 'STS-AGENT-0205';
  static readonly CODE_ABSENT = 'STS-AGENT-0206';
  static readonly CODE_OUTSIDE = 'STS-AGENT-0207';
  static readonly CODE_RUNS = 'STS-AGENT-0208';
  static readonly CODE_PAST = 'STS-AGENT-0209';
  static readonly CODE_CLASS = 'STS-AGENT-0210';
  static readonly CODE_RISK = 'STS-AGENT-0211';
  static readonly CODE_REVOKED = 'STS-AGENT-0212';
  static readonly CODE_CLAIM = 'STS-AGENT-0213';
  static readonly CODE_LIMIT = 'STS-AGENT-0214';

  private readonly rows = new Map<string, StandingRow>();

  private readonly byHash = new Map<string, string>();

  private readonly classes = new Map<string, ClassBucket>();

  private readonly enabled = new Map<string, boolean>();

  private readonly deps: StandingDeps;

  /**
   * @param deps - the clock, the claim store and the risk facts;
   *   omitted, the process's own
   */
  constructor(deps?: StandingDeps) {
    const resolved = deps || AgentStanding.defaultDeps();
    this.deps = resolved;
    resolved.log.debug("Entering AgentStanding.constructor().");
    resolved.log.debug("Leaving AgentStanding.constructor().");
  }

  /**
   * The dependencies of the instance this module exports.
   *
   * @returns the real claim store, risk facts and clock
   */
  static defaultDeps(): StandingDeps {
    log.debug("Entering AgentStanding.defaultDeps().");
    const deps: StandingDeps = {
      log: log,
      errorCodes: errorCodes,
      crypto: stsCrypto,
      realms: realms,
      claims: claims,
      facts: agentFacts,
      now: function () {
        return Date.now();
      }
    };
    log.debug("Leaving AgentStanding.defaultDeps().");
    return deps;
  }

  /**
   * Turns standing approval on or off for the ambient realm.
   * `on` must be the boolean true to enable. Any other role than
   * security-administrator is refused, and the flag is left as it
   * was.
   *
   * @param actor - the caller; `role` and `name` are read here
   * @param on - true enables, false disables
   * @returns the flag now, or one sentence
   */
  setEnabled(actor: unknown, on: unknown): EnabledOk | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.setEnabled().");
    if (this.actorRole(actor) !== SECURITY) {
      const refusal = this.refuse(AgentStanding.CODE_ROLE, ROLE);
      logger.debug("Leaving AgentStanding.setEnabled().");
      return refusal;
    }
    const name = this.actorName(actor);
    if (!name) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, NAME_CALLER);
      logger.debug("Leaving AgentStanding.setEnabled().");
      return refusal;
    }
    if (typeof on !== 'boolean') {
      const refusal = this.refuse(AgentStanding.CODE_ROLE, SAY_ON);
      logger.debug("Leaving AgentStanding.setEnabled().");
      return refusal;
    }
    this.enabled.set(this.realmNow(), on);
    logger.debug("Leaving AgentStanding.setEnabled().");
    return { ok: true, enabled: on };
  }

  /**
   * Records one standing approval. The hash covers the agent, the
   * relationship, the operation, the resource and the limits. A
   * session or a transaction on the body is not part of it.
   *
   * @param actor - the caller; chosenBy is actor.name
   * @param input - the activity and, when the caller sets them, the
   *   tighter limits
   * @returns the stored approval, or one sentence
   */
  grant(actor: unknown, input: unknown): GrantOk | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.grant().");
    const ready = this.readGrant(actor, input);
    // === false, not !: strictNullChecks is off, and only the
    // equality narrows this union. The success shape is not a
    // refusal, so the un-narrowed return does not typecheck.
    if (ready.ok === false) {
      logger.debug("Leaving AgentStanding.grant().");
      return ready;
    }
    const idKey = this.key([ready.realm, ready.approvalId]);
    if (this.rows.has(idKey)) {
      const refusal = this.refuse(AgentStanding.CODE_ABSENT, EXISTS);
      logger.debug("Leaving AgentStanding.grant().");
      return refusal;
    }
    const bucket = this.classBucket(ready.realm, ready.agentId,
      ready.relationshipId, false);
    if (bucket.overflow) {
      const refusal = this.refuse(AgentStanding.CODE_CLASS, CLASS_FULL);
      logger.debug("Leaving AgentStanding.grant().");
      return refusal;
    }
    const hash = this.hashOf(ready.agentId, ready.relationshipId,
      ready.operation, ready.resource, ready.limits);
    const hashKey = this.key([ready.realm, hash]);
    if (this.byHash.has(hashKey)) {
      const refusal = this.refuse(AgentStanding.CODE_ABSENT, EXISTS);
      logger.debug("Leaving AgentStanding.grant().");
      return refusal;
    }
    this.evict();
    if (this.rows.size >= AgentStanding.ROW_CAP) {
      const refusal = this.refuse(AgentStanding.CODE_ABSENT, FULL);
      logger.debug("Leaving AgentStanding.grant().");
      return refusal;
    }
    const row: StandingRow = {
      approvalId: ready.approvalId,
      realm: ready.realm,
      agentId: ready.agentId,
      relationshipId: ready.relationshipId,
      operation: ready.operation,
      resource: ready.resource,
      chosenBy: ready.chosenBy,
      hash: hash,
      limits: ready.limits,
      knownClasses: bucket.names.slice(),
      overflow: false,
      classesLost: false,
      taken: 0,
      status: 'active',
      endedReason: null
    };
    this.rows.set(idKey, row);
    this.byHash.set(hashKey, row.approvalId);
    const out: GrantOk = {
      ok: true,
      approvalId: row.approvalId,
      chosenBy: row.chosenBy,
      endsAt: row.limits.endsAt,
      hash: row.hash,
      maxRuns: row.limits.maxRuns,
      realm: row.realm
    };
    logger.debug("Leaving AgentStanding.grant().");
    return out;
  }

  /**
   * Counts one matching run. A session, a transaction, a payment id
   * and any limit field on the body are not the binding and do not
   * change the stored limits.
   *
   * @param actor - the caller, who must be named
   * @param input - the approval and the activity
   * @returns the run number, or one sentence
   */
  async run(actor: unknown, input: unknown): Promise<RunOk | Refusal> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.run().");
    const opened = this.readRun(actor, input);
    if (opened.ok === false) {
      logger.debug("Leaving AgentStanding.run().");
      return opened;
    }
    const stopped = this.blocked(opened.row);
    if (stopped) {
      logger.debug("Leaving AgentStanding.run().");
      return stopped;
    }
    const outside = this.withinLimits(opened.row, opened.input);
    if (outside) {
      logger.debug("Leaving AgentStanding.run().");
      return outside;
    }
    try {
      const counted = await this.takeRun(opened.row);
      logger.debug("Leaving AgentStanding.run().");
      return counted;
    } catch (e) {
      logger.debug("Caught in AgentStanding.run(): " +
        ((e && (e as Error).message) || e));
      const refusal = this.refuse(AgentStanding.CODE_CLAIM, UNCOUNTED);
      logger.debug("Leaving AgentStanding.run().");
      return refusal;
    }
  }

  /**
   * Revokes a standing approval. The next matching run is refused.
   * The actor is the caller, not a name on the body.
   *
   * @param actor - the caller, who must be named
   * @param approvalId - the approval to revoke
   * @returns the acceptance, or one sentence
   */
  revoke(actor: unknown, approvalId: unknown): Noted | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.revoke().");
    if (!this.isEnabled()) {
      const refusal = this.refuse(AgentStanding.CODE_OFF, OFF);
      logger.debug("Leaving AgentStanding.revoke().");
      return refusal;
    }
    if (!this.actorName(actor)) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, NAME_CALLER);
      logger.debug("Leaving AgentStanding.revoke().");
      return refusal;
    }
    const id = this.textOf(approvalId);
    if (!id) {
      const refusal = this.refuse(AgentStanding.CODE_ABSENT,
        NO_APPROVAL);
      logger.debug("Leaving AgentStanding.revoke().");
      return refusal;
    }
    const row = this.rows.get(this.key([this.realmNow(), id]));
    if (!row) {
      const refusal = this.refuse(AgentStanding.CODE_ABSENT,
        NO_APPROVAL);
      logger.debug("Leaving AgentStanding.revoke().");
      return refusal;
    }
    row.status = 'revoked';
    require('../ssf/agent_signals').emit({ type: 'approval-revoked',
      subject: id, agent: row.agentId });
    logger.debug("Leaving AgentStanding.revoke().");
    return { ok: true };
  }

  /**
   * Records an error class the server observed. The class is not
   * taken from a run body. The first class that was not already on
   * the approval ends that approval.
   *
   * @param input - the agent, the relationship and the class
   * @returns the acceptance, or one sentence
   */
  noteError(input: unknown): Noted | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.noteError().");
    const record = this.recordOf(input);
    const agentId = this.textOf(record && record.agentId);
    if (!agentId) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, NAME_AGENT);
      logger.debug("Leaving AgentStanding.noteError().");
      return refusal;
    }
    const relationshipId = this.textOf(record &&
      record.relationshipId);
    if (!relationshipId) {
      const refusal = this.refuse(AgentStanding.CODE_NAME,
        NAME_RELATIONSHIP);
      logger.debug("Leaving AgentStanding.noteError().");
      return refusal;
    }
    const errorClass = this.textOf(record && record.errorClass);
    if (!errorClass) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, NAME_CLASS);
      logger.debug("Leaving AgentStanding.noteError().");
      return refusal;
    }
    const realm = this.realmNow();
    const remembered = this.rememberClass(realm, agentId,
      relationshipId, errorClass);
    if (!remembered) {
      const refusal = this.refuse(AgentStanding.CODE_CLASS, CLASS_FULL);
      logger.debug("Leaving AgentStanding.noteError().");
      return refusal;
    }
    logger.debug("Leaving AgentStanding.noteError().");
    return { ok: true };
  }

  /**
   * The grant, or the first thing wrong with it. chosenBy is the
   * actor's name. The body is not asked who chose it.
   *
   * @param actor - the caller
   * @param input - the grant body
   * @returns the fields, or a refusal
   */
  private readGrant(actor: unknown, input: unknown):
      GrantReady | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.readGrant().");
    if (!this.isEnabled()) {
      const refusal = this.refuse(AgentStanding.CODE_OFF, OFF);
      logger.debug("Leaving AgentStanding.readGrant().");
      return refusal;
    }
    const chosenBy = this.actorName(actor);
    if (!chosenBy) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, NAME_CALLER);
      logger.debug("Leaving AgentStanding.readGrant().");
      return refusal;
    }
    const record = this.recordOf(input);
    const named = this.namesOf(record, AgentStanding.CODE_NAME);
    if (named.ok === false) {
      logger.debug("Leaving AgentStanding.readGrant().");
      return named;
    }
    const limits = this.limitsOf(record);
    if (limits.ok === false) {
      logger.debug("Leaving AgentStanding.readGrant().");
      return limits;
    }
    const ready: GrantReady = {
      ok: true,
      realm: this.realmNow(),
      approvalId: named.approvalId,
      agentId: named.agentId,
      relationshipId: named.relationshipId,
      operation: named.operation,
      resource: named.resource,
      chosenBy: chosenBy,
      limits: limits.limits
    };
    logger.debug("Leaving AgentStanding.readGrant().");
    return ready;
  }

  /**
   * The run's row, after the binding is checked. A different agent,
   * relationship, operation or resource is outside the approval. A
   * missing one is a missing name, not a match.
   *
   * @param actor - the caller
   * @param input - the run body
   * @returns the row, or a refusal
   */
  private readRun(actor: unknown, input: unknown): RunReady | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.readRun().");
    if (!this.isEnabled()) {
      const refusal = this.refuse(AgentStanding.CODE_OFF, OFF);
      logger.debug("Leaving AgentStanding.readRun().");
      return refusal;
    }
    if (!this.actorName(actor)) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, NAME_CALLER);
      logger.debug("Leaving AgentStanding.readRun().");
      return refusal;
    }
    const record = this.recordOf(input);
    const named = this.namesOf(record, AgentStanding.CODE_NAME);
    if (named.ok === false) {
      logger.debug("Leaving AgentStanding.readRun().");
      return named;
    }
    const row = this.rows.get(this.key([this.realmNow(),
      named.approvalId]));
    if (!row) {
      const refusal = this.refuse(AgentStanding.CODE_ABSENT,
        NO_APPROVAL);
      logger.debug("Leaving AgentStanding.readRun().");
      return refusal;
    }
    const same = row.agentId === named.agentId &&
      row.relationshipId === named.relationshipId &&
      row.operation === named.operation &&
      row.resource === named.resource;
    if (!same) {
      const refusal = this.refuse(AgentStanding.CODE_OUTSIDE, OUTSIDE);
      logger.debug("Leaving AgentStanding.readRun().");
      return refusal;
    }
    const ready: RunReady = {
      ok: true,
      row: row,
      input: record || {}
    };
    logger.debug("Leaving AgentStanding.readRun().");
    return ready;
  }

  /**
   * The five names every grant and every run carries. The code is
   * the caller's, so a grant and a run share the wording.
   *
   * @param record - the body, or null
   * @param code - the code a missing name is marked with
   * @returns the names, or a refusal
   */
  private namesOf(record: Record<string, unknown> | null, code: string):
      { ok: true; approvalId: string; agentId: string;
        relationshipId: string; operation: string; resource: string } |
      Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.namesOf().");
    const approvalId = this.textOf(record && record.approvalId);
    if (!approvalId) {
      const refusal = this.refuse(code, NAME_APPROVAL);
      logger.debug("Leaving AgentStanding.namesOf().");
      return refusal;
    }
    const agentId = this.textOf(record && record.agentId);
    if (!agentId) {
      const refusal = this.refuse(code, NAME_AGENT);
      logger.debug("Leaving AgentStanding.namesOf().");
      return refusal;
    }
    const relationshipId = this.textOf(record &&
      record.relationshipId);
    if (!relationshipId) {
      const refusal = this.refuse(code, NAME_RELATIONSHIP);
      logger.debug("Leaving AgentStanding.namesOf().");
      return refusal;
    }
    const operation = this.textOf(record && record.operation);
    if (!operation) {
      const refusal = this.refuse(code, NAME_OPERATION);
      logger.debug("Leaving AgentStanding.namesOf().");
      return refusal;
    }
    const resource = this.textOf(record && record.resource);
    if (!resource) {
      const refusal = this.refuse(code, NAME_RESOURCE);
      logger.debug("Leaving AgentStanding.namesOf().");
      return refusal;
    }
    logger.debug("Leaving AgentStanding.namesOf().");
    return {
      ok: true,
      approvalId: approvalId,
      agentId: agentId,
      relationshipId: relationshipId,
      operation: operation,
      resource: resource
    };
  }

  /**
   * The limits that will be stored. An omitted end is 90 days from
   * the server clock. An omitted run limit is 100. A value that
   * would turn either off, or turn off the error-class end or the
   * HIGH end, is refused. A body clock is not read.
   *
   * @param record - the grant body, or null
   * @returns the limits, or a refusal
   */
  private limitsOf(record: Record<string, unknown> | null):
      { ok: true; limits: Limits } | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.limitsOf().");
    const source = record || {};
    const widened = this.widened(source);
    if (widened) {
      logger.debug("Leaving AgentStanding.limitsOf().");
      return widened;
    }
    const runs = this.runsOf(source.maxRuns);
    if (runs.ok === false) {
      logger.debug("Leaving AgentStanding.limitsOf().");
      return runs;
    }
    const now = this.deps.now();
    const end = this.endOf(source.endsAt, now);
    if (end.kind === 'bad') {
      const refusal = this.refuse(AgentStanding.CODE_END, BAD_END);
      logger.debug("Leaving AgentStanding.limitsOf().");
      return refusal;
    }
    if (end.kind === 'long') {
      const refusal = this.refuse(AgentStanding.CODE_LONG, LONG);
      logger.debug("Leaving AgentStanding.limitsOf().");
      return refusal;
    }
    let endsAt = now +
      (AgentStanding.MAX_DAYS * AgentStanding.DAY_MS);
    if (end.kind === 'at') {
      endsAt = end.at;
    }
    const amount = this.maxAmountOf(source.maxAmount);
    if (amount.ok === false) {
      logger.debug("Leaving AgentStanding.limitsOf().");
      return amount;
    }
    const payee = this.payeeOf(source.payee);
    if (payee.ok === false) {
      logger.debug("Leaving AgentStanding.limitsOf().");
      return payee;
    }
    logger.debug("Leaving AgentStanding.limitsOf().");
    return {
      ok: true,
      limits: {
        maxRuns: runs.maxRuns,
        endsAt: endsAt,
        maxAmount: amount.maxAmount,
        payee: payee.payee
      }
    };
  }

  /**
   * True when the body tries to turn a default end condition off.
   * An omitted field is not an attempt. The stored condition stays
   * on either way: this only refuses the attempt.
   *
   * @param source - the grant body
   * @returns the refusal, or null when nothing was turned off
   */
  private widened(source: Record<string, unknown>): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.widened().");
    const errorFlag = source.endOnNewErrorClass;
    const riskFlag = source.endOnHighRisk;
    let off = false;
    if (errorFlag !== undefined && errorFlag !== true) {
      off = true;
    }
    if (riskFlag !== undefined && riskFlag !== true) {
      off = true;
    }
    if (!off) {
      logger.debug("Leaving AgentStanding.widened().");
      return null;
    }
    const refusal = this.refuse(AgentStanding.CODE_LIMIT, WIDEN);
    logger.debug("Leaving AgentStanding.widened().");
    return refusal;
  }

  /**
   * The run limit. Omitted means 100. Anything outside 1..100,
   * including a number past 100 and a null, is refused.
   *
   * @param raw - the presented maxRuns
   * @returns the limit, or a refusal
   */
  private runsOf(raw: unknown): { ok: true; maxRuns: number } | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.runsOf().");
    if (raw === undefined) {
      logger.debug("Leaving AgentStanding.runsOf().");
      return { ok: true, maxRuns: AgentStanding.MAX_RUNS };
    }
    const whole = typeof raw === 'number' && Number.isFinite(raw) &&
      Math.floor(raw) === raw;
    if (!whole || (raw as number) < 1 ||
        (raw as number) > AgentStanding.MAX_RUNS) {
      const refusal = this.refuse(AgentStanding.CODE_LIMIT, WIDEN);
      logger.debug("Leaving AgentStanding.runsOf().");
      return refusal;
    }
    logger.debug("Leaving AgentStanding.runsOf().");
    return { ok: true, maxRuns: raw as number };
  }

  /**
   * The schedule's end. Undefined is omitted. Anything else that is
   * not an instant after now, and within 90 days of now, is refused.
   * The clock is the one passed in, never a field of the body.
   *
   * @param raw - the presented end
   * @param now - the server clock, in milliseconds
   * @returns omitted, bad, too long, or the instant
   */
  private endOf(raw: unknown, now: number): EndRead {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.endOf().");
    if (raw === undefined) {
      logger.debug("Leaving AgentStanding.endOf(). Omitted.");
      return { kind: 'omit' };
    }
    if (typeof raw !== 'string' || !ISO.test(raw)) {
      logger.debug("Leaving AgentStanding.endOf(). Bad.");
      return { kind: 'bad' };
    }
    const at = Date.parse(raw);
    if (!Number.isFinite(at) || at <= now) {
      logger.debug("Leaving AgentStanding.endOf(). Not after now.");
      return { kind: 'bad' };
    }
    const span = AgentStanding.MAX_DAYS * AgentStanding.DAY_MS;
    if (at - now > span) {
      logger.debug("Leaving AgentStanding.endOf(). Too long.");
      return { kind: 'long' };
    }
    logger.debug("Leaving AgentStanding.endOf().");
    return { kind: 'at', at: at };
  }

  /**
   * An optional amount ceiling. Omitted, or null, means there is no
   * amount ceiling yet. A present value that is not zero or more is
   * refused.
   *
   * @param raw - the presented maximum
   * @returns the canonical text, or null, or a refusal
   */
  private maxAmountOf(raw: unknown):
      { ok: true; maxAmount: string | null } | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.maxAmountOf().");
    if (raw === undefined || raw === null) {
      logger.debug("Leaving AgentStanding.maxAmountOf().");
      return { ok: true, maxAmount: null };
    }
    const text = this.amountOf(raw);
    const value = text === null ? Number.NaN : Number(text);
    if (text === null || !Number.isFinite(value) || value < 0) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, BAD_AMOUNT);
      logger.debug("Leaving AgentStanding.maxAmountOf().");
      return refusal;
    }
    logger.debug("Leaving AgentStanding.maxAmountOf().");
    return { ok: true, maxAmount: text };
  }

  /**
   * An optional payee the runs must name. Omitted, or null, means
   * the approval does not fix a payee. A blank string is not one.
   *
   * @param raw - the presented payee
   * @returns the payee, or null, or a refusal
   */
  private payeeOf(raw: unknown):
      { ok: true; payee: string | null } | Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.payeeOf().");
    if (raw === undefined || raw === null) {
      logger.debug("Leaving AgentStanding.payeeOf().");
      return { ok: true, payee: null };
    }
    const payee = this.textOf(raw);
    if (!payee) {
      const refusal = this.refuse(AgentStanding.CODE_NAME, NAME_PAYEE);
      logger.debug("Leaving AgentStanding.payeeOf(). Blank.");
      return refusal;
    }
    logger.debug("Leaving AgentStanding.payeeOf().");
    return { ok: true, payee: payee };
  }

  /**
   * Whether this run is inside the stored amount and payee. An
   * omitted amount does not remove a stored ceiling. A limit field
   * on the body is not read.
   *
   * @param row - the stored approval
   * @param input - the run body
   * @returns the refusal, or null when the run is inside
   */
  private withinLimits(row: StandingRow,
      input: Record<string, unknown>): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.withinLimits().");
    const ceiling = row.limits.maxAmount;
    if (ceiling !== null) {
      const presented = this.amountOf(input.amount);
      const value = presented === null ? Number.NaN : Number(presented);
      const cap = Number(ceiling);
      const inside = Number.isFinite(value) && value >= 0 &&
        Number.isFinite(cap) && value <= cap;
      if (!inside) {
        const refusal = this.refuse(AgentStanding.CODE_OUTSIDE,
          OUTSIDE);
        logger.debug("Leaving AgentStanding.withinLimits().");
        return refusal;
      }
    }
    if (row.limits.payee !== null) {
      const payee = this.textOf(input.payee);
      if (payee !== row.limits.payee) {
        const refusal = this.refuse(AgentStanding.CODE_OUTSIDE,
          OUTSIDE);
        logger.debug("Leaving AgentStanding.withinLimits().");
        return refusal;
      }
    }
    logger.debug("Leaving AgentStanding.withinLimits().");
    return null;
  }

  /**
   * Revoked, ended, a new error class, HIGH risk, or the schedule's
   * end. A missing risk level refuses this run and does not mark the
   * approval ended. Anything other than HIGH is not an end.
   *
   * @param row - the stored approval
   * @returns the refusal, or null while the approval can still run
   */
  private blocked(row: StandingRow): Refusal | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.blocked().");
    if (row.status === 'revoked') {
      const refusal = this.refuse(AgentStanding.CODE_REVOKED, REVOKED);
      logger.debug("Leaving AgentStanding.blocked().");
      return refusal;
    }
    if (row.status === 'ended') {
      const refusal = this.endedRefusal(row);
      logger.debug("Leaving AgentStanding.blocked().");
      return refusal;
    }
    if (row.classesLost || row.overflow || this.newClass(row)) {
      row.status = 'ended';
      row.endedReason = 'error';
      const refusal = this.refuse(AgentStanding.CODE_CLASS, NEW_CLASS);
      logger.debug("Leaving AgentStanding.blocked().");
      return refusal;
    }
    const level = this.riskLevel(row);
    if (level === null) {
      const refusal = this.refuse(AgentStanding.CODE_RISK, NO_RISK);
      logger.debug("Leaving AgentStanding.blocked().");
      return refusal;
    }
    if (level === 'HIGH') {
      row.status = 'ended';
      row.endedReason = 'risk';
      const refusal = this.refuse(AgentStanding.CODE_RISK, HIGH);
      logger.debug("Leaving AgentStanding.blocked().");
      return refusal;
    }
    if (this.deps.now() >= row.limits.endsAt) {
      const refusal = this.refuse(AgentStanding.CODE_PAST, PAST);
      logger.debug("Leaving AgentStanding.blocked().");
      return refusal;
    }
    logger.debug("Leaving AgentStanding.blocked().");
    return null;
  }

  /**
   * The refusal for an approval that has already ended. A risk end
   * stays a risk end. Anything else is the error-class end, which
   * is also the answer when the reason was not recorded.
   *
   * @param row - the ended approval
   * @returns the refusal
   */
  private endedRefusal(row: StandingRow): Refusal {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.endedRefusal().");
    if (row.endedReason === 'risk') {
      const refusal = this.refuse(AgentStanding.CODE_RISK, HIGH);
      logger.debug("Leaving AgentStanding.endedRefusal().");
      return refusal;
    }
    const refusal = this.refuse(AgentStanding.CODE_CLASS, NEW_CLASS);
    logger.debug("Leaving AgentStanding.endedRefusal().");
    return refusal;
  }

  /**
   * Whether the server has recorded an error class this approval
   * did not already have. The run body is not consulted.
   *
   * @param row - the stored approval
   * @returns true when a class is new
   */
  private newClass(row: StandingRow): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.newClass().");
    const bucket = this.classBucket(row.realm, row.agentId,
      row.relationshipId, false);
    let found = false;
    for (let i = 0; i < bucket.names.length; i++) {
      if (row.knownClasses.indexOf(bucket.names[i]) < 0) {
        found = true;
      }
    }
    if (bucket.overflow) {
      found = true;
    }
    logger.debug("Leaving AgentStanding.newClass(). " + found);
    return found;
  }

  /**
   * The risk level for the agent, from the fact store. The subject
   * is the agent. The relationship and the session name passed to
   * the fact store are the approval's own: that store refuses a
   * missing name, and neither name is the fact's key. The run's
   * session is not read. Null means the level could not be read.
   *
   * @param row - the stored approval
   * @returns the level, or null
   */
  private riskLevel(row: StandingRow): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.riskLevel().");
    let looked: FactAnswer | null = null;
    try {
      looked = this.deps.facts.evaluate({
        subject: row.agentId,
        relationshipId: row.relationshipId,
        sessionId: row.approvalId,
        realm: row.realm
      });
    } catch (e) {
      logger.debug("Caught in AgentStanding.riskLevel(): " +
        ((e && (e as Error).message) || e));
      logger.debug("Leaving AgentStanding.riskLevel(). Thrown.");
      return null;
    }
    if (!looked || looked.ok === false) {
      logger.debug("Leaving AgentStanding.riskLevel(). Unread.");
      return null;
    }
    if (typeof looked.level !== 'string' || looked.level.length === 0) {
      logger.debug("Leaving AgentStanding.riskLevel(). Empty.");
      return null;
    }
    logger.debug("Leaving AgentStanding.riskLevel().");
    return looked.level;
  }

  /**
   * Takes the next run number. Each number is one claim. The first
   * claim the store accepts is this run. A number the store says is
   * already used is skipped. Past the stored maximum, the run is
   * refused and no further claim is made.
   *
   * @param row - the approval being counted
   * @returns the run number, or one sentence
   */
  private async takeRun(row: StandingRow): Promise<RunOk | Refusal> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.takeRun().");
    const max = row.limits.maxRuns;
    let n = row.taken + 1;
    if (n < 1) {
      n = 1;
    }
    while (n <= max) {
      let claimed: ClaimAnswer | null = null;
      try {
        claimed = await this.askClaim(row, n);
      } catch (e) {
        logger.debug("Caught in AgentStanding.takeRun(): " +
          ((e && (e as Error).message) || e));
        const refusal = this.refuse(AgentStanding.CODE_CLAIM,
          UNCOUNTED);
        logger.debug("Leaving AgentStanding.takeRun().");
        return refusal;
      }
      if (claimed && claimed.ok === true) {
        if (n > row.taken) {
          row.taken = n;
        }
        const stopped = this.blocked(row);
        if (stopped) {
          logger.debug("Leaving AgentStanding.takeRun().");
          return stopped;
        }
        logger.debug("Leaving AgentStanding.takeRun().");
        return { ok: true, run: n };
      }
      if (claimed && claimed.reason === 'used') {
        if (n > row.taken) {
          row.taken = n;
        }
        n += 1;
        continue;
      }
      const refusal = this.refuse(AgentStanding.CODE_CLAIM, UNCOUNTED);
      logger.debug("Leaving AgentStanding.takeRun().");
      return refusal;
    }
    const refusal = this.refuse(AgentStanding.CODE_RUNS, RUNS);
    logger.debug("Leaving AgentStanding.takeRun().");
    return refusal;
  }

  /**
   * One claim for one run number. The value is the approval id, a
   * colon, and the number. A throw is a store failure, not a taken
   * number.
   *
   * @param row - the approval
   * @param n - the run number being asked for
   * @returns the claim's answer
   */
  private askClaim(row: StandingRow, n: number): Promise<ClaimAnswer> {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.askClaim().");
    let ttlMs = Math.floor(row.limits.endsAt - this.deps.now());
    if (!Number.isFinite(ttlMs) || ttlMs < 1000) {
      ttlMs = 1000;
    }
    let pending: Promise<ClaimAnswer>;
    try {
      pending = Promise.resolve(this.deps.claims.claim({
        scope: AgentStanding.CLAIM_SCOPE,
        value: row.approvalId + ':' + String(n),
        ttlMs: ttlMs,
        realm: row.realm
      }));
    } catch (e) {
      logger.debug("Caught in AgentStanding.askClaim(): " +
        ((e && (e as Error).message) || e));
      logger.debug("Leaving AgentStanding.askClaim().");
      return Promise.resolve({ ok: false, reason: 'store' });
    }
    logger.debug("Leaving AgentStanding.askClaim().");
    return pending.then(function (claimed) {
      return claimed || { ok: false, reason: 'store' };
    }, function (e) {
      logger.debug("Caught in AgentStanding.askClaim(): " +
        ((e && (e as Error).message) || e));
      return { ok: false, reason: 'store' };
    });
  }

  /**
   * Records a class the server observed and ends approvals that did
   * not already have it. A class already recorded is not new.
   *
   * @param realm - the ambient realm
   * @param agentId - the agent
   * @param relationshipId - the relationship
   * @param errorClass - the class
   * @returns false when the record could not be kept
   */
  private rememberClass(realm: string, agentId: string,
      relationshipId: string, errorClass: string): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.rememberClass().");
    const bucket = this.classBucket(realm, agentId, relationshipId,
      true);
    if (bucket.overflow && bucket.names.length === 0 &&
        !this.classes.has(this.key([realm, agentId,
          relationshipId]))) {
      logger.debug("Leaving AgentStanding.rememberClass(). Full.");
      return false;
    }
    if (bucket.names.indexOf(errorClass) >= 0) {
      logger.debug("Leaving AgentStanding.rememberClass(). Known.");
      return true;
    }
    if (bucket.names.length >= AgentStanding.CLASS_CAP) {
      bucket.overflow = true;
      this.endForClass(realm, agentId, relationshipId, errorClass);
      logger.debug("Leaving AgentStanding.rememberClass(). Cap.");
      return true;
    }
    bucket.names.push(errorClass);
    this.endForClass(realm, agentId, relationshipId, errorClass);
    logger.debug("Leaving AgentStanding.rememberClass().");
    return true;
  }

  /**
   * Ends active approvals of this pair that did not already record
   * the class.
   *
   * @param realm - the realm
   * @param agentId - the agent
   * @param relationshipId - the relationship
   * @param errorClass - the class just observed
   * @returns nothing
   */
  private endForClass(realm: string, agentId: string,
      relationshipId: string, errorClass: string): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.endForClass().");
    this.rows.forEach(function (row) {
      if (row.realm !== realm || row.agentId !== agentId ||
          row.relationshipId !== relationshipId) {
        return;
      }
      if (row.status !== 'active') {
        return;
      }
      if (row.knownClasses.indexOf(errorClass) >= 0) {
        return;
      }
      row.status = 'ended';
      row.endedReason = 'error';
    });
    logger.debug("Leaving AgentStanding.endForClass().");
  }

  /**
   * The error classes for one pair. Created only when `create` is
   * set. At the key cap, the oldest pair is dropped and its live
   * approvals are marked so the next run ends.
   *
   * @param realm - the realm
   * @param agentId - the agent
   * @param relationshipId - the relationship
   * @param create - whether to add the bucket
   * @returns the bucket; a synthetic overflow bucket is not stored
   */
  private classBucket(realm: string, agentId: string,
      relationshipId: string, create: boolean): ClassBucket {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.classBucket().");
    const key = this.key([realm, agentId, relationshipId]);
    let found = this.classes.get(key);
    if (!found && !create) {
      const empty: ClassBucket = { names: [], overflow: false };
      logger.debug("Leaving AgentStanding.classBucket(). None.");
      return empty;
    }
    if (!found) {
      if (this.classes.size >= AgentStanding.CLASS_KEYS) {
        const oldest = this.classes.keys().next().value;
        if (typeof oldest === 'string') {
          this.classes.delete(oldest);
          this.loseClasses(oldest);
        }
      }
      if (this.classes.size >= AgentStanding.CLASS_KEYS) {
        const blocked: ClassBucket = { names: [], overflow: true };
        logger.debug("Leaving AgentStanding.classBucket(). Full.");
        return blocked;
      }
      found = { names: [], overflow: false };
      this.classes.set(key, found);
    }
    logger.debug("Leaving AgentStanding.classBucket().");
    return found;
  }

  /**
   * Marks live approvals whose error-class record was dropped. The
   * next run ends. The key is the JSON this module wrote.
   *
   * @param key - the dropped bucket's key
   * @returns nothing
   */
  private loseClasses(key: string): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.loseClasses().");
    let parts: unknown = null;
    try {
      parts = JSON.parse(key);
    } catch (e) {
      logger.debug("Caught in AgentStanding.loseClasses(): " +
        ((e && (e as Error).message) || e));
      parts = null;
    }
    if (!Array.isArray(parts) || parts.length !== 3) {
      logger.debug("Leaving AgentStanding.loseClasses(). Bad key.");
      return;
    }
    const realm = typeof parts[0] === 'string' ? parts[0] : '';
    const agentId = typeof parts[1] === 'string' ? parts[1] : '';
    const relationshipId = typeof parts[2] === 'string' ? parts[2] : '';
    this.rows.forEach(function (row) {
      if (row.realm === realm && row.agentId === agentId &&
          row.relationshipId === relationshipId &&
          row.status === 'active') {
        row.classesLost = true;
      }
    });
    logger.debug("Leaving AgentStanding.loseClasses().");
  }

  /**
   * Drops expired, revoked and ended rows when the list is at its
   * cap. Below the cap they stay, so a run can still be told why it
   * was refused.
   *
   * @returns how many rows were dropped
   */
  private evict(): number {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.evict().");
    if (this.rows.size < AgentStanding.ROW_CAP) {
      logger.debug("Leaving AgentStanding.evict(). Room.");
      return 0;
    }
    const now = this.deps.now();
    const dead: string[] = [];
    this.rows.forEach(function (row, key) {
      if (row.status !== 'active' || row.limits.endsAt <= now) {
        dead.push(key);
      }
    });
    const self = this;
    dead.forEach(function (key) {
      self.drop(key);
    });
    logger.debug("Leaving AgentStanding.evict(). " + dead.length);
    return dead.length;
  }

  /**
   * Removes one row and its hash entry.
   *
   * @param key - the row key
   * @returns nothing
   */
  private drop(key: string): void {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.drop().");
    const row = this.rows.get(key);
    if (!row) {
      logger.debug("Leaving AgentStanding.drop(). Missing.");
      return;
    }
    this.rows.delete(key);
    const hashKey = this.key([row.realm, row.hash]);
    if (this.byHash.get(hashKey) === row.approvalId) {
      this.byHash.delete(hashKey);
    }
    logger.debug("Leaving AgentStanding.drop().");
  }

  /**
   * SHA-256 of the binding. The order is the agent, the
   * relationship, the operation, the resource, and the limits.
   * Session and transaction are not arguments.
   *
   * @param agentId - the agent
   * @param relationshipId - the relationship
   * @param operation - the operation
   * @param resource - the resource
   * @param limits - the stored limits
   * @returns the base64url digest
   */
  private hashOf(agentId: string, relationshipId: string,
      operation: string, resource: string, limits: Limits): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.hashOf().");
    const limitsText = JSON.stringify({
      maxRuns: limits.maxRuns,
      endsAt: limits.endsAt,
      endOnNewErrorClass: true,
      endOnHighRisk: true,
      maxAmount: limits.maxAmount,
      payee: limits.payee
    });
    const digest = this.deps.crypto.digest('sha256',
      JSON.stringify([agentId, relationshipId, operation, resource,
        limitsText]),
      'base64url');
    logger.debug("Leaving AgentStanding.hashOf().");
    return digest;
  }

  /**
   * Whether standing approval is on in the ambient realm. A missing
   * flag is off. It is not read from a request.
   *
   * @returns true when a security administrator has enabled it
   */
  private isEnabled(): boolean {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.isEnabled().");
    const on = this.enabled.get(this.realmNow()) === true;
    logger.debug("Leaving AgentStanding.isEnabled(). " + on);
    return on;
  }

  /**
   * A refusal. The code is marked on the result and is not one of
   * its enumerable fields.
   *
   * @param code - the operator's code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refusal {
    const { log: logger, errorCodes: codes } = this.deps;
    logger.debug("Entering AgentStanding.refuse().");
    const out: Refusal = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    logger.warn(codes.tag(code) + 'agent standing: ' + sentence);
    logger.debug("Leaving AgentStanding.refuse().");
    return out;
  }

  /**
   * The caller's name. A string actor, a missing name and a blank
   * name are all unnamed.
   *
   * @param actor - the caller
   * @returns the trimmed name, or empty
   */
  private actorName(actor: unknown): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.actorName().");
    const record = this.recordOf(actor);
    const name = this.textOf(record && record.name);
    logger.debug("Leaving AgentStanding.actorName().");
    return name || '';
  }

  /**
   * The caller's role, compared exactly. Case is significant.
   *
   * @param actor - the caller
   * @returns the trimmed role, or empty
   */
  private actorRole(actor: unknown): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.actorRole().");
    const record = this.recordOf(actor);
    const role = this.textOf(record && record.role);
    logger.debug("Leaving AgentStanding.actorRole().");
    return role || '';
  }

  /**
   * A non-empty string, or null. A number is not coerced into one.
   *
   * @param raw - the presented value
   * @returns the trimmed string, or null
   */
  private textOf(raw: unknown): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.textOf().");
    let out: string | null = null;
    if (typeof raw === 'string' && raw.trim().length > 0) {
      out = raw.trim();
    }
    logger.debug("Leaving AgentStanding.textOf().");
    return out;
  }

  /**
   * The amount as compared. A finite number is its JSON form. A
   * string is that string, trimmed. Anything else is missing.
   *
   * @param raw - the presented amount
   * @returns the canonical text, or null
   */
  private amountOf(raw: unknown): string | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.amountOf().");
    let out: string | null = null;
    if (typeof raw === 'number' && Number.isFinite(raw)) {
      out = JSON.stringify(raw);
    } else if (typeof raw === 'string' && raw.trim().length > 0) {
      out = raw.trim();
    }
    logger.debug("Leaving AgentStanding.amountOf().");
    return out;
  }

  /**
   * The body as a record. An array is not one.
   *
   * @param input - the caller's argument
   * @returns the record, or null
   */
  private recordOf(input: unknown): Record<string, unknown> | null {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.recordOf().");
    let out: Record<string, unknown> | null = null;
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      out = input as Record<string, unknown>;
    }
    logger.debug("Leaving AgentStanding.recordOf().");
    return out;
  }

  /**
   * The ambient realm. The rows, the flag and the claims are keyed
   * by it.
   *
   * @returns the realm id
   */
  private realmNow(): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.realmNow().");
    const id = this.deps.realms.currentId();
    const out = id === undefined || id === null ? '' : String(id);
    logger.debug("Leaving AgentStanding.realmNow().");
    return out;
  }

  /**
   * A map key. The parts stay whole, so one value cannot borrow
   * another's text.
   *
   * @param parts - the key parts
   * @returns the key
   */
  private key(parts: string[]): string {
    const { log: logger } = this.deps;
    logger.debug("Entering AgentStanding.key().");
    const out = JSON.stringify(parts);
    logger.debug("Leaving AgentStanding.key().");
    return out;
  }
}

const standing = new AgentStanding(AgentStanding.defaultDeps());

export = standing;
