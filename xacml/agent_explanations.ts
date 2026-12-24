// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_explanations.ts
//
// ---------------------------------------------------------------------------
// WHY AN AGENT WAS PERMITTED OR REFUSED (#3028, section 10).
//
// One row for each decision about an agent, permitted or refused: the
// question, the delegation, the session, the facts the policy was given, the
// policy by its id, revision and content digest, what was decided and why.
// `GET /admin-api/agent-decisions` reads them, and the row's id is in the
// audit row and in the answer the enforcement point was given, so the three
// can be matched.
//
// A ROW IS WRITTEN ONCE AND NEVER CHANGED, under a random id. A later policy
// revision does not alter why an earlier decision was made, and two nodes
// never write one row. `outcome` is what the enforcement point was told: the
// realm's own policy is asked after the agent's and may refuse what this one
// permitted.
//
// BOUNDED TWICE. A row is kept `agents.decisionRetentionDays`, and a realm
// keeps `agents.decisionsKept` of them: every process holds the rows in
// memory, so there has to be a count. Past it the oldest tenth goes at the
// next write, so one agent asking without pause cannot fill the store, and
// costs the other agents of its realm their oldest rows.
//
// WHAT GOES EARLY IS SAID (section 23). A row the count removed before its
// time leaves a gap in the evidence, so each removal is an audit row, a log
// line, and a stored count that every answer carries. Two processes that
// make room at once remove much the same rows and each writes its count;
// `early()` counts such a pair once.
//
// `sweep()` is the scheduler's.
//
// It holds no token, no claim and no request property. The reason is for an
// administrator and is not sent to the enforcement point.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import AgentStore = require('../common/agent_store');
import audit = require('../common/audit');
import config = require('../common/config');
import XacmlProperties = require('./properties');

type Json = any;

const NO_DECISION = 'No such decision.';

const ONE_FILTER = 'Name one of id, agent and session, once.';

/** One decision as stored. `at` and `expiresAt` are epoch milliseconds. */
interface ExplanationRow {
  id: string;
  at: number;
  expiresAt: number;
  agentId: string;
  operation: string;
  resource: string;
  relationshipId: string;
  delegator: string;
  principal: string;
  depth: number;
  sessionId: string;
  hostIds: string[];
  lifecycle: string;
  risk: string;
  assessmentId: string;
  approval: string;
  policyName: string;
  policyId: string;
  policyRevision: number;
  policyDigest: string;
  decision: 'permit' | 'deny';
  outcome: 'permit' | 'deny' | 'error';
  why: string;
  requestId: string;
}

const JOB = 'agents.decisions-retention';

const HOUR_MS = 60 * 60 * 1000;

const DAY_MS = 24 * HOUR_MS;

const ROWS = {
  persist: 'agents.explanations',
  // The key is a random UUID, so a deleted row is never written again.
  tombstone: true,
  indexBy: function (row: ExplanationRow): string[] {
    return ['agent:' + row.agentId, AgentStore.hourOf(row.at)].concat(
      row.sessionId ? ['session:' + row.sessionId] : []);
  },
  expiresAt: function (row: ExplanationRow): number {
    return row.expiresAt;
  }
};

const sharedRows = AgentStore.shared<ExplanationRow>(ROWS);

/** Decisions the count removed before their time: how many, from when. */
interface DropRow {
  id: string;
  at: number;
  from: number;
  to: number;
  count: number;
  expiresAt: number;
}

const DROPS = {
  persist: 'agents.explanationDrops',
  tombstone: true,
  expiresAt: function (row: DropRow): number {
    return row.expiresAt;
  }
};

const sharedDrops = AgentStore.shared<DropRow>(DROPS);

interface ExplanationDeps {
  log: typeof helpers.log;
  errorCodes: { mark(target: object, code: string): object };
  audit: { record(event: object): unknown };
  store: AgentStore<ExplanationRow>;
  drops: AgentStore<DropRow>;
  /** Counts a refusal of an agent, by its error code. */
  refused(agentUrn: string, code: string): void;
  now(): number;
  cap(): number;
  days(): number;
}

/**
 * The decisions of a realm about its agents, for an administrator (#3028).
 */
class AgentExplanations {
  /** The store's options, for a test that builds a store of its own. */
  static readonly ROWS = ROWS;
  static readonly DROPS = DROPS;

  private readonly deps: ExplanationDeps;

  /**
   * @param deps - what a test replaces; the rest is the real thing
   */
  constructor(deps?: Partial<ExplanationDeps>) {
    helpers.log.debug("Entering AgentExplanations.constructor().");
    this.deps = Object.assign({
      log: helpers.log,
      errorCodes: errorCodes,
      audit: audit,
      store: sharedRows,
      drops: sharedDrops,
      refused: function (agentUrn: string, code: string): void {
        require('../common/agent_refusals').note(agentUrn, code);
      },
      now: Date.now,
      cap: function (): number {
        return Number(config.value('agents.decisionsKept'));
      },
      days: function (): number {
        return Number(config.value('agents.decisionRetentionDays'));
      }
    }, deps || {});
    helpers.log.debug("Leaving AgentExplanations.constructor().");
  }

  /**
   * An id for a decision about to be recorded.
   *
   * @returns a random UUID
   */
  static newId(): string {
    helpers.log.debug("Entering AgentExplanations.newId().");
    helpers.log.debug("Leaving AgentExplanations.newId().");
    return String(stsCrypto.randomUuid());
  }

  /**
   * One text as it is stored: a string, and of a bounded length, because
   * the operation and the resource are the caller's.
   *
   * @param value - the text
   * @returns at most EXPLANATION_TEXT_MAX characters
   */
  private static text(value: unknown): string {
    helpers.log.debug("Entering AgentExplanations.text().");
    helpers.log.debug("Leaving AgentExplanations.text().");
    return String(value === undefined || value === null ? '' : value)
      .slice(0, XacmlProperties.EXPLANATION_TEXT_MAX);
  }

  /**
   * Writes one decision.
   *
   * @param id - the id `newId()` made
   * @param facts - the question and what was known, as far as it was read
   * @param verdict - the agent decision
   * @param outcome - what the enforcement point is told
   * @param requestId - the caller's request id, or ''
   */
  record(id: string, facts: Json, verdict: Json,
      outcome: 'permit' | 'deny' | 'error', requestId: string): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentExplanations.record().");
    const known = facts || {};
    const text = AgentExplanations.text;
    const at = this.deps.now();
    if (store.size() >= this.deps.cap()) {
      this.evict();
    }
    store.put(id, {
      id: id, at: at, expiresAt: at + this.deps.days() * DAY_MS,
      agentId: text(known.agentId).toLowerCase(),
      operation: text(known.operation), resource: text(known.resource),
      relationshipId: text(known.relationshipId),
      delegator: text(known.delegator), principal: text(known.principal),
      depth: Number(known.depth || 0),
      sessionId: text(known.sessionId),
      hostIds: [].concat(known.hostIds || []).map(text),
      lifecycle: text(known.lifecycle), risk: text(known.risk),
      assessmentId: text(known.assessmentId),
      approval: text(known.approval),
      policyName: text(verdict.policy.name),
      policyId: text(verdict.policy.id),
      policyRevision: Number(verdict.policy.revision || 0),
      policyDigest: text(verdict.policy.digest),
      decision: verdict.permit === true ? 'permit' : 'deny',
      outcome: outcome, why: text(verdict.why),
      requestId: text(requestId)
    });
    if (outcome === 'deny') {
      // For the agent's own pause rule, which counts them by themselves.
      this.deps.refused(text(known.agentId), text(verdict.code));
    }
    log.debug("Leaving AgentExplanations.record().");
  }

  /**
   * Makes room: the oldest tenth of what the realm keeps goes, at most
   * `EXPLANATIONS_DROPPED` rows, and what went before its time is recorded.
   * Only the rows that go are read.
   */
  private evict(): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentExplanations.evict().");
    const now = this.deps.now();
    const limit = Math.min(XacmlProperties.EXPLANATIONS_DROPPED,
      store.size() - Math.floor(this.deps.cap() * 0.9));
    const since = function (days: number): string[] {
      log.debug("Entering since().");
      log.debug("Leaving since().");
      return store.oldest(now - (days + 1) * DAY_MS, now, limit);
    };
    let keys = since(this.deps.days());
    if (!keys.length) {
      // Every row is older than a retention period that was shortened.
      keys = since(XacmlProperties.EXPLANATION_DAYS_MAX);
    }
    const early: ExplanationRow[] = [];
    keys.forEach(function (key): void {
      const row = store.get(key);
      store.remove(key);
      if (row && row.expiresAt > now) {
        early.push(row);
      }
    });
    if (early.length) {
      early.sort(function (a, b): number {
        return a.at - b.at;
      });
      this.tell(early, now);
    }
    log.debug("Leaving AgentExplanations.evict().");
  }

  /**
   * Records that rows went before their time.
   *
   * @param early - the rows, oldest first
   * @param now - epoch milliseconds
   */
  private tell(early: ExplanationRow[], now: number): void {
    const { log } = this.deps;
    log.debug("Entering AgentExplanations.tell(). " + early.length);
    const id = AgentExplanations.newId();
    const from = early[0].at;
    const to = early[early.length - 1].at;
    this.deps.drops.put(id, { id: id, at: now, from: from, to: to,
      count: early.length, expiresAt: now + this.deps.days() * DAY_MS });
    const what = early.length + ' decisions about agents, recorded from ' +
      new Date(from).toISOString() + ' to ' + new Date(to).toISOString() +
      ', were removed before their retention period ended: the realm holds ' +
      'agents.decisionsKept of them';
    log.warn(errorCodes.tag('STS-AGENT-0718') + what + '.');
    this.deps.audit.record({ category: 'admin',
      action: 'agent.decisions.dropped', outcome: 'failure',
      errorCode: 'STS-AGENT-0718', target: 'agent decisions',
      protocol: 'Agents', channel: 'internal', summary: what,
      detail: { removed: early.length, from: new Date(from).toISOString(),
                to: new Date(to).toISOString() } });
    log.debug("Leaving AgentExplanations.tell().");
  }

  /**
   * How long decisions are kept, and what went before its time. Records
   * that cover the same stretch of time are one removal that two processes
   * made at once, and the larger count stands for it.
   *
   * @returns `{ days, kept, droppedEarly, droppedFrom, droppedTo }`
   */
  retention(): Json {
    const { log } = this.deps;
    log.debug("Entering AgentExplanations.retention().");
    const now = this.deps.now();
    const rows = this.deps.drops.all().filter(function (row): boolean {
      return row.expiresAt > now;
    }).sort(function (a, b): number {
      return a.from - b.from || a.to - b.to;
    });
    let count = 0;
    let held = 0;
    let to = -Infinity;
    rows.forEach(function (row): void {
      if (row.from < to) {
        held = Math.max(held, row.count);
      } else {
        count += held;
        held = row.count;
      }
      to = Math.max(to, row.to);
    });
    const out: Json = { days: this.deps.days(), kept: this.deps.cap(),
                        droppedEarly: count + held };
    if (rows.length) {
      out.droppedFrom = new Date(rows[0].from).toISOString();
      out.droppedTo = new Date(to).toISOString();
    }
    log.debug("Leaving AgentExplanations.retention().");
    return out;
  }

  /**
   * One row as the API answers it. An instant is ISO 8601, and what was
   * never known is left out.
   *
   * @param row - the stored row
   * @returns the view
   */
  private view(row: ExplanationRow): Json {
    const { log } = this.deps;
    log.debug("Entering AgentExplanations.view().");
    const out: Json = { id: row.id, at: new Date(row.at).toISOString(),
      decision: row.decision, outcome: row.outcome, why: row.why };
    const held = row as Json;
    ['agentId', 'operation', 'resource', 'relationshipId', 'delegator',
      'principal', 'depth', 'sessionId', 'hostIds', 'lifecycle', 'risk',
      'assessmentId', 'approval', 'requestId'].forEach(function (name): void {
      if (Array.isArray(held[name]) ? held[name].length : held[name]) {
        out[name] = held[name];
      }
    });
    if (row.policyDigest) {
      out.policy = { name: row.policyName, id: row.policyId,
                     digest: row.policyDigest };
      if (row.policyRevision) {
        out.policy.revision = row.policyRevision;
      }
    }
    log.debug("Leaving AgentExplanations.view().");
    return out;
  }

  /**
   * The decisions the query names, newest first: one by `id`, an agent's,
   * a session's, or with none of them the realm's.
   *
   * @param query - `id`, `agent` or `session`, at most one of them
   * @returns `{ ok, decision }`, `{ ok, decisions, total }`, or a refusal
   */
  find(query: Json): Json {
    const { log, store } = this.deps;
    log.debug("Entering AgentExplanations.find().");
    const asked = ['id', 'agent', 'session'].filter(function (name) {
      return query && query[name] !== undefined && query[name] !== '';
    });
    if (asked.length > 1 || (asked.length &&
        typeof query[asked[0]] !== 'string')) {
      const refused = this.deps.errorCodes.mark(
        { ok: false, errors: [ONE_FILTER] }, 'STS-AGENT-0448');
      log.debug("Leaving AgentExplanations.find(). The query.");
      return refused;
    }
    const now = this.deps.now();
    const live = function (row: ExplanationRow | null): boolean {
      return !!row && row.expiresAt > now;
    };
    const value = asked.length ? String(query[asked[0]]).trim()
      .toLowerCase() : '';
    if (asked[0] === 'id') {
      const row = store.get(value);
      const out = live(row) ? { ok: true, decision: this.view(row!) }
        : this.deps.errorCodes.mark({ ok: false, errors: [NO_DECISION] },
                                    'STS-AGENT-0449');
      log.debug("Leaving AgentExplanations.find(). One.");
      return out;
    }
    // An agent is asked for as its register names it, a bare UUID, or as
    // a token does.
    const key = asked[0] === 'agent' && value.indexOf('urn:uuid:') !== 0
      ? 'urn:uuid:' + value : value;
    const rows = (asked.length
      ? store.keys(asked[0] + ':' + key).map(function (one) {
        return store.get(one);
      }) : store.all()).filter(live) as ExplanationRow[];
    rows.sort(function (a, b): number {
      return b.at - a.at || (a.id < b.id ? 1 : -1);
    });
    const self = this;
    const out = { ok: true, total: rows.length, retention: this.retention(),
      decisions: rows.slice(0, XacmlProperties.EXPLANATION_PAGE)
        .map(function (row) {
          return self.view(row);
        }) };
    log.debug("Leaving AgentExplanations.find(). " + rows.length);
    return out;
  }

  /**
   * Every decision held about an agent or a session, as it is stored, for
   * the export of its audit trail.
   *
   * @param kind - `agent` or `session`
   * @param id - the bare UUID
   * @returns the rows, oldest first
   */
  rowsOf(kind: string, id: string): ExplanationRow[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentExplanations.rowsOf(). " + kind);
    const now = this.deps.now();
    const bare = String(id).toLowerCase().replace(/^urn:uuid:/, '');
    const keys = [bare, 'urn:uuid:' + bare].map((one) =>
      store.keys(kind + ':' + one));
    const rows = keys[0].concat(keys[1]).map((key) => store.get(key))
      .filter((row) => !!row && row.expiresAt > now) as ExplanationRow[];
    rows.sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : 1));
    log.debug("Leaving AgentExplanations.rowsOf(). " + rows.length);
    return rows;
  }

  /**
   * Deletes the rows past their retention, for the scheduler.
   *
   * @returns how many were deleted
   */
  sweep(): number {
    const { log, store } = this.deps;
    log.debug("Entering AgentExplanations.sweep().");
    const now = this.deps.now();
    const dead = store.all().filter(function (row): boolean {
      return row.expiresAt <= now;
    });
    dead.forEach(function (row): void {
      store.remove(row.id);
    });
    const drops = this.deps.drops;
    drops.all().filter(function (row): boolean {
      return row.expiresAt <= now;
    }).forEach(function (row): void {
      drops.remove(row.id);
    });
    log.debug("Leaving AgentExplanations.sweep(). " + dead.length);
    return dead.length;
  }
}

const shared = new AgentExplanations();

/**
 * Registers the retention job, once. NO ANSWER DEPENDS ON IT: a row past its
 * time is not read, and a full store makes room at the write.
 *
 * @returns whether this call registered it
 */
function registerJobs(): boolean {
  helpers.log.debug("Entering registerJobs().");
  const scheduler = require('../cluster/scheduler');
  if (scheduler.job(JOB)) {
    helpers.log.debug("Leaving registerJobs(). Already there.");
    return false;
  }
  scheduler.register({
    id: JOB,
    title: 'Agent decision retention',
    describe: 'Deletes the recorded decisions about agents that are past ' +
              'their retention (#3028).',
    owner: 'xacml/agent_explanations.ts',
    kind: 'cluster', scope: 'realm',
    everyMs: function (): number {
      return HOUR_MS;
    },
    manual: true,
    timeoutS: 300,
    run: function (): Json {
      return { removed: shared.sweep() };
    }
  });
  helpers.log.debug("Leaving registerJobs().");
  return true;
}

/**
 * The decisions of a realm about its agents (#3028).
 *
 * @namespace
 */
export = {
  AgentExplanations: AgentExplanations,
  newId: AgentExplanations.newId,
  record: (id: string, facts: Json, verdict: Json,
    outcome: 'permit' | 'deny' | 'error', requestId: string): void =>
    shared.record(id, facts, verdict, outcome, requestId),
  find: (query: Json): Json => shared.find(query),
  rowsOf: (kind: string, id: string): ExplanationRow[] =>
    shared.rowsOf(kind, id),
  retention: (): Json => shared.retention(),
  sweep: (): number => shared.sweep(),
  registerJobs: registerJobs
};
