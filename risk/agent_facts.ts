// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_facts.ts
//
// ---------------------------------------------------------------------------
// AGENT RISK FACTS (#3028, section 15).
//
// Risk is an input. This module stores facts and derives a level. It
// does not call the XACML PDP, end a session, or permit an action. A
// later policy reads the level. A low score is not a permit here,
// because nothing here permits.
//
// THE LEVEL IS DERIVED. HIGH when the score is at or above the line
// this instance was built with (`highScore`, 10 by default, the same
// line as `risk.highScorePercent` 1000). A `level` on the body is
// ignored. When that word is the only signal — the score is missing —
// the fact is refused. Below the line the level is LOW. The caller
// does not choose either word, and a `highScore` on the body is not
// the line.
//
// THE ORDER IS A SEQUENCE ON THE STORE, not `Date.now()` and not a
// caller's `at`. `newest` is the highest sequence for that subject in
// that realm. A fact recorded later is newer even when its `at` is in
// the past, and an earlier fact does not become newer by naming a
// future `at`. The counter lives on the store, so a second instance
// given that object continues it. `evaluate`'s `now` is the server
// clock. A caller's `now` is not read.
//
// THE STORE IS PER REALM. One subject's facts in realm A are not realm
// B's. Each subject keeps 128 facts. The 129th evicts the oldest and
// still moves `newest`. The cap is never a refusal. A `bound` on the
// body does not change it. The shape is `{ sequence, facts,
// compromised }`, keyed by realm and subject.
//
// A COMPROMISE MARK is a row on that same object. `compromised` is
// true on every instance given it, and false on an instance whose
// store is its own. No timer runs, and the scheduler is not asked.
// The default store is created for the instance.
//
// A library. It registers no route. Another instance is
// `new agentFacts.constructor(options)`.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('../common/error_codes');

const log = bunyan.createLogger({
  name: 'sts-agent-facts',
  level: process.env.LOG_LEVEL || process.env.STS_LOG_LEVEL || 'info'
});

type Json = any;

interface Fact {
  score: number;
  level: string;
  sequence: number;
}

const NO_SUBJECT = 'Name the subject.';
const NO_LEVEL = 'A caller cannot supply a risk level. It is derived ' +
  'from the score.';
const NO_RELATIONSHIP = 'Name the delegation relationship.';
const NO_SESSION = 'Name the execution session.';
const NO_MARK = 'The compromise mark could not be stored.';

/**
 * Facts about a subject's risk, and the level derived from the score.
 *
 * The instance decides nothing. A shared store object is how a second
 * instance sees the same facts and the same compromise mark.
 */
class AgentFacts {
  /** Facts kept per subject per realm. The 129th evicts the oldest. */
  static readonly FACT_CAP = 128;
  /** HIGH starts here when the constructor is not given a line. */
  static readonly DEFAULT_HIGH_SCORE = 10;

  private log: Json;
  private highScore: number;
  private store: Json;

  /**
   * Builds a store. `highScore` defaults to 10. `store` is the object
   * facts and compromise marks are written on; omitted, the instance
   * keeps its own.
   *
   * @param options - `highScore`, `store`, and an optional logger
   */
  constructor(options?: Json) {
    log.debug("Entering AgentFacts.constructor().");
    const given = options || {};
    this.log = given.log || log;
    const asked = given.highScore;
    if (typeof asked === 'number' && Number.isFinite(asked)) {
      this.highScore = asked;
    } else {
      this.highScore = AgentFacts.DEFAULT_HIGH_SCORE;
    }
    this.store = this.prepare(given.store);
    log.debug("Leaving AgentFacts.constructor().");
  }

  /**
   * Appends one fact. The level is derived from `score`. A `level` on
   * the body is ignored, and is refused when the score is missing.
   *
   * @param body - `subject`, `score`, `realm`; `level`, `at`, `now`,
   *   `bound` and `highScore` are not the record
   * @returns `{ ok: true, level, sequence, score }`, or a refusal
   */
  record(body: Json): Json {
    this.log.debug("Entering AgentFacts.record().");
    const subject = this.text(body && body.subject);
    if (!subject) {
      const refused = this.refuse('STS-AGENT-0150', NO_SUBJECT);
      this.log.debug("Leaving AgentFacts.record().");
      return refused;
    }
    const score = body && body.score;
    const numeric = typeof score === 'number' && Number.isFinite(score);
    if (!numeric) {
      const refused = this.refuse('STS-AGENT-0151', NO_LEVEL);
      this.log.debug("Leaving AgentFacts.record().");
      return refused;
    }
    const realm = this.text(body && body.realm);
    const sequence = this.nextSequence();
    const level = this.levelFor(score);
    const list = this.list(realm, subject, true);
    list.push({ score: score, level: level, sequence: sequence });
    while (list.length > AgentFacts.FACT_CAP) {
      list.shift();
    }
    const out = {
      ok: true,
      level: level,
      sequence: sequence,
      score: score
    };
    require('../common/agent_metrics').record('riskDecisions', subject);
    this.log.debug("Leaving AgentFacts.record().");
    return out;
  }

  /**
   * The highest sequence stored for the subject in the realm, or null
   * when nothing is stored. A missing subject is a refusal.
   *
   * @param subject - whose facts
   * @param realm - which realm's copy; the default realm is `''`
   * @returns the sequence, null, or a refusal
   */
  newest(subject: string, realm: string): Json {
    this.log.debug("Entering AgentFacts.newest().");
    const name = this.text(subject);
    if (!name) {
      const refused = this.refuse('STS-AGENT-0150', NO_SUBJECT);
      this.log.debug("Leaving AgentFacts.newest().");
      return refused;
    }
    const fact = this.highest(this.list(this.text(realm), name, false));
    const sequence = fact ? fact.sequence : null;
    this.log.debug("Leaving AgentFacts.newest().");
    return sequence;
  }

  /**
   * The newest fact's level and sequence. The relationship and the
   * session must be named; they are not a key, and a missing one is
   * not "no risk". `now` is the server clock.
   *
   * @param body - `subject`, `relationshipId`, `sessionId`, `realm`
   * @returns `{ ok: true, level, sequence, now }`, or a refusal
   */
  evaluate(body: Json): Json {
    this.log.debug("Entering AgentFacts.evaluate().");
    const subject = this.text(body && body.subject);
    if (!subject) {
      const refused = this.refuse('STS-AGENT-0150', NO_SUBJECT);
      this.log.debug("Leaving AgentFacts.evaluate().");
      return refused;
    }
    const relationship = this.text(body && body.relationshipId);
    if (!relationship) {
      const refused = this.refuse('STS-AGENT-0152', NO_RELATIONSHIP);
      this.log.debug("Leaving AgentFacts.evaluate().");
      return refused;
    }
    const session = this.text(body && body.sessionId);
    if (!session) {
      const refused = this.refuse('STS-AGENT-0153', NO_SESSION);
      this.log.debug("Leaving AgentFacts.evaluate().");
      return refused;
    }
    const realm = this.text(body && body.realm);
    const fact = this.highest(this.list(realm, subject, false));
    const now = Date.now();
    const out = {
      ok: true,
      level: fact ? fact.level : 'LOW',
      sequence: fact ? fact.sequence : null,
      now: now
    };
    this.log.debug("Leaving AgentFacts.evaluate().");
    return out;
  }

  /**
   * Persists a compromise mark for the subject in the realm.
   *
   * @param body - `subject` and `realm`
   * @returns `{ ok: true }`, or a refusal
   */
  compromise(body: Json): Json {
    this.log.debug("Entering AgentFacts.compromise().");
    const subject = this.text(body && body.subject);
    if (!subject) {
      const refused = this.refuse('STS-AGENT-0150', NO_SUBJECT);
      this.log.debug("Leaving AgentFacts.compromise().");
      return refused;
    }
    const realm = this.text(body && body.realm);
    const key = this.key(realm, subject);
    try {
      const marks = this.marks();
      marks[key] = true;
    } catch (e: any) {
      this.log.debug("Caught in AgentFacts.compromise(): " +
        ((e && e.message) || e));
      const refused = this.refuse('STS-AGENT-0154', NO_MARK);
      this.log.debug("Leaving AgentFacts.compromise().");
      return refused;
    }
    this.log.debug("Leaving AgentFacts.compromise().");
    return { ok: true };
  }

  /**
   * Whether a compromise mark is stored for the subject in the realm.
   * A missing subject is not marked.
   *
   * @param subject - whose mark
   * @param realm - which realm's copy
   * @returns true when the mark is stored
   */
  compromised(subject: string, realm: string): boolean {
    this.log.debug("Entering AgentFacts.compromised().");
    const name = this.text(subject);
    if (!name) {
      this.log.debug("Leaving AgentFacts.compromised().");
      return false;
    }
    const key = this.key(this.text(realm), name);
    let marked = false;
    try {
      marked = this.marks()[key] === true;
    } catch (e: any) {
      this.log.debug("Caught in AgentFacts.compromised(): " +
        ((e && e.message) || e));
      marked = false;
    }
    this.log.debug("Leaving AgentFacts.compromised().");
    return marked;
  }

  /**
   * A refusal. The code is marked on the result and written to the
   * log. It is never put in the result's JSON.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Json {
    this.log.debug("Entering AgentFacts.refuse().");
    const out = { ok: false, errors: [sentence] };
    errorCodes.mark(out, code);
    const line = errorCodes.tag(code) + 'agent facts: ' + sentence;
    if (code === 'STS-AGENT-0154') {
      this.log.error(line);
    } else {
      this.log.warn(line);
    }
    this.log.debug("Leaving AgentFacts.refuse().");
    return out;
  }

  /**
   * The store the caller handed in, or a fresh one, with the three
   * fields this module writes. An existing sequence is kept.
   *
   * @param given - the caller's store, or missing
   * @returns the store object
   */
  private prepare(given: Json): Json {
    this.log.debug("Entering AgentFacts.prepare().");
    let held: Json = {};
    if (given && typeof given === 'object' && !Array.isArray(given)) {
      held = given;
    }
    if (typeof held.sequence !== 'number' ||
        !Number.isFinite(held.sequence)) {
      held.sequence = 0;
    }
    if (!held.facts || typeof held.facts !== 'object' ||
        Array.isArray(held.facts)) {
      held.facts = {};
    }
    if (!held.compromised || typeof held.compromised !== 'object' ||
        Array.isArray(held.compromised)) {
      held.compromised = {};
    }
    this.log.debug("Leaving AgentFacts.prepare().");
    return held;
  }

  /**
   * A trimmed string, or `''` when the value is not one.
   *
   * @param value - the candidate
   * @returns the trimmed text, or `''`
   */
  private text(value: unknown): string {
    this.log.debug("Entering AgentFacts.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    this.log.debug("Leaving AgentFacts.text().");
    return out;
  }

  /**
   * The key of one subject in one realm. The two are not concatenated
   * raw: a subject must not be able to name another realm's row.
   *
   * @param realm - the realm, `''` for the default
   * @param subject - the subject
   * @returns the store key
   */
  private key(realm: string, subject: string): string {
    this.log.debug("Entering AgentFacts.key().");
    const key = JSON.stringify([realm, subject]);
    this.log.debug("Leaving AgentFacts.key().");
    return key;
  }

  /**
   * The fact list for one subject in one realm. Created only when
   * `create` is set, so a read does not invent an empty row.
   *
   * @param realm - the realm
   * @param subject - the subject
   * @param create - whether to add the list
   * @returns the list, or a fresh empty array when none is stored
   */
  private list(realm: string, subject: string, create: boolean): Fact[] {
    this.log.debug("Entering AgentFacts.list().");
    const facts = this.bucket();
    const id = this.key(realm, subject);
    let found = facts[id];
    if (!Array.isArray(found)) {
      if (!create) {
        this.log.debug("Leaving AgentFacts.list(). None.");
        return [];
      }
      found = [];
      facts[id] = found;
    }
    this.log.debug("Leaving AgentFacts.list().");
    return found;
  }

  /**
   * The fact map, created when the store does not have one.
   *
   * @returns the map
   */
  private bucket(): Json {
    this.log.debug("Entering AgentFacts.bucket().");
    if (!this.store.facts || typeof this.store.facts !== 'object' ||
        Array.isArray(this.store.facts)) {
      this.store.facts = {};
    }
    this.log.debug("Leaving AgentFacts.bucket().");
    return this.store.facts;
  }

  /**
   * The compromise map, created when the store does not have one.
   *
   * @returns the map
   */
  private marks(): Json {
    this.log.debug("Entering AgentFacts.marks().");
    if (!this.store.compromised ||
        typeof this.store.compromised !== 'object' ||
        Array.isArray(this.store.compromised)) {
      this.store.compromised = {};
    }
    this.log.debug("Leaving AgentFacts.marks().");
    return this.store.compromised;
  }

  /**
   * The fact with the highest sequence, or null. Order is the
   * sequence, never a clock and never the caller's `at`.
   *
   * @param facts - the subject's list
   * @returns that fact, or null
   */
  private highest(facts: Fact[]): Fact | null {
    this.log.debug("Entering AgentFacts.highest().");
    let best: Fact | null = null;
    for (let i = 0; i < facts.length; i++) {
      const fact = facts[i];
      if (!best || fact.sequence > best.sequence) {
        best = fact;
      }
    }
    this.log.debug("Leaving AgentFacts.highest().");
    return best;
  }

  /**
   * The next sequence on this store. It only moves forward.
   *
   * @returns the sequence just assigned
   */
  private nextSequence(): number {
    this.log.debug("Entering AgentFacts.nextSequence().");
    const current = this.store.sequence;
    const base = (typeof current === 'number' && Number.isFinite(current)) ?
      Math.floor(current) : 0;
    const next = base + 1;
    this.store.sequence = next;
    this.log.debug("Leaving AgentFacts.nextSequence().");
    return next;
  }

  /**
   * HIGH at or above the instance's line, LOW below it.
   *
   * @param score - the recorded number
   * @returns `HIGH` or `LOW`
   */
  private levelFor(score: number): string {
    this.log.debug("Entering AgentFacts.levelFor().");
    let level = 'LOW';
    if (score >= this.highScore) {
      level = 'HIGH';
    }
    this.log.debug("Leaving AgentFacts.levelFor().");
    return level;
  }
}

const agentFacts = new AgentFacts();
export = agentFacts;
