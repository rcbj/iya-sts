// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_facts.ts
//
// ===========================================================================
// THE RISK OF AN AI AGENT, AS RECORDED (#3028, section 15).
//
// AN ASSESSMENT IS A ROW OF ITS OWN: a score, who said so, the signals and
// when. Its key is random and it is never changed, so two requests that
// record at once share no row. The key is the ASSESSMENT ID that a decision,
// an audit row and an execution session refer to.
//
// THE LEVEL IS DERIVED FROM THE SCORE, at every read, by the realm's
// `risk.mediumScorePercent` and `risk.highScorePercent`, as a person's is. No
// caller says a level.
//
// WHICH ROWS COUNT: the newest of each source, and the highest of those. One
// source's low score does not take back what another reported. AN
// ADMINISTRATOR'S ASSESSMENT IS THE EXCEPTION: it stands in place of all that
// was recorded before it, by anybody. An assessment does not lapse, because
// silence is not evidence that a risk has gone.
//
// THE ORDER IS THIS SERVICE'S: the clock of the process that writes, and
// always after the newest row it has seen, so a clock set back does not hide
// a new row. Two processes that write in one millisecond tie, and the higher
// score of a tie counts.
//
// AN AGENT NOBODY ASSESSED has the level its own entry names, or the realm's
// `agents.unassessedRisk`: LOW, MEDIUM, HIGH or `refuse`. That is not the
// answer for records that cannot be read, which throw, and every door refuses.
//
// A COMPROMISE MARK is one row for each agent. It is not a level and no score
// lifts it: `clearCompromise()` does. `compromise()` only marks; suspending
// the agent is `common/agents.ts`'s, and it calls this and never the reverse.
//
// THIS FILE DECIDES NOTHING. The policies do (`xacml/agent_verdicts.ts`), and
// `agent_risk_response.ts` carries out what they say when a level moves.
//
// The realm is always the ambient one. A library: no route.
// ===========================================================================

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import AgentStore = require('../common/agent_store');
import RiskProperties = require('./properties');

type Json = any;

/** One assessment, as stored. */
interface AssessmentRow {
  id: string;
  agent: string;
  score: number;
  source: string;
  signals: string[];
  reason: string;
  // Who recorded it, where that is a person or a client.
  by: string;
  sessionId: string;
  // Stands in place of every earlier row, whoever wrote it.
  settles: boolean;
  // Another service's word: it raises a level and never lowers one.
  reported?: boolean;
  // Milliseconds, and later than every row its writer had seen.
  sequence: number;
  at: number;
}

/** The compromise mark of one agent, set or cleared. */
interface MarkRow {
  id: string;
  marked: boolean;
  source: string;
  reason: string;
  by: string;
  at: number;
  rev: number;
}

/** How an agent stands. */
interface Standing {
  // LOW, MEDIUM or HIGH, or REFUSE for an agent nobody assessed where the
  // realm refuses one.
  level: string;
  compromised: boolean;
  // The assessment that gives the level, or ''.
  assessmentId: string;
  score: number | null;
  sequence: number | null;
  // When that assessment was made, ISO 8601, or ''.
  at: string;
  signals: string[];
  sources: string[];
  unassessed: boolean;
}

interface FactsDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  store: AgentStore<AssessmentRow>;
  marks: AgentStore<MarkRow>;
  now(): number;
  // A `risk.*ScorePercent` or `agents.unassessedRisk`, in the ambient realm.
  setting(key: string): unknown;
  agents(): Json;
  metrics(): Json;
  response(): Json;
}

const CAP = RiskProperties.AGENT_ASSESSMENTS_KEPT;
const TEXT = RiskProperties.AGENT_TEXT_MAX;
const SETTLED_MS = RiskProperties.AGENT_SETTLED_MS;
const RETAIN_MS = RiskProperties.AGENT_RETAIN_MS;

const LEVELS = Object.freeze(['LOW', 'MEDIUM', 'HIGH']);
const REFUSE = 'REFUSE';
const STRICTER = Object.freeze(LEVELS.concat(REFUSE));

/** Who an administrator's assessment is by. */
const ADMINISTRATOR = 'administrator';

const NO_SUBJECT = 'Name the subject.';
const NO_LEVEL = 'A caller cannot supply a risk level. It is derived ' +
  'from the score.';
const BAD_SCORE = 'A score is a number from 0 to 1000000.';
const NO_RELATIONSHIP = 'Name the delegation relationship.';
const NO_SESSION = 'Name the execution session.';
const NO_MARK = 'The compromise mark could not be stored.';
const NOT_STORED = 'The assessment could not be stored.';
const NOT_MARKED = 'That agent is not marked as compromised.';

const ASSESSMENTS = {
  persist: 'risk.agentAssessments',
  // The key is random, so a deleted row is never written again.
  tombstone: true,
  indexBy: function (row: AssessmentRow): string[] {
    return ['agent:' + row.agent];
  },
  // Written once and never changed.
  mergeRow: function (mine: AssessmentRow, _theirs: AssessmentRow):
      AssessmentRow {
    return mine;
  }
};

const MARKS = {
  persist: 'risk.agentCompromises',
  // The agents marked now, filed in the order they were marked, so a page of
  // them is read off the index and not off every row (rcbj, 2026-12-30). A
  // row whose mark is lifted leaves the index, and one marked again is filed
  // at the end.
  indexBy: function (row: MarkRow): string[] {
    return row.marked !== false ? ['marked'] : [];
  },
  // Of two processes that wrote at once, the one that marked: an agent is
  // not cleared by losing a race.
  mergeRow: function (mine: MarkRow, theirs: MarkRow): MarkRow {
    if (mine.rev === theirs.rev && mine.marked !== theirs.marked) {
      return mine.marked ? mine : theirs;
    }
    return AgentStore.later({ rev: mine.rev, value: mine },
                            { rev: theirs.rev, value: theirs }).value;
  }
};

const sharedAssessments = AgentStore.shared<AssessmentRow>(ASSESSMENTS);
const sharedMarks = AgentStore.shared<MarkRow>(MARKS);

/**
 * What is known of the risk of a realm's agents (#3028).
 */
class AgentFacts {
  /** Assessments one agent keeps. */
  static readonly FACT_CAP = CAP;

  static readonly ADMINISTRATOR = ADMINISTRATOR;

  private readonly deps: FactsDeps;

  /**
   * @param deps - what a test replaces; the rest is the real thing
   */
  constructor(deps?: Partial<FactsDeps>) {
    this.deps = Object.assign(AgentFacts.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentFacts.constructor().");
    this.deps.log.debug("Leaving AgentFacts.constructor().");
  }

  /**
   * The shared rows, the settings and the registers, each of these required
   * when it is asked.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): FactsDeps {
    helpers.log.debug("Entering AgentFacts.defaultDeps().");
    helpers.log.debug("Leaving AgentFacts.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      store: sharedAssessments,
      marks: sharedMarks,
      now: Date.now,
      setting: function (key: string): unknown {
        return require('../common/config').value(key);
      },
      agents: function (): Json {
        return require('../common/agents');
      },
      metrics: function (): Json {
        return require('../common/agent_metrics');
      },
      response: function (): Json {
        return require('./agent_risk_response');
      }
    };
  }

  /**
   * Rows no other instance sees, for a test. Two instances given the same
   * ones see the same rows, as two processes do.
   *
   * @returns `{ store, marks }`
   */
  static localStores(): Pick<FactsDeps, 'store' | 'marks'> {
    helpers.log.debug("Entering AgentFacts.localStores().");
    helpers.log.debug("Leaving AgentFacts.localStores().");
    return { store: AgentStore.local<AssessmentRow>(ASSESSMENTS),
             marks: AgentStore.local<MarkRow>(MARKS) };
  }

  // `keyOf()`, `levelOf()`, `text()` and `current()` run at every use of an
  // agent's token: no Entering/Leaving pair, which would drown the log.

  // An agent in one spelling, whether it is named by its id, its `urn:uuid:`
  // or its DN.
  private static keyOf(subject: unknown): string {
    const text = AgentFacts.text(subject).toLowerCase();
    const named = /^urn:uuid:(.+)$/.exec(text) ||
      /^cn=([^,]+),ou=agents(?:,|$)/.exec(text);
    return named ? named[1] : text;
  }

  private static text(value: unknown): string {
    return typeof value === 'string' ? value.trim().slice(0, TEXT) : '';
  }

  /**
   * The level of a score, by the realm's two lines.
   *
   * @param score - the score
   * @returns `LOW`, `MEDIUM` or `HIGH`
   */
  private levelOf(score: number): string {
    const { setting } = this.deps;
    const percent = score * 100;
    if (percent >= Number(setting('risk.highScorePercent'))) {
      return 'HIGH';
    }
    return percent >= Number(setting('risk.mediumScorePercent')) ? 'MEDIUM'
      : 'LOW';
  }

  /**
   * An agent's rows, newest first, and of a tie the higher score first.
   *
   * @param key - the agent's key
   * @returns the rows
   * @throws where a row is not one this file wrote
   */
  private rowsOf(key: string): AssessmentRow[] {
    const { store } = this.deps;
    const rows = store.keys('agent:' + key).map(function (id) {
      return store.get(id);
    }).filter(Boolean) as AssessmentRow[];
    rows.forEach(function (row) {
      if (!Number.isFinite(row.score) || !Number.isFinite(row.sequence) ||
          !row.source) {
        throw new Error('a stored assessment of the agent cannot be read');
      }
    });
    return rows.sort(function (a, b): number {
      return b.sequence - a.sequence || b.score - a.score ||
        (a.id < b.id ? 1 : -1);
    });
  }

  /**
   * The rows that count: the newest of each source, back to the last one
   * that settles the earlier ones. Of what another service REPORTED it is the
   * highest: a partner can say that an agent is worse than it was, and cannot
   * take that back.
   *
   * @param rows - from `rowsOf()`
   * @returns them, the highest score first
   */
  private static current(rows: AssessmentRow[]): AssessmentRow[] {
    const last = rows.find((row) => row.settles);
    const counts = new Map<string, AssessmentRow>();
    rows.forEach(function (row): void {
      const held = counts.get(row.source);
      if (!(last && row.sequence < last.sequence) &&
          (!held || (row.reported && row.score > held.score))) {
        counts.set(row.source, row);
      }
    });
    return Array.from(counts.values())
      .sort((a, b) => b.score - a.score || b.sequence - a.sequence);
  }

  /**
   * What an agent nobody has assessed counts as.
   *
   * @param own - what the agent's entry says, `''` where it says nothing
   * @returns a level, or `REFUSE`, which is also the answer for a word this
   *   service does not know
   */
  private unassessed(own: string): string {
    const said = String(own || this.deps.setting('agents.unassessedRisk') ||
      '').toUpperCase();
    return LEVELS.indexOf(said) >= 0 ? said : REFUSE;
  }

  /**
   * How an agent stands. One indexed read of its assessments and one of its
   * mark.
   *
   * @param subject - the agent, by its id, its `urn:uuid:` or its DN
   * @param own - what its entry says of an agent nobody assessed, where the
   *   caller has read it; the entry is read otherwise, if it is needed
   * @param noted - whether its entry says it is compromised, likewise
   * @returns how it stands
   * @throws where the records cannot be read
   */
  standing(subject: unknown, own?: string, noted?: boolean): Standing {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.standing().");
    const key = AgentFacts.keyOf(subject);
    if (!key) {
      log.debug("Leaving AgentFacts.standing(). Nobody.");
      throw new Error('no agent was named');
    }
    const current = AgentFacts.current(this.rowsOf(key));
    let top = current[0] || null;
    let level = top ? this.levelOf(top.score) : '';
    // A partner's word does not make an agent an assessed one: it counts only
    // where it is worse than what nobody's word is.
    if (current.every((row) => row.reported)) {
      const least = this.unassessed(own === undefined
        ? String(this.entry(key).unassessedRisk || '') : own);
      if (STRICTER.indexOf(least) >= STRICTER.indexOf(level)) {
        top = null;
        level = least;
      }
    }
    const compromised = this.isMarked(key, noted);
    log.debug("Leaving AgentFacts.standing(). " + level);
    return { level: level, compromised: compromised,
      assessmentId: top ? top.id : '', score: top ? top.score : null,
      sequence: top ? top.sequence : null,
      at: top ? new Date(top.at).toISOString() : '',
      signals: top ? top.signals.slice() : [],
      sources: current.map((row) => row.source), unassessed: !top };
  }

  // THE SHARED RECORD DECIDES WHERE THERE IS ONE: of two processes that write
  // it at once, the one that marked wins, which an entry cannot promise. Where
  // there is none, the agent's entry does. A development realm keeps no
  // record across a restart and does keep its directory, and an agent must
  // not come back clean because the service was started again. It runs at
  // every use of an agent's token: no Entering/Leaving pair.
  private isMarked(key: string, noted?: boolean): boolean {
    const mark = this.deps.marks.get(key);
    if (mark) {
      return mark.marked !== false;
    }
    if (noted !== undefined) {
      return noted;
    }
    return !!this.entry(key).compromised;
  }

  // An agent whose entry cannot be read is marked all the same.
  private surelyMarked(key: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.surelyMarked().");
    let marked = false;
    try {
      marked = this.isMarked(key);
    } catch (e) {
      log.debug("Caught in AgentFacts.surelyMarked(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentFacts.surelyMarked(). " + marked);
    return marked;
  }

  // The agent's entry. The register answers nothing for an entry it cannot
  // read, and nothing is neither "not marked" nor "nobody assessed it".
  private entry(key: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.entry().");
    const held = this.deps.agents().one(key);
    if (!held) {
      log.debug("Leaving AgentFacts.entry(). None.");
      throw new Error('the agent could not be read');
    }
    log.debug("Leaving AgentFacts.entry().");
    return held;
  }

  /**
   * Records one assessment. The level is derived from `score`; a `level` in
   * the body is not read, and neither is a time.
   *
   * What follows from it is asked at once (`agent_risk_response.ts`).
   *
   * @param body - `subject` and `score`; and `source`, `signals`, `reason`,
   *   `by`, `sessionId`. `settles` puts it in place of every earlier one.
   *   `reported` is `reported()`'s
   * @returns `{ ok: true, level, score, sequence, assessmentId }`, the level
   *   being the assessment's own, or a refusal
   */
  record(body: Json): Json {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentFacts.record().");
    const given = body || {};
    const key = AgentFacts.keyOf(given.subject);
    const score = given.score;
    if (!key) {
      log.debug("Leaving AgentFacts.record(). Nobody.");
      return this.refuse('STS-AGENT-0150', NO_SUBJECT);
    }
    if (typeof score !== 'number' || !(score >= 0) || score > 1000000) {
      log.debug("Leaving AgentFacts.record(). No score.");
      return this.refuse('STS-AGENT-0151', score === undefined ? NO_LEVEL
        : BAD_SCORE);
    }
    let row: AssessmentRow;
    let before: Standing | null = null;
    try {
      before = this.standing(key);
      const rows = this.rowsOf(key);
      const at = now();
      row = { id: String(stsCrypto.randomUuid()), agent: key, score: score,
        source: AgentFacts.text(given.source) || 'unnamed',
        signals: [].concat(given.signals || []).map(AgentFacts.text)
          .filter(Boolean).slice(0, 32),
        reason: AgentFacts.text(given.reason), by: AgentFacts.text(given.by),
        sessionId: AgentFacts.text(given.sessionId),
        settles: given.settles === true, reported: given.reported === true,
        sequence: Math.max(at, rows.length ? rows[0].sequence + 1 : 0),
        at: at };
      this.makeRoom(rows, at);
      store.put(row.id, row);
    } catch (e) {
      log.debug("Caught in AgentFacts.record(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentFacts.record(). Not stored.");
      return this.refuse('STS-AGENT-0533', NOT_STORED,
        String((e && (e as Error).message) || e));
    }
    this.deps.metrics().record('riskDecisions', given.subject);
    this.deps.response().assessed(key, before, this.standing(key), row);
    log.debug("Leaving AgentFacts.record().");
    return { ok: true, level: this.levelOf(score), score: score,
             sequence: row.sequence, assessmentId: row.id };
  }

  /**
   * After an agent's entry was given another word for what it counts as
   * while nobody has assessed it: what follows where its level moved. The
   * change is stored, and nothing here undoes it.
   *
   * @param subject - the agent
   * @param was - what the entry said before
   */
  restated(subject: unknown, was: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentFacts.restated().");
    try {
      this.deps.response().restated(AgentFacts.keyOf(subject),
        this.standing(subject, was), this.standing(subject));
    } catch (e) {
      log.debug("Caught in AgentFacts.restated(): " +
        ((e && (e as Error).message) || e));
      log.error(codes.tag('STS-AGENT-0536') + 'agent risk: what follows ' +
        'from another level failed: ' + ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentFacts.restated().");
  }

  /**
   * Room for one more row of an agent at its cap. What no longer counts goes
   * first, oldest first; then the lowest scores. A row a request may still be
   * committing is left, up to twice the cap.
   *
   * @param rows - the agent's rows, newest first
   * @param at - now
   */
  private makeRoom(rows: AssessmentRow[], at: number): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentFacts.makeRoom(). " + rows.length);
    const over = rows.length + 1 - CAP;
    if (over > 0) {
      const counts = new Set(AgentFacts.current(rows).map((row) => row.id));
      rows.filter((row) => rows.length >= 2 * CAP || row.at + SETTLED_MS < at)
        .sort(function (a, b): number {
          const kept = Number(counts.has(a.id)) - Number(counts.has(b.id));
          return kept || (counts.has(a.id) ? a.score - b.score : 0) ||
            a.sequence - b.sequence;
        }).slice(0, over).forEach(function (row): void {
          store.remove(row.id);
        });
    }
    log.debug("Leaving AgentFacts.makeRoom().");
  }

  /**
   * What another service says of an agent's risk, once the caller has
   * established who said it and that the realm's policy takes it. ITS LEVEL
   * IS EVIDENCE, scored at the realm's own line for that level. It can raise
   * the agent's level and never lower it (`current()`, `standing()`), so what
   * would change nothing is not recorded.
   *
   * @param body - `subject`, `level`, `source` and `reason`
   * @returns as `record()`, with `changed`, or a refusal
   */
  reported(body: Json): Json {
    const { log, setting } = this.deps;
    log.debug("Entering AgentFacts.reported().");
    const given = body || {};
    const level = LEVELS.indexOf(String(given.level || '').toUpperCase());
    if (level < 0) {
      log.debug("Leaving AgentFacts.reported(). No level.");
      return this.refuse('STS-AGENT-0534', 'That is not a level of risk.');
    }
    const score = [0, Number(setting('risk.mediumScorePercent')) / 100,
                   Number(setting('risk.highScorePercent')) / 100][level];
    let held: AssessmentRow | undefined;
    try {
      const source = AgentFacts.text(given.source) || 'unnamed';
      held = AgentFacts.current(this.rowsOf(AgentFacts.keyOf(given.subject)))
        .find((row) => row.source === source);
    } catch (e) {
      log.debug("Caught in AgentFacts.reported(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentFacts.reported(). Not read.");
      return this.refuse('STS-AGENT-0533', NOT_STORED,
        String((e && (e as Error).message) || e));
    }
    const out = level === 0 || (held && held.score >= score)
      ? { ok: true, changed: false }
      : Object.assign({ changed: true }, this.record({
        subject: given.subject, source: given.source, reason: given.reason,
        signals: ['reported'], score: score, reported: true }));
    log.debug("Leaving AgentFacts.reported(). " + out.changed);
    return out;
  }

  /**
   * The agents marked as compromised, newest first, for an administrator.
   *
   * @returns the first 200, each with who marked it, when and why
   */
  marked(): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.marked().");
    const out = this.markedPage(0, RiskProperties.AGENT_MARKS_LISTED).rows;
    log.debug("Leaving AgentFacts.marked(). " + out.length);
    return out;
  }

  /**
   * How many agents are marked as compromised. No row is read.
   *
   * @returns the count
   */
  markedCount(): number {
    const { log, marks } = this.deps;
    log.debug("Entering AgentFacts.markedCount().");
    const out = marks.count('marked');
    log.debug("Leaving AgentFacts.markedCount(). " + out);
    return out;
  }

  /**
   * One page of the agents marked as compromised, newest first, for an
   * administrator. Read off the index of the marked ones: no other row is.
   *
   * @param offset - how many to leave out first
   * @param limit - the most to answer
   * @returns `{ rows, total }`, each row with who marked it, when and why
   */
  markedPage(offset: number, limit: number): { rows: Json[],
                                              total: number } {
    const { log, marks } = this.deps;
    log.debug("Entering AgentFacts.markedPage().");
    // Filed oldest first, so the newest page is at the end.
    const keys = marks.keys('marked');
    const end = Math.max(0, keys.length - offset);
    const rows = keys.slice(Math.max(0, end - limit), end).reverse()
      .map((key) => marks.get(key))
      .filter((row): row is MarkRow => !!row && row.marked !== false)
      .map((row) => ({ agentId: row.id, at: new Date(row.at).toISOString(),
        source: row.source, by: row.by, reason: row.reason }));
    log.debug("Leaving AgentFacts.markedPage(). " + rows.length);
    return { rows: rows, total: keys.length };
  }

  /**
   * The sequence of the newest assessment, whatever its source.
   *
   * @param subject - the agent
   * @returns the sequence, null where there is none, or a refusal
   */
  newest(subject: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.newest().");
    const key = AgentFacts.keyOf(subject);
    if (!key) {
      log.debug("Leaving AgentFacts.newest(). Nobody.");
      return this.refuse('STS-AGENT-0150', NO_SUBJECT);
    }
    const rows = this.rowsOf(key);
    log.debug("Leaving AgentFacts.newest().");
    return rows.length ? rows[0].sequence : null;
  }

  /**
   * The newest assessment one source made.
   *
   * @param subject - the agent
   * @param source - the source
   * @returns the row, or null
   * @throws where the records cannot be read
   */
  latestFrom(subject: unknown, source: string): AssessmentRow | null {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.latestFrom().");
    const found = this.rowsOf(AgentFacts.keyOf(subject)).find(
      (row) => row.source === source) || null;
    log.debug("Leaving AgentFacts.latestFrom(). " + !!found);
    return found;
  }

  /**
   * An agent's assessments, newest first, for an administrator.
   *
   * @param subject - the agent
   * @returns each with its level now and whether it counts
   */
  history(subject: unknown): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.history().");
    const rows = this.rowsOf(AgentFacts.keyOf(subject));
    const counts = new Set(AgentFacts.current(rows).map((row) => row.id));
    const out = rows.map((row) => ({ id: row.id,
      at: new Date(row.at).toISOString(), score: row.score,
      level: this.levelOf(row.score), source: row.source,
      signals: row.signals.slice(), reason: row.reason, by: row.by,
      sessionId: row.sessionId, counts: counts.has(row.id) }));
    log.debug("Leaving AgentFacts.history(). " + out.length);
    return out;
  }

  /**
   * The risk an agent's request is decided with. The delegation and the
   * session must be named: a question about neither is not one this answers
   * "no risk" to. `now` is the server's clock, whatever the body says.
   *
   * @param body - `subject`, `relationshipId`, `sessionId`, and `own`, what
   *   the agent's entry says of an agent nobody assessed, and `noted`,
   *   whether it says that the agent is compromised
   * @returns `{ ok: true, level, sequence, assessmentId, compromised, now }`,
   *   or a refusal
   * @throws where the records cannot be read
   */
  evaluate(body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.evaluate().");
    const given = body || {};
    const missing = !AgentFacts.keyOf(given.subject)
      ? ['STS-AGENT-0150', NO_SUBJECT]
      : (!AgentFacts.text(given.relationshipId)
        ? ['STS-AGENT-0152', NO_RELATIONSHIP]
        : (!AgentFacts.text(given.sessionId)
          ? ['STS-AGENT-0153', NO_SESSION] : null));
    if (missing) {
      log.debug("Leaving AgentFacts.evaluate(). Not named.");
      return this.refuse(missing[0], missing[1]);
    }
    const held = this.standing(given.subject, given.own, given.noted);
    log.debug("Leaving AgentFacts.evaluate(). " + held.level);
    return { ok: true, level: held.level, sequence: held.sequence,
             assessmentId: held.assessmentId, compromised: held.compromised,
             now: this.deps.now() };
  }

  /**
   * Marks an agent as compromised. It calls nothing back: what else has to
   * happen to such an agent is `Agents.compromised()`'s, which calls this.
   *
   * @param body - `subject`, `source`, `reason` and `by`
   * @returns `{ ok: true, marked }`, false where it was marked already, or a
   *   refusal
   */
  compromise(body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.compromise().");
    const out = this.mark(body || {}, true);
    log.debug("Leaving AgentFacts.compromise(). " + out.ok);
    return out.ok ? { ok: true, marked: out.changed } : out;
  }

  /**
   * Takes a compromise mark off, after somebody has looked.
   *
   * @param body - `subject`, `reason` and `by`
   * @returns `{ ok: true }`, or a refusal
   */
  clearCompromise(body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.clearCompromise().");
    const out = this.mark(body || {}, false);
    const done = !out.ok || out.changed;
    log.debug("Leaving AgentFacts.clearCompromise(). " + (out.ok && done));
    return !done ? this.refuse('STS-AGENT-0535', NOT_MARKED)
      : (out.ok ? { ok: true } : out);
  }

  private mark(given: Json, marked: boolean): Json {
    const { log, marks, now } = this.deps;
    log.debug("Entering AgentFacts.mark(). " + marked);
    const key = AgentFacts.keyOf(given.subject);
    if (!key) {
      log.debug("Leaving AgentFacts.mark(). Nobody.");
      return this.refuse('STS-AGENT-0150', NO_SUBJECT);
    }
    let changed = false;
    try {
      const held = marks.get(key);
      changed = marked ? !this.surelyMarked(key) : this.isMarked(key);
      // On the entry first when it comes off, and last when it goes on: what
      // fails half way leaves the agent marked.
      if (changed && !marked) {
        this.note(key, false);
      }
      if (changed) {
        marks.put(key, { id: key, marked: marked,
          source: AgentFacts.text(given.source),
          reason: AgentFacts.text(given.reason),
          by: AgentFacts.text(given.by), at: now(),
          rev: ((held && held.rev) || 0) + 1 });
      }
      if (marked) {
        this.note(key, true);
      }
    } catch (e) {
      log.debug("Caught in AgentFacts.mark(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving AgentFacts.mark(). Not stored.");
      return this.refuse('STS-AGENT-0154', NO_MARK,
        String((e && (e as Error).message) || e));
    }
    if (changed) {
      this.deps.response().marked(key, marked, given);
    }
    log.debug("Leaving AgentFacts.mark(). " + changed);
    return { ok: true, changed: changed };
  }

  // The mark on the agent's entry, or the reason it is not there, thrown.
  private note(key: string, marked: boolean): void {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.note(). " + marked);
    if (this.deps.agents().noteCompromised(key, marked) !== true) {
      log.debug("Leaving AgentFacts.note(). Not stored.");
      throw new Error('the entry of the agent could not be stored');
    }
    log.debug("Leaving AgentFacts.note().");
  }

  /**
   * Whether an agent is marked as compromised.
   *
   * @param subject - the agent
   * @returns true when it is
   * @throws where no agent is named, or its mark or its entry cannot be
   *   read: "no" would let a token out
   */
  compromised(subject: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentFacts.compromised().");
    const key = AgentFacts.keyOf(subject);
    if (!key) {
      log.debug("Leaving AgentFacts.compromised(). Nobody.");
      throw new Error('no agent was named');
    }
    const marked = this.isMarked(key);
    log.debug("Leaving AgentFacts.compromised().");
    return marked;
  }

  /**
   * Deletes, for the scheduler, what no longer counts and is past its
   * retention, and everything about an agent that is no longer registered.
   * No answer depends on it.
   *
   * @returns how many rows were deleted
   */
  sweep(): number {
    const { log, store, marks, now } = this.deps;
    log.debug("Entering AgentFacts.sweep().");
    const before = now() - RETAIN_MS;
    const agents = this.deps.agents();
    let removed = 0;
    const gone = new Map<string, boolean>();
    const left = function (key: string): boolean {
      if (!gone.has(key)) {
        gone.set(key, agents.lifecycleOf('urn:uuid:' + key) === 'missing');
      }
      return gone.get(key) === true;
    };
    const byAgent = new Map<string, AssessmentRow[]>();
    store.all().forEach(function (row): void {
      byAgent.set(row.agent, (byAgent.get(row.agent) || []).concat(row));
    });
    byAgent.forEach((_some, key): void => {
      const rows = this.rowsOf(key);
      const counts = new Set(AgentFacts.current(rows).map((row) => row.id));
      rows.filter((row) => row.at <= before &&
        (!counts.has(row.id) || left(key))).forEach(function (row): void {
          store.remove(row.id);
          removed += 1;
        });
    });
    marks.all().filter((row) => row.at <= before &&
      (row.marked === false || left(row.id))).forEach(function (row): void {
        marks.remove(row.id);
        removed += 1;
      });
    log.debug("Leaving AgentFacts.sweep(). " + removed);
    return removed;
  }

  /**
   * A refusal, marked with its code, which is logged and never sent.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @param why - what the log says besides
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string, why?: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentFacts.refuse(). " + code);
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'agent risk: ' + sentence +
      (why ? ' ' + why : ''));
    log.debug("Leaving AgentFacts.refuse().");
    return out;
  }
}

/**
 * The risk of a realm's agents (#3028).
 *
 * @namespace
 */
const agentFacts = new AgentFacts();
export = agentFacts;
