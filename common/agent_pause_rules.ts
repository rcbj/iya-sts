// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_pause_rules.ts
//
// ---------------------------------------------------------------------------
// WHEN AN AGENT IS STOPPED WITHOUT ANYBODY ASKING (#3028, section 23): the
// words of an agent's pause rules, and nothing else.
//
// A RULE IS ONE LINE, `<what follows>:<condition>`:
//
//   suspend:risk              its risk is HIGH
//   suspend:refusals=20/3600  20 of its requests were refused in an hour
//   suspend:review            its review is overdue; `review=14`, 14 days
//   suspend:drill=90          its last shutdown drill is 90 days ago
//
// and `quarantine:` in place of `suspend:` for any of them. An agent has one
// rule of each condition for each consequence.
//
// WHETHER A RULE IS MET IS THE POLICY'S QUESTION (`xacml/agent_boundary.ts`,
// the action `continue`), which the scheduler job of `agent_watch.ts` asks.
// What the agent's entry says is a parameter of it.
//
// A STORED LINE THAT IS NOT ONE OF THESE IS NOT AN EMPTY LIST. `read()`
// throws, and `agent_question.ts` refuses the agent at every door until
// somebody corrects it.
//
// A leaf. It reads no register.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');

type Then = 'quarantine' | 'suspend';

/** One rule, read. */
interface PauseRule {
  text: string;
  then: Then;
  when: 'risk' | 'refusals' | 'review' | 'drill';
  /** Refusals: how many, in how many seconds. */
  count: number;
  seconds: number;
  /** Review: days past due. Drill: days since the last. */
  days: number;
}

const { log } = helpers;

const LINE = new RegExp('^(suspend|quarantine):(?:(risk)|' +
  '(refusals)=(\\d{1,5})/(\\d{1,7})|(review)(?:=(\\d{1,4}))?|' +
  '(drill)=(\\d{1,4}))$');

/** The most rules one agent has. */
const MAX = 8;

const MONTH_S = 30 * 24 * 60 * 60;

/** What follows a rule, the firmest first. */
const CONSEQUENCES: readonly Then[] = Object.freeze(['quarantine',
  'suspend'] as Then[]);

/**
 * The pause rules of an agent (#3028).
 */
class AgentPauseRules {
  static readonly CONSEQUENCES = CONSEQUENCES;

  /**
   * One line as a rule.
   *
   * @param line - the text
   * @returns the rule, or null when it is not one
   */
  static one(line: unknown): PauseRule | null {
    log.debug("Entering AgentPauseRules.one().");
    const text = typeof line === 'string' ? line.trim() : '';
    const m = LINE.exec(text);
    let out: PauseRule | null = null;
    if (m) {
      const when = (m[2] || m[3] || m[6] || m[8]) as PauseRule['when'];
      out = { text: text, then: m[1] as Then, when: when,
        count: Number(m[4] || 0), seconds: Number(m[5] || 0),
        days: Number(m[7] || m[9] || 0) };
      if ((when === 'refusals' && (out.count < 1 || out.count > 10000 ||
          out.seconds < 60 || out.seconds > MONTH_S)) ||
          (when === 'drill' && out.days < 1) || out.days > 3650) {
        out = null;
      }
    }
    log.debug("Leaving AgentPauseRules.one(). " + !!out);
    return out;
  }

  /**
   * The list a caller sends, as it is stored.
   *
   * @param given - the lines; absent or empty is none
   * @returns the lines, or null when one of them is not a rule
   */
  static take(given: unknown): string[] | null {
    log.debug("Entering AgentPauseRules.take().");
    const lines: unknown[] = given === undefined || given === null ||
      given === '' ? [] : [].concat(given as never);
    const rules = lines.map((one) => AgentPauseRules.one(one));
    const keys = rules.map((one) => one ? one.then + ' ' + one.when : '');
    const good = lines.length <= MAX && keys.every((key, i) =>
      !!key && keys.indexOf(key) === i);
    log.debug("Leaving AgentPauseRules.take(). " + good);
    return good ? rules.map((one) => (one as PauseRule).text) : null;
  }

  /**
   * The rules an entry has.
   *
   * @param stored - the lines
   * @returns the rules; it throws when a line is not one
   */
  static read(stored: string[]): PauseRule[] {
    log.debug("Entering AgentPauseRules.read().");
    const rules = stored.map(function (line): PauseRule {
      const rule = AgentPauseRules.one(line);
      if (!rule) {
        throw new Error('a pause rule of the agent could not be read');
      }
      return rule;
    });
    log.debug("Leaving AgentPauseRules.read(). " + rules.length);
    return rules;
  }
}

export = AgentPauseRules;
