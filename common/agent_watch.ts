// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_watch.ts
//
// ---------------------------------------------------------------------------
// WHAT HAPPENS TO AN AGENT WITH NOBODY ASKING (#3028, section 23): two jobs
// of the scheduler, each run on one node.
//
//   agents.reviews   hourly. Reminds the people of an agent two weeks before
//                    its review is due, and reports it when it is overdue.
//                    It stops nothing: an overdue review stops an agent only
//                    where a pause rule of the agent says so.
//   agents.pause     every minute. Asks the policy whether each agent that
//                    has pause rules may go on, and stops the ones it does
//                    not let.
//
// THE POLICY DECIDES (`xacml/agent_boundary.ts`, the action `continue`). This
// file reads the facts: the risk, how often the agent was refused since its
// state last changed (`agent_refusals.ts`, one count for each process), when
// its review was due and when its last drill was. A rule that is met suspends
// the agent, or quarantines it, and the rule's own words are the reason that
// is recorded.
//
// THE RISK IS `risk/agent_facts.ts`'s OWN ANSWER. A compromise mark meets the
// rule whatever the score is. An agent that is refused because nobody
// assessed it does not: it is not one of a HIGH risk. The reason names the
// assessment, and one that is in the agent's history does not stop it again:
// somebody resumed the agent knowing it. A mark does, until it is taken off.
//
// The quarantine
// rules are asked first, so the firmer consequence is not hidden by the
// other.
//
// ONCE. The scheduler runs a job on one node, and each act is claimed across
// the cluster as well (`cluster_claims`), under the state it found. Two
// runs that overlap stop an agent once and tell its people once.
//
// A FACT THAT CANNOT BE READ STOPS NOTHING HERE and is logged. Every door
// asks about the same registers and refuses the agent while they do not
// answer.
//
// NO AGENT IS READ THAT HAS NOTHING TO DO. The directory's index of agents
// (`ldap.agent-index`) files one under the day something is next to be said
// about its review, and under `pause` when it has a rule and is running
// (`agent_governance.ts`, `filedUnder()`; `Agents.filed()`). A run costs
// what those agents cost, however many a realm has.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import governance = require('./agent_governance');
import pauseRules = require('./agent_pause_rules');
import refusals = require('./agent_refusals');
import claims = require('../cluster/cluster_claims');
import AccountReviewModule = require('./account_review');

type Json = any;
type Rule = ReturnType<typeof pauseRules.read>[number];

const { AccountReview } = AccountReviewModule;

const REVIEWS = 'agents.reviews';
const PAUSE = 'agents.pause';

const HIGH = 'HIGH';

/** What the reason of a stop says before the assessment's id. */
const ASSESSMENT = ', assessment ';

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/** How far back a day nobody looked at is found: a long time stopped. */
const DAYS_BACK = 400;

/** Agents given a first review date in one run. */
const DATED_AT_ONCE = 1000;

const EPOCH = new Date(0).toISOString();

/** The condition behind each reason of the policy. */
const RULE_OF: Record<string, string> = Object.freeze({
  'pause-risk': 'risk', 'pause-refusals': 'refusals',
  'pause-review': 'review', 'pause-drill': 'drill' });

interface WatchDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  now(): number;
  register(): Json;
  governance: typeof governance;
  /** What `agent_question.ts` knows of the agent alone. */
  gather(agentUrn: string): Json;
  /** How `risk/agent_facts.ts` says the agent stands. */
  standing(agentUrn: string): Json;
  refusals(held: Json, seconds: number): number;
  verdicts(): Json;
  notices(): Json;
  claims: { claim(opts: Json): Promise<Json>;
            release(handle: Json): Promise<Json> };
  audit(): Json;
}

/**
 * The jobs that look at agents (#3028).
 */
class AgentWatch {
  private readonly deps: WatchDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<WatchDeps>) {
    this.deps = Object.assign(AgentWatch.defaultDeps(), deps || {});
  }

  /**
   * The register, the facts and the policy.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): WatchDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      now: Date.now,
      register: function (): Json {
        return require('./agents');
      },
      governance: governance,
      gather: function (agentUrn: string): Json {
        return require('./agent_question').gather({ agentId: agentUrn,
                                                    only: 'agent' });
      },
      standing: function (agentUrn: string): Json {
        return require('../risk/agent_facts').standing(agentUrn);
      },
      refusals: function (held: Json, seconds: number): number {
        return refusals.count(held, seconds);
      },
      verdicts: function (): Json {
        return require('../xacml/agent_verdicts');
      },
      notices: function (): Json {
        return require('./agent_notices');
      },
      claims: claims,
      audit: function (): Json {
        return require('./audit');
      }
    };
  }

  // Does something once for a value, on whichever node asks first.
  private async once(scope: string, value: string,
      act: () => boolean): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.once(). " + scope);
    const claimed = await this.deps.claims.claim({ scope: scope,
      value: value, ttlMs: DAY_MS });
    let done = false;
    if (claimed && claimed.ok === true) {
      try {
        done = act();
      } finally {
        if (!done) {
          await this.deps.claims.release(claimed.handle);
        }
      }
    }
    log.debug("Leaving AgentWatch.once(). " + done);
    return done;
  }

  private failed(id: string, what: string, e: unknown): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentWatch.failed().");
    log.error(codes.tag('STS-AGENT-0724') + 'agents: ' + what + ' of the ' +
      'agent ' + id + ' could not be checked: ' +
      ((e && (e as Error).message) || e));
    log.debug("Leaving AgentWatch.failed().");
  }

  /**
   * Dates, reminds and reports the reviews of the ambient realm.
   *
   * @returns `{ dated, reminded, overdue }`
   */
  async reviews(): Promise<Json> {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentWatch.reviews().");
    const out = { dated: 0, reminded: 0, overdue: 0 };
    const register = this.deps.register();
    const now = this.deps.now();
    const fresh = { everyDays: 0, due: '', told: '', last: null };
    if (rules.intervalOf(fresh) > 0) {
      const none = register.filed('review', 'none', DATED_AT_ONCE);
      for (const held of none) {
        const review = rules.dated(rules.reviewOf(held.governance), now);
        out.dated += this.store(held, review) ? 1 : 0;
      }
    }
    // The days with something to say, and the one a review nobody can read
    // is filed under.
    const days = [rules.reviewDay(Object.assign({}, fresh,
                                                { due: EPOCH }))];
    for (let back = DAYS_BACK; back >= 0; back -= 1) {
      days.push(new Date(now - back * DAY_MS).toISOString().slice(0, 10));
    }
    for (const day of days) {
      for (const held of register.filed('review', day, 0)) {
        const said = await this.remind(held, now);
        if (said) {
          out[said] += 1;
        }
      }
    }
    log.debug("Leaving AgentWatch.reviews().");
    return out;
  }

  private store(held: Json, review: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.store().");
    const done = this.deps.register().write(Object.assign({}, held, {
      governance: Object.assign({}, held.governance,
                                { review: review }) })) === true;
    log.debug("Leaving AgentWatch.store(). " + done);
    return done;
  }

  // Says what is to be said of one agent's review now.
  private async remind(held: Json, now: number):
      Promise<'reminded' | 'overdue' | ''> {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentWatch.remind().");
    const review = rules.reviewOf(held.governance);
    const due = rules.dueOf(review);
    const late = rules.passed(due, now);
    const stage = late ? 'overdue' : 'reminded';
    if (!due || review.told === stage || review.told === 'overdue' || (!late &&
        Date.parse(review.due) - rules.REMIND_MS > now)) {
      log.debug("Leaving AgentWatch.remind(). Nothing yet.");
      return '';
    }
    let told = false;
    try {
      told = await this.once(REVIEWS, [held.identifier, review.due, stage]
        .join(' '), () => {
        if (!this.store(held, JSON.stringify(Object.assign({}, review,
                                                   { told: stage })))) {
          return false;
        }
        const due = review.due.slice(0, 10);
        this.deps.notices().announce({
          people: rules.audienceOf(held).filter((one) => !!rules.dnOf(one)),
          kind: 'review-due', ref: held.identifier,
          agent: held.identifier,
          values: { agent: held.displayName || held.identifier, due: due,
                    actor: '' } });
        this.deps.audit().audit({ action: 'agent.review.due',
          outcome: 'success', protocol: 'Agents', channel: 'internal',
          target: held.identifier, summary: 'the review of the agent ' +
            (late ? 'is overdue' : 'is due soon'),
          detail: { due: review.due, stage: stage } });
        return true;
      });
    } catch (e) {
      this.failed(held.identifier, 'the review', e);
    }
    log.debug("Leaving AgentWatch.remind(). " + told);
    return told ? stage : '';
  }

  /**
   * Stops each agent of the ambient realm that has met a pause rule.
   *
   * @returns `{ checked, stopped }`
   */
  async pause(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.pause().");
    const out = { checked: 0, stopped: 0 };
    for (const held of this.deps.register().filed('pause', 'rules',
                                                      0)) {
      out.checked += 1;
      try {
        out.stopped += await this.check(held) ? 1 : 0;
      } catch (e) {
        this.failed(held.identifier, 'the pause rules', e);
      }
    }
    log.debug("Leaving AgentWatch.pause(). " + out.stopped);
    return out;
  }

  // Asks about one agent, and stops it where a rule is met.
  private async check(held: Json): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.check().");
    const all = pauseRules.read(held.governance.pauseRules);
    const since = refusals.changed(held);
    let done = false;
    for (const then of pauseRules.CONSEQUENCES) {
      const rules = all.filter((one) => one.then === then);
      const met = done || !rules.length ? null
        : this.met(held, rules);
      if (met) {
        done = await this.once(PAUSE, held.identifier + ' ' + since,
          () => this.stop(held, then, met));
        break;
      }
    }
    log.debug("Leaving AgentWatch.check(). " + done);
    return done;
  }

  // The rule the policy says is met, or null.
  private met(held: Json, rules: Rule[]): Rule | null {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.met().");
    const urn = 'urn:uuid:' + held.identifier;
    const about = this.deps.gather(urn);
    if (!about.ok) {
      throw new Error(about.why);
    }
    about.facts.pause = this.facts(held, rules, urn);
    const verdicts = this.deps.verdicts();
    const said = verdicts.ask({ action: verdicts.ACTION.CONTINUE,
                                about: about });
    const reason = said.refused ? said.refused.reason : '';
    const when = RULE_OF[reason];
    if (said.refused && reason === 'unknown') {
      throw new Error(said.refused.why);
    }
    log.debug("Leaving AgentWatch.met(). " + reason);
    return rules.filter((one) => one.when === when)[0] || null;
  }

  /**
   * What the policy is told for some rules of one agent.
   *
   * @param held - the agent
   * @param rules - the rules; one of each condition at most
   * @param urn - the agent, as a urn
   * @returns the facts; a condition with no rule is left out
   */
  private facts(held: Json, rules: Rule[], urn: string): Json {
    const { log, governance: read } = this.deps;
    log.debug("Entering AgentWatch.facts().");
    const out: Json = {};
    const later = function (instant: string, days: number): string {
      const at = Date.parse(instant);
      return new Date(Number.isFinite(at) ? at + days * DAY_MS : 0)
        .toISOString();
    };
    rules.forEach((rule) => {
      if (rule.when === 'risk') {
        const { risk, over } = this.risk(held, urn);
        out.risk = risk;
        if (!over) {
          out.pauseRisk = [HIGH];
        }
      } else if (rule.when === 'refusals') {
        out.refusalLimit = rule.count;
        out.refusals = this.deps.refusals(held, rule.seconds);
      } else if (rule.when === 'review') {
        const review = read.reviewOf(held.governance);
        const due = read.dueOf(review);
        if (due) {
          out.reviewDue = later(due, rule.days);
        }
      } else {
        const drill = read.drillOf(held.governance);
        const born = AccountReview.fromGeneralizedTime(held.createdAt);
        out.drillDue = later((drill && drill.completedAt) ||
          (born ? new Date(born).toISOString() : ''), rule.days);
      }
    });
    log.debug("Leaving AgentWatch.facts().");
    return out;
  }

  // The level the policy is told, by which assessment, and whether somebody
  // resumed the agent over that same assessment.
  private risk(held: Json, urn: string): { risk: string, assessmentId: string,
      over: boolean } {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.risk().");
    const now = this.deps.standing(urn);
    const id = now.compromised ? '' : String(now.assessmentId || '');
    const over = !!id && this.deps.register().Agents
      .historyOf(held.lifecycleChange).some((one: Json) =>
        String(one.reason || '').endsWith(ASSESSMENT + id));
    log.debug("Leaving AgentWatch.risk(). " + now.level);
    return { risk: now.compromised ? HIGH : String(now.level),
             assessmentId: id, over: over };
  }

  private stop(held: Json, then: string, rule: Rule): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.stop(). " + rule.text);
    const register = this.deps.register();
    const by = rule.when !== 'risk' ? ''
      : this.risk(held, 'urn:uuid:' + held.identifier).assessmentId;
    const answer = register.stop(held.identifier, then,
      'pause rule ' + rule.text + (by ? ASSESSMENT + by : ''));
    const now = register.one(held.identifier);
    const done = !!answer && !!now &&
      ['suspended', 'quarantined'].indexOf(now.lifecycle) >= 0;
    if (done) {
      this.deps.audit().audit({ action: 'agent.paused', outcome: 'success',
        protocol: 'Agents', channel: 'internal', target: held.identifier,
        summary: 'a pause rule stopped the agent: ' + rule.text,
        detail: { rule: rule.text, state: now.lifecycle } });
    }
    log.debug("Leaving AgentWatch.stop(). " + done);
    return done;
  }

  /**
   * Registers the two jobs, once.
   *
   * @returns whether this call registered them
   */
  registerJobs(): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentWatch.registerJobs().");
    const scheduler = require('../cluster/scheduler');
    if (scheduler.job(PAUSE)) {
      log.debug("Leaving AgentWatch.registerJobs(). Already there.");
      return false;
    }
    const self = this;
    scheduler.register({
      id: REVIEWS, title: 'Agent reviews',
      describe: 'Reminds the people of an agent two weeks before its ' +
                'review is due, and reports the review that is overdue ' +
                '(#3028).',
      owner: 'common/agent_watch.ts', kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return HOUR_MS;
      },
      manual: true, timeoutS: 300,
      run: function (): Promise<Json> {
        return self.reviews();
      }
    });
    scheduler.register({
      id: PAUSE, title: 'Agent pause rules',
      describe: 'Suspends or quarantines each agent that has met one of ' +
                'its pause rules (#3028).',
      owner: 'common/agent_watch.ts', kind: 'cluster', scope: 'realm',
      everyMs: function (): number {
        return MINUTE_MS;
      },
      manual: true, timeoutS: 300,
      run: function (): Promise<Json> {
        return self.pause();
      }
    });
    log.debug("Leaving AgentWatch.registerJobs().");
    return true;
  }
}

const shared = new AgentWatch();

/**
 * The jobs that look at agents (#3028).
 *
 * @namespace
 */
export = {
  AgentWatch: AgentWatch,
  registerJobs: (): boolean => shared.registerJobs(),
  reviews: (): Promise<Json> => shared.reviews(),
  pause: (): Promise<Json> => shared.pause()
};
