// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing.ts
//
// ---------------------------------------------------------------------------
// STANDING APPROVALS (#3028, section 13): ONE PERSON'S YES TO AN ACTION
// THAT REPEATS.
//
// `agent_approvals.ts` spends one approval on one transaction. A person who
// approves one may, where the policies permit it, let the same activity happen
// again, so many times, until a day. Nothing permits it in a realm where
// nobody made such a policy.
//
// THE ACTIVITY is the agent, the delegation, the scopes, the audiences, the
// operation and the resource, and the person's limits on what the
// transaction says besides. Each detail they saw is fixed at its value
// unless they say otherwise. A number may be a ceiling instead, and a
// detail may be left free. A PAYMENT IS NOT A CASE OF ITS OWN: its payee,
// amount and currency are details like the others, except that its payee and
// currency are always fixed, its amount is a ceiling unless they fix it,
// and none of the three can be left free. A run that says something nobody
// was shown is outside.
//
// IT COMES FROM NOWHERE ELSE. `grant()` takes the request the person has
// just approved, and not a request body, so there is no standing approval
// that nobody was shown. No route grants one, and none counts a run.
//
// IT IS NOT A SECOND WAY TO A TOKEN. `AgentApprovals.settle()` asks for a
// covering approval where it would otherwise ask the person, and spends the
// transaction with the claim it always takes. What is outside a limit is not
// refused here: the person is asked about that one transaction.
//
// A RUN IS A NUMBER, and `cluster_counters.advance()` gives each one once,
// whatever node asks. The approved transaction itself is run 1. The policies
// are asked about a number before it is taken, so a refusal uses up none. A
// number above the limit is no run. STOPPING MOVES THE SAME COUNTER PAST
// EVERY LIMIT, so a node that has not heard of a revocation is still given no
// run. A restored approval counts under a new generation, from where it had
// come to. A transaction id is good for one run, however old it is.
//
// THE POLICIES DECIDE, at the approval and at every run: the realm's, and the
// `agent-approval` entry or the one the agent names. The facts and the run go
// to them; how long, how often, who chooses and what ends one come back. The
// tighter of what they say and the row holds. What stays here is validity:
// the row, its own limits, and the number.
// The limits of a row only shrink, and a revoked one stays revoked, in every
// merge of two nodes' rows.
//
// A RESTRICTION HOLD DOES NOT TOUCH A ROW. The agent is refused by the hold,
// and the approval is there when the hold is lifted.
// ---------------------------------------------------------------------------

import errorCodes = require('./error_codes');
import helpers = require('./helpers');
import stsCrypto = require('./crypto');
import writeScope = require('../persistence/write_scope');
import AgentStore = require('./agent_store');
import counters = require('../cluster/cluster_counters');
import agentQuestion = require('./agent_question');
import templates = require('../xacml/xacml_templates');
import StandingPolicy = require('../xacml/standing_policy');

type Json = any;

const DAY_MS = 24 * 60 * 60 * 1000;

const OFF = 'Standing approvals are not allowed for this agent.';

const SCHEDULE = 'A schedule is a whole number of days and of runs, one or ' +
  'more of each.';

const NOT_CHOSEN = 'The policy does not let you choose the schedule.';

const BEYOND = 'The schedule goes beyond what the policy allows.';

const RAISED = 'A schedule can only be made shorter.';

const NO_SUCH = 'No such standing approval.';

const OVER = 'That standing approval is over.';

const REVOKED = 'That standing approval was revoked.';

const FULL = 'The delegation has as many standing approvals as it may have.';

const UNCOUNTED = 'The change could not be confirmed at every node. Try ' +
  'again.';

const LIMITS = 'A limit is "exact", "up-to" or "any", a colon and a name ' +
  'the transaction has. Only a number has a ceiling, and a payment\'s ' +
  'members are never free.';

const NUMBER = /^(0|[1-9][0-9]{0,17})(\.[0-9]{1,8})?$/;

const PAYMENT = ['payee', 'amount', 'currency'];

type State = 'active' | 'ended' | 'revoked';

type Gathered = ReturnType<typeof agentQuestion.gather>;

/** Who a schedule comes from. */
type Chooser = 'policy' | 'person' | 'administrator';

/** The most days and runs the policies let, as they say it beside a Permit. */
interface Most {
  days: number;
  runs: number;
}

type Kind = 'exact' | 'up-to' | 'any';

/** What a run may say for one name. */
interface Limit {
  name: string;
  limit: Kind;
  value: string;
}

interface Terms {
  days: number;
  runs: number;
  limits: Limit[];
  scheduledBy: Chooser;
}

interface StandingRow {
  id: string;
  /** The activity: everything a run must have the same. */
  hash: string;
  agentId: string;
  relationshipId: string;
  scopes: string[];
  audiences: string[];
  operation: string;
  resource: string;
  limits: Limit[];
  maxRuns: number;
  at: number;
  endsAt: number;
  /** Whom the agent acts for, as the register names them. */
  subject: string;
  /** The same, as `personKey()` spelled it when the row was written. */
  person: string;
  /** Where the agent asked, and where it ran. */
  hosts: string[];
  /** The person whose approval it came from. */
  chosenBy: string;
  /** The same, as `personKey()` spelled it when the row was written. */
  giver: string;
  /** The subject they signed in as, where that was known. */
  signedInAs?: string;
  /** Whose the days and the runs are. */
  scheduledBy: Chooser;
  approvalId: string;
  /** The kind of approval it was given as. */
  given: string;
  /** The transactions it was used for, as digests of their ids. */
  used: string[];
  taken: number;
  state: State;
  /** Why it ended: `error`, `risk`, `runs`, `date`, `delegation` or ''. */
  reason: string;
  knownErrors: string[];
  generation: number;
  /** Counts the changes of `state`. The later one wins a merge. */
  revision: number;
}

const STANDING_ROWS = {
  persist: 'agents.standing',
  indexBy: function (row: StandingRow): string[] {
    return ['relationship:' + row.relationshipId,
            'by:' + row.giver,
            'approval:' + row.approvalId,
            'person:' + row.person];
  },
  mergeRow: function (mine: StandingRow, theirs: StandingRow): StandingRow {
    helpers.log.debug("Entering mergeStanding().");
    let base = JSON.stringify(mine) >= JSON.stringify(theirs) ? mine
      : theirs;
    if (mine.revision !== theirs.revision) {
      base = mine.revision > theirs.revision ? mine : theirs;
    }
    const revoked = [mine, theirs].filter(function (one) {
      return one.state === 'revoked';
    })[0];
    const out = Object.assign({}, base, {
      state: revoked ? 'revoked' as State : base.state,
      reason: revoked ? '' : base.reason,
      maxRuns: Math.min(mine.maxRuns, theirs.maxRuns),
      endsAt: Math.min(mine.endsAt, theirs.endsAt),
      taken: Math.max(mine.taken, theirs.taken),
      generation: Math.max(mine.generation, theirs.generation),
      hosts: AgentStore.union(mine.hosts, theirs.hosts).sort(),
      used: AgentStore.union(mine.used, theirs.used).sort(),
      knownErrors: AgentStore.union(mine.knownErrors,
                                    theirs.knownErrors).sort()
    });
    helpers.log.debug("Leaving mergeStanding().");
    return out;
  },
  expiresAt: function (row: StandingRow): number {
    return row.endsAt + DAY_MS;
  }
};

const sharedStanding = AgentStore.shared<StandingRow>(STANDING_ROWS);

interface StandingDeps {
  log: typeof helpers.log;
  store: AgentStore<StandingRow>;
  counters: { advance(opts: Json): Promise<Json> };
  now(): number;
  /** The registers and the policies. */
  question: { gather(asking: Json): Gathered };
  verdicts(): Json;
  policy(): Json;
  /** The entry an agent names, or ''. Throws where it cannot be read. */
  namedBy(agentId: string): string;
  audit(): Json;
  // Whether the register was read and holds no such delegation.
  gone(relationshipId: string): boolean;
}

const ADVICE = templates.AGENT_REPEAT_ADVICE;

// What a policy may end one with, and the code that is recorded.
const ENDINGS: Record<string, string> = Object.freeze({
  error: 'STS-AGENT-0210',
  risk: 'STS-AGENT-0211'
});

/**
 * What people let agents repeat (#3028).
 */
class AgentStanding {
  /** How many a delegation has at a time. */
  static readonly ACTIVE_CAP = 20;

  /** How many hosts and error classes a row remembers. */
  static readonly LIST_CAP = 64;

  /**
   * Refusals that are no error of the agent's: a question that waits, was
   * answered or could not be put, a restriction hold, and a schema of this
   * service's that could not be read or that its own answer failed.
   */
  static readonly NO_ERROR =
    /^STS-AGENT-(049[2-8]|021[5-9]|022[0-4]|0397|085[346])$/;

  /** The entry of `ou=policies` for an agent that names none. */
  static readonly POLICY_NAME = StandingPolicy.ENTRY;

  /** A policy that says more than this has said nothing. */
  static readonly MOST: Most = Object.freeze({ days: 366, runs: 1000 });

  /** Above every limit a policy can set. */
  static readonly STOPPED = 1000000000;

  static readonly COUNTER = 'agent-standing';

  /** The store's options, for a test that merges two rows. */
  static readonly STANDING_ROWS = STANDING_ROWS;

  static readonly CODE_OFF = 'STS-AGENT-0201';
  static readonly CODE_LONG = 'STS-AGENT-0204';
  static readonly CODE_SCHEDULE = 'STS-AGENT-0205';
  static readonly CODE_ABSENT = 'STS-AGENT-0206';
  static readonly CODE_RUNS = 'STS-AGENT-0208';
  static readonly CODE_REVOKED = 'STS-AGENT-0212';
  static readonly CODE_COUNT = 'STS-AGENT-0213';
  static readonly CODE_RAISED = 'STS-AGENT-0214';
  static readonly CODE_NOT_CHOSEN = 'STS-AGENT-0506';
  static readonly CODE_FULL = 'STS-AGENT-0507';
  static readonly CODE_LIMITS = 'STS-AGENT-0508';

  private readonly deps: StandingDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<StandingDeps>) {
    this.deps = Object.assign(AgentStanding.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentStanding.constructor().");
    this.deps.log.debug("Leaving AgentStanding.constructor().");
  }

  /**
   * The shared rows, the shared counters and the policy register.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): StandingDeps {
    helpers.log.debug("Entering AgentStanding.defaultDeps().");
    helpers.log.debug("Leaving AgentStanding.defaultDeps().");
    return {
      log: helpers.log,
      store: sharedStanding,
      counters: counters,
      now: function (): number {
        return Date.now();
      },
      question: agentQuestion,
      verdicts: function (): Json {
        return require('../xacml/agent_verdicts');
      },
      policy: function (): Json {
        return require('../xacml/agent_tool_policy');
      },
      namedBy: function (agentId: string): string {
        return require('./agents').approvalPolicyOf(agentId);
      },
      audit: function (): Json {
        return require('./audit');
      },
      gone: function (relationshipId: string): boolean {
        return require('./agent_delegations').isGone(relationshipId);
      }
    };
  }

  /**
   * Rows no other instance sees, for a test.
   *
   * @returns the store
   */
  static localStore(): AgentStore<StandingRow> {
    helpers.log.debug("Entering AgentStanding.localStore().");
    helpers.log.debug("Leaving AgentStanding.localStore().");
    return AgentStore.local<StandingRow>(STANDING_ROWS);
  }

  /**
   * One spelling of a person, as a hold compares them: their subject, which
   * a rename does not change and nobody has after them, and the text itself
   * where the directory has no such person. A directory that cannot be read
   * throws: the text would be somebody nobody asks about.
   *
   * @param person - a DN, a username or a subject
   * @returns the key
   */
  static personKey(person: string): string {
    helpers.log.debug("Entering AgentStanding.personKey().");
    const found = require('./agents').person(person);
    const key = found && found.kind === 'person'
      ? String(found.subject || found.dn || '') : '';
    helpers.log.debug("Leaving AgentStanding.personKey().");
    return (key || String(person || '')).toLowerCase()
      .replace(/\s*,\s*/g, ',');
  }

  /**
   * An amount as a whole number of its hundred-millionths, so that two are
   * compared exactly.
   *
   * @param amount - a decimal the transaction reader accepted
   * @returns the number
   */
  private static units(amount: string): bigint {
    helpers.log.debug("Entering AgentStanding.units().");
    const parts = amount.split('.');
    helpers.log.debug("Leaving AgentStanding.units().");
    return BigInt(parts[0] + ((parts[1] || '') + '00000000').slice(0, 8));
  }

  // A refusal. The code is marked and is not a member.
  private refuse(code: string, sentence: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.refuse(). " + code);
    const out = errorCodes.mark({ ok: false, errors: [sentence],
      error: 'invalid_request' }, code);
    log.debug("Leaving AgentStanding.refuse().");
    return out;
  }

  /**
   * What the registers say about an activity now.
   *
   * @param activity - a request, or a standing approval
   * @returns the facts; not `ok` where they could not be read
   */
  private about(activity: Json): Gathered {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.about().");
    const out = this.deps.question.gather({ agentId: activity.agentId,
      relationshipId: activity.relationshipId, door: 'standing-approval',
      audience: activity.audiences[0] || '',
      approval: AgentStanding.actionOf(activity) });
    log.debug("Leaving AgentStanding.about(). " + out.ok);
    return out;
  }

  // The operation and the resource of a request, of its view, or of a row.
  private static actionOf(activity: Json):
      { operation: string, resource: string } {
    helpers.log.debug("Entering AgentStanding.actionOf().");
    const t = activity.transaction;
    helpers.log.debug("Leaving AgentStanding.actionOf().");
    return t ? { operation: t.actions[0], resource: t.identifier }
      : { operation: activity.operation, resource: activity.resource };
  }

  private entryOf(agentId: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.entryOf().");
    const out = this.deps.namedBy(agentId) || AgentStanding.POLICY_NAME;
    log.debug("Leaving AgentStanding.entryOf().");
    return out;
  }

  /**
   * Asks the policies about one schedule or one run: the realm's, and the
   * one the agent names. A Permit that does not say the most days and runs,
   * or that they do not fit, is worth nothing.
   *
   * @param action - `LET_REPEAT` or `REPEAT` of `agent_boundary.ts`
   * @param about - what `about()` answered
   * @param activity - the request or the row
   * @param repeat - the schedule asked for, or the run
   * @returns the most days and runs, or null where it is not permitted
   */
  private permitted(action: 'let-repeat' | 'repeat', about: Gathered,
      activity: Json, repeat: Json): Most | null {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.permitted(). " + action);
    let out: Most | null = null;
    try {
      if (!this.decided(activity.agentId).policy) {
        log.debug("Leaving AgentStanding.permitted(). Another kind.");
        return null;
      }
      const verdict = this.deps.verdicts().ask({ action: action,
        about: about.ok === true ? { ok: true, facts: Object.assign({},
          about.facts, { repeat: repeat }) } : about,
        questions: [AgentStanding.actionOf(activity)],
        policies: [this.entryOf(activity.agentId)] });
      const most = verdict.ok === true
        ? AgentStanding.mostOf(verdict.advice) : null;
      out = most && repeat.days <= most.days && repeat.runs <= most.runs
        ? most : null;
    } catch (e) {
      log.debug("Caught in AgentStanding.permitted(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentStanding.permitted(). " + !!out);
    return out;
  }

  // The tightest limits the advice of some Permits says, or null where it
  // says none, or one of them cannot be read.
  private static mostOf(advice: Json[]): Most | null {
    helpers.log.debug("Entering AgentStanding.mostOf().");
    const said = (advice || []).filter(function (one) {
      return one.id === ADVICE.LIMITS;
    }).map(function (one) {
      return { days: Number(one.values[ADVICE.DAYS]),
               runs: Number(one.values[ADVICE.RUNS]) };
    });
    const whole = said.length > 0 && said.every(function (one) {
      return Number.isInteger(one.days) && one.days >= 1 &&
        one.days <= AgentStanding.MOST.days &&
        Number.isInteger(one.runs) && one.runs >= 1 &&
        one.runs <= AgentStanding.MOST.runs;
    });
    helpers.log.debug("Leaving AgentStanding.mostOf(). " + whole);
    return whole ? {
      days: Math.min(...said.map((one) => one.days)),
      runs: Math.min(...said.map((one) => one.runs)) } : null;
  }

  /**
   * The entry that decides for an agent. One of another kind decides
   * nothing: Admin Write may change it, and only a security administrator
   * says what may repeat.
   *
   * @param agentId - the agent
   * @returns what `load()` answers, with no policy where it is of another
   *   kind
   */
  private decided(agentId: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.decided().");
    const loaded = this.deps.policy().load(this.entryOf(agentId));
    const out = StandingPolicy.decides(loaded.policy) ? loaded
      : Object.assign({}, loaded, { policy: null });
    log.debug("Leaving AgentStanding.decided().");
    return out;
  }

  /**
   * Whether the policy the agent names ends a standing approval for good,
   * and why. It is asked beside `permitted()`, because a run can be refused
   * for a reason that passes. A policy that is not there, or that does not
   * decide, ends nothing and permits nothing.
   *
   * @param about - what `about()` answered
   * @param row - the standing approval
   * @param repeat - the run
   * @returns `error`, `risk` or ''
   */
  private endedBy(about: Gathered, row: StandingRow, repeat: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.endedBy().");
    let out = '';
    try {
      if (about.ok === true) {
        const policy = this.deps.policy();
        const said = policy.judgeWith(this.decided(row.agentId),
          Object.assign({}, about.facts,
          AgentStanding.actionOf(row), { action: 'repeat',
                                         repeat: repeat }));
        const ends = said.advice.filter(function (one: Json) {
          return one.id === ADVICE.ENDS;
        })[0];
        const reason = !said.permit && ends
          ? ends.values[ADVICE.REASON] : '';
        out = ENDINGS[reason] ? reason : '';
      }
    } catch (e) {
      log.debug("Caught in AgentStanding.endedBy(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentStanding.endedBy(). " + out);
    return out;
  }

  // The run a row would have next, as the policies are asked about it.
  private runOf(row: StandingRow, run: number, newError: boolean): Json {
    const { log, now } = this.deps;
    log.debug("Entering AgentStanding.runOf().");
    log.debug("Leaving AgentStanding.runOf().");
    return { days: Math.floor((now() - row.at) / DAY_MS) + 1, runs: run,
             chosenBy: row.scheduledBy, newError: newError };
  }

  // Whether a schedule of one day and one run may be given at all, by whom.
  private lets(about: Gathered, activity: Json, chosenBy: Chooser):
      Most | null {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.lets(). " + chosenBy);
    const out = this.permitted('let-repeat', about, activity,
      { days: 1, runs: 1, chosenBy: chosenBy, newError: false });
    log.debug("Leaving AgentStanding.lets(). " + !!out);
    return out;
  }

  // What a transaction says besides its operation and its resource, by
  // name. A detail cannot be named as a payment's members are.
  private static said(transaction: Json): Record<string, string> {
    helpers.log.debug("Entering AgentStanding.said().");
    const out: Record<string, string> = Object.assign({},
      transaction.details);
    PAYMENT.forEach(function (name) {
      if (transaction[name] !== undefined) {
        out[name] = transaction[name];
      }
    });
    helpers.log.debug("Leaving AgentStanding.said().");
    return out;
  }

  // The digest of the activity: all a run must have the same, and the limits
  // on the rest. Not the session, the transaction id or what a run says.
  private hashOf(activity: Json, limits: Limit[]): string {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.hashOf().");
    const party = require('./agent_delegations').AgentDelegations
      .party(activity.agentId);
    const out = stsCrypto.digest('sha256', JSON.stringify(['standing', 1,
      party ? party.identity : '', activity.relationshipId,
      Array.from(new Set<string>(activity.scopes)).sort(),
      Array.from(new Set<string>(activity.audiences)).sort(),
      activity.transaction.actions[0], activity.transaction.identifier,
      limits.map(function (one) {
        return [one.name, one.limit, one.value];
      })]), 'base64url');
    log.debug("Leaving AgentStanding.hashOf().");
    return out;
  }

  // Whether everything a run says is inside the limits: each fixed detail as
  // it was, each ceiling kept, and nothing the person was not shown.
  private static within(limits: Limit[], transaction: Json): boolean {
    helpers.log.debug("Entering AgentStanding.within().");
    const said = AgentStanding.said(transaction);
    const known = limits.map(function (one) {
      return one.name;
    });
    const yes = Object.keys(said).every(function (name) {
      return known.indexOf(name) >= 0;
    }) && limits.every(function (one) {
      const value = said[one.name];
      return one.limit === 'any' || (value !== undefined &&
        (one.limit === 'up-to'
          ? NUMBER.test(value) && AgentStanding.units(value) <=
            AgentStanding.units(one.value)
          : value === one.value));
    });
    helpers.log.debug("Leaving AgentStanding.within(). " + yes);
    return yes;
  }

  // The limits a person chose, over the ones they get by saying nothing. A
  // problem is answered as null.
  private limitsOf(transaction: Json, chosen: Json): Limit[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.limitsOf().");
    const said = AgentStanding.said(transaction);
    const names = Object.keys(said).sort();
    const asked = new Map<string, string>();
    const list: Json[] = chosen === undefined || chosen === null ? []
      : (Array.isArray(chosen) ? chosen : [chosen]);
    let whole = true;
    list.forEach(function (one) {
      const parts = /^(exact|up-to|any):(.+)$/.exec(String(one));
      const free = !!parts && parts[1] === 'any' &&
        PAYMENT.indexOf(parts[2]) >= 0;
      if (!parts || free || names.indexOf(parts[2]) < 0 ||
          asked.has(parts[2]) ||
          (parts[1] === 'up-to' && !NUMBER.test(said[parts[2]]))) {
        whole = false;
      } else {
        asked.set(parts[2], parts[1]);
      }
    });
    log.debug("Leaving AgentStanding.limitsOf(). " + whole);
    return whole ? names.map(function (name): Limit {
      return { name: name, value: said[name],
               limit: (asked.get(name) ||
                 (name === 'amount' ? 'up-to' : 'exact')) as Kind };
    }) : null;
  }

  // One audit row about a standing approval.
  private record(row: StandingRow, action: string, actor: string,
      outcome: string, summary: string, code?: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.record(). " + action);
    this.deps.audit().record(Object.assign({
      category: 'authentication', action: action, actor: actor,
      target: row.agentId, outcome: outcome, summary: summary,
      detail: { standingId: row.id, approvalId: row.approvalId,
                relationshipId: row.relationshipId, activityHash: row.hash,
                operation: row.operation, resource: row.resource,
                chosenBy: row.chosenBy, runs: String(row.taken),
                maxRuns: String(row.maxRuns), reason: row.reason,
                endsAt: new Date(row.endsAt).toISOString() }
    }, code ? { errorCode: code } : {}));
    log.debug("Leaving AgentStanding.record().");
  }

  /**
   * What a person who approves a request may be offered.
   *
   * @param request - the request, as its register holds it or shows it
   * @returns `{ days, runs, choose }`, or null where the policies allow none
   */
  offer(request: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.offer().");
    const about = this.about(request);
    const most = this.lets(about, request, 'policy');
    log.debug("Leaving AgentStanding.offer(). " + !!most);
    return most ? { days: most.days, runs: most.runs,
                    choose: !!this.lets(about, request, 'person') } : null;
  }

  /**
   * Checks what a person asked for, before their answer is written. A
   * schedule left out is the policy's, never no limit, and a detail left out
   * is fixed.
   *
   * @param request - the approval request, as its register holds it
   * @param asked - `days`, `runs` and `limits`, each left out or given. A
   *   limit is `exact:name`, `up-to:name` or `any:name`.
   * @returns `{ ok: true, days, runs, limits }`, or a refusal
   */
  terms(request: Json, asked: Json): Json {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.terms().");
    const about = this.about(request);
    const most = this.lets(about, request, 'policy');
    const limits = this.limitsOf(request.transaction, asked && asked.limits);
    let out: Json;
    if (!most) {
      out = this.refuse(AgentStanding.CODE_OFF, OFF);
    } else if (store.keys('relationship:' + request.relationshipId)
      .filter((id) => this.isActive(store.get(id))).length >=
        AgentStanding.ACTIVE_CAP) {
      out = this.refuse(AgentStanding.CODE_FULL, FULL);
    } else if (!limits) {
      out = this.refuse(AgentStanding.CODE_LIMITS, LIMITS);
    } else {
      out = this.schedule(asked, most, about, request, 'person');
      if (out.ok === true) {
        out.limits = limits;
      }
    }
    log.debug("Leaving AgentStanding.terms(). " + out.ok);
    return out;
  }

  // A schedule the policies permit, or the refusal of it. A member left out
  // is the most they let.
  private schedule(asked: Json, most: Most, about: Gathered, activity: Json,
      chooser: Chooser): Json {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.schedule().");
    const given = asked && typeof asked === 'object' ? asked : {};
    const named = ['days', 'runs'].filter(function (one) {
      return given[one] !== undefined && given[one] !== null;
    });
    const by: Chooser = named.length ? chooser : 'policy';
    const out = { ok: true, days: most.days, runs: most.runs,
                  scheduledBy: by };
    let refused: Json = null;
    if (named.length && !this.lets(about, activity, chooser)) {
      refused = this.refuse(AgentStanding.CODE_NOT_CHOSEN, NOT_CHOSEN);
    } else if (!named.every(function (one) {
      return Number.isInteger(given[one]) && given[one] >= 1;
    })) {
      refused = this.refuse(AgentStanding.CODE_SCHEDULE, SCHEDULE);
    } else {
      Object.assign(out, given.days ? { days: given.days } : {},
                    given.runs ? { runs: given.runs } : {});
      if (!this.permitted('let-repeat', about, activity, { days: out.days,
        runs: out.runs, chosenBy: by, newError: false })) {
        refused = this.refuse(AgentStanding.CODE_LONG, BEYOND);
      }
    }
    log.debug("Leaving AgentStanding.schedule(). " + !refused);
    return refused || out;
  }

  /**
   * Writes down the standing approval a person gave with their approval of
   * one transaction. `AgentApprovals.answer()` is the only caller.
   *
   * @param request - the request they approved, as its register holds it
   * @param terms - what `terms()` answered
   * @param person - who approved it, from their own session
   * @param subject - the subject they signed in as, where it is known
   * @returns the approval, as `view()` shows it
   */
  grant(request: Json, terms: Terms, person: string, subject?: string):
      Json {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentStanding.grant().");
    const at = now();
    const row: StandingRow = {
      id: stsCrypto.randomUuid(),
      hash: this.hashOf(request, terms.limits),
      agentId: request.agentId, relationshipId: request.relationshipId,
      scopes: request.scopes.slice(), audiences: request.audiences.slice(),
      operation: request.transaction.actions[0],
      resource: request.transaction.identifier,
      limits: terms.limits,
      maxRuns: terms.runs, at: at, endsAt: at + terms.days * DAY_MS,
      subject: request.subject,
      person: AgentStanding.personKey(request.subject),
      hosts: request.hostId ? [request.hostId] : [],
      chosenBy: person, giver: subject || AgentStanding.personKey(person),
      signedInAs: subject || '',
      scheduledBy: terms.scheduledBy,
      approvalId: request.id, given: request.given || '',
      used: [AgentStanding.usedKey(request)], taken: 1, state: 'active',
      reason: '', knownErrors: [], generation: 0, revision: 0
    };
    store.put(row.id, row);
    this.record(row, 'agent.standing.granted', person, 'success',
      person + ' let an agent repeat what they approved.');
    log.debug("Leaving AgentStanding.grant().");
    return this.view(row);
  }

  // The digest a transaction id is remembered as.
  private static usedKey(asked: Json): string {
    helpers.log.debug("Entering AgentStanding.usedKey().");
    helpers.log.debug("Leaving AgentStanding.usedKey().");
    return stsCrypto.digest('sha256', asked.transaction.transaction_id,
                            'base64url');
  }

  // Active, in time, and with a run left, as far as this node knows.
  private isActive(row: StandingRow | null): boolean {
    const { log, now } = this.deps;
    log.debug("Entering AgentStanding.isActive().");
    log.debug("Leaving AgentStanding.isActive().");
    return !!row && row.state === 'active' && row.endsAt > now() &&
      row.taken < row.maxRuns;
  }

  // Whether the policy accepts it as the kind the request asks for.
  private strongEnough(row: StandingRow, asked: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentStanding.strongEnough().");
    log.debug("Leaving AgentStanding.strongEnough().");
    return require('./agent_approvals').accepts(row.given,
      [String(asked.approval || '')]);
  }

  /**
   * The standing approval that covers what an agent asks: the row says what
   * the person let repeat, and the policies whether it may be repeated now.
   * What the policy says ends one ends every one that would have covered it.
   *
   * @param asked - what the token would be issued for
   * @returns a promise of the approval's id, or ''
   */
  async covering(asked: Json): Promise<string> {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.covering().");
    const used = AgentStanding.usedKey(asked);
    const rows = store.keys('relationship:' + asked.relationshipId)
      .map(function (id) {
        return store.get(id);
      }).filter((row): row is StandingRow => {
        return this.isActive(row) && row.used.indexOf(used) < 0 &&
          AgentStanding.within(row.limits, asked.transaction) &&
          row.hash === this.hashOf(asked, row.limits) &&
          this.strongEnough(row, asked);
      }).sort(function (a, b) {
        return a.at - b.at || (a.id < b.id ? -1 : 1);
      });
    const about = rows.length ? this.about(asked) : null;
    let out = '';
    for (const row of about ? rows : []) {
      const run = this.runOf(row, row.taken + 1, false);
      if (this.permitted('repeat', about as Gathered, asked, run)) {
        out = row.id;
        break;
      }
      const reason = this.endedBy(about as Gathered, row, run);
      if (reason) {
        await this.stop(row.id, 'ended', reason, '', ENDINGS[reason]);
      }
    }
    log.debug("Leaving AgentStanding.covering(). " + !!out);
    return out;
  }

  /**
   * Takes one run. The policies are asked about the number it would have,
   * and only then is that number taken from the shared counter, which gives
   * it once. Where another run took it first, they are asked about the next
   * one. A run that is refused uses up nothing.
   *
   * @param id - the approval `covering()` named
   * @returns a promise of `{ ok: true, run, chosenBy, signedInAs,
   *   given }`, or
   *   `{ ok: false, reason }`: `over`, or `store`
   */
  async take(id: string): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.take().");
    const row = store.get(id);
    const over = { ok: false, reason: 'over' };
    if (!row || !this.isActive(row)) {
      log.debug("Leaving AgentStanding.take(). Over.");
      return over;
    }
    const about = this.about(row);
    let run = row.taken + 1;
    let taken: Json = null;
    while (!taken) {
      if (run > row.maxRuns) {
        // The runs went to other nodes. The counter is past every limit
        // where one of them stopped it instead, and that node wrote down why.
        const held = store.get(id);
        if (run <= AgentStanding.STOPPED && held &&
            held.state === 'active') {
          await this.stop(id, 'ended', 'runs', '', AgentStanding.CODE_RUNS);
        }
        log.debug("Leaving AgentStanding.take(). No run is left.");
        return over;
      }
      if (!this.permitted('repeat', about, row,
                          this.runOf(row, run, false))) {
        log.debug("Leaving AgentStanding.take(). Not permitted.");
        return over;
      }
      const moved = await this.deps.counters.advance({
        scope: AgentStanding.COUNTER, key: id + ':' + row.generation,
        value: run });
      if (moved.ok === true) {
        taken = moved;
      } else if (moved.reason === 'behind' && moved.highest >= run) {
        run = moved.highest + 1;
      } else {
        log.debug("Leaving AgentStanding.take(). Not counted.");
        return { ok: false, reason: 'store' };
      }
    }
    // It may have been stopped while the counter was asked. Another call that
    // found no run left takes nothing from the one that had the last.
    const held = store.get(id);
    if (!held || (held.state !== 'active' && held.reason !== 'runs')) {
      log.debug("Leaving AgentStanding.take(). Stopped meanwhile.");
      return over;
    }
    // The counter has given the run whatever becomes of this request.
    store.touch(id, function (copy) {
      copy.taken = Math.max(copy.taken, run);
    });
    log.debug("Leaving AgentStanding.take(). Run " + run + '.');
    return { ok: true, run: run, chosenBy: row.chosenBy,
             signedInAs: row.signedInAs || '', given: row.given };
  }

  /**
   * Remembers a transaction a run was issued for, and where. The same
   * transaction id is not good for another run.
   *
   * @param id - the approval
   * @param asked - what the token was issued for
   */
  ran(id: string, asked: Json): void {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.ran().");
    // Once the token stands. Until then the transaction's claim and its
    // spent row keep it from another run, and a request that is rolled back
    // gives the claim back.
    writeScope.afterCommit(function (): void {
      store.touch(id, function (copy) {
        copy.used = AgentStore.union(copy.used,
          [AgentStanding.usedKey(asked)]).sort();
        if (asked.hostId && copy.hosts.length < AgentStanding.LIST_CAP) {
          copy.hosts = AgentStore.union(copy.hosts, [asked.hostId]).sort();
        }
      });
    });
    log.debug("Leaving AgentStanding.ran().");
  }

  // Ends one: the row, and the counter every node takes its runs from.
  // Answers whether the counter was moved.
  private async stop(id: string, state: State, reason: string,
      actor: string, code?: string): Promise<boolean> {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.stop(). " + state + " " + reason);
    // It stays ended if the request that ended it is rolled back.
    const row = store.touch(id, function (copy) {
      copy.state = state;
      copy.reason = reason;
      copy.revision += 1;
    }) as StandingRow;
    const moved = await this.deps.counters.advance({
      scope: AgentStanding.COUNTER, key: id + ':' + row.generation,
      value: AgentStanding.STOPPED });
    this.record(row, 'agent.standing.' + state, actor, 'success',
      state === 'revoked' ? 'A standing approval was revoked.'
        : 'A standing approval ended.', code);
    // One that ran out was going to; the others stopped before their time.
    if (state === 'revoked' || reason === 'error' || reason === 'risk') {
      require('../ssf/agent_signals').emit({ type: 'approval-revoked',
        subject: row.id, agent: row.agentId });
    }
    log.debug("Leaving AgentStanding.stop().");
    return moved.ok === true || moved.reason === 'behind';
  }

  /**
   * Revokes one. The next run asks the person.
   *
   * @param id - the approval
   * @param actor - who revokes it, from their own credential
   * @returns a promise of `{ ok: true, standing }`, or a refusal
   */
  async revoke(id: unknown, actor: string): Promise<Json> {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.revoke().");
    const row = typeof id === 'string' && id ? store.get(id) : null;
    if (!row || row.state === 'revoked') {
      log.debug("Leaving AgentStanding.revoke(). None.");
      return row ? this.refuse(AgentStanding.CODE_REVOKED, REVOKED)
        : this.refuse(AgentStanding.CODE_ABSENT, NO_SUCH);
    }
    const moved = await this.stop(row.id, 'revoked', '', actor);
    log.debug("Leaving AgentStanding.revoke(). " + moved);
    // The row says revoked either way. Another node could still give a run
    // until it hears, and whoever asked is told so.
    return moved ? { ok: true, standing: this.view(store.get(row.id)) }
      : this.refuse(AgentStanding.CODE_COUNT, UNCOUNTED);
  }

  /**
   * Revokes what was given with an approval the person has now withdrawn.
   *
   * @param approvalId - the approval of one transaction
   * @param actor - who withdrew it
   */
  async withdrawn(approvalId: string, actor: string): Promise<void> {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.withdrawn().");
    for (const id of store.keys('approval:' + approvalId)) {
      await this.revoke(id, actor);
    }
    log.debug("Leaving AgentStanding.withdrawn().");
  }

  /**
   * Puts back one that ended on an error or on risk, after a review. The
   * errors it ended on do not end it again. One that was revoked, or whose
   * days or runs are over, stays as it is.
   *
   * @param id - the approval
   * @param actor - who restores it
   * @returns `{ ok: true, standing }`, or a refusal
   */
  restore(id: unknown, actor: string): Json {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentStanding.restore().");
    const row = typeof id === 'string' && id ? store.get(id) : null;
    let refused: Json = null;
    if (!row) {
      refused = this.refuse(AgentStanding.CODE_ABSENT, NO_SUCH);
    } else if (row.state === 'revoked') {
      refused = this.refuse(AgentStanding.CODE_REVOKED, REVOKED);
    } else if (row.state !== 'ended' || row.endsAt <= now() ||
        ['error', 'risk'].indexOf(row.reason) < 0) {
      refused = this.refuse(AgentStanding.CODE_RUNS, OVER);
    } else if (!this.lets(this.about(row), row, 'policy')) {
      refused = this.refuse(AgentStanding.CODE_OFF, OFF);
    }
    if (refused) {
      log.debug("Leaving AgentStanding.restore(). Refused.");
      return refused;
    }
    const written = store.change(row.id, function (copy) {
      copy.state = 'active';
      copy.reason = '';
      copy.generation += 1;
      copy.revision += 1;
    }) as StandingRow;
    this.record(written, 'agent.standing.restored', actor, 'success',
      'A standing approval was restored after a review.');
    log.debug("Leaving AgentStanding.restore().");
    return { ok: true, standing: this.view(written) };
  }

  /**
   * Shortens the schedule of one, where the policy lets a realm
   * administrator choose it. Nothing makes one longer than the person
   * approved.
   *
   * @param id - the approval
   * @param asked - `{ days, runs }`, counted from the approval
   * @param actor - who chose it
   * @returns `{ ok: true, standing }`, or a refusal
   */
  shorten(id: unknown, asked: Json, actor: string): Json {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.shorten().");
    const row = typeof id === 'string' && id ? store.get(id) : null;
    const about = row ? this.about(row) : null;
    const most = row ? this.lets(about as Gathered, row, 'policy') : null;
    if (!row || !most || !this.isActive(row)) {
      log.debug("Leaving AgentStanding.shorten(). Not a live one.");
      return !row ? this.refuse(AgentStanding.CODE_ABSENT, NO_SUCH)
        : (most ? this.refuse(AgentStanding.CODE_RUNS, OVER)
          : this.refuse(AgentStanding.CODE_OFF, OFF));
    }
    const given = this.schedule(asked, most, about as Gathered, row,
                                'administrator');
    if (given.ok !== true) {
      log.debug("Leaving AgentStanding.shorten(). Outside the policy.");
      return given;
    }
    const endsAt = asked && asked.days ? row.at + given.days * DAY_MS
      : row.endsAt;
    const runs = asked && asked.runs ? given.runs : row.maxRuns;
    if (endsAt > row.endsAt || runs > row.maxRuns) {
      log.debug("Leaving AgentStanding.shorten(). Longer.");
      return this.refuse(AgentStanding.CODE_RAISED, RAISED);
    }
    const written = store.change(row.id, function (copy) {
      copy.endsAt = endsAt;
      copy.maxRuns = runs;
      copy.scheduledBy = 'administrator';
    }) as StandingRow;
    this.record(written, 'agent.standing.shortened', actor, 'success',
      'The schedule of a standing approval was shortened.');
    log.debug("Leaving AgentStanding.shorten().");
    return { ok: true, standing: this.view(written) };
  }

  /**
   * An agent's request on a delegation failed. The first failure of a class
   * a standing approval has not met ends it. One of a class it knows is no
   * new error, and still ends it where the risk does: a run refused at a
   * HIGH risk is refused before its standing approval is asked for.
   *
   * @param relationshipId - the delegation
   * @param errorClass - the refusal's own error code, read by the caller
   *   from this service's answer and never from the request
   * @returns a promise of how many ended
   */
  async noteError(relationshipId: string, errorClass: string):
      Promise<number> {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.noteError(). " + errorClass);
    let ended = 0;
    for (const id of errorClass && !AgentStanding.NO_ERROR.test(errorClass)
      ? store.keys('relationship:' + relationshipId) : []) {
      const row = store.get(id);
      const reason = this.isActive(row)
        ? this.endedBy(this.about(row), row, this.runOf(row, row.taken + 1,
          row.knownErrors.indexOf(errorClass) < 0)) : '';
      if (reason) {
        store.touch(id, function (copy) {
          copy.knownErrors = AgentStore.union(copy.knownErrors,
            [errorClass]).sort().slice(0, AgentStanding.LIST_CAP);
        });
        await this.stop(id, 'ended', reason, '', ENDINGS[reason]);
        ended += 1;
      }
    }
    log.debug("Leaving AgentStanding.noteError(). " + ended);
    return ended;
  }

  // What a person and an administrator are shown.
  private view(row: StandingRow): Json {
    const { log, now } = this.deps;
    log.debug("Entering AgentStanding.view().");
    const over = row.state === 'active' && !this.isActive(row);
    log.debug("Leaving AgentStanding.view().");
    return {
      id: row.id, state: over ? 'ended' : row.state,
      reason: over ? (row.endsAt <= now() ? 'date' : 'runs') : row.reason,
      agentId: row.agentId, relationshipId: row.relationshipId,
      subject: row.subject, chosenBy: row.chosenBy,
      approvalId: row.approvalId, operation: row.operation,
      resource: row.resource, limits: row.limits.map(function (one) {
        return Object.assign({}, one);
      }),
      scopes: row.scopes.slice(), audiences: row.audiences.slice(),
      runs: row.taken, maxRuns: row.maxRuns, activityHash: row.hash,
      at: new Date(row.at).toISOString(),
      endsAt: new Date(row.endsAt).toISOString()
    };
  }

  private ordered(ids: string[]): Json[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.ordered().");
    const rows = Array.from(new Set(ids)).map(function (id) {
      return store.get(id);
    }).filter(function (row): row is StandingRow {
      return !!row;
    }).sort(function (a, b) {
      return b.at - a.at || (a.id < b.id ? -1 : 1);
    });
    log.debug("Leaving AgentStanding.ordered(). " + rows.length);
    return rows.map((row) => this.view(row));
  }

  /**
   * One standing approval, or null.
   *
   * @param id - the approval
   * @returns it, as `view()` shows it
   */
  get(id: unknown): Json {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.get().");
    const row = typeof id === 'string' && id ? store.get(id) : null;
    log.debug("Leaving AgentStanding.get(). " + !!row);
    return row ? this.view(row) : null;
  }

  /**
   * Every standing approval of the realm, for an administrator's list.
   *
   * @returns the approvals, newest first
   */
  list(): Json[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.list().");
    log.debug("Leaving AgentStanding.list().");
    return this.ordered(store.all().map(function (row) {
      return row.id;
    }));
  }

  /**
   * The standing approvals of one delegation, for an administrator's page.
   *
   * @param relationshipId - the delegation
   * @returns the approvals, newest first
   */
  listOf(relationshipId: unknown): Json[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.listOf().");
    log.debug("Leaving AgentStanding.listOf().");
    return this.ordered(store.keys('relationship:' +
      String(relationshipId || '')));
  }

  /**
   * The standing approvals a person gave, and those agents that act for
   * them have.
   *
   * @param username - the person
   * @returns the approvals, newest first
   */
  listFor(username: string): Json[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.listFor().");
    const who = username ? AgentStanding.personKey(username) : '';
    const ids = who ? store.keys('by:' + who).concat(
      store.keys('person:' + who)) : [];
    log.debug("Leaving AgentStanding.listFor(). " + ids.length);
    return this.ordered(ids);
  }

  /**
   * Whether anything is kept here that a person gave, or that lets an agent
   * act for them. It reads nobody: the subject is the key.
   *
   * @param subject - the person, as `urn:uuid:<entryUUID>`
   * @returns true when something is
   */
  anyFor(subject: string): boolean {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.anyFor().");
    const who = String(subject || '').toLowerCase();
    log.debug("Leaving AgentStanding.anyFor().");
    return !!who && (store.keys('by:' + who).length > 0 ||
      store.keys('person:' + who).length > 0);
  }

  /**
   * What a person is to a standing approval, for the access-control policy.
   *
   * @param id - the approval
   * @param username - the person
   * @returns `giver` for who gave it and `held-person` for whom the agent
   *   acts for, each where it is so
   */
  relationsTo(id: unknown, username: string): string[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.relationsTo().");
    const row = typeof id === 'string' && id ? store.get(id) : null;
    const who = row && username ? AgentStanding.personKey(username) : '';
    const out = [];
    if (row && who && row.giver === who) {
      out.push('giver');
    }
    if (row && who && row.person === who) {
      out.push('held-person');
    }
    log.debug("Leaving AgentStanding.relationsTo(). " + out.length);
    return out;
  }

  /**
   * The live standing approvals under which agents act for a person on a
   * host: what a restriction hold stops and does not end.
   *
   * @param person - the person, as a DN, a username or a subject
   * @param hostId - the host
   * @returns the ids, oldest first
   */
  forPersonOnHost(person: string, hostId: string): string[] {
    const { log, store } = this.deps;
    log.debug("Entering AgentStanding.forPersonOnHost().");
    const host = String(hostId || '').toLowerCase();
    const ids = (person && host
      ? store.keys('person:' + AgentStanding.personKey(person)) : [])
      .map(function (id) {
        return store.get(id);
      }).filter((row): row is StandingRow => {
        return this.isActive(row) && row.hosts.some(function (one) {
          return one.toLowerCase() === host;
        });
      }).sort(function (a, b) {
        return a.at - b.at || (a.id < b.id ? -1 : 1);
      }).map(function (row) {
        return row.id;
      });
    log.debug("Leaving AgentStanding.forPersonOnHost(). " + ids.length);
    return ids;
  }

  /**
   * Writes down the approvals whose day has come, and those of a delegation
   * another one took the place of, and deletes the rows a day past their
   * last. No answer depends on it.
   *
   * @returns a promise of how many were deleted
   */
  async sweep(): Promise<number> {
    const { log, store, now } = this.deps;
    log.debug("Entering AgentStanding.sweep().");
    for (const row of store.all()) {
      if (row.state === 'active' && row.endsAt <= now()) {
        await this.stop(row.id, 'ended', 'date', '');
      } else if (row.state === 'active' &&
          this.deps.gone(row.relationshipId)) {
        await this.stop(row.id, 'ended', 'delegation', '');
      }
    }
    const old = store.all().filter(function (row) {
      return row.endsAt + DAY_MS <= now();
    });
    old.forEach(function (row) {
      store.remove(row.id);
    });
    log.debug("Leaving AgentStanding.sweep(). " + old.length);
    return old.length;
  }
}

const standing = new AgentStanding();

export = standing;
