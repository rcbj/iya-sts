// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_reviews.ts
//
// ---------------------------------------------------------------------------
// SOMEBODY LOOKED, AND SAID WHAT SHOULD BE (#3028, section 23).
//
// An agent and its live delegations are reviewed every so many days: the
// agent's own interval, or the realm's `agents.reviewIntervalDays`. The
// reviewer confirms, narrows or ends the agent and EACH delegation in one
// answer:
//
//   confirm   nothing changes
//   narrow    the agent is restricted; a delegation keeps part of what it
//             lists (`AgentDelegations.narrow()`)
//   end       the agent, or the delegation, is revoked
//
// AN ANSWER THAT LEAVES A LIVE DELEGATION OUT IS REFUSED, so one granted
// while the reviewer read the page is not confirmed by a person who never
// saw it.
//
// A REVIEW IS NO AUTHORITY BY ITSELF. Each act in it is asked of the
// access-control policy as the act it is, before the first one is made, and
// `confirm` resumes nothing and widens nothing. Who may review at all is the
// policy's too: not the owner, the deputy or an operator of the agent.
//
// THE REVIEW IS RECORDED LAST. One that stopped halfway is still due, and
// sending it again finishes it: narrowing to the same list and revoking
// twice change nothing.
//
// A library. It registers no route and keeps no rows of its own.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import governance = require('./agent_governance');
import claims = require('../cluster/cluster_claims');

type Json = any;

const CLAIM_SCOPE = 'agents.review';

/** Two reviewers of one agent at once: the second is told. */
const CLAIM_MS = 5000;

const ANSWERS = Object.freeze(['confirm', 'narrow', 'end']);

const ACT_OF: Record<string, string> = Object.freeze({ narrow: 'restrict',
  end: 'revoke' });

const NARROWS = Object.freeze(['scopes', 'audiences', 'resources',
  'operations', 'delegates', 'expiresAt', 'approval', 'unattended']);

const OVER = Object.freeze(['revoked', 'terminated', 'expired']);

const ANSWER = 'The answer is confirm, narrow or end, and a note is at ' +
  'most 1024 characters.';

const EACH = 'Answer for each live delegation of the agent once, and for ' +
  'no other.';

const BUSY = 'The agent is being reviewed. Send it again.';

interface ReviewDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  register(): Json;
  delegations(): Json;
  administration(): Json;
  governance: typeof governance;
  claims: { claim(opts: Json): Promise<Json>;
            release(handle: Json): Promise<Json> };
  audit(): Json;
}

/** One answer about a delegation. */
interface Answered {
  id: string;
  answer: string;
  terms: Json;
}

/**
 * The periodic review of an agent (#3028).
 */
class AgentReviews {
  private readonly deps: ReviewDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<ReviewDeps>) {
    this.deps = Object.assign(AgentReviews.defaultDeps(), deps || {});
  }

  /**
   * The registers, the policy and the cluster's claims.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): ReviewDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      register: function (): Json {
        return require('./agents');
      },
      delegations: function (): Json {
        return require('./agent_delegations');
      },
      administration: function (): Json {
        return require('./agent_administration');
      },
      governance: governance,
      claims: claims,
      audit: function (): Json {
        return require('./audit');
      }
    };
  }

  private refuse(code: string, sentence: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentReviews.refuse(). " + code);
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.debug("Leaving AgentReviews.refuse(). " + code);
    return out;
  }

  // The answers about delegations, or null when one is not an answer.
  private answersOf(given: unknown): Answered[] | null {
    const { log } = this.deps;
    log.debug("Entering AgentReviews.answersOf().");
    const rows: Json[] = given === undefined || given === null ? []
      : (Array.isArray(given) ? given : [null]);
    const out = rows.map(function (row): Answered | null {
      if (!row || typeof row !== 'object' || typeof row.id !== 'string' ||
          ANSWERS.indexOf(row.answer) < 0) {
        return null;
      }
      const terms: Json = {};
      NARROWS.forEach(function (name): void {
        if (row[name] !== undefined) {
          terms[name] = row[name];
        }
      });
      return { id: row.id.trim(), answer: row.answer, terms: terms };
    });
    const good = out.every((one) => !!one);
    log.debug("Leaving AgentReviews.answersOf(). " + good);
    return good ? out as Answered[] : null;
  }

  /**
   * An agent's delegations that are not over, suspended ones among them.
   *
   * @param id - the agent
   * @returns the delegations
   */
  live(id: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentReviews.live().");
    const read = this.deps.delegations().delegatorsOf('urn:uuid:' + id);
    if (!read || read.ok !== true) {
      throw new Error('the delegations of the agent could not be read');
    }
    const now = Date.now();
    const out = read.relationships.filter(function (row: Json): boolean {
      return row.status !== 'revoked' &&
        !(Date.parse(row.expiresAt) <= now);
    }).map((row: Json) => ({ id: String(row.id),
      delegator: String(row.delegator || ''), status: String(row.status),
      operations: row.operations || [], audiences: row.audiences || [] }));
    log.debug("Leaving AgentReviews.live(). " + out.length);
    return out;
  }

  // The policy's refusal of an act this review would make, or null.
  private barred(caller: Json, held: Json, answer: string,
      rows: Answered[]): Json {
    const { log } = this.deps;
    log.debug("Entering AgentReviews.barred().");
    const administration = this.deps.administration();
    // Each act is judged as what it is, and as part of a review.
    const known = administration.objectFacts(caller, 'agent',
      held.identifier);
    let out = ACT_OF[answer] ? administration.decide({ kind: 'agent',
      id: held.identifier, act: ACT_OF[answer], aspect: 'review',
      caller: caller, relations: known.relations,
      state: known.state }) : null;
    rows.forEach(function (row): void {
      if (!out && row.answer !== 'confirm') {
        out = administration.decide({ kind: 'agent-delegation', id: row.id,
          act: row.answer === 'end' ? 'revoke' : 'narrow',
          aspect: 'review', caller: caller });
      }
    });
    log.debug("Leaving AgentReviews.barred(). " + !!out);
    return out;
  }

  /**
   * One review. The register has asked whether this caller may review.
   *
   * @param held - the agent
   * @param form - `answer`, `note`, and `delegations`: `{ id, answer }`
   *   with the parts to keep beside `narrow`
   * @param caller - who asks, as `agent_administration.ts` describes them
   * @returns `{ ok, message, agent }`, or the refusal
   */
  async review(held: Json, form: Json, caller: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering AgentReviews.review().");
    const answer = String((form && form.answer) || '');
    const note = form && form.note !== undefined && form.note !== null
      ? form.note : '';
    const rows = this.answersOf(form && form.delegations);
    const refused = this.refusalOf(held, answer, note, rows, caller);
    if (refused) {
      log.debug("Leaving AgentReviews.review(). Refused.");
      return refused;
    }
    const claimed = await this.deps.claims.claim({ scope: CLAIM_SCOPE,
      value: held.identifier, ttlMs: CLAIM_MS });
    if (!claimed || claimed.ok !== true) {
      log.debug("Leaving AgentReviews.review(). Not claimed.");
      return this.refuse('STS-AGENT-0723', BUSY);
    }
    // The agent, its delegations and the reviewer's roles can change while
    // the claim is asked for. What is true now is what is recorded.
    let out: Json = null;
    try {
      const now = this.deps.register().one(held.identifier);
      const who = typeof caller.again === 'function' ? caller.again()
        : caller;
      const acting = Object.assign({}, who,
        { within: who.within || 'review' });
      out = !now ? this.refuse('STS-AGENT-0005', 'No such agent.')
        : (this.notTheirs(who, held.identifier) ||
           this.refusalOf(now, answer, note, rows, who) ||
           this.carryOut(now, answer, note.trim(), rows as Answered[],
             acting));
    } finally {
      if (!out || out.ok !== true) {
        await this.deps.claims.release(claimed.handle);
      }
    }
    log.debug("Leaving AgentReviews.review(). " + out.ok);
    return out;
  }

  // The policy's refusal of the review itself, or null.
  private notTheirs(caller: Json, id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentReviews.notTheirs().");
    const administration = this.deps.administration();
    const known = administration.objectFacts(caller, 'agent', id, 'review');
    const out = administration.decide({ kind: 'agent', id: id,
      act: 'review', caller: caller, relations: known.relations,
      state: known.state });
    log.debug("Leaving AgentReviews.notTheirs(). " + !!out);
    return out;
  }

  // Why this answer cannot be given about the agent as it is, or null.
  private refusalOf(held: Json, answer: string, note: Json,
      rows: Answered[] | null, caller: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentReviews.refusalOf().");
    let refused: Json = null;
    if (held.lifecycle === 'quarantined') {
      refused = this.refuse('STS-AGENT-0700', 'The agent is in quarantine. ' +
        'Lift the quarantine first.');
    } else if (OVER.indexOf(held.lifecycle) >= 0) {
      refused = this.refuse('STS-AGENT-0008', 'The agent is in a terminal ' +
        'state, so it cannot be changed that way.');
    } else if (ANSWERS.indexOf(answer) < 0 || typeof note !== 'string' ||
        note.length > 1024 || /[\u0000-\u001F\u007F]/.test(note) || !rows) {
      refused = this.refuse('STS-AGENT-0721', ANSWER);
    } else if (answer === 'narrow' && ['active', 'restricted']
      .indexOf(held.lifecycle) < 0) {
      refused = this.refuse('STS-AGENT-0003', 'That lifecycle act is not ' +
        'allowed from the agent\'s current state.');
    } else if (!this.complete(held, rows)) {
      refused = this.refuse('STS-AGENT-0722', EACH);
    }
    refused = refused || this.barred(caller, held, answer,
      rows as Answered[]);
    log.debug("Leaving AgentReviews.refusalOf(). " + !!refused);
    return refused;
  }

  // Whether every live delegation is answered for once, and nothing else.
  private complete(held: Json, rows: Answered[]): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentReviews.complete().");
    const live = this.live(held.identifier).map((one) => one.id).sort()
      .join('\n');
    const yes = rows.map((one) => one.id).sort().join('\n') === live;
    log.debug("Leaving AgentReviews.complete(). " + yes);
    return yes;
  }

  // Makes the acts of a review and records it.
  private carryOut(held: Json, answer: string, note: string,
      rows: Answered[], caller: Json): Json {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentReviews.carryOut().");
    const delegations = this.deps.delegations();
    const register = this.deps.register();
    const by = { actor: caller.name, through: 'management' };
    const failed = rows.map(function (row): Json {
      return row.answer === 'end' ? delegations.revoke(row.id, by)
        : (row.answer === 'narrow'
          ? delegations.narrow(row.id, row.terms, by) : { ok: true });
    }).filter((one) => one.ok !== true)[0];
    if (failed) {
      log.debug("Leaving AgentReviews.carryOut(). A delegation.");
      return failed;
    }
    if (ACT_OF[answer] && !(answer === 'narrow' &&
        held.lifecycle === 'restricted')) {
      const moved = register.act(ACT_OF[answer],
        { id: held.identifier, reason: 'review' }, caller);
      if (moved.ok !== true) {
        log.debug("Leaving AgentReviews.carryOut(). The agent.");
        return moved;
      }
    }
    const now = Date.now();
    const at = new Date(now).toISOString();
    const current = register.one(held.identifier) || held;
    const review = rules.reviewOf(current.governance);
    review.last = { at: at, by: caller.name, answer: answer, note: note };
    const next = Object.assign({}, current, {
      governance: Object.assign({}, current.governance,
        { review: rules.dated(review, now) }),
      lifecycleChange: register.reassigned(current.lifecycleChange, 'review',
        caller.name, '', answer) });
    if (!register.write(next)) {
      log.debug("Leaving AgentReviews.carryOut(). Not stored.");
      return this.refuse('STS-AGENT-0006', 'The agent could not be stored.');
    }
    this.deps.audit().audit({ action: 'agent.review', outcome: 'success',
      protocol: 'Management API', channel: 'https', actor: caller.name,
      target: held.identifier, summary: 'the agent was reviewed: ' + answer,
      detail: { answer: answer, note: note,
        confirmed: rows.filter((one) => one.answer === 'confirm').length,
        narrowed: rows.filter((one) => one.answer === 'narrow')
          .map((one) => one.id),
        ended: rows.filter((one) => one.answer === 'end')
          .map((one) => one.id) } });
    const shown = register.one(held.identifier) || next;
    log.debug("Leaving AgentReviews.carryOut().");
    return { ok: true, message: 'The agent ' + held.identifier +
      ' was reviewed.', agent: register.viewOf(shown) };
  }
}

const shared = new AgentReviews();

/**
 * The periodic review of agents (#3028).
 *
 * @namespace
 */
export = {
  AgentReviews: AgentReviews,
  review: (held: Json, form: Json, caller: Json): Promise<Json> =>
    shared.review(held, form, caller),
  live: (id: string): Json[] => shared.live(id)
};
