// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_governance.ts
//
// ---------------------------------------------------------------------------
// WHAT AN AGENT'S ENTRY SAYS ABOUT WHO ANSWERS FOR IT (#3028, section 23).
//
// The register (`agents.ts`) keeps these on the agent as ONE member,
// `governance`, so that an act that copies an agent copies all of them:
//
//   * `validFrom`      when the agent may first be used. It changes what a
//                      reader sees and never the stored state.
//   * `autonomyLevel`  a statement for reviews and reports. NO DECISION
//                      READS IT, and no policy is given it.
//   * `deputy`         one person, not the owner, who has the owner's rights
//                      while the owner is disabled or gone, and none at any
//                      other time.
//   * `review`         when the agent is to be reviewed, and the last answer
//                      (`agent_reviews.ts`), as one JSON value.
//   * `pauseRules`     when it is stopped with nobody asking
//                      (`agent_pause_rules.ts`); `pauseConditions` is the
//                      same for a person to read.
//   * `drill`          its last shutdown drill (`agent_drills.ts`).
//   * `sponsorOffer`   the person asked to take over from a sponsor who left
//                      (`agent_handover.ts`), as one JSON value.
//
// WHO MAY DO WHAT IS THE POLICY'S QUESTION (`agent_administration.ts`), and
// so is WHEN A DEPUTY COUNTS: the register names the deputy at all times, and
// the policy is sent the owner's state from the directory beside it. Nothing
// here works that out.
//
// A library. It registers no route and keeps nothing.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import operations = require('./agent_operations');
import pauseRules = require('./agent_pause_rules');
import config = require('./config');

type Json = any;

/** What the register keeps for this module on each agent. */
interface Governance {
  validFrom: string;
  autonomyLevel: string;
  /** The deputy's DN, or ''. */
  deputy: string;
  /** The offer as stored, or ''. */
  sponsorOffer: string;
  /** What this agent may never do, beside the realm's list. */
  forbiddenOperations: string[];
  forbiddenResources: string[];
  /** `operation=class`, which only makes an operation stricter. */
  operationClasses: string[];
  /** The review as stored, or ''. */
  review: string;
  pauseConditions: string[];
  pauseRules: string[];
  /** The last drill as stored, or ''. */
  drill: string;
}

/** An agent's periodic review. */
interface Review {
  /** 0 is the realm's `agents.reviewIntervalDays`. */
  everyDays: number;
  /** When the next is due, or ''. */
  due: string;
  /** What was said of that one: '', `reminded` or `overdue`. */
  told: string;
  last: { at: string, by: string, answer: string, note: string } | null;
}

/** An offer to take over from a sponsor who left. */
interface Offer {
  id: string;
  /** The sponsor who left, as a DN. */
  from: string;
  /** Who is asked, as a DN. */
  to: string;
  at: string;
  state: string;
  answeredAt: string;
}

interface Parties {
  owner: string;
  governance: Governance;
}

interface Taken {
  ok: boolean;
  value: Governance;
  /** What the caller is told when it is not ok. */
  sentence: string;
  /** Whether that is about the deputy. */
  person: boolean;
}

interface GovernanceDeps {
  log: typeof helpers.log;
  /** `{ kind, dn }` of a name in the ambient realm. */
  principal(name: string): { kind: string, dn: string, subject?: string };
  accountState(username: string): string;
  /** The realm's review interval in days; 0 is none. */
  reviewDays(): number;
}

const LEVELS = Object.freeze(['autonomous', 'semiAutonomous', 'supervised']);

const OFFER_STATES = Object.freeze(['open', 'accepted', 'declined',
  'withdrawn']);

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const CONTROL = /[\u0000-\u001F\u007F]/;

const START = 'The start must be an ISO-8601 instant in UTC, such as ' +
  '2026-12-19T00:00:00Z.';

const ORDER = 'The start must be before the expiry.';

const LEVEL = 'The autonomy level is autonomous, semiAutonomous or ' +
  'supervised.';

const DEPUTY = 'The deputy is one enabled person in this realm, and not ' +
  'the owner.';

const NEVER_LIST = 'What an agent may never do is a list of at most 64 ' +
  'operations or resources, each at most 1024 characters.';

const REVIEW_DAYS = 'The review interval is a whole number of days from 0 ' +
  'to 3650. 0 is the realm\'s.';

const CONDITIONS = 'The pause conditions are at most 16 sentences, each at ' +
  'most 1024 characters.';

const RULES = 'The pause rules are a list of at most 8 entries, each ' +
  'suspend or quarantine, a colon, and risk, refusals=count/seconds, ' +
  'review, review=days or drill=days.';

const DAY_MS = 24 * 60 * 60 * 1000;

/** After this a drill that is still running is not. */
const DRILL_MS = 60 * 1000;

/** How long before a review is due its people are reminded. */
const REMIND_MS = 14 * DAY_MS;

const CLASS_LIST = 'The classes are a list of at most 64 entries, each ' +
  'operation=class. A class is read, reversible or consequential.';

/** The lists of the entry, which `agent_operations.ts` reads. */
const LISTS: readonly { name: 'forbiddenOperations' | 'forbiddenResources' |
  'operationClasses' | 'pauseConditions' | 'pauseRules',
  attribute: string }[] = Object.freeze([
    { name: 'forbiddenOperations', attribute: 'stsAgentForbiddenOperation' },
    { name: 'forbiddenResources', attribute: 'stsAgentForbiddenResource' },
    { name: 'operationClasses', attribute: 'stsAgentOperationClass' },
    { name: 'pauseConditions', attribute: 'stsAgentPauseCondition' },
    { name: 'pauseRules', attribute: 'stsAgentPauseRule' }]);

const SENTENCE_OF: Record<string, string> = Object.freeze({
  operationClasses: CLASS_LIST, pauseConditions: CONDITIONS,
  pauseRules: RULES });

/** The lifecycles nothing is reviewed in, and those a rule can stop. */
const OVER: readonly string[] = Object.freeze(['revoked', 'terminated',
  'expired']);
const RUNNING: readonly string[] = Object.freeze(['active', 'restricted']);

/**
 * The part of an agent's entry that is about its governance (#3028).
 */
class AgentGovernance {
  static readonly LEVELS = LEVELS;
  static readonly REMIND_MS = REMIND_MS;

  private readonly deps: GovernanceDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<GovernanceDeps>) {
    this.deps = Object.assign(AgentGovernance.defaultDeps(), deps || {});
  }

  /**
   * The register's own reader of names, and the account state.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GovernanceDeps {
    return {
      log: helpers.log,
      principal: function (name: string): { kind: string, dn: string } {
        return require('./agents').principal(name);
      },
      accountState: function (username: string): string {
        return require('./account_state').disabledState(username);
      },
      reviewDays: function (): number {
        return Number(config.value('agents.reviewIntervalDays'));
      }
    };
  }

  /**
   * An agent that says nothing of it.
   *
   * @returns the empty record
   */
  none(): Governance {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.none().");
    log.debug("Leaving AgentGovernance.none().");
    return { validFrom: '', autonomyLevel: '', deputy: '',
             sponsorOffer: '', forbiddenOperations: [],
             forbiddenResources: [], operationClasses: [], review: '',
             pauseConditions: [], pauseRules: [], drill: '' };
  }

  /**
   * What an entry says, from its domain concept.
   *
   * @param concept - the `Agent` concept
   * @returns the record
   */
  fromConcept(concept: Json): Governance {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.fromConcept().");
    const text = function (value: unknown): string {
      return value === undefined || value === null ? '' : String(value);
    };
    log.debug("Leaving AgentGovernance.fromConcept().");
    return {
      validFrom: text(concept.validFrom),
      autonomyLevel: text(concept.autonomyLevel),
      deputy: text(concept.deputy),
      sponsorOffer: text(concept.sponsorOffer),
      forbiddenOperations: concept.forbiddenOperations || [],
      forbiddenResources: concept.forbiddenResources || [],
      operationClasses: concept.operationClasses || [],
      review: text(concept.review),
      pauseConditions: concept.pauseConditions || [],
      pauseRules: concept.pauseRules || [],
      drill: text(concept.drill)
    };
  }

  /**
   * The attributes a write replaces the entry's with. An empty one is
   * omitted, which is how it leaves the entry.
   *
   * @param held - the record
   * @returns the attributes
   */
  attributesOf(held: Governance): Record<string, string[]> {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.attributesOf().");
    const out: Record<string, string[]> = {};
    const put = function (name: string, value: string): void {
      if (value) {
        out[name] = [value];
      }
    };
    put('stsAgentValidFrom', held.validFrom);
    put('stsAgentAutonomyLevel', held.autonomyLevel);
    put('stsAgentDeputy', held.deputy);
    put('stsAgentSponsorOffer', held.sponsorOffer);
    put('stsAgentReview', held.review);
    put('stsAgentDrill', held.drill);
    LISTS.forEach(function (one): void {
      if (held[one.name].length) {
        out[one.attribute] = held[one.name].slice();
      }
    });
    log.debug("Leaving AgentGovernance.attributesOf().");
    return out;
  }

  /**
   * The members an answer about the agent carries.
   *
   * @param held - the record
   * @returns the members; null for what is not said
   */
  viewOf(held: Governance): Json {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.viewOf().");
    const offer = this.offerOf(held);
    const review = this.reviewOf(held);
    const drill = this.drillOf(held);
    log.debug("Leaving AgentGovernance.viewOf().");
    return {
      validFrom: held.validFrom || null,
      autonomyLevel: held.autonomyLevel || null,
      deputy: held.deputy || null,
      sponsorOffer: offer && offer.state !== 'withdrawn' ? {
        id: offer.id, from: offer.from, to: offer.to, at: offer.at,
        state: offer.state, answeredAt: offer.answeredAt || null } : null,
      forbiddenOperations: held.forbiddenOperations,
      forbiddenResources: held.forbiddenResources,
      operationClasses: held.operationClasses,
      review: { everyDays: review.everyDays,
                due: this.dueOf(review) || null,
                overdue: AgentGovernance.passed(this.dueOf(review),
                                                Date.now()),
                last: review.last },
      pauseConditions: held.pauseConditions,
      pauseRules: held.pauseRules,
      lastDrill: drill && { id: drill.id, at: drill.at, by: drill.by,
                            from: drill.from, state: drill.state,
                            longestMs: drill.longestMs, doors: drill.doors }
    };
  }

  /**
   * Whether an agent has not started yet. A stored start that is no instant
   * has not passed: an agent nobody can date is not usable.
   *
   * @param validFrom - the stored start, or ''
   * @param now - the clock, in milliseconds
   * @returns true before the start
   */
  static early(validFrom: string, now: number): boolean {
    helpers.log.debug("Entering AgentGovernance.early().");
    const at = Date.parse(validFrom);
    const yes = !!validFrom && !(ISO.test(validFrom) && isFinite(at) &&
      at <= now);
    helpers.log.debug("Leaving AgentGovernance.early(). " + yes);
    return yes;
  }

  /**
   * Whether an instant is reached. One nobody can read is.
   *
   * @param instant - the instant, or '' for none
   * @param now - the clock, in milliseconds
   * @returns true when it is there and not in the future
   */
  static passed(instant: string, now: number): boolean {
    helpers.log.debug("Entering AgentGovernance.passed().");
    const yes = !!instant && !(Date.parse(instant) > now);
    helpers.log.debug("Leaving AgentGovernance.passed(). " + yes);
    return yes;
  }

  /**
   * An agent's review as it is stored. One that cannot be read is due, so
   * that somebody looks.
   *
   * @param held - the record
   * @returns the review
   */
  reviewOf(held: Governance): Review {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.reviewOf().");
    let out: Review = { everyDays: 0, due: '', told: '', last: null };
    if (held.review) {
      try {
        const read = JSON.parse(held.review);
        const last = read.last;
        out = { everyDays: Number(read.everyDays) || 0,
          due: String(read.due || ''), told: String(read.told || ''),
          last: last ? { at: String(last.at || ''), by: String(last.by || ''),
            answer: String(last.answer || ''),
            note: String(last.note || '') } : null };
      } catch (e) {
        log.debug("Caught in AgentGovernance.reviewOf(): " +
          ((e && (e as Error).message) || e));
        out.due = new Date(0).toISOString();
      }
    }
    log.debug("Leaving AgentGovernance.reviewOf().");
    return out;
  }

  /**
   * How often an agent is reviewed.
   *
   * @param review - its review
   * @returns days; 0 when neither it nor the realm says
   */
  intervalOf(review: Review): number {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.intervalOf().");
    log.debug("Leaving AgentGovernance.intervalOf().");
    return review.everyDays || this.deps.reviewDays();
  }

  /**
   * When an agent's next review is due.
   *
   * @param review - its review
   * @returns the instant, or '' where nobody reviews it, whatever date an
   *   interval that is gone had left
   */
  dueOf(review: Review): string {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.dueOf().");
    log.debug("Leaving AgentGovernance.dueOf().");
    return this.intervalOf(review) > 0 || review.due === new Date(0)
      .toISOString() ? review.due : '';
  }

  /**
   * The review with the next one dated from an instant.
   *
   * @param review - the review
   * @param from - epoch milliseconds
   * @returns the text to store
   */
  dated(review: Review, from: number): string {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.dated().");
    const days = this.intervalOf(review);
    const next = Object.assign({}, review, { told: '',
      due: days ? new Date(from + days * DAY_MS).toISOString() : '' });
    log.debug("Leaving AgentGovernance.dated(). " + days);
    return next.everyDays || next.due || next.last ? JSON.stringify(next)
      : '';
  }

  /**
   * An agent's last shutdown drill.
   *
   * @param held - the record
   * @returns the drill, or null where there is none or it cannot be read
   */
  drillOf(held: Governance): Json {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.drillOf().");
    let out: Json = null;
    try {
      const read = held.drill ? JSON.parse(held.drill) : null;
      if (read && typeof read === 'object' && read.id) {
        out = { id: String(read.id), at: String(read.at || ''),
          by: String(read.by || ''), from: String(read.from || ''),
          state: String(read.state || ''),
          longestMs: typeof read.longestMs === 'number' ? read.longestMs
            : null,
          doors: Array.isArray(read.doors) ? read.doors : [],
          completedAt: String(read.completedAt || '') };
        // Its node stopped before the end: a drill lasts seconds.
        if (out.state === 'running' &&
            AgentGovernance.passed(new Date(Date.parse(out.at) + DRILL_MS)
              .toISOString(), Date.now())) {
          out.state = 'unfinished';
        }
      }
    } catch (e) {
      log.debug("Caught in AgentGovernance.drillOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentGovernance.drillOf(). " + !!out);
    return out;
  }

  /**
   * What a create or an update asks for. A field that is absent keeps what
   * is stored; an empty one clears it.
   *
   * @param form - the body
   * @param current - what is stored
   * @param owner - the owner's DN after the change
   * @param expiresAt - the expiry after the change, or ''
   * @returns the record to store, or why it was refused
   */
  take(form: Json, current: Governance, owner: string,
      expiresAt: string): Taken {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.take().");
    const value = Object.assign({}, current);
    const out: Taken = { ok: true, value: value, sentence: '',
                         person: false };
    const sent = function (name: string): boolean {
      return !!form && Object.prototype.hasOwnProperty.call(form, name);
    };
    const text = function (name: string): string {
      const raw = form[name];
      return raw === undefined || raw === null ? '' : String(raw).trim();
    };
    const no = function (sentence: string, person: boolean = false): void {
      if (out.ok) {
        out.ok = false;
        out.sentence = sentence;
        out.person = person;
      }
    };
    if (sent('validFrom')) {
      value.validFrom = text('validFrom');
      if (value.validFrom && (!ISO.test(value.validFrom) ||
          !isFinite(Date.parse(value.validFrom)))) {
        no(START);
      }
    }
    // Only when one of the two is being changed: an update of a display name
    // is not refused for what is stored.
    if (value.validFrom && expiresAt && (sent('validFrom') ||
        sent('expiresAt')) &&
        !(Date.parse(value.validFrom) < Date.parse(expiresAt))) {
      no(ORDER);
    }
    if (sent('autonomyLevel')) {
      value.autonomyLevel = text('autonomyLevel');
      if (value.autonomyLevel && LEVELS.indexOf(value.autonomyLevel) < 0) {
        no(LEVEL);
      }
    }
    if (sent('deputy')) {
      const name = text('deputy');
      const found = name && name.length <= 1024 && !CONTROL.test(name)
        ? this.deps.principal(name) : { kind: 'none', dn: '' };
      // The one who is stored may be sent back as they are, also one who is
      // not in the directory any more.
      value.deputy = name && name === current.deputy ? name
        : (found.kind === 'person' ? found.dn : '');
      if (name && (!value.deputy || (value.deputy !== current.deputy &&
          !this.stands(value.deputy)))) {
        no(DEPUTY, true);
      }
    }
    if (value.deputy && this.same(value.deputy, owner)) {
      no(DEPUTY, true);
    }
    LISTS.forEach(function (one): void {
      if (sent(one.name)) {
        const said = one.name;
        const list = said === 'pauseRules' ? pauseRules.take(form[said])
          : (said === 'pauseConditions'
            ? AgentGovernance.sentences(form[said])
            : operations.take(form[said], said === 'operationClasses'));
        if (list) {
          value[said] = list;
        } else {
          no(SENTENCE_OF[said] || NEVER_LIST);
        }
      }
    });
    const review = this.reviewOf(current);
    if (sent('reviewEveryDays')) {
      const days = form.reviewEveryDays === null ||
        form.reviewEveryDays === '' ? 0 : Number(form.reviewEveryDays);
      if (!Number.isInteger(days) || days < 0 || days > 3650) {
        no(REVIEW_DAYS);
      } else if (days !== review.everyDays) {
        // From the last review, and never already past: a shorter interval
        // is a review soon and not one that was missed.
        review.everyDays = days;
        const last = review.last ? Date.parse(review.last.at) : NaN;
        const every = this.intervalOf(review) * DAY_MS;
        value.review = this.dated(review, Number.isFinite(last)
          ? Math.max(last, Date.now() - every) : Date.now());
      }
    }
    log.debug("Leaving AgentGovernance.take(). " + out.ok);
    return out;
  }

  // The sentences somebody wrote for a person to read, or null.
  private static sentences(given: unknown): string[] | null {
    helpers.log.debug("Entering AgentGovernance.sentences().");
    const lines = (given === undefined || given === null ? []
      : [].concat(given as never)).map((one) => typeof one === 'string'
      ? (one as string).trim() : '\u0000').filter(Boolean);
    const good = lines.length <= 16 && lines.every((one) =>
      one.length <= 1024 && !CONTROL.test(one));
    helpers.log.debug("Leaving AgentGovernance.sentences(). " + good);
    return good ? lines.filter((one, i) => lines.indexOf(one) === i) : null;
  }

  // Whether two DNs name one entry.
  private same(a: string, b: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.same().");
    const key = AgentGovernance.keyOf;
    log.debug("Leaving AgentGovernance.same().");
    return !!a && key(a) === key(b);
  }

  /**
   * A DN as it is compared: `common/ownership.ts`'s rule.
   *
   * @param dn - the DN
   * @returns the key
   */
  static keyOf(dn: string): string {
    helpers.log.debug("Entering AgentGovernance.keyOf().");
    helpers.log.debug("Leaving AgentGovernance.keyOf().");
    return String(dn || '').toLowerCase().replace(/\s*,\s*/g, ',').trim();
  }

  /**
   * Whether a name is one enabled person's of this realm. A state that
   * cannot be read is a no.
   *
   * @param name - a username or a DN
   * @returns whether they stand
   */
  stands(name: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.stands().");
    const yes = this.stateOf(name, true) === 'active';
    log.debug("Leaving AgentGovernance.stands(). " + yes);
    return yes;
  }

  /**
   * What the directory says of a person, a group or an application.
   *
   * @param name - a username or a DN
   * @param person - whether only a person counts
   * @returns `active`, `disabled`, `gone`, or `unknown` when it could not
   *   be read
   */
  stateOf(name: string, person: boolean = false): string {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.stateOf().");
    let out = 'unknown';
    try {
      const text = String(name || '').trim();
      const found: { kind: string, dn: string, subject?: string } = text
        ? this.deps.principal(text) : { kind: 'none', dn: '' };
      const account = this.deps.accountState(
        found.subject || found.dn || text);
      if (found.kind === 'group' || found.kind === 'application') {
        // Neither has an account that can be disabled.
        out = person ? 'gone' : 'active';
      } else if (account === 'unknown') {
        out = 'unknown';
      } else if (found.kind !== 'person') {
        out = 'gone';
      } else {
        out = account === 'enabled' ? 'active' : 'disabled';
      }
    } catch (e) {
      log.debug("Caught in AgentGovernance.stateOf(): " +
        ((e && (e as Error).message) || e));
      out = 'unknown';
    }
    log.debug("Leaving AgentGovernance.stateOf(). " + out);
    return out;
  }

  /**
   * The DN of a person of this realm.
   *
   * @param name - a username or a DN
   * @returns the DN, or '' for anybody else
   */
  dnOf(name: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.dnOf().");
    const found = this.deps.principal(String(name || ''));
    log.debug("Leaving AgentGovernance.dnOf(). " + found.kind);
    return found.kind === 'person' ? found.dn : '';
  }

  /**
   * The DN of a group of this realm.
   *
   * @param name - a group's name or its DN
   * @returns the DN of its entry, or '' for anything else
   */
  groupDnOf(name: string): string {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.groupDnOf().");
    let out = '';
    try {
      const found = this.deps.principal(String(name || '').trim());
      const entry = found.kind === 'group' ?
        require('../ldap/ldap_server').readGroupEntry(found.dn) : null;
      out = entry ? String(entry.dn) : '';
    } catch (e) {
      // A directory that does not answer names no group.
      log.debug("Caught in AgentGovernance.groupDnOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentGovernance.groupDnOf(). " + !!out);
    return out;
  }

  /**
   * Everybody who is told what the owner is told: the owner and the deputy.
   *
   * @param held - the agent
   * @returns their DNs
   */
  audienceOf(held: Parties): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.audienceOf().");
    const out = [held.owner, held.governance.deputy].filter(Boolean);
    log.debug("Leaving AgentGovernance.audienceOf(). " + out.length);
    return out;
  }

  /**
   * The offer an entry holds.
   *
   * @param held - the record
   * @returns the offer, or null where there is none or it cannot be read
   */
  offerOf(held: Governance): Offer | null {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.offerOf().");
    let out: Offer | null = null;
    try {
      const read = held.sponsorOffer ? JSON.parse(held.sponsorOffer) : null;
      if (read && typeof read === 'object' && read.id && read.to &&
          OFFER_STATES.indexOf(read.state) >= 0) {
        out = { id: String(read.id), from: String(read.from || ''),
                to: String(read.to), at: String(read.at || ''),
                state: String(read.state),
                answeredAt: String(read.answeredAt || '') };
      }
    } catch (e) {
      // Nobody can accept an offer nobody can read, and an administrator
      // can still name a sponsor.
      log.debug("Caught in AgentGovernance.offerOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentGovernance.offerOf(). " + !!out);
    return out;
  }

  /**
   * The record without an open offer, for an agent that was given a sponsor
   * directly.
   *
   * @param held - the record
   * @returns the record to store
   */
  withdrawn(held: Governance): Governance {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.withdrawn().");
    const offer = this.offerOf(held);
    const out = offer && offer.state === 'open' ? Object.assign({}, held, {
      sponsorOffer: JSON.stringify(Object.assign({}, offer, {
        state: 'withdrawn', answeredAt: new Date().toISOString() })) })
      : held;
    log.debug("Leaving AgentGovernance.withdrawn().");
    return out;
  }

  /**
   * Tells the owner, the deputy and the administrators what became of an
   * agent. It does not throw.
   *
   * @param held - the agent
   * @param state - its lifecycle now
   * @param reason - why, or ''
   * @param actor - who did it, or '' for this service
   */
  tell(held: Parties & { identifier: string, displayName: string },
      state: string, reason: string, actor: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.tell().");
    try {
      require('./agent_notices').announce({
        // A group or an application has no notices of its own.
        people: this.audienceOf(held).filter((one) => !!this.dnOf(one)),
        kind: 'agent-state', ref: held.identifier,
        values: { agent: held.displayName || held.identifier, state: state,
                  reason: reason || '-', actor: actor } });
    } catch (e) {
      // It is about something that has already happened.
      log.debug("Caught in AgentGovernance.tell(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentGovernance.tell().");
  }

  /**
   * The day something is next to be said about a review, which is how the
   * job finds it without reading every agent.
   *
   * @param review - the review
   * @returns `YYYY-MM-DD`, `none` when no date was set, or '' when
   *   everything was said
   */
  reviewDay(review: Review): string {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.reviewDay().");
    const due = Date.parse(review.due);
    let out = '';
    if (!review.due) {
      out = 'none';
    } else if (review.told !== 'overdue') {
      out = new Date(Number.isFinite(due) ? due - (review.told ? 0
        : REMIND_MS) : Date.now()).toISOString().slice(0, 10);
    }
    log.debug("Leaving AgentGovernance.reviewDay(). " + out);
    return out;
  }

  // What an agent waits for somebody to lift (#3271), or ''.
  private waitsFor(held: { lifecycle: string }): string {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.waitsFor().");
    log.debug("Leaving AgentGovernance.waitsFor().");
    return ['quarantined', 'suspended'].indexOf(held.lifecycle) >= 0
      ? held.lifecycle : '';
  }

  /**
   * What the directory's index files an agent under besides its credentials
   * and its stewards: `[kind, DN key]`.
   *
   * @param held - the agent
   * @returns the pairs
   */
  filedUnder(held: Parties & { sponsor: string, lifecycle: string }):
      Array<[string, string]> {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.filedUnder().");
    const offer = this.offerOf(held.governance);
    const all: Array<[string, string]> = [
      ['sponsor', held.sponsor],
      ['offered', offer && offer.state === 'open' ? offer.to : ''],
      ['review', OVER.indexOf(held.lifecycle) >= 0 ? ''
        : this.reviewDay(this.reviewOf(held.governance))],
      ['pause', RUNNING.indexOf(held.lifecycle) >= 0 &&
        held.governance.pauseRules.length ? 'rules' : ''],
      ['waiting', this.waitsFor(held)]];
    if (OVER.indexOf(held.lifecycle) < 0 &&
        this.reviewOf(held.governance).told === 'overdue') {
      all.push(['waiting', 'overdue']);
    }
    const out = all.filter((one) => !!one[1]).map(
      function (one): [string, string] {
        return [one[0], AgentGovernance.keyOf(one[1])];
      });
    log.debug("Leaving AgentGovernance.filedUnder(). " + out.length);
    return out;
  }
}

const shared = new AgentGovernance();

/**
 * The part of an agent's entry that is about its governance (#3028).
 *
 * @namespace
 */
export = Object.assign(shared, {
  AgentGovernance: AgentGovernance,
  LEVELS: LEVELS,
  REMIND_MS: REMIND_MS,
  early: AgentGovernance.early,
  passed: AgentGovernance.passed,
  keyOf: AgentGovernance.keyOf
});
