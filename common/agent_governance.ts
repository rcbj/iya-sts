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
  principal(name: string): { kind: string, dn: string };
  accountState(username: string): string;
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

const CLASS_LIST = 'The classes are a list of at most 64 entries, each ' +
  'operation=class. A class is read, reversible or consequential.';

/** The lists of the entry, which `agent_operations.ts` reads. */
const LISTS: readonly { name: 'forbiddenOperations' | 'forbiddenResources' |
  'operationClasses', attribute: string }[] = Object.freeze([
    { name: 'forbiddenOperations', attribute: 'stsAgentForbiddenOperation' },
    { name: 'forbiddenResources', attribute: 'stsAgentForbiddenResource' },
    { name: 'operationClasses', attribute: 'stsAgentOperationClass' }]);

/**
 * The part of an agent's entry that is about its governance (#3028).
 */
class AgentGovernance {
  static readonly LEVELS = LEVELS;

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
             forbiddenResources: [], operationClasses: [] };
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
      operationClasses: concept.operationClasses || []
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
      operationClasses: held.operationClasses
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
      value.deputy = found.kind === 'person' ? found.dn : '';
      // The one who is stored may be sent back as they are.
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
        const list = operations.take(form[one.name],
                                     one.name === 'operationClasses');
        if (list) {
          value[one.name] = list;
        } else {
          no(one.name === 'operationClasses' ? CLASS_LIST : NEVER_LIST);
        }
      }
    });
    log.debug("Leaving AgentGovernance.take(). " + out.ok);
    return out;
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
      const found = text ? this.deps.principal(text)
        : { kind: 'none', dn: '' };
      const uid = /^uid=((?:\\.|[^,\\+])+),/i.exec(found.dn || text);
      const account = this.deps.accountState(uid
        ? uid[1].replace(/\\(.)/g, '$1') : text);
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
   * What the directory's index files an agent under besides its credentials
   * and its stewards: `[kind, DN key]`.
   *
   * @param held - the agent
   * @returns the pairs
   */
  filedUnder(held: Parties & { sponsor: string }): Array<[string, string]> {
    const { log } = this.deps;
    log.debug("Entering AgentGovernance.filedUnder().");
    const offer = this.offerOf(held.governance);
    const all: Array<[string, string]> = [
      ['sponsor', held.sponsor],
      ['offered', offer && offer.state === 'open' ? offer.to : '']];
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
  early: AgentGovernance.early,
  keyOf: AgentGovernance.keyOf
});
