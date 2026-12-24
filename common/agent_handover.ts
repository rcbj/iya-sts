// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_handover.ts
//
// ---------------------------------------------------------------------------
// WHEN A SPONSOR LEAVES (#3028, section 23).
//
// A sponsor is one enabled person. When that person is disabled or deleted,
// `agents.ts` suspends the delegations that name them, and asks `left()`
// here for the rest:
//
//   1. Every agent they sponsor is suspended.
//   2. The person's `manager` in the directory (RFC 4524) is ASKED to take
//      over, once for each agent: the offer is kept on the agent's own entry
//      (`stsAgentSponsorOffer`), so it is there after a restart and on every
//      node.
//   3. With no manager who is another enabled person, the administrators are
//      told. Nobody further up is asked instead.
//
// NOTHING MOVES UNTIL THE PERSON ASKED ACCEPTS, on the portal, signed in.
// Accepting makes them the sponsor of the agent and of each of its
// delegations that names the one who left. It RESUMES NOTHING: whoever may
// resume the agent does that as its own act.
//
// AN OFFER IS ANSWERED ONCE, by a one-time claim across every node
// (`cluster_claims`). An administrator or the owner can ask somebody else
// (`ask()`), which replaces the offer that was open.
//
// THE DELEGATIONS MOVE BEFORE THE AGENT, so an accept that stopped halfway
// is still open and is finished by accepting again.
//
// A library. It registers no route and keeps no rows of its own.
// ---------------------------------------------------------------------------

import stsCrypto = require('./crypto');
import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import governance = require('./agent_governance');
import agentNotices = require('./agent_notices');
import claims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');

type Json = any;

const CLAIM_SCOPE = 'agents.sponsor-offer';

/** Longer than any two answers to one offer can be apart unseen. */
const CLAIM_MS = 24 * 60 * 60 * 1000;

const OVER = Object.freeze(['revoked', 'terminated', 'expired']);

const NOT_YOURS = 'There is no open request of yours with that id.';

const NOT_STORED = 'The answer could not be stored. Send it again.';

const NOT_PERSON = 'The sponsor is one enabled person in this realm.';

const LEFT_REASON = 'sponsor-left';

interface HandoverDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  /** The agent register (`agents.ts`). */
  register(): Json;
  delegations(): Json;
  governance: typeof governance;
  notices: { announce(input: Json): Json };
  claims: { claim(opts: Json): Promise<Json>;
            release(handle: Json): Promise<Json> };
  /** Who may answer is asked of the access-control policy there. */
  administration(): Json;
  audit(): Json;
}

/**
 * A sponsor's departure, and who takes over (#3028).
 */
class AgentHandover {
  private readonly deps: HandoverDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<HandoverDeps>) {
    this.deps = Object.assign(AgentHandover.defaultDeps(), deps || {});
  }

  /**
   * The registers, the notices and the cluster's claims.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): HandoverDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      register: function (): Json {
        return require('./agents');
      },
      delegations: function (): Json {
        return require('./agent_delegations');
      },
      governance: governance,
      notices: agentNotices,
      claims: claims,
      administration: function (): Json {
        return require('./agent_administration');
      },
      audit: function (): Json {
        return require('./audit');
      }
    };
  }

  private refuse(code: string, sentence: string, why?: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHandover.refuse(). " + code);
    const out = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'agents: ' + sentence +
      (why ? ' ' + why : ''));
    log.debug("Leaving AgentHandover.refuse(). " + code);
    return out;
  }

  private audited(action: string, agentId: string, actor: string,
      summary: string, detail: Json, code: string = ''): void {
    const { log } = this.deps;
    log.debug("Entering AgentHandover.audited(). " + action);
    try {
      this.deps.audit().audit({
        protocol: 'Management API',
        channel: 'https',
        outcome: code ? 'error' : 'success',
        // error-code: none — the caller's, empty for an act that succeeded
        errorCode: code || undefined,
        action: action,
        actor: actor,
        summary: summary,
        target: agentId,
        detail: detail
      });
    } catch (e) {
      // The act is stored. Losing its row does not undo it.
      log.debug("Caught in AgentHandover.audited(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHandover.audited().");
  }

  // The delegations that were not revoked and name this sponsor. One a
  // person made themself is not taken over: they are its delegator, and it
  // is gone with them.
  private naming(read: Json, from: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering AgentHandover.naming().");
    const party = this.deps.delegations().AgentDelegations.party;
    const left = party(from);
    if (!left || !read || read.ok !== true) {
      log.debug("Leaving AgentHandover.naming(). Unreadable.");
      throw new Error('the delegation register could not be read');
    }
    const out = (read.relationships as Json[]).filter(function (row) {
      const sponsor = party(row.sponsor);
      const delegator = party(row.delegator);
      return row.status !== 'revoked' && !!sponsor &&
        sponsor.identity === left.identity && !!delegator &&
        delegator.identity !== left.identity;
    });
    log.debug("Leaving AgentHandover.naming(). " + out.length);
    return out;
  }

  /**
   * A sponsor was disabled or deleted, and their delegations are suspended
   * already. It does not throw: their account has changed whatever happens
   * here.
   *
   * @param dn - the person who left
   * @param managers - the `manager` values of their entry
   * @param actor - who disabled or deleted them, when it is known
   */
  left(dn: string, managers: string[], actor: string): void {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentHandover.left().");
    let affected: string[] = [];
    let next = '';
    try {
      affected = this.affectedBy(dn);
      next = affected.length ? managers.map(function (name) {
        return rules.stands(name) ? rules.dnOf(name) : '';
      }).filter((one) => !!one &&
        rules.keyOf(one) !== rules.keyOf(dn))[0] || '' : '';
    } catch (e) {
      this.failed(dn, actor, 'which agents they sponsor could not be read',
        e);
    }
    affected.forEach((id) => {
      try {
        this.leaveOne(id, dn, next, actor);
      } catch (e) {
        this.failed(id, actor, 'the agent was not handed over', e);
      }
    });
    log.debug("Leaving AgentHandover.left(). " + affected.length);
  }

  private failed(target: string, actor: string, what: string,
      e: unknown): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentHandover.failed().");
    log.error(codes.tag('STS-AGENT-0704') + 'agents: a sponsor left, and ' +
      what + ' (' + target + ': ' + ((e && (e as Error).message) || e) +
      ').');
    this.audited('agent.sponsor.offer', target, actor,
      'a sponsor left, and ' + what, {}, 'STS-AGENT-0704');
    log.debug("Leaving AgentHandover.failed().");
  }

  // The agents whose sponsor this is, and those with a delegation that
  // names them.
  private affectedBy(dn: string): string[] {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentHandover.affectedBy().");
    const engine = this.deps.delegations();
    const ids = new Set<string>(this.deps.register()
      .holders('sponsor', rules.keyOf(dn))
      .map((held: Json) => held.identifier));
    this.naming(engine.sponsoredBy(dn), dn).forEach(function (row) {
      const delegate = engine.AgentDelegations.party(row.delegate);
      if (delegate && delegate.kind === 'agent') {
        ids.add(String(delegate.identity).slice('agent:'.length));
      }
    });
    log.debug("Leaving AgentHandover.affectedBy(). " + ids.size);
    return Array.from(ids);
  }

  // One agent of a sponsor who left.
  private leaveOne(id: string, dn: string, next: string,
      actor: string): void {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentHandover.leaveOne().");
    const register = this.deps.register();
    let held = register.one(id);
    if (!held || OVER.indexOf(held.lifecycle) >= 0) {
      log.debug("Leaving AgentHandover.leaveOne(). It is over.");
      return;
    }
    if (rules.keyOf(held.sponsor) === rules.keyOf(dn)) {
      register.stop(id, 'suspend', LEFT_REASON);
      held = register.one(id) || held;
    }
    // A quarantined entry is not written, so nobody is asked: that is for
    // the administrator who lifts it.
    if (next && held.lifecycle !== 'quarantined') {
      this.offer(held, dn, next, actor);
    } else {
      this.missing(held, actor);
    }
    log.debug("Leaving AgentHandover.leaveOne().");
  }

  // Tells the administrators that an agent has no sponsor and nobody was
  // found to ask.
  private missing(held: Json, actor: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentHandover.missing().");
    this.deps.notices.announce({ people: [], kind: 'sponsor-missing',
      ref: held.identifier, values: { agent: this.nameOf(held),
        actor: actor } });
    this.audited('agent.sponsor.offer', held.identifier, actor,
      'nobody is asked to take over from the sponsor',
      { previous: held.sponsor });
    log.debug("Leaving AgentHandover.missing().");
  }

  /**
   * What a notice calls an agent.
   *
   * @param held - the agent
   * @returns its name, or its id
   */
  nameOf(held: Json): string {
    const { log } = this.deps;
    log.debug("Entering AgentHandover.nameOf().");
    log.debug("Leaving AgentHandover.nameOf().");
    return String(held.displayName || held.identifier);
  }

  // Stores an offer on the agent, in place of an open one, and tells the
  // person asked.
  private offer(held: Json, from: string, to: string, actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentHandover.offer().");
    const offer = { id: stsCrypto.randomUuid(), from: from, to: to,
      at: new Date().toISOString(), state: 'open', answeredAt: '' };
    const next = Object.assign({}, held, { governance: Object.assign({},
      held.governance, { sponsorOffer: JSON.stringify(offer) }) });
    if (!this.deps.register().write(next)) {
      log.debug("Leaving AgentHandover.offer(). Not stored.");
      throw new Error('the offer could not be stored');
    }
    this.deps.notices.announce({ people: [to], only: true,
      kind: 'sponsor-asked', ref: offer.id,
      values: { agent: this.nameOf(held), actor: actor } });
    this.audited('agent.sponsor.offer', held.identifier, actor,
      'a person was asked to take over from the sponsor',
      { previous: from, next: to });
    log.debug("Leaving AgentHandover.offer().");
    return offer;
  }

  /**
   * Asks a person to take over from an agent's sponsor. The register has
   * decided that the caller may.
   *
   * @param held - the agent
   * @param name - a username or a DN
   * @param actor - who asks
   * @returns null, or the refusal
   */
  ask(held: Json, name: unknown, actor: string): Json | null {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentHandover.ask().");
    const who = typeof name === 'string' ? name.trim() : '';
    const to = who && rules.stands(who) ? rules.dnOf(who) : '';
    const last = rules.offerOf(held.governance);
    // The delegations may still name somebody the agent no longer does.
    const from = last && last.state !== 'accepted' && last.from ?
      last.from : held.sponsor;
    if (!to || rules.keyOf(to) === rules.keyOf(from)) {
      log.debug("Leaving AgentHandover.ask(). Nobody to ask.");
      return this.refuse('STS-AGENT-0002', NOT_PERSON);
    }
    let refused: Json | null = null;
    try {
      this.offer(held, from, to, actor);
    } catch (e) {
      refused = this.refuse('STS-AGENT-0006', 'The agent could not be ' +
        'stored.', String((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentHandover.ask(). " + !refused);
    return refused;
  }

  /**
   * The agents a person is asked to sponsor.
   *
   * @param username - the signed-in person
   * @returns `{ offer, agent }` for each open offer, the newest first
   */
  waitingFor(username: string): Array<{ offer: Json, agent: Json }> {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentHandover.waitingFor().");
    const dn = username ? rules.dnOf(username) : '';
    const out: Array<{ offer: Json, agent: Json }> = [];
    (dn ? this.deps.register().holders('offered', rules.keyOf(dn)) : [])
      .forEach(function (held: Json) {
        const offer = rules.offerOf(held.governance);
        if (offer && offer.state === 'open' &&
            rules.keyOf(offer.to) === rules.keyOf(dn) &&
            OVER.indexOf(held.lifecycle) < 0 &&
            held.lifecycle !== 'quarantined') {
          out.push({ offer: offer, agent: held });
        }
      });
    out.sort((a, b) => b.offer.at.localeCompare(a.offer.at) ||
      (a.offer.id < b.offer.id ? -1 : 1));
    log.debug("Leaving AgentHandover.waitingFor(). " + out.length);
    return out;
  }

  // The offer with this id, when it is this person's to answer now.
  private mine(username: string, id: unknown):
      { offer: Json, agent: Json } | null {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentHandover.mine().");
    const out = typeof id === 'string' && !!id && rules.stands(username)
      ? this.waitingFor(username).filter((one) => one.offer.id === id)[0]
      : null;
    log.debug("Leaving AgentHandover.mine(). " + !!out);
    return out || null;
  }

  /**
   * The person's own answer to an offer. The access-control policy lets the
   * person asked accept or decline it, from the portal, and nobody else.
   *
   * @param caller - the signed-in person, as `agent_administration.ts`
   *   `fromPortal()` describes them
   * @param id - the offer
   * @param accept - true to become the sponsor
   * @returns `{ ok: true, agent }`, or a refusal
   */
  async answer(caller: Json, id: unknown, accept: boolean):
      Promise<Json> {
    const { log, claims: claimStore } = this.deps;
    log.debug("Entering AgentHandover.answer().");
    const username = String((caller && caller.name) || '');
    const open = this.mine(username, id);
    const denied = open ? this.denied(caller, open.offer, accept) :
      this.refuse('STS-AGENT-0703', NOT_YOURS);
    if (denied) {
      log.debug("Leaving AgentHandover.answer(). Not theirs.");
      return denied;
    }
    let claimed: Json;
    try {
      claimed = await claimStore.claim({ scope: CLAIM_SCOPE,
        value: String(id), ttlMs: CLAIM_MS });
    } catch (e) {
      log.debug("Caught in AgentHandover.answer(): " +
        ((e && (e as Error).message) || e));
      claimed = null;
    }
    if (!claimed || claimed.ok !== true) {
      log.debug("Leaving AgentHandover.answer(). Not claimed.");
      return claimed && claimed.reason === 'used'
        ? this.refuse('STS-AGENT-0703', NOT_YOURS)
        : this.refuse('STS-AGENT-0705', NOT_STORED);
    }
    writeScope.compensate(function () {
      return claimStore.release(claimed.handle);
    });
    let out: Json;
    try {
      // Read again: it may have been replaced while the claim was made.
      const now = this.mine(username, id);
      out = now ? this.settle(now.agent, now.offer, accept, username)
        : this.refuse('STS-AGENT-0703', NOT_YOURS);
    } catch (e) {
      out = this.refuse('STS-AGENT-0705', NOT_STORED,
        String((e && (e as Error).message) || e));
    }
    if (out.ok !== true) {
      await claimStore.release(claimed.handle);
    }
    log.debug("Leaving AgentHandover.answer(). " + out.ok);
    return out;
  }

  // The policy's refusal of an answer, or null.
  private denied(caller: Json, offer: Json, accept: boolean): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentHandover.denied().");
    const administration = this.deps.administration();
    const out = administration.decide({ kind: 'agent-sponsorship',
      id: offer.id, act: accept ? 'accept' : 'decline', caller: caller,
      relations: administration.relations(caller, { offered: [offer.to] }),
      door: 'portal',
      codes: { 'not-theirs': ['STS-AGENT-0703', NOT_YOURS],
               'nobody': ['STS-AGENT-0703', NOT_YOURS] } });
    log.debug("Leaving AgentHandover.denied(). " + !!out);
    return out;
  }

  // Writes the answer to an offer that is claimed.
  private settle(held: Json, offer: Json, accept: boolean,
      username: string): Json {
    const { log, governance: rules } = this.deps;
    log.debug("Entering AgentHandover.settle(). " + accept);
    const register = this.deps.register();
    const engine = this.deps.delegations();
    const id = held.identifier;
    const moves = accept &&
      rules.keyOf(held.sponsor) === rules.keyOf(offer.from);
    if (accept) {
      this.naming(engine.delegatorsOf('urn:uuid:' + id), offer.from)
        .forEach(function (row) {
          engine.takeSponsor(row.id, offer.to,
            { actor: username, through: 'lifecycle' });
        });
    }
    const answered = Object.assign({}, offer, {
      state: accept ? 'accepted' : 'declined',
      answeredAt: new Date().toISOString() });
    const next = Object.assign({}, held, {
      sponsor: moves ? offer.to : held.sponsor,
      lifecycleChange: moves ? register.reassigned(held.lifecycleChange,
        'reassign-sponsor', username, held.sponsor, offer.to)
        : held.lifecycleChange,
      governance: Object.assign({}, held.governance,
        { sponsorOffer: JSON.stringify(answered) }) });
    if (!register.write(next)) {
      log.debug("Leaving AgentHandover.settle(). Not stored.");
      return this.refuse('STS-AGENT-0705', NOT_STORED);
    }
    this.audited('agent.sponsor.answer', id, username,
      accept ? 'took over as the sponsor' : 'declined to sponsor',
      { previous: offer.from, next: accept ? offer.to : offer.from });
    if (moves) {
      register.recordReassign('sponsor', id, held.sponsor, offer.to,
        username);
    }
    if (!accept) {
      this.missing(held, username);
    }
    log.debug("Leaving AgentHandover.settle().");
    return { ok: true, agent: register.one(id) || next };
  }
}

const shared = new AgentHandover();

/**
 * A sponsor's departure, and who takes over (#3028).
 *
 * @namespace
 */
export = Object.assign(shared, { AgentHandover: AgentHandover });
