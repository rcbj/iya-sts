// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_exchange.ts
//
// ---------------------------------------------------------------------------
// ONE PROJECTION FOR THREE DOORS (#3028, section 9).
//
// RFC 8693 token exchange, a GNAP derivation and WS-Trust ActAs /
// OnBehalfOf are the same decision. This module reads the shape each
// door already has and calls `common/agent_projection.ts`. It does not
// issue a token. `OAuth2Server.projectTokenExchange()`,
// `GnapGrants.projectDerived()` and `WsTrust.projectDelegation()` call
// `evaluate`, each after the issuance policy has allowed the exchange
// and before a token is made.
//
// `agentId` is `urn:uuid:` of the agent, or a DN whose parent RDN is
// exactly `ou=agents`. It is never `client.client_id`. `act` is copied
// onto the result so introspection can show the chain. It is not read
// as the agent. `relationship` is the live row, including its id, or
// it is omitted and the call is a refusal.
//
// `sessionId` IS THE EXECUTION SESSION THE REQUEST NAMES, and it is
// optional; a subject token's `sid` is a person's sign-on session and is
// not read as one. `priorSessionId` is the execution session the subject
// token itself was issued in. The session the issuance runs in is on the
// result.
//
// `projected.ok === false` is a refusal. The code is
// `errorCodes.codeOf(projected)` (STS-AGENT-0105 through 0113) and the
// sentence is `projected.errors[0]`. Nothing is issued. Read `ok`
// before `applies`: a refusal has `applies === true`.
// `projected.applies === false` means no party is an agent, so today's
// issuance is unchanged. A missing relationship is a refusal only when
// an agent is a party, or when `agentId` is not an agent id. An `act`
// chain is that refusal only when the chain itself names an agent and
// no agent was named outside it.
// `projected.ok && projected.applies` is an agent projection. The
// issued scope, audience, resource and operation are the lists on the
// result, not the request. Introspection tells the four situations
// apart by `situation`, `subject`, `actor` and `relationshipId`.
//
// The restriction hold and the agent's lifecycle are asked before the
// session, so an agent they stop opens none. `hostId`, the second
// argument, is a host id this process already accepted. It is not a
// field of the input. Omitted, the check is asked with no host and
// refuses, and nothing is issued. A string the host store does not
// return is that store's refusal, not a host that matches itself. A
// call with no agent party is not checked, and a refusal the
// projection already made — an empty intersection included — is left
// as it was.
//
// The three share the projection's bindings and the session register, so
// the same agent, session, audience and relationship are allowed or
// refused the same way.
//
// A library (rule 3). It registers no route.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import agentProjection = require('../common/agent_projection');
import agentCorrelation = require('../common/agent_correlation');

const log = bunyan.createLogger({
  name: 'sts-agent-exchange',
  level: process.env.LOG_LEVEL || 'info'
});

const URN_PREFIX = 'urn:uuid:';

const CLIENT_URN = 'urn:sts:client:';

interface ActNode {
  sub: string;
  act?: ActNode;
}

interface Answer {
  ok: boolean;
  errors?: string[];
  scopes?: string[];
  audiences?: string[];
  resources?: string[];
  operations?: string[];
  applies?: boolean;
  situation?: string;
  subject?: string | null;
  actor?: ActNode | null;
  relationshipId?: string | null;
  sessionId?: string | null;
}

interface Named {
  sub: string;
  kind: string;
}

interface Norm {
  clientId: string;
  agentId: string;
  subject: string;
  actorSub: string;
  sponsor: string;
  act: unknown;
  chain: boolean;
  sessionId: string;
  audience: string;
  relationship: unknown;
  requested: Record<string, unknown>;
  exchangeId: string;
  expiresAt: unknown;
  priorSessionId: string;
  presentedKind: string;
  onBehalfOf: boolean;
  workload: boolean;
  requestedScope: unknown;
  fakeAgent: boolean;
}

/**
 * The token-exchange, GNAP and WS-Trust adapter over the agent
 * projection (#3028). The exported instance is the one a door calls.
 * It holds no store of its own.
 */
class AgentExchange {
  /**
   * Projects one RFC 8693, GNAP or WS-Trust input.
   *
   * A person, with no agent party, is not a projection. An agent
   * party without a relationship id is a refusal. The client id is
   * not the agent. The act chain is not the grant. A human token is
   * refused at the tool. OnBehalfOf requires impersonation. A
   * workload grant's scope is the intersection. An agent acceptance
   * also passes the restriction hold: `hostId` is a host this process
   * already accepted, not a field of `input`.
   *
   * @param input - the door's request, or the normalized fields
   * @param hostId - the accepted host id, or omitted
   * @returns the projection's result, plus the situation
   */
  evaluate(input: unknown, hostId?: unknown): Answer {
    log.debug("Entering AgentExchange.evaluate().");
    const norm = this.normalize(input);
    const presented = this.presented(norm);
    if (presented) {
      const out = this.release(presented, norm, hostId);
      log.debug("Leaving AgentExchange.evaluate(). Tool.");
      return out;
    }
    const presenter = this.presenterOf(norm);
    const chain = this.chainRefusal(norm, presenter);
    if (chain) {
      const out = this.release(chain, norm, hostId);
      log.debug("Leaving AgentExchange.evaluate(). Chain.");
      return out;
    }
    const behalf = this.behalf(norm, presenter);
    if (behalf) {
      const out = this.release(behalf, norm, hostId);
      log.debug("Leaving AgentExchange.evaluate(). OnBehalfOf.");
      return out;
    }
    const workload = this.workload(norm, presenter, hostId);
    if (workload) {
      const out = this.release(workload, norm, hostId);
      log.debug("Leaving AgentExchange.evaluate(). Workload.");
      return out;
    }
    if (!presenter) {
      const open = this.release(this.withoutAgent(norm), norm, hostId);
      log.debug("Leaving AgentExchange.evaluate(). No agent.");
      return open;
    }
    const bound = this.note(this.bind(norm, presenter, hostId), norm,
      presenter);
    if (bound.ok === true && bound.applies === true) {
      agentCorrelation.append(bound.sessionId, 'workload', hostId);
      agentCorrelation.follow((this.record(norm.relationship) ||
        {}).presentedSession, bound.sessionId);
    }
    log.debug("Leaving AgentExchange.evaluate().");
    return bound;
  }

  /**
   * The delegation from the agent a token was issued to, to the agent now
   * presenting it (#3028): alice let A act, and A let B. The token's `act`
   * chain is not read. Its `relationshipId` says which stored relationship
   * it was issued on, and everything else is the register's: the next row
   * has to be live and made under that one. Every door asks here, and only
   * of a token this realm issued, because the claim is its own statement.
   *
   * @param token - the claims of a token this realm issued, or its record
   * @param actorAgent - the presenting agent's id
   * @returns the live relationship, with the session the token was issued
   *   in as `presentedSession`, or null
   */
  onward(token: Record<string, unknown>,
      actorAgent: string): Record<string, unknown> | null {
    log.debug("Entering AgentExchange.onward().");
    const delegations = require('../common/agent_delegations');
    const named = this.text(token && token.relationshipId);
    const from = named ? delegations.read(named) : null;
    const hop = from && from.ok === true
      ? delegations.live(from.relationship.delegate, actorAgent) : null;
    const out = hop && hop.ok === true &&
      hop.relationship.parent === from.relationship.id &&
      this.beganWith(hop.relationship.id, token)
      ? Object.assign({}, hop.relationship,
        { presentedSession: this.text(token.sessionId) }) : null;
    log.debug("Leaving AgentExchange.onward(). " +
              (out ? 'Found.' : 'None.'));
    return out;
  }

  /**
   * Whether a stored chain begins with a delegation the token's subject
   * made. The first delegator is read from the register.
   *
   * @param relationshipId - the row the chain ends in
   * @param token - the presented token's claims
   * @returns true when it does
   */
  private beganWith(relationshipId: string,
      token: Record<string, unknown>): boolean {
    log.debug("Entering AgentExchange.beganWith().");
    const party = require('../common/agent_delegations').AgentDelegations
      .party;
    const person = this.text(token.username) || this.text(token.sub);
    const first = party(require('./agent_renewal').root(relationshipId));
    const named = person ? party(require('../common/delegation_policy')
      .canonicalParty(person, false)) : null;
    const out = !!first && !!named && first.identity === named.identity;
    log.debug("Leaving AgentExchange.beganWith(). " + out);
    return out;
  }

  /**
   * The hold and the lifecycle gate on a would-be agent issuance.
   *
   * A refusal, and a call that names no agent, are returned as the
   * projection decided them. Only an acceptance that names an agent
   * is checked. A workload grant with no presenter is not an agent
   * party, so a missing host does not refuse it.
   *
   * @param answer - the projection's result
   * @param norm - the normalized input
   * @param hostId - the accepted host id, or not one
   * @returns the projection, or the hold refusal
   */
  private release(answer: Answer, norm: Norm, hostId: unknown): Answer {
    log.debug("Entering AgentExchange.release().");
    let out = answer;
    if (answer && answer.ok === true && answer.applies === true) {
      const presenter = this.presenterOf(norm);
      if (presenter) {
        // The lifecycle is after the hold, and both must pass. It is read
        // here because every protocol's projection leaves through here.
        const held = this.gate(presenter, norm, hostId);
        if (held) {
          out = this.note(held, norm, presenter);
        }
      }
    }
    log.debug("Leaving AgentExchange.release().");
    return out;
  }

  /**
   * The hold, then the lifecycle. Both must pass.
   *
   * @param presenter - the agent
   * @param norm - the normalized input
   * @param hostId - the accepted host id, or not one
   * @returns the refusal, or null
   */
  private gate(presenter: string, norm: Norm,
      hostId: unknown): Answer | null {
    log.debug("Entering AgentExchange.gate().");
    const out = this.holdOf(presenter, norm, hostId) ||
      require('../common/agents').issuanceRefusal(presenter,
        norm.relationship) as Answer | null;
    log.debug("Leaving AgentExchange.gate(). " + !out);
    return out;
  }

  /**
   * The restriction hold (`agent_renewal.ts`, `hold()`), on the person at
   * the root of the relationship's chain.
   *
   * @param agentId - the agent party
   * @param norm - the normalized input
   * @param hostId - the accepted host id, or not one
   * @returns the refusal, or null
   */
  private holdOf(agentId: string, norm: Norm,
      hostId: unknown): Answer | null {
    log.debug("Entering AgentExchange.holdOf().");
    const refused = require('./agent_renewal').hold(agentId,
      this.relId(norm.relationship), hostId) as Answer | null;
    log.debug("Leaving AgentExchange.holdOf().");
    return refused;
  }

  /**
   * A human token at the tool, or null when this call is not one.
   *
   * Any other presented kind is left to the projection of the
   * exchange. The human refusal is returned as the projection marked
   * it, before a relationship can issue a scope.
   *
   * @param norm - the normalized input
   * @returns the refusal, or null
   */
  private presented(norm: Norm): Answer | null {
    log.debug("Entering AgentExchange.presented().");
    let out: Answer | null = null;
    if (norm.presentedKind) {
      const tool = agentProjection.toolAccept({
        presentedKind: norm.presentedKind
      }) as Answer;
      if (!tool.ok) {
        out = this.note(tool, norm, '');
      }
    }
    log.debug("Leaving AgentExchange.presented().");
    return out;
  }

  /**
   * The act chain used as the grant, or null when a presenter was
   * named beside it.
   *
   * The innermost subject is not the agent. A chain that names an
   * agent, with no presenter outside it, is the projection's refusal,
   * including when that innermost subject is the delegate. A chain
   * that names no agent is today's delegation and is not a refusal.
   *
   * @param norm - the normalized input
   * @param presenter - the agent named outside the chain
   * @returns the refusal, or null
   */
  private chainRefusal(norm: Norm, presenter: string): Answer | null {
    log.debug("Entering AgentExchange.chainRefusal().");
    let out: Answer | null = null;
    const named = this.agentSubs(norm.act).length > 0;
    if (!presenter && norm.chain && named) {
      const refused = agentProjection.actChainIsAuthority({
        agentId: norm.agentId,
        presentedAct: norm.act
      }) as Answer;
      out = this.note(refused, norm, '');
    }
    log.debug("Leaving AgentExchange.chainRefusal().");
    return out;
  }

  /**
   * OnBehalfOf when this call is one and the relationship does not
   * allow it. ActAs is not this check.
   *
   * A relationship that includes impersonation returns null, and the
   * caller still projects the intersection. A missing relationship
   * is the projection's refusal. OnBehalfOf of a person, with no
   * agent party, is not this check.
   *
   * @param norm - the normalized input
   * @param presenter - the agent, when one was named
   * @returns the refusal, or null
   */
  private behalf(norm: Norm, presenter: string): Answer | null {
    log.debug("Entering AgentExchange.behalf().");
    let out: Answer | null = null;
    if (norm.onBehalfOf && this.agentClaim(norm, presenter)) {
      const decided = agentProjection.onBehalfOf({
        relationship: norm.relationship
      }) as Answer;
      if (!decided.ok) {
        out = this.note(decided, norm, presenter);
      }
    }
    log.debug("Leaving AgentExchange.behalf().");
    return out;
  }

  /**
   * The workload grant, or null when this call is not one.
   *
   * The scope on a success is the projection's intersection. A wider
   * request is not copied out. A client id in the agent slot is not
   * issued that scope. When the call also names a session, an
   * audience or an exchange, the same accept that the other doors use
   * binds those three, so a later door refuses a substitution.
   *
   * @param norm - the normalized input
   * @param presenter - the agent, when one was named
   * @param hostId - the accepted host id, or not one
   * @returns the projection's scope result, or null
   */
  private workload(norm: Norm, presenter: string,
      hostId: unknown): Answer | null {
    log.debug("Entering AgentExchange.workload().");
    if (!norm.workload) {
      log.debug("Leaving AgentExchange.workload(). No.");
      return null;
    }
    if (!this.agentClaim(norm, presenter)) {
      const bareCall = !norm.clientId && !norm.agentId &&
        !norm.subject && !norm.actorSub && !norm.chain;
      if (!bareCall) {
        log.debug("Leaving AgentExchange.workload(). Not a grant.");
        return null;
      }
      const bare = agentProjection.workloadGrant({
        relationship: norm.relationship,
        requestedScope: norm.requestedScope
      }) as Answer;
      const noted = this.note(bare, norm, '');
      log.debug("Leaving AgentExchange.workload(). Scope only.");
      return noted;
    }
    const granted = agentProjection.workloadGrant({
      relationship: norm.relationship,
      requestedScope: norm.requestedScope
    }) as Answer;
    if (!granted.ok) {
      const noted = this.note(granted, norm, presenter);
      log.debug("Leaving AgentExchange.workload(). Refused.");
      return noted;
    }
    if (!presenter) {
      const noted = this.miss(norm);
      log.debug("Leaving AgentExchange.workload(). Not an agent.");
      return noted;
    }
    if (norm.sessionId || norm.audience || norm.exchangeId) {
      const bound = this.bind(norm, presenter, hostId);
      if (!bound.ok) {
        const noted = this.note(bound, norm, presenter);
        log.debug("Leaving AgentExchange.workload(). Bound.");
        return noted;
      }
      granted.sessionId = bound.sessionId;
    }
    const noted = this.note(granted, norm, presenter);
    log.debug("Leaving AgentExchange.workload().");
    return noted;
  }

  /**
   * A call that named no agent outside a chain. No agent party is
   * not a refusal: today's delegation continues. A client id offered
   * as the agent, or an agent id that is also the client id, is a
   * refusal and is not forwarded, so it cannot match a delegate.
   *
   * @param norm - the normalized input
   * @returns the person result, or the projection's refusal
   */
  private withoutAgent(norm: Norm): Answer {
    log.debug("Entering AgentExchange.withoutAgent().");
    let out: Answer;
    if (this.agentClaim(norm, '')) {
      out = this.miss(norm);
    } else {
      out = this.person(norm);
    }
    log.debug("Leaving AgentExchange.withoutAgent().");
    return out;
  }

  /**
   * Whether an agent is a party on this call, including a client id
   * placed in the agent slot.
   *
   * The act chain is not a party. A chain that names an agent is
   * refused on its own, and it does not by itself make OnBehalfOf or
   * a workload grant apply.
   *
   * @param norm - the normalized input
   * @param presenter - the agent named outside the chain, or ''
   * @returns true when the projection has to be asked
   */
  private agentClaim(norm: Norm, presenter: string): boolean {
    log.debug("Entering AgentExchange.agentClaim().");
    const claimed = presenter !== '' || norm.fakeAgent ||
      this.isAgent(norm.subject) || this.isAgent(norm.actorSub);
    log.debug("Leaving AgentExchange.agentClaim(). " + claimed);
    return claimed;
  }

  /**
   * The projection's accept, with the relationship omitted when it
   * has no id. A missing id is the same refusal as a missing
   * relationship. The presenter is the agent, never the client id.
   *
   * @param norm - the normalized input
   * @param presenter - the agent id
   * @param hostId - the accepted host id, or not one
   * @returns the projection's result
   */
  private bind(norm: Norm, presenter: string, hostId: unknown): Answer {
    log.debug("Entering AgentExchange.bind().");
    const self = this;
    let relationship: unknown;
    if (this.relId(norm.relationship)) {
      relationship = norm.relationship;
    }
    const out = agentProjection.accept({
      exchangeId: norm.exchangeId,
      expiresAt: norm.expiresAt,
      agentId: presenter,
      sessionId: norm.sessionId,
      priorSessionId: norm.priorSessionId,
      audience: norm.audience,
      relationship: relationship,
      requested: norm.requested,
      gate: function (): Answer | null {
        return self.gate(presenter, norm, hostId);
      }
    }) as Answer;
    log.debug("Leaving AgentExchange.bind().");
    return out;
  }

  /**
   * Accept with no agent, so a client id cannot match a delegate.
   *
   * The relationship is passed through. A live one is then "name the
   * agent", not a grant. A missing one is the missing-relationship
   * refusal.
   *
   * @param norm - the normalized input
   * @returns the noted refusal
   */
  private miss(norm: Norm): Answer {
    log.debug("Entering AgentExchange.miss().");
    const refused = agentProjection.accept({
      exchangeId: norm.exchangeId,
      agentId: '',
      sessionId: norm.sessionId,
      audience: norm.audience,
      relationship: norm.relationship,
      requested: norm.requested
    }) as Answer;
    const out = this.note(refused, norm, '');
    log.debug("Leaving AgentExchange.miss().");
    return out;
  }

  /**
   * A person acting directly. No scope is issued, and the
   * relationship is none. Today's door continues.
   *
   * @param norm - the normalized input
   * @returns the situation, not a projection
   */
  private person(norm: Norm): Answer {
    log.debug("Entering AgentExchange.person().");
    const out: Answer = {
      ok: true,
      applies: false,
      situation: 'person',
      subject: norm.subject,
      actor: null,
      relationshipId: null,
      sessionId: norm.sessionId || null
    };
    log.debug("Leaving AgentExchange.person().");
    return out;
  }

  /**
   * The situation fields introspection needs, on the projection's
   * own object so a refusal keeps the code it was marked with.
   *
   * @param answer - the projection's result
   * @param norm - the normalized input
   * @param presenter - the agent, or ''
   * @returns the same object
   */
  private note(answer: Answer, norm: Norm, presenter: string): Answer {
    log.debug("Entering AgentExchange.note().");
    if (!presenter && norm.workload && answer.ok) {
      answer.applies = true;
      answer.situation = 'workload';
      answer.subject = norm.subject || null;
      answer.actor = null;
      answer.relationshipId = this.relId(norm.relationship) || null;
      answer.sessionId = norm.sessionId || null;
      log.debug("Leaving AgentExchange.note(). Workload.");
      return answer;
    }
    const situation = presenter ? this.situationOf(norm, presenter)
      : 'person';
    answer.situation = situation;
    answer.subject = norm.subject || null;
    answer.actor = this.actorFor(norm, presenter, situation);
    if (situation === 'person') {
      answer.relationshipId = null;
    } else {
      answer.relationshipId = this.relId(norm.relationship) || null;
    }
    answer.sessionId = answer.sessionId || norm.sessionId || null;
    answer.applies = situation !== 'person';
    if (!answer.ok) {
      answer.applies = true;
    }
    log.debug("Leaving AgentExchange.note(). " + situation);
    return answer;
  }

  /**
   * Which of the four situations this presenter is.
   *
   * A second agent, on the actor, in the recorded chain or above
   * the relationship, is an agent acting for an agent. The chain is counted. It is not the
   * presenter. A subject that is the agent, with no agent actor, is
   * the sponsor case. Anything else with a presenter is an agent
   * acting for a person.
   *
   * @param norm - the normalized input
   * @param presenter - the agent
   * @returns the situation name
   */
  private situationOf(norm: Norm, presenter: string): string {
    log.debug("Entering AgentExchange.situationOf().");
    const subjectAgent = this.isAgent(norm.subject);
    const actorAgent = !!(norm.actorSub && this.isAgent(norm.actorSub));
    const subs = this.agentSubs(norm.act);
    let other = false;
    let i = 0;
    while (i < subs.length) {
      if (!this.same(subs[i], presenter)) {
        other = true;
      }
      i += 1;
    }
    let situation = 'agent-for-person';
    // Only an agent delegates below another delegation, so a parent says
    // an agent let this one act. The act chain names agents by their
    // clients, and does not show it.
    const onward = !subjectAgent && this.below(norm.relationship);
    if ((subjectAgent && actorAgent &&
        !this.same(norm.subject, norm.actorSub)) || other || onward) {
      situation = 'agent-for-agent';
    } else if (subjectAgent && !actorAgent) {
      situation = 'agent-for-sponsor';
    }
    log.debug("Leaving AgentExchange.situationOf(). " + situation);
    return situation;
  }

  /**
   * The actor introspection shows. The sponsor case names the
   * sponsor, or nobody. The other agent cases name the recorded
   * chain when there is one, and otherwise the presenter.
   *
   * @param norm - the normalized input
   * @param presenter - the agent
   * @param situation - `situationOf`'s answer
   * @returns the actor, or null
   */
  private actorFor(norm: Norm, presenter: string,
      situation: string): ActNode | null {
    log.debug("Entering AgentExchange.actorFor().");
    let actor: ActNode | null = null;
    if (situation === 'agent-for-sponsor') {
      if (norm.sponsor) {
        actor = { sub: norm.sponsor };
      } else if (norm.actorSub && !this.isAgent(norm.actorSub)) {
        actor = { sub: norm.actorSub };
      }
    } else if (situation === 'agent-for-agent' ||
        situation === 'agent-for-person') {
      actor = this.cleanAct(norm.act);
      // The act chain names the agent by its OAuth client; `actor` is the
      // agent, as at every other door.
      if (presenter && (!actor || actor.sub === norm.clientId ||
          actor.sub === 'urn:sts:client:' + norm.clientId)) {
        actor = Object.assign({}, actor, { sub: presenter });
      }
    }
    log.debug("Leaving AgentExchange.actorFor().");
    return actor;
  }

  /**
   * The agent named outside the act chain.
   *
   * `agentId` wins when it is an agent form and it is not the client
   * id. Otherwise an actor token that is an agent, otherwise a
   * subject that is an agent. A bare client id matches none of those.
   *
   * @param norm - the normalized input
   * @returns the agent id, or ''
   */
  private presenterOf(norm: Norm): string {
    log.debug("Entering AgentExchange.presenterOf().");
    let id = '';
    if (this.usableAgent(norm.agentId, norm.clientId)) {
      id = norm.agentId;
    } else if (this.usableAgent(norm.actorSub, norm.clientId)) {
      id = norm.actorSub;
    } else if (this.usableAgent(norm.subject, norm.clientId)) {
      id = norm.subject;
    }
    log.debug("Leaving AgentExchange.presenterOf().");
    return id;
  }

  /**
   * Whether this text is an agent and is not the OAuth client id.
   *
   * @param value - the candidate
   * @param clientId - the client id on the call
   * @returns true when the projection may be asked about it
   */
  private usableAgent(value: string, clientId: string): boolean {
    log.debug("Entering AgentExchange.usableAgent().");
    const usable = !!value && value !== clientId && this.isAgent(value);
    log.debug("Leaving AgentExchange.usableAgent(). " + usable);
    return usable;
  }

  /**
   * The door's input as one shape. An absent field is empty, which
   * the projection refuses, rather than a value copied from the
   * client id or the act chain. `host`, `hostId` and `hosts` are not
   * copied: a host is `evaluate`'s second argument.
   *
   * @param input - the caller's argument
   * @returns the normalized fields
   */
  private normalize(input: unknown): Norm {
    log.debug("Entering AgentExchange.normalize().");
    const body = this.record(input) || {};
    const protocol = this.protocolOf(body);
    const clientId = this.clientOf(body, protocol);
    const agentId = this.text(body.agentId);
    const subject = this.subjectOf(body, protocol);
    const actorSub = this.actorSubOf(body);
    const sponsor = this.sponsorOf(body, actorSub);
    const act = this.actOf(body);
    const audience = this.audienceOf(body);
    const scopes = this.scopesOf(body);
    const requested = this.requestedOf(body, scopes, audience);
    const grant = this.text(body.grant_type).toLowerCase();
    const wag = protocol === 'wag' || protocol === 'workload' ||
      grant.indexOf('wag') >= 0;
    let requestedScope: unknown = body.requestedScope;
    if (requestedScope === undefined && wag && scopes.length) {
      requestedScope = scopes.join(' ');
    }
    const norm: Norm = {
      clientId: clientId,
      agentId: agentId,
      subject: subject,
      actorSub: actorSub,
      sponsor: sponsor,
      act: act,
      chain: this.cleanAct(act) !== null,
      sessionId: this.text(body.sessionId),
      audience: audience,
      relationship: body.relationship,
      requested: requested,
      exchangeId: this.text(body.exchangeId),
      expiresAt: body.expiresAt,
      priorSessionId: this.text(body.priorSessionId),
      presentedKind: this.text(body.presentedKind),
      onBehalfOf: this.onBehalf(body, protocol),
      workload: wag || requestedScope !== undefined,
      requestedScope: requestedScope,
      fakeAgent: agentId !== '' &&
        (agentId === clientId || !this.isAgent(agentId))
    };
    log.debug("Leaving AgentExchange.normalize().");
    return norm;
  }

  /**
   * Which door this body is, from `protocol` or from the fields only
   * that door sends.
   *
   * @param body - the caller's object
   * @returns `rfc8693`, `gnap`, `wstrust`, or the name that was set
   */
  private protocolOf(body: Record<string, unknown>): string {
    log.debug("Entering AgentExchange.protocolOf().");
    const named = this.text(body.protocol).toLowerCase();
    let protocol = 'rfc8693';
    if (named) {
      protocol = named;
    } else if (body.OnBehalfOf !== undefined ||
        body.ActAs !== undefined || body.appliesTo !== undefined ||
        body.element !== undefined) {
      protocol = 'wstrust';
    } else if (body.existing_access_token !== undefined ||
        Array.isArray(body.access)) {
      protocol = 'gnap';
    }
    log.debug("Leaving AgentExchange.protocolOf(). " + protocol);
    return protocol;
  }

  /**
   * The OAuth client, the GNAP instance, or the WS-Trust requester.
   * Each is a credential. None of them is the agent.
   *
   * @param body - the caller's object
   * @param protocol - the door
   * @returns the client id, or ''
   */
  private clientOf(body: Record<string, unknown>,
      protocol: string): string {
    log.debug("Entering AgentExchange.clientOf().");
    let id = this.text(body.clientId || body.client_id);
    if (!id && typeof body.client === 'string') {
      id = this.text(body.client);
    }
    const client = this.record(body.client);
    if (!id && client) {
      id = this.text(client.client_id || client.instance_id ||
        client.id);
    }
    if (!id && protocol === 'wstrust') {
      id = this.text(body.requester);
    }
    log.debug("Leaving AgentExchange.clientOf().");
    return id;
  }

  /**
   * The subject the token is about. A subject_token's claims are
   * read. The token string itself is not, and neither is `act.sub`.
   *
   * @param body - the caller's object
   * @param protocol - the door
   * @returns the subject, or ''
   */
  private subjectOf(body: Record<string, unknown>,
      protocol: string): string {
    log.debug("Entering AgentExchange.subjectOf().");
    let sub = '';
    if (body.subject !== undefined && body.subject !== null) {
      sub = this.named(body.subject).sub;
    }
    if (!sub) {
      const token = this.record(body.subject_token);
      if (token) {
        sub = this.text(token.sub);
      }
    }
    if (!sub) {
      const existing = this.record(body.existing_access_token);
      if (existing) {
        sub = this.text(existing.sub);
      }
    }
    if (!sub && protocol === 'wstrust') {
      sub = this.trustSubject(body);
    }
    log.debug("Leaving AgentExchange.subjectOf().");
    return sub;
  }

  /**
   * The subject carried in OnBehalfOf or ActAs. The element that was
   * named wins when both were sent. Neither element is the requester.
   *
   * @param body - the caller's object
   * @returns the subject, or ''
   */
  private trustSubject(body: Record<string, unknown>): string {
    log.debug("Entering AgentExchange.trustSubject().");
    const element = this.text(body.element).toLowerCase();
    const obo = this.named(body.OnBehalfOf).sub;
    const actAs = this.named(body.ActAs).sub;
    let sub = obo || actAs;
    if (element === 'actas') {
      sub = actAs || obo;
    } else if (element === 'onbehalfof') {
      sub = obo || actAs;
    }
    log.debug("Leaving AgentExchange.trustSubject().");
    return sub;
  }

  /**
   * The actor token's subject. An act chain passed as `actor` is not
   * an actor token, and `act.sub` is not read from anywhere else.
   *
   * @param body - the caller's object
   * @returns the actor, or ''
   */
  private actorSubOf(body: Record<string, unknown>): string {
    log.debug("Entering AgentExchange.actorSubOf().");
    let sub = '';
    const actor = this.record(body.actor);
    if (actor && actor.act === undefined) {
      sub = this.named(body.actor).sub;
    } else if (body.actor !== undefined && body.actor !== null &&
        !actor) {
      sub = this.text(body.actor);
    }
    if (!sub) {
      const claims = this.record(body.actorClaims) ||
        this.record(body.actor_token);
      if (claims) {
        sub = this.text(claims.sub);
      }
    }
    log.debug("Leaving AgentExchange.actorSubOf().");
    return sub;
  }

  /**
   * The sponsor named beside an agent, when the actor is not itself
   * an agent. An agent actor is a further delegate, not the sponsor.
   *
   * @param body - the caller's object
   * @param actorSub - the actor token's subject
   * @returns the sponsor, or ''
   */
  private sponsorOf(body: Record<string, unknown>,
      actorSub: string): string {
    log.debug("Entering AgentExchange.sponsorOf().");
    let sponsor = this.text(body.sponsor);
    if (!sponsor && actorSub && !this.isAgent(actorSub)) {
      sponsor = actorSub;
    }
    log.debug("Leaving AgentExchange.sponsorOf().");
    return sponsor;
  }

  /**
   * The chain to record. `presentedAct`, then `act`, then the chain
   * on the subject token. It is not searched for an agent id.
   *
   * @param body - the caller's object
   * @returns the chain, or null
   */
  private actOf(body: Record<string, unknown>): unknown {
    log.debug("Entering AgentExchange.actOf().");
    let act: unknown = null;
    if (body.presentedAct !== undefined && body.presentedAct !== null) {
      act = body.presentedAct;
    } else if (body.act !== undefined && body.act !== null) {
      act = body.act;
    } else {
      const token = this.record(body.subject_token) ||
        this.record(body.existing_access_token);
      if (token && token.act !== undefined) {
        act = token.act;
      }
    }
    log.debug("Leaving AgentExchange.actOf().");
    return act;
  }

  /**
   * Whether this WS-Trust call is OnBehalfOf. ActAs is not. A body
   * that carries both is OnBehalfOf when that element was named, and
   * OnBehalfOf when neither element name was set, because that is the
   * stricter of the two and it is the one the service already prefers.
   *
   * @param body - the caller's object
   * @param protocol - the door
   * @returns true for OnBehalfOf
   */
  private onBehalf(body: Record<string, unknown>,
      protocol: string): boolean {
    log.debug("Entering AgentExchange.onBehalf().");
    const element = this.text(body.element).toLowerCase();
    let behalf = false;
    if (protocol === 'wstrust') {
      if (element === 'onbehalfof') {
        behalf = true;
      } else if (element !== 'actas' &&
          body.OnBehalfOf !== undefined && body.OnBehalfOf !== null) {
        behalf = true;
      }
    }
    log.debug("Leaving AgentExchange.onBehalf(). " + behalf);
    return behalf;
  }

  /**
   * The one audience this exchange is for. GNAP's first location and
   * WS-Trust's AppliesTo are that audience. A resource is used only
   * when no audience was named, so an audience URL is not also asked
   * as a relationship resource.
   *
   * @param body - the caller's object
   * @returns the audience, or ''
   */
  private audienceOf(body: Record<string, unknown>): string {
    log.debug("Entering AgentExchange.audienceOf().");
    let audience = this.firstText(body.audience);
    if (!audience) {
      audience = this.firstText(body.appliesTo);
    }
    if (!audience) {
      const access = this.gnapAccess(body);
      if (access.audiences.length) {
        audience = access.audiences[0];
      }
    }
    if (!audience) {
      audience = this.firstText(body.resource);
    }
    log.debug("Leaving AgentExchange.audienceOf().");
    return audience;
  }

  /**
   * The scopes the caller asked for. A GNAP `actions` list is that
   * ask. It is not also an operation list: an action the relationship
   * does not name as an operation would empty the whole intersection.
   *
   * @param body - the caller's object
   * @returns the scopes
   */
  private scopesOf(body: Record<string, unknown>): string[] {
    log.debug("Entering AgentExchange.scopesOf().");
    const given = this.record(body.requested);
    let scopes: string[] = [];
    if (given && given.scopes !== undefined) {
      scopes = this.scopeList(given.scopes);
    } else if (body.scope !== undefined) {
      scopes = this.scopeList(body.scope);
    } else {
      scopes = this.gnapAccess(body).scopes;
    }
    log.debug("Leaving AgentExchange.scopesOf(). " + scopes.length);
    return scopes;
  }

  /**
   * The requested sets passed to the projection. An explicit
   * `requested` is kept. Otherwise the scopes, and GNAP's locations
   * as the audience ask. The relationship's own lists are not copied
   * in to fill a hole.
   *
   * @param body - the caller's object
   * @param scopes - the scopes already read
   * @param audience - the exchange audience
   * @returns the requested object
   */
  private requestedOf(body: Record<string, unknown>, scopes: string[],
      audience: string): Record<string, unknown> {
    log.debug("Entering AgentExchange.requestedOf().");
    const given = this.record(body.requested);
    let out: Record<string, unknown> = {};
    if (given) {
      out = given;
    } else {
      if (scopes.length) {
        out.scopes = scopes;
      }
      const access = this.gnapAccess(body);
      if (access.audiences.length) {
        out.audiences = access.audiences;
      } else if (audience && body.audience !== undefined) {
        const listed = this.scopeList(body.audience);
        if (listed.length) {
          out.audiences = listed;
        }
      }
    }
    log.debug("Leaving AgentExchange.requestedOf().");
    return out;
  }

  /**
   * GNAP rights. The request's `access` is the ask. The existing
   * token's access is the ask only when the request did not send one.
   *
   * @param body - the caller's object
   * @returns the actions and the locations
   */
  private gnapAccess(body: Record<string, unknown>):
      { scopes: string[]; audiences: string[] } {
    log.debug("Entering AgentExchange.gnapAccess().");
    let list: unknown[] = [];
    if (Array.isArray(body.access)) {
      list = body.access;
    } else {
      const existing = this.record(body.existing_access_token);
      if (existing && Array.isArray(existing.access)) {
        list = existing.access;
      }
    }
    const scopes: string[] = [];
    const audiences: string[] = [];
    let i = 0;
    while (i < list.length) {
      const item = this.record(list[i]) || {};
      this.addAll(scopes, this.scopeList(item.actions));
      this.addAll(audiences, this.scopeList(item.locations));
      i += 1;
    }
    log.debug("Leaving AgentExchange.gnapAccess().");
    return { scopes: scopes, audiences: audiences };
  }

  /**
   * Appends the strings of `extra` that `into` does not already hold.
   *
   * @param into - the list being built
   * @param extra - the new strings
   */
  private addAll(into: string[], extra: string[]): void {
    log.debug("Entering AgentExchange.addAll().");
    let i = 0;
    while (i < extra.length) {
      if (into.indexOf(extra[i]) < 0) {
        into.push(extra[i]);
      }
      i += 1;
    }
    log.debug("Leaving AgentExchange.addAll().");
  }

  /**
   * A scope list. An array is its strings. A string is the
   * whitespace-separated scopes, which is how a grant names one
   * scope or several.
   *
   * @param value - the requested scope
   * @returns the scopes
   */
  private scopeList(value: unknown): string[] {
    log.debug("Entering AgentExchange.scopeList().");
    let out: string[] = [];
    if (Array.isArray(value)) {
      let i = 0;
      while (i < value.length) {
        const item = this.text(value[i]);
        if (item && out.indexOf(item) < 0) {
          out.push(item);
        }
        i += 1;
      }
    } else {
      const text = this.text(value);
      if (text) {
        const parts = text.split(/\s+/);
        let i = 0;
        while (i < parts.length) {
          if (parts[i] && out.indexOf(parts[i]) < 0) {
            out.push(parts[i]);
          }
          i += 1;
        }
      }
    }
    log.debug("Leaving AgentExchange.scopeList(). " + out.length);
    return out;
  }

  /**
   * The first string in a string or a list.
   *
   * @param value - the caller's field
   * @returns the text, or ''
   */
  private firstText(value: unknown): string {
    log.debug("Entering AgentExchange.firstText().");
    let out = '';
    if (Array.isArray(value)) {
      let i = 0;
      while (i < value.length && !out) {
        out = this.text(value[i]);
        i += 1;
      }
    } else {
      out = this.text(value);
    }
    log.debug("Leaving AgentExchange.firstText().");
    return out;
  }

  /**
   * A subject or an actor as a string or as `{ sub, kind }`.
   *
   * @param value - the caller's field
   * @returns the sub and the kind
   */
  private named(value: unknown): Named {
    log.debug("Entering AgentExchange.named().");
    const body = this.record(value);
    let named: Named = { sub: '', kind: '' };
    if (body) {
      named = {
        sub: this.text(body.sub || body.subject || body.id),
        kind: this.text(body.kind || body.type)
      };
    } else {
      named = { sub: this.text(value), kind: '' };
    }
    log.debug("Leaving AgentExchange.named().");
    return named;
  }

  /**
   * Whether the relationship was made under another one.
   *
   * @param relationship - the caller's relationship
   * @returns true when it names a parent
   */
  private below(relationship: unknown): boolean {
    log.debug("Entering AgentExchange.below().");
    const body = this.record(relationship);
    const out = !!(body && this.text(body.parent));
    log.debug("Leaving AgentExchange.below().");
    return out;
  }

  /**
   * The relationship's id. `relationshipId` is the same field.
   * Anything else is unnamed.
   *
   * @param relationship - the caller's relationship
   * @returns the id, or ''
   */
  private relId(relationship: unknown): string {
    log.debug("Entering AgentExchange.relId().");
    const body = this.record(relationship);
    let id = '';
    if (body) {
      id = this.text(body.id || body.relationshipId);
    }
    log.debug("Leaving AgentExchange.relId().");
    return id;
  }

  /**
   * `urn:uuid:` with a real id, or a DN whose parent RDN is the
   * single pair `ou=agents`. A client urn is not an agent. An OU
   * whose value only contains "agents" is not `ou=agents`.
   *
   * @param value - a trimmed identity
   * @returns true when this is an agent form
   */
  private isAgent(value: string): boolean {
    log.debug("Entering AgentExchange.isAgent().");
    let agent = false;
    if (value && value.toLowerCase().indexOf(CLIENT_URN) !== 0) {
      if (this.urnBody(value)) {
        agent = true;
      } else if (this.parentOu(value) === 'agents') {
        agent = true;
      }
    }
    log.debug("Leaving AgentExchange.isAgent(). " + agent);
    return agent;
  }

  /**
   * The id carried by `urn:uuid:`, or empty.
   *
   * @param value - a trimmed identity
   * @returns the id, or ''
   */
  private urnBody(value: string): string {
    log.debug("Entering AgentExchange.urnBody().");
    let id = '';
    if (value.length > URN_PREFIX.length &&
        value.slice(0, URN_PREFIX.length).toLowerCase() === URN_PREFIX) {
      id = value.slice(URN_PREFIX.length).trim();
    }
    log.debug("Leaving AgentExchange.urnBody().");
    return id;
  }

  /**
   * Whether two identities are the same agent. The urn id is compared
   * folded. A DN is not folded into a urn here; the projection does
   * that when it accepts.
   *
   * @param left - one identity
   * @param right - the other
   * @returns true when they are the same text or the same urn
   */
  private same(left: string, right: string): boolean {
    log.debug("Entering AgentExchange.same().");
    let alike = left === right;
    const a = this.urnBody(left);
    const b = this.urnBody(right);
    if (!alike && a && b && a.toLowerCase() === b.toLowerCase()) {
      alike = true;
    }
    log.debug("Leaving AgentExchange.same(). " + alike);
    return alike;
  }

  /**
   * The agent subjects of a recorded chain, outer first. The walk
   * does not choose a presenter.
   *
   * @param value - the chain
   * @returns the agent subs
   */
  private agentSubs(value: unknown): string[] {
    log.debug("Entering AgentExchange.agentSubs().");
    const out: string[] = [];
    this.collectSubs(value, out);
    log.debug("Leaving AgentExchange.agentSubs(). " + out.length);
    return out;
  }

  /**
   * Collects agent subs. A subject that is not an agent form is
   * skipped, and the nested `act` is still walked.
   *
   * @param value - the chain or one entry
   * @param out - the subs already collected
   */
  private collectSubs(value: unknown, out: string[]): void {
    log.debug("Entering AgentExchange.collectSubs().");
    const body = this.record(value);
    if (body) {
      const sub = this.text(body.sub);
      if (sub && this.isAgent(sub)) {
        out.push(sub);
      }
      if (body.act !== undefined) {
        this.collectSubs(body.act, out);
      }
    }
    log.debug("Leaving AgentExchange.collectSubs().");
  }

  /**
   * The chain reduced to `sub` and nested `act`. Anything else the
   * token carried is not put on the result.
   *
   * @param value - the chain
   * @returns the copy, or null
   */
  private cleanAct(value: unknown): ActNode | null {
    log.debug("Entering AgentExchange.cleanAct().");
    const body = this.record(value);
    let out: ActNode | null = null;
    if (body) {
      const sub = this.text(body.sub);
      if (sub) {
        out = { sub: sub };
        const inner = this.cleanAct(body.act);
        if (inner) {
          out.act = inner;
        }
      }
    }
    log.debug("Leaving AgentExchange.cleanAct().");
    return out;
  }

  /**
   * The OU of the parent RDN, folded, or empty when this is not a DN
   * with a single OU parent. A backslash keeps the next character, so
   * a comma in a value is not a separator.
   *
   * @param dn - a distinguished name
   * @returns the parent OU, or ''
   */
  private parentOu(dn: string): string {
    log.debug("Entering AgentExchange.parentOu().");
    const rdns = this.splitMark(dn, ',');
    let ou = '';
    if (rdns.length >= 2) {
      const parts = this.splitMark(rdns[1], '+');
      if (parts.length === 1) {
        const at = parts[0].indexOf('=');
        if (at > 0) {
          const attribute = parts[0].slice(0, at).trim().toLowerCase();
          const value = this.unescape(parts[0].slice(at + 1).trim())
            .trim().toLowerCase();
          if (attribute === 'ou') {
            ou = value;
          }
        }
      }
    }
    log.debug("Leaving AgentExchange.parentOu().");
    return ou;
  }

  /**
   * One escape keeps the next character with the current piece.
   *
   * @param text - the distinguished name or one RDN
   * @param mark - the separator
   * @returns the pieces
   */
  private splitMark(text: string, mark: string): string[] {
    log.debug("Entering AgentExchange.splitMark().");
    const out: string[] = [];
    let current = '';
    let i = 0;
    while (i < text.length) {
      const ch = text.charAt(i);
      if (ch === '\\' && i + 1 < text.length) {
        current += ch + text.charAt(i + 1);
        i += 2;
      } else if (ch === mark) {
        const trimmed = current.trim();
        if (trimmed) {
          out.push(trimmed);
        }
        current = '';
        i += 1;
      } else {
        current += ch;
        i += 1;
      }
    }
    const tail = current.trim();
    if (tail) {
      out.push(tail);
    }
    log.debug("Leaving AgentExchange.splitMark(). " + out.length);
    return out;
  }

  /**
   * RFC 4514's backslash as the escape.
   *
   * @param value - one RDN value, still escaped
   * @returns the value
   */
  private unescape(value: string): string {
    log.debug("Entering AgentExchange.unescape().");
    const out = value.replace(/\\(.)/g, '$1');
    log.debug("Leaving AgentExchange.unescape().");
    return out;
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    log.debug("Entering AgentExchange.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentExchange.text().");
    return out;
  }

  /**
   * The argument as a record. An array is not one.
   *
   * @param input - the caller's argument
   * @returns the record, or null
   */
  private record(input: unknown): Record<string, unknown> | null {
    log.debug("Entering AgentExchange.record().");
    let out: Record<string, unknown> | null = null;
    if (input && typeof input === 'object' && !Array.isArray(input)) {
      out = input as Record<string, unknown>;
    }
    log.debug("Leaving AgentExchange.record().");
    return out;
  }
}

const agentExchange = new AgentExchange();

export = agentExchange;
