// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_renewal.ts
//
// ---------------------------------------------------------------------------
// A CREDENTIAL AN AGENT RENEWS IS DECIDED AGAIN (#3028).
//
// A refresh token and a GNAP rotation mint a new access token from what an
// earlier request was granted, with no subject token, no actor and no act
// chain to project. So the relationship that request stood on is what is read
// again, by its id: it must still be live and name the same agent, the agent
// and every agent above it must be active or restricted, no restriction hold
// may be in place, and the client renewing must not have become another
// agent's. The execution session the token was issued under must not have
// been ended.
//
// It reads the stores and nothing the request says. It never widens: the
// caller renews at most what the credential already carries.
//
// `ended()` ASKS THE SAME OF A TOKEN SOMEBODY PRESENTS: introspection, the
// WS-Trust Validate operation and an exchange of the token itself. A token
// outlives what it was issued on by up to its own lifetime, so every use
// reads the delegation, the agent and the execution session again. It
// leaves out what is about renewing: the client, an approval that was
// spent, and a restriction hold, which stops new tokens. A token with none
// of its scopes left has ended too, and `scopeNow()` is what is left of one
// that has some: a person who loses the role behind a scope takes it from
// their agents' tokens at once.
//
// `personRefusal()` IS THE FIRST QUESTION OF A PERSON'S OWN GRANT to an
// agent's client (rcbj, 2026-12-23): is there a live delegation from them to
// it. It is asked as soon as the person is known, before consent is drawn,
// and again where the token is issued.
//
// A session nobody holds is one that ended and was swept, or was never
// opened here. Both refuse.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');

type Json = any;

const { log } = helpers;

const NO_ROOT = 'The delegation does not say whom the agent acts for.';

const UNDELEGATED = 'This client is an agent\'s own. It may act for a ' +
  'person only on a delegation from that person.';

const OUTSIDE = 'The delegation this token was issued on no longer covers ' +
  'its renewal.';

/**
 * Decides whether an agent's credential may be renewed.
 */
class AgentRenewal {
  /**
   * The refusal of one renewal, or null when it may proceed. A store that
   * cannot be read refuses.
   *
   * @param bound - what the credential was issued on: `relationshipId`,
   *   and where they were kept `agentId` and `sessionId`; `renews`, the
   *   scopes and the audiences or resources the renewal would carry; and
   *   `spends`, true where the caller settles an approval next
   * @param clientIds - the names of the client renewing, its own first
   * @returns `{ code, sentence }`, or null
   */
  static refusal(bound: Json, clientIds: string[]):
      { code: string, sentence: string } | null {
    log.debug("Entering AgentRenewal.refusal().");
    let refused: Json = null;
    try {
      refused = AgentRenewal.decide(bound || {}, clientIds);
    } catch (e) {
      log.debug("Caught in AgentRenewal.refusal(): " +
        ((e && (e as Error).message) || e));
      refused = AgentRenewal.outside();
    }
    if (!refused) {
      log.debug("Leaving AgentRenewal.refusal(). Renewed.");
      return null;
    }
    const out = {
      code: String(errorCodes.codeOf(refused) || 'STS-AGENT-0352'),
      sentence: String((refused.errors && refused.errors[0]) || OUTSIDE)
    };
    log.debug("Leaving AgentRenewal.refusal(). " + out.code);
    return out;
  }

  /**
   * Why an agent's token is no longer good, or null while it is. A token
   * that names neither a relationship nor an execution session is not an
   * agent's, and null is its answer. A store that cannot be read refuses.
   *
   * @param claims - the verified token's claims: `relationshipId`,
   *   `sessionId`, and `sts_agent` where it carries one
   * @returns the code to record, or null
   */
  static ended(claims: Json): string | null {
    log.debug("Entering AgentRenewal.ended().");
    const body = claims || {};
    const relationshipId = String(body.relationshipId || '');
    const sessionId = String(body.sessionId || '');
    if (!relationshipId && !sessionId) {
      log.debug("Leaving AgentRenewal.ended(). Not an agent's.");
      return null;
    }
    let refused: Json = null;
    try {
      const standing = AgentRenewal.standing({
        relationshipId: relationshipId,
        sessionId: sessionId,
        agentId: body.sts_agent
      });
      refused = standing.refused;
      if (!refused && AgentRenewal.emptied(body, standing.relationship)) {
        refused = AgentRenewal.outside();
      }
    } catch (e) {
      log.debug("Caught in AgentRenewal.ended(): " +
        ((e && (e as Error).message) || e));
      refused = AgentRenewal.outside();
    }
    log.debug("Leaving AgentRenewal.ended(). " + !!refused);
    return refused ? 'STS-AGENT-0395' : null;
  }

  /**
   * Whether the delegator has lost all of what a token is for: every scope
   * it carries, or every API of the delegation it is addressed to.
   *
   * @param claims - the token's claims, or a GNAP token's record
   * @param row - its relationship as it may be used now
   * @returns whether nothing is left of it
   */
  private static emptied(claims: Json, row: Json): boolean {
    log.debug("Entering AgentRenewal.emptied().");
    const targets = [].concat(claims.aud || [], ...[].concat(
      claims.access || []).map(function (right: Json): Json {
        return (right && right.locations) || [];
      })).map(String);
    const granted = require('../common/agent_delegations').read(row.id);
    const out = !granted || granted.ok !== true ||
      (!!claims.scope && !AgentRenewal.within(claims, row).length) ||
      (AgentRenewal.lost({ targets: targets }, granted.relationship, row) &&
        !targets.some(function (one: string): boolean {
          return row.audiences.indexOf(one) >= 0 ||
            row.resources.indexOf(one) >= 0;
        }));
    log.debug("Leaving AgentRenewal.emptied(). " + out);
    return out;
  }

  /**
   * The scopes an agent's token still has: those its delegation passes on
   * now. A delegation that cannot be read passes nothing on. Any other
   * token has what it was issued with.
   *
   * @param claims - the verified token's claims
   * @returns the scope claim as it stands now
   */
  static scopeNow(claims: Json): string {
    log.debug("Entering AgentRenewal.scopeNow().");
    let out = String((claims && claims.scope) || '');
    if (out && claims.relationshipId) {
      const row = AgentRenewal.liveRow(String(claims.relationshipId));
      out = row ? AgentRenewal.within(claims, row).join(' ') : '';
    }
    log.debug("Leaving AgentRenewal.scopeNow().");
    return out;
  }

  /**
   * The scopes a delegation passes on now, for a GNAP token, whose rights
   * are not a scope claim.
   *
   * @param relationshipId - the relationship the token was issued on
   * @returns the scopes, or none
   */
  static scopesOf(relationshipId: string): string[] {
    log.debug("Entering AgentRenewal.scopesOf().");
    const row = AgentRenewal.liveRow(relationshipId);
    const out = row ? row.scopes.map(String) : [];
    log.debug("Leaving AgentRenewal.scopesOf(). " + out.length);
    return out;
  }

  /**
   * A relationship as it may be used now, or null.
   *
   * @param relationshipId - its id
   * @returns the relationship, or null when it is not live or not readable
   */
  private static liveRow(relationshipId: string): Json {
    log.debug("Entering AgentRenewal.liveRow().");
    let row: Json = null;
    try {
      const live = require('../common/agent_delegations')
        .liveById(relationshipId);
      row = live && live.ok === true ? live.relationship : null;
    } catch (e) {
      log.debug("Caught in AgentRenewal.liveRow(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentRenewal.liveRow(). " + !!row);
    return row;
  }

  /**
   * A token's scopes that a relationship passes on. A permission is on a
   * token for its one API by its bare name, and on the relationship by its
   * identifier, so that spelling counts where the token is for that API.
   *
   * @param claims - the token's `scope` and `aud`
   * @param row - the relationship as it may be used now
   * @returns the scopes that are left
   */
  private static within(claims: Json, row: Json): string[] {
    log.debug("Entering AgentRenewal.within().");
    const held = row.scopes.map(String);
    const audiences = [].concat(claims.aud || []).map(String);
    const applications = require('../common/applications');
    const names = held.map(function (one: string): string {
      const found = applications.forPermission(one);
      return found && audiences.indexOf(String(found.baseUri)) >= 0
        ? String(found.name) : '';
    });
    const out = String(claims.scope).split(/\s+/).filter(
      function (one: string): boolean {
        return !!one && (held.indexOf(one) >= 0 || names.indexOf(one) >= 0);
      });
    log.debug("Leaving AgentRenewal.within(). " + out.length);
    return out;
  }

  /**
   * Why a person may not sign in to, or approve, this client, or null. An
   * ordinary client is never refused. An agent's needs a live delegation
   * from this person to that agent, and a register that cannot be read
   * refuses.
   *
   * @param clientId - the client the request names
   * @param username - the person
   * @returns `{ code, sentence }`, or null
   */
  static personRefusal(clientId: string, username: string):
      { code: string, sentence: string } | null {
    log.debug("Entering AgentRenewal.personRefusal().");
    let allowed = false;
    try {
      const owner = require('../common/agents').agentForOauthClient(clientId);
      allowed = !!owner && owner.ok === true && !owner.agentId;
      if (!allowed && owner && owner.agentId && username) {
        const person = require('../common/delegation_policy')
          .canonicalParty(username, false);
        const hop = person ? require('../common/agent_delegations')
          .live(String(person), String(owner.agentId)) : null;
        allowed = !!hop && hop.ok === true;
      }
    } catch (e) {
      log.debug("Caught in AgentRenewal.personRefusal(): " +
        ((e && (e as Error).message) || e));
      allowed = false;
    }
    log.debug("Leaving AgentRenewal.personRefusal(). " + allowed);
    return allowed ? null : { code: 'STS-AGENT-0398', sentence: UNDELEGATED };
  }

  /**
   * Whether a renewal carries something the delegator has lost since the
   * relationship was granted: stored on it, and not in what it passes on
   * now. A role taken off the delegator narrows a renewal as it narrows an
   * exchange.
   *
   * @param renews - the scopes and targets the renewal would carry
   * @param stored - the relationship as it was granted
   * @param live - the relationship as it may be used now
   * @returns whether one of them is lost
   */
  private static lost(renews: Json, stored: Json, live: Json): boolean {
    log.debug("Entering AgentRenewal.lost().");
    const asked = renews || {};
    const gone = function (carried: Json, list: string): boolean {
      return [].concat(carried || []).some(function (one: string): boolean {
        return stored[list].indexOf(one) >= 0 && live[list].indexOf(one) < 0;
      });
    };
    const out = gone(asked.scopes, 'scopes') ||
      gone(asked.targets, 'audiences') || gone(asked.targets, 'resources');
    log.debug("Leaving AgentRenewal.lost(). " + out);
    return out;
  }

  /**
   * A renewal the delegation does not cover, as the stores mark a refusal.
   *
   * @returns the refusal
   */
  private static outside(): Json {
    log.debug("Entering AgentRenewal.outside().");
    const out = errorCodes.mark({ ok: false, errors: [OUTSIDE] },
      'STS-AGENT-0352');
    log.debug("Leaving AgentRenewal.outside().");
    return out;
  }

  /**
   * Whether what a credential rests on is still there: the relationship by
   * its id, the agent it names, everybody above that agent, and the
   * execution session.
   *
   * @param bound - `relationshipId`, `sessionId` and `agentId`
   * @returns the refusal or null, with the relationship and the agent
   */
  private static standing(bound: Json):
      { refused: Json, relationship: Json, identity: string,
        agentId: string } {
    log.debug("Entering AgentRenewal.standing().");
    const delegations = require('../common/agent_delegations');
    const out = { refused: null as Json, relationship: null as Json,
                  identity: '', agentId: '' };
    const live = bound.relationshipId
      ? delegations.liveById(String(bound.relationshipId)) : null;
    if (!live || live.ok !== true) {
      out.refused = live || AgentRenewal.outside();
      log.debug("Leaving AgentRenewal.standing(). Not live.");
      return out;
    }
    // The agent is the relationship's delegate. Named as well, it must be
    // that one.
    const party = delegations.AgentDelegations.party;
    const row = live.relationship;
    out.relationship = row;
    out.agentId = String(bound.agentId || row.delegate || '');
    const named = party(out.agentId);
    const delegate = party(row.delegate);
    if (!named || !delegate || named.identity !== delegate.identity) {
      out.refused = AgentRenewal.outside();
      log.debug("Leaving AgentRenewal.standing(). Another agent.");
      return out;
    }
    out.identity = named.identity;
    out.refused = require('../common/agents').issuanceRefusal(out.agentId,
      row);
    if (!out.refused && bound.sessionId) {
      const held = require('../common/agent_sessions').get(bound.sessionId);
      if (held.ok !== true || held.session.live !== true ||
          held.session.delegationId !== row.id) {
        out.refused = AgentRenewal.outside();
      }
    }
    log.debug("Leaving AgentRenewal.standing(). " + !out.refused);
    return out;
  }

  /**
   * The checks, in order; the first refusal is the answer.
   *
   * @param bound - as `refusal()`'s
   * @param clientIds - as `refusal()`'s
   * @returns the store's own refusal, or null
   */
  private static decide(bound: Json, clientIds: string[]): Json {
    log.debug("Entering AgentRenewal.decide().");
    const standing = AgentRenewal.standing(bound);
    if (!standing.relationship || !standing.identity) {
      log.debug("Leaving AgentRenewal.decide(). No relationship.");
      return standing.refused;
    }
    const granted = require('../common/agent_delegations').read(
      String(standing.relationship.id));
    if (!granted || granted.ok !== true || AgentRenewal.lost(bound.renews,
        granted.relationship, standing.relationship)) {
      log.debug("Leaving AgentRenewal.decide(). No longer held.");
      return AgentRenewal.outside();
    }
    // An approval is spent by one transaction, and a renewal has none. Where
    // the caller spends one next (`spends`), that is what decides.
    if (bound.spends !== true &&
        require('../common/agent_approvals').requiresApproval(
          standing.relationship)) {
      log.debug("Leaving AgentRenewal.decide(). An approval.");
      return AgentRenewal.outside();
    }
    const out = AgentRenewal.clientRefusal(standing.identity, clientIds) ||
      AgentRenewal.holdRefusal(standing.agentId, clientIds,
        String(standing.relationship.id)) ||
      standing.refused;
    log.debug("Leaving AgentRenewal.decide(). " + !out);
    return out;
  }

  /**
   * Whether a name the client goes by is blocked, or another agent's.
   *
   * @param identity - the agent the credential was issued to
   * @param clientIds - the client's names
   * @returns the refusal, or null
   */
  private static clientRefusal(identity: string, clientIds: string[]): Json {
    log.debug("Entering AgentRenewal.clientRefusal().");
    const agents = require('../common/agents');
    const delegations = require('../common/agent_delegations');
    for (const name of clientIds) {
      const blocked = agents.oauthClientBlock(name);
      if (blocked) {
        log.debug("Leaving AgentRenewal.clientRefusal(). Blocked.");
        return blocked;
      }
      const owner = agents.agentForOauthClient(name);
      const holder = owner && owner.agentId
        ? delegations.AgentDelegations.party(owner.agentId) : null;
      if (!owner || owner.ok !== true ||
          (holder && holder.identity !== identity)) {
        log.debug("Leaving AgentRenewal.clientRefusal(). Another agent's.");
        return AgentRenewal.outside();
      }
    }
    log.debug("Leaving AgentRenewal.clientRefusal(). None.");
    return null;
  }

  /**
   * The restriction hold, on the one host bound to the client.
   *
   * @param agentId - the agent
   * @param clientIds - the client's names
   * @param relationshipId - the relationship the credential rests on
   * @returns the refusal, or null
   */
  private static holdRefusal(agentId: string, clientIds: string[],
      relationshipId: string): Json {
    log.debug("Entering AgentRenewal.holdRefusal().");
    const hosts = require('../common/agent_hosts');
    let hostId = '';
    clientIds.forEach(function (name) {
      hostId = hostId || String(hosts.hostForClient(name) || '');
    });
    const out = AgentRenewal.hold(agentId, relationshipId, hostId);
    log.debug("Leaving AgentRenewal.holdRefusal().");
    return out;
  }

  /**
   * Who a relationship's chain begins with: the delegator of its first
   * link, whom every agent below acts for. It is read from the register,
   * link by link, and the whole chain has to be live.
   *
   * @param relationshipId - the relationship an agent acts on
   * @returns the delegator as the register names it, or '' when a link
   *   cannot be read or is not live
   */
  static root(relationshipId: string): string {
    log.debug("Entering AgentRenewal.root().");
    const delegations = require('../common/agent_delegations');
    const live = relationshipId ? delegations.liveById(relationshipId)
      : null;
    let row = live && live.ok === true ? live.relationship : null;
    // The register refuses a cycle; `seen` is what bounds a damaged one.
    const seen: string[] = [];
    while (row && row.parent) {
      seen.push(String(row.id));
      const above = seen.indexOf(String(row.parent)) < 0
        ? delegations.read(row.parent) : null;
      row = above && above.ok === true ? above.relationship : null;
    }
    const out = String((row && row.delegator) || '');
    log.debug("Leaving AgentRenewal.root(). " + !!out);
    return out;
  }

  /**
   * The restriction hold on an agent, asked by every door that issues to
   * one. A HOLD IS ON ONE PERSON'S AGENTS AT ONE HOST (rcbj, 2026-12-21),
   * so the check names the person at the root of the delegation chain. The
   * person comes from the register and never from the request. A chain that
   * does not say who that is refuses: the hold could be theirs.
   *
   * No host is the check with none, which refuses, and a host the store
   * does not return is that store's refusal.
   *
   * @param agentId - the agent
   * @param relationshipId - the relationship it acts on
   * @param hostId - the host bound to its client, or not one
   * @returns the refusal, or null
   */
  static hold(agentId: string, relationshipId: string,
      hostId: unknown): Json {
    log.debug("Entering AgentRenewal.hold().");
    const holds = require('../common/agent_holds');
    const named = typeof hostId === 'string' ? hostId.trim() : '';
    const got = named ? require('../common/agent_hosts').get(named) : null;
    const id = got && got.ok === true && got.host
      ? String(got.host.id || '') : '';
    let checked: Json = null;
    if (id) {
      const person = AgentRenewal.root(relationshipId);
      checked = person
        ? holds.check({ agentId: agentId, userId: person, hostId: id,
                        hosts: [{ id: id }] })
        : errorCodes.mark({ ok: false, errors: [NO_ROOT] },
                          'STS-AGENT-0397');
    } else {
      checked = got && got.ok !== true ? got
        : holds.check({ agentId: agentId });
    }
    const out = checked && checked.ok === true ? null
      : (checked || AgentRenewal.outside());
    log.debug("Leaving AgentRenewal.hold(). " + !out);
    return out;
  }
}

export = AgentRenewal;
