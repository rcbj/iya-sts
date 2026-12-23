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
// **AN EXECUTION SESSION THIS PROCESS DOES NOT HOLD IS NOT A REFUSAL.** The
// session store is one process's memory (`common/agent_sessions.ts`), so a
// session opened by another worker cannot be told from one that never was.
// One held here and ended refuses.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');

type Json = any;

const { log } = helpers;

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
   *   and where they were kept `agentId` and `sessionId`; and `renews`,
   *   the scopes and the audiences or resources the renewal would carry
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
   * The checks, in order; the first refusal is the answer.
   *
   * @param bound - as `refusal()`'s
   * @param clientIds - as `refusal()`'s
   * @returns the store's own refusal, or null
   */
  private static decide(bound: Json, clientIds: string[]): Json {
    log.debug("Entering AgentRenewal.decide().");
    const agents = require('../common/agents');
    const delegations = require('../common/agent_delegations');
    const relationshipId = String(bound.relationshipId || '');
    if (!relationshipId) {
      log.debug("Leaving AgentRenewal.decide(). Not named.");
      return AgentRenewal.outside();
    }
    const stored = delegations.read(relationshipId);
    if (!stored || stored.ok !== true) {
      log.debug("Leaving AgentRenewal.decide(). No relationship.");
      return stored || AgentRenewal.outside();
    }
    const row = stored.relationship;
    const live = delegations.live(row.delegator, row.delegate);
    if (!live || live.ok !== true) {
      log.debug("Leaving AgentRenewal.decide(). Not live.");
      return live || AgentRenewal.outside();
    }
    // The agent is the relationship's delegate. Named as well, it must be
    // that one.
    const party = delegations.AgentDelegations.party;
    const agentId = String(bound.agentId || row.delegate || '');
    const named = party(agentId);
    const delegate = party(row.delegate);
    if (live.relationship.id !== row.id || !named || !delegate ||
        named.identity !== delegate.identity) {
      log.debug("Leaving AgentRenewal.decide(). Another relationship.");
      return AgentRenewal.outside();
    }
    if (AgentRenewal.lost(bound.renews, row, live.relationship)) {
      log.debug("Leaving AgentRenewal.decide(). No longer held.");
      return AgentRenewal.outside();
    }
    // An approval is spent by one transaction, and a renewal has none.
    if (require('../common/agent_approvals').requiresApproval(row)) {
      log.debug("Leaving AgentRenewal.decide(). An approval.");
      return AgentRenewal.outside();
    }
    const client = AgentRenewal.clientRefusal(named.identity, clientIds);
    if (client) {
      log.debug("Leaving AgentRenewal.decide(). The client.");
      return client;
    }
    const held = AgentRenewal.holdRefusal(agentId, clientIds) ||
      agents.issuanceRefusal(agentId, live.relationship);
    if (held) {
      log.debug("Leaving AgentRenewal.decide(). Held or not active.");
      return held;
    }
    const session = bound.sessionId
      ? require('../common/agent_sessions').get(bound.sessionId) : null;
    if (session && session.ok === true && session.session.live !== true) {
      log.debug("Leaving AgentRenewal.decide(). The session ended.");
      return AgentRenewal.outside();
    }
    log.debug("Leaving AgentRenewal.decide().");
    return null;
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
   * The restriction hold, on the one host bound to the client. No host, or
   * two, is the check with none, which refuses.
   *
   * @param agentId - the agent
   * @param clientIds - the client's names
   * @returns the refusal, or null
   */
  private static holdRefusal(agentId: string, clientIds: string[]): Json {
    log.debug("Entering AgentRenewal.holdRefusal().");
    const hosts = require('../common/agent_hosts');
    const holds = require('../common/agent_holds');
    let hostId = '';
    clientIds.forEach(function (name) {
      hostId = hostId || String(hosts.hostForClient(name) || '');
    });
    const checked = holds.check(hostId
      ? { agentId: agentId, hostId: hostId, hosts: [{ id: hostId }] }
      : { agentId: agentId });
    log.debug("Leaving AgentRenewal.holdRefusal().");
    return checked && checked.ok === true ? null
      : (checked || AgentRenewal.outside());
  }
}

export = AgentRenewal;
