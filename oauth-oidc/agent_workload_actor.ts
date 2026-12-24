// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_workload_actor.ts
//
// ---------------------------------------------------------------------------
// AN AGENT'S WORKLOAD IDENTITY AT A TOKEN EXCHANGE (#3028).
//
// An agent that authenticated as its own OAuth client may send the JWT-SVID
// of the workload it runs as in RFC 8693's `actor_token`. The SVID says which
// WORKLOAD is calling, and nothing else:
//
//   * IT DOES NOT SELECT THE AGENT. The authenticated client does. The SPIFFE
//     ID has to be an active credential of that same agent, so the SVID of
//     another agent's workload is refused rather than followed.
//   * IT IS NOT AUTHORITY. The exchange goes on exactly as it does with no
//     actor_token: with no delegation, nothing is issued.
//
// SPIFFE has no revocation of an SVID. What is revoked is the credential the
// agent records, which is read here at every exchange.
//
// An SVID is not spent by use: it is short-lived, it is addressed to this
// authorization server, and it is presented beside the client's own
// authentication, without which it is worth nothing here.
//
// Another client's SVID, and any other JWT, is not this file's: the endpoint
// treats those as it always did.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import audit = require('../common/audit');
import realms = require('../common/realms');

type Json = any;

const { log } = helpers;

const NOT_VERIFIED = 'The actor_token is a JWT-SVID that did not verify.';
const NOT_BOUND = 'The actor_token names a workload that is not an active ' +
  'credential of this agent.';

/**
 * Decides whether a JWT-SVID sent as an actor token is the calling agent's.
 */
class AgentWorkloadActor {
  /**
   * The SPIFFE ID a token claims to be about, read without verifying, or
   * empty. It only chooses this path.
   *
   * @param token - the actor token
   * @returns the claimed SPIFFE ID, or ''
   */
  static claimed(token: string): string {
    log.debug("Entering AgentWorkloadActor.claimed().");
    let sub = '';
    try {
      const claims = helpers.jsonFromB64u(String(token).split('.')[1]);
      sub = String((claims && claims.sub) || '');
    } catch (e) {
      log.debug("Caught in AgentWorkloadActor.claimed(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentWorkloadActor.claimed().");
    return /^spiffe:\/\//i.test(sub) ? sub : '';
  }

  /**
   * Checks an agent's JWT-SVID, in the ambient realm.
   *
   * @param input - `token`, `agentId` (the agent whose client
   *   authenticated), `clientId`, and `audiences`, any one of which the
   *   SVID must be addressed to
   * @returns `refused`, null when it is the agent's own workload, and that
   *   `workload`: its SPIFFE ID and when the SVID runs out
   */
  static async check(input: { token: string, agentId: string,
      clientId: string, audiences: string[] }):
      Promise<{ refused: { code: string, sentence: string } | null,
                workload: { spiffeId: string, expiresAt: number } | null }> {
    log.debug("Entering AgentWorkloadActor.check().");
    let refused: Json = { code: 'STS-AGENT-0374', sentence: NOT_VERIFIED };
    let spiffeId = '';
    let until = 0;
    try {
      const ca = require('../spiffe/spiffe_ca');
      let checked: Json = null;
      for (const audience of input.audiences) {
        checked = await ca.validateJwtSvid(input.token, audience,
          { realm: realms.currentId() });
        if (checked && checked.ok === true) {
          break;
        }
      }
      if (checked && checked.ok === true) {
        spiffeId = String(checked.spiffeId);
        until = Number(checked.claims.exp) * 1000;
        const bound = require('../common/agents')
          .workload(input.agentId, spiffeId);
        refused = bound && bound.ok === true ? null :
          { code: 'STS-AGENT-0375', sentence: NOT_BOUND };
      }
    } catch (e) {
      // The trust domain or the register could not be asked: refused, with
      // whichever of the two sentences was being decided.
      log.debug("Caught in AgentWorkloadActor.check(): " +
        ((e && (e as Error).message) || e));
      refused = spiffeId ? { code: 'STS-AGENT-0375', sentence: NOT_BOUND } :
        refused;
    }
    AgentWorkloadActor.note(input, spiffeId, refused);
    log.debug("Leaving AgentWorkloadActor.check(). " +
      (refused ? refused.code : 'Bound.'));
    return { refused: refused, workload: refused ? null
      : { spiffeId: spiffeId, expiresAt: until } };
  }

  /**
   * One audit row per presentation. An unverified SPIFFE ID is not named.
   *
   * @param input - what was presented
   * @param spiffeId - the verified SPIFFE ID, or empty
   * @param refused - the refusal, or null
   */
  private static note(input: Json, spiffeId: string, refused: Json): void {
    log.debug("Entering AgentWorkloadActor.note().");
    try {
      audit.audit({
        protocol: 'OAuth 2.0',
        channel: 'https',
        action: refused ? 'agent.workload.refused' : 'agent.workload',
        outcome: refused ? 'refused' : 'success',
        // error-code: none — the refusal's own code, or none
        errorCode: refused ? refused.code : undefined,
        actor: input.clientId,
        target: input.agentId,
        summary: refused ? refused.sentence : 'workload ' + spiffeId,
        detail: spiffeId ? { spiffeId: spiffeId } : {}
      });
    } catch (e) {
      log.debug("Caught in AgentWorkloadActor.note(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentWorkloadActor.note().");
  }
}

export = AgentWorkloadActor;
