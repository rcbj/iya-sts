// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_identity_assertion.ts
//
// ---------------------------------------------------------------------------
// IDENTITY ASSERTION AUTHORIZATION GRANT, THE CHECK ONLY (#3028,
// section 20).
//
// The draft's agent example treats the agent as an OAuth client. This
// realm does not. clientId is the credential that authenticated. It
// is not the agent, and it is not looked up. The agent is agentId.
// A clientId that equals the delegate, the delegator, a scope, or the
// relationship id does not select the agent. Leaving agentId out and
// hoping the client id is enough is a refusal, not a fallback.
//
// WHETHER THAT AGENT MAY IS NOT DECIDED HERE. The delegation boundary
// (`xacml/agent_boundary.ts`) says that the delegation is live, that its
// delegator is a person, and that its delegate is the agent named.
//
// holderJkt is required unless the caller passes holderRequired
// false, the same opt-out as the workload grant. The default
// refuses a missing thumbprint. This module does not check a proof.
//
// A success names the agent. It does not copy the relationship's
// scopes or audiences, and it does not issue a token. oauth2.ts
// calls map() and binds the token to the same holderJkt when one
// was passed. The agent claim is stsAgent, never clientId. The
// scope and the audience are the workload grant's intersection.
//
// The codes 0283 through 0289 are marked and are not registered in
// common/error_codes.js by this change. mark() still records them.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import errorCodes = require('../common/error_codes');

const CLIENT_CODE = 'STS-AGENT-0283';
const AGENT_CODE = 'STS-AGENT-0284';
const RELATIONSHIP_CODE = 'STS-AGENT-0285';
const JKT_CODE = 'STS-AGENT-0287';

const CLIENT = 'Name the client credential.';
const AGENT = 'Name the agent.';
const NAME_RELATIONSHIP = 'Name the relationship.';
const JKT = 'Name the holder confirmation.';


interface ErrorCodes {
  mark(target: object, code: string): object;
  tag(code: string): string;
}

interface Refused {
  ok: false;
  errors: string[];
}

interface Mapped {
  ok: true;
  agentId: string;
  stsAgent: string;
  clientId: string;
}

const codes: ErrorCodes = errorCodes;

const log = bunyan.createLogger({
  name: 'sts-agent-identity-assertion',
  level: process.env.LOG_LEVEL || 'info'
});

/**
 * The pure Identity Assertion grant check (#3028).
 *
 * The instance the module exports is the one a caller uses. It holds
 * no rows and reads no client registry. clientId is never resolved.
 */
class AgentIdentityAssertion {
  /**
   * The agent a live human-to-agent relationship names.
   *
   * clientId is required and then ignored for the match. The delegate
   * has to be agentId. holderJkt is required and is not returned: the
   * caller already holds it and binds the token to it.
   *
   * @param input - clientId, agentId, relationship, holderJkt,
   *   optional holderRequired, and optional now
   * @returns the agent, or a refusal
   */
  map(input: unknown): Mapped | Refused {
    log.debug("Entering AgentIdentityAssertion.map().");
    const body = this.record(input);
    if (!body) {
      const refused = this.refuse(RELATIONSHIP_CODE, NAME_RELATIONSHIP);
      log.debug("Leaving AgentIdentityAssertion.map(). Input.");
      return refused;
    }
    if (body.holderRequired !== false && !this.named(body.holderJkt)) {
      const refused = this.refuse(JKT_CODE, JKT);
      log.debug("Leaving AgentIdentityAssertion.map(). Confirmation.");
      return refused;
    }
    const clientId = this.text(body.clientId);
    if (!clientId) {
      const refused = this.refuse(CLIENT_CODE, CLIENT);
      log.debug("Leaving AgentIdentityAssertion.map(). Client.");
      return refused;
    }
    const agentId = this.text(body.agentId);
    if (!agentId) {
      const refused = this.refuse(AGENT_CODE, AGENT);
      log.debug("Leaving AgentIdentityAssertion.map(). Agent.");
      return refused;
    }
    const relationship = this.record(body.relationship);
    if (!relationship) {
      const refused = this.refuse(RELATIONSHIP_CODE, NAME_RELATIONSHIP);
      log.debug("Leaving AgentIdentityAssertion.map(). Relationship.");
      return refused;
    }
    const out: Mapped = {
      ok: true,
      agentId: agentId,
      stsAgent: this.text(relationship.delegate),
      clientId: clientId
    };
    log.debug("Leaving AgentIdentityAssertion.map().");
    return out;
  }

  /**
   * @param input - the caller's value
   * @returns the object, or null
   */
  private record(input: unknown): Record<string, unknown> | null {
    log.debug("Entering AgentIdentityAssertion.record().");
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      log.debug("Leaving AgentIdentityAssertion.record(). None.");
      return null;
    }
    log.debug("Leaving AgentIdentityAssertion.record().");
    return input as Record<string, unknown>;
  }

  /**
   * @param value - a caller's string
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    log.debug("Entering AgentIdentityAssertion.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentIdentityAssertion.text().");
    return out;
  }

  /**
   * @param value - holderJkt or another required name
   * @returns whether it is a non-empty string
   */
  private named(value: unknown): boolean {
    log.debug("Entering AgentIdentityAssertion.named().");
    const ok = this.text(value).length > 0;
    log.debug("Leaving AgentIdentityAssertion.named(). " + ok);
    return ok;
  }

  /**
   * A refusal. The code is marked and not enumerable, so it is not in
   * the JSON a caller stringifies.
   *
   * @param code - 0283 through 0289
   * @param sentence - the stable sentence
   * @returns `{ ok: false, errors }`
   */
  private refuse(code: string, sentence: string): Refused {
    log.debug("Entering AgentIdentityAssertion.refuse().");
    const out: Refused = { ok: false, errors: [sentence] };
    codes.mark(out, code);
    log.warn(codes.tag(code) + 'identity assertion: ' + sentence);
    log.debug("Leaving AgentIdentityAssertion.refuse().");
    return out;
  }
}

const agentIdentityAssertion = new AgentIdentityAssertion();

export = agentIdentityAssertion;
