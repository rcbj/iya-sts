// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_assertion.ts
//
// ---------------------------------------------------------------------------
// AN ASSERTION REACHES AN AGENT ONLY AS THE KIND ITS HEADER DECLARES (#3028,
// section 20).
//
// Two kinds of assertion are about agents, and each says so in its JOSE
// `typ`: a Workload Authorization Grant (`oauth-wag+jwt`,
// draft-carleton-workload-authz-grant-02 section 5.1) and an Identity
// Assertion Authorization Grant (`oauth-id-jag+jwt`,
// draft-ietf-oauth-identity-assertion-authz-grant-06 section 3.1). A `typ` in
// the PAYLOAD is a claim like any other and declares nothing.
//
// Everything else, a plain RFC 7523 assertion and every SAML one, is about a
// PERSON. Its issuer was trusted to name people, so:
//
//   * IT NEVER NAMES A LOCAL AGENT. An agent from outside is an issuer AND a
//     subject (`Agents.pairRef()`); an identifier this realm assigned means
//     nothing in another issuer's mouth, wherever the assertion puts it.
//   * AN AGENT'S OWN CLIENT NEVER PRESENTS ONE: the policies are asked, and
//     their boundary lets an agent act for nobody by client credentials
//     only. What an agent may do for a person who signed in elsewhere is
//     an ID-JAG's, whose subject is not matched to a local person by name.
//
// The two are asked at the JWT and the SAML bearer grants and of both tokens
// of an RFC 8693 exchange. A register that cannot answer is a refusal.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');

type Json = any;

const { log } = helpers;

const KINDS: Record<string, string> = {
  'oauth-wag+jwt': 'wag',
  'oauth-id-jag+jwt': 'id-jag'
};

const TOKEN_TYPES = ['urn:ietf:params:oauth:token-type:wag',
  'urn:ietf:params:oauth:token-type:id-jag'];

const NAMES_AGENT = 'The assertion names an agent of this realm. An ' +
  'assertion that is not a workload authorization grant is about a person.';
const AGENT_CLIENT = 'An agent\'s own client may not present this ' +
  'assertion. An agent presents a workload authorization grant or an ' +
  'identity assertion authorization grant.';

/**
 * Which kind of agent assertion a header declares, and what an assertion of
 * any other kind may not do.
 */
class AgentAssertion {
  /**
   * The kind a JOSE `typ` declares. Media types are compared without case,
   * and `application/` may be left out (RFC 7515 section 4.1.9). Nothing
   * else is close enough.
   *
   * @param typ - the header's `typ`
   * @returns `wag`, `id-jag` or ''
   */
  static kindOf(typ: unknown): string {
    log.debug("Entering AgentAssertion.kindOf().");
    const text = typeof typ === 'string' ? typ.toLowerCase() : '';
    const name = text.indexOf('application/') === 0
      ? text.slice('application/'.length) : text;
    const kind = Object.prototype.hasOwnProperty.call(KINDS, name)
      ? KINDS[name] : '';
    log.debug("Leaving AgentAssertion.kindOf(). " + kind);
    return kind;
  }

  /**
   * Whether a signed token's own header declares either kind, read without
   * verifying. It believes nothing the token says: elsewhere it is a reason
   * to refuse, and at the token endpoint it sends the assertion to
   * `AgentPlatformGrant.redeem()`, which verifies it against a registration
   * and holds every scope to that. A grant that names no client is excused
   * from a client's permission check for that reason alone.
   *
   * @param token - the token, or anything else
   * @returns true for either kind
   */
  static declares(token: unknown): boolean {
    log.debug("Entering AgentAssertion.declares().");
    const kind = AgentAssertion.kindIn(token);
    log.debug("Leaving AgentAssertion.declares(). " + kind);
    return !!kind;
  }

  /**
   * The kind a signed token's own header declares, read without verifying,
   * as `declares()` reads it.
   *
   * @param token - the token, or anything else
   * @returns `wag`, `id-jag` or ''
   */
  static kindIn(token: unknown): string {
    log.debug("Entering AgentAssertion.kindIn().");
    let kind = '';
    try {
      const header = helpers.jsonFromB64u(String(token || '').split('.')[0]);
      kind = AgentAssertion.kindOf(header && header.typ);
    } catch (e) {
      // No JOSE header: a SAML assertion, a ticket or an opaque token.
      log.debug("Caught in AgentAssertion.kindIn(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentAssertion.kindIn(). " + kind);
    return kind;
  }

  /**
   * Whether an RFC 8693 `requested_token_type` is one of the two grants.
   * At a server that advertises issuance an identity assertion is issued by
   * `identity_assertion_issue.ts` and a workload grant by
   * `workload_grant_issue.ts`. Both are redeemed by
   * `agent_platform_grant.ts`.
   *
   * @param type - the token type asked for
   * @returns true for either
   */
  static isGrantType(type: unknown): boolean {
    log.debug("Entering AgentAssertion.isGrantType().");
    const out = TOKEN_TYPES.indexOf(String(type || '').trim()) >= 0;
    log.debug("Leaving AgentAssertion.isGrantType(). " + out);
    return out;
  }

  // Whether the policies let an agent's client present somebody else's
  // assertion. No delegation is behind one, so the boundary's `undelegated`
  // rule is the one that says no.
  private static permitted(agentId: string, clientId: string): boolean {
    log.debug("Entering AgentAssertion.permitted().");
    const verdicts = require('../xacml/agent_verdicts');
    const about = require('../common/agent_question').gather({
      agentId: agentId, clientIds: [clientId], door: 'oauth',
      grant: 'urn:ietf:params:oauth:grant-type:jwt-bearer' });
    const out = verdicts.ask({ action: verdicts.ACTION.ISSUE, about: about });
    // What it issues on is written down, as every issuance's is.
    if (out.ok === true) {
      require('../common/agent_issuance').recordIssued(about);
    }
    log.debug("Leaving AgentAssertion.permitted(). " + out.ok);
    return out.ok === true;
  }

  /**
   * Why an assertion of neither kind may not be used, or null.
   *
   * @param input - `clientId`, the authenticated client or ''; `issuer` and
   *   `subject`, the assertion's; and `act`, its actor claim
   * @returns `{ code, sentence }`, or null
   */
  static barred(input: Json): { code: string, sentence: string } | null {
    log.debug("Entering AgentAssertion.barred().");
    const parties: string[] = [];
    [input.subject, input.issuer].forEach(function (one: unknown): void {
      const text = String(one || '');
      // An agent's client may be named by its client id, bare.
      parties.push(text, 'urn:sts:client:' + text);
    });
    for (let act = input.act; act && typeof act === 'object';
      act = act.act) {
      parties.push(String(act.sub || ''));
    }
    let out: { code: string, sentence: string } | null = null;
    try {
      const agents = require('../common/agents');
      if (agents.actorIsAgent({ name: '', kind: '', sub: '', clientId: '',
        realm: require('../common/realms').currentId(),
        parties: parties })) {
        out = { code: 'STS-AGENT-0601', sentence: NAMES_AGENT };
      } else if (input.clientId) {
        const owner = agents.agentForOauthClient(String(input.clientId));
        if (!owner || owner.ok !== true || (owner.agentId &&
            !AgentAssertion.permitted(String(owner.agentId),
                                      String(input.clientId)))) {
          out = { code: 'STS-AGENT-0602', sentence: AGENT_CLIENT };
        }
      }
    } catch (e) {
      // Whether a party is an agent is not known, which is not "no".
      log.debug("Caught in AgentAssertion.barred(): " +
        ((e && (e as Error).message) || e));
      out = { code: 'STS-AGENT-0601', sentence: NAMES_AGENT };
    }
    if (out) {
      log.info(errorCodes.tag(out.code) + 'agent assertion: ' + out.sentence);
    }
    log.debug("Leaving AgentAssertion.barred(). " + !!out);
    return out;
  }
}

export = AgentAssertion;
