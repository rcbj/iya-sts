// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dpop_assertion_grant.ts
//
// ---------------------------------------------------------------------------
// THE JWT DPoP GRANT (#3513, draft-parecki-oauth-jwt-dpop-grant-02): RFC
// 7523's grant for an assertion that names a DPoP key in `cnf.jkt`.
//
// A server that does not know about the key would take such an assertion as a
// bearer one and answer whoever holds a copy. The separate grant type stops
// that: a client says it is presenting a bound assertion, and a server that
// has never heard of the type refuses. It works only if a server that HAS
// heard of it refuses a bound assertion under the old one, so both ways are
// refused here.
//
// The assertion is read before anybody has verified it. Nothing is believed
// from that reading: it can only refuse, and `assertion_grant.js` or
// `agent_platform_grant.ts` verifies the signature and the key afterwards.
// Refusing first is also what keeps a wrong proof from spending the
// assertion's `jti`.
//
// A WORKLOAD GRANT IS TAKEN UNDER EITHER (#3517). Its own draft names the
// bearer grant and no other, and `agent_platform_grant.ts` holds one that
// names a key to that key whichever it came under.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import AgentAssertion = require('./agent_assertion');

type Json = any;

const { log } = helpers;

/**
 * Which of the two JWT grants an assertion is presented under.
 */
class DpopAssertionGrant {
  /** The grant type a request names. */
  static readonly GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-dpop';

  // The key the assertion says it is bound to, or ''. One that is encrypted,
  // or is no JWT, says nothing here.
  private static keyNamed(assertion: string): string {
    log.debug("Entering DpopAssertionGrant.keyNamed().");
    let jkt: unknown = '';
    const parts = assertion.split('.');
    if (parts.length === 3) {
      try {
        const claims: Json = helpers.jsonFromB64u(parts[1]);
        jkt = claims && claims.cnf && claims.cnf.jkt;
      } catch (e) {
        log.debug("Caught in DpopAssertionGrant.keyNamed(): " +
                  ((e && (e as Error).message) || e));
        jkt = '';
      }
    }
    log.debug("Leaving DpopAssertionGrant.keyNamed(). " + !!jkt);
    return typeof jkt === 'string' ? jkt : '';
  }

  /**
   * Why the grant type is not the one this assertion is presented under.
   *
   * @param grant - the request's grant_type, either JWT grant
   * @param assertion - the assertion
   * @param proven - the thumbprint of the verified DPoP proof's key, or ''
   * @returns the refusal, or null
   */
  static refusal(grant: string, assertion: string, proven: string):
      { code: string, error: string, sentence: string } | null {
    log.debug("Entering DpopAssertionGrant.refusal().");
    const named = DpopAssertionGrant.keyNamed(assertion);
    let out: { code: string, error: string, sentence: string } | null = null;
    if (grant !== DpopAssertionGrant.GRANT_TYPE) {
      out = named && AgentAssertion.kindIn(assertion) !== 'wag' ? { code: 'STS-AGENT-0947', error: 'invalid_grant',
        sentence: 'The assertion is bound to a DPoP key, so it is presented ' +
          'with grant_type=' + DpopAssertionGrant.GRANT_TYPE + '.' } : null;
    } else if (!proven) {
      out = { code: 'STS-AGENT-0945', error: 'invalid_dpop_proof',
        sentence: 'This grant needs a DPoP proof from the key the assertion ' +
          'is bound to.' };
    } else if (named !== proven) {
      out = { code: 'STS-AGENT-0946', error: 'invalid_grant',
        sentence: 'The assertion is not bound to the key of the request\'s ' +
          'DPoP proof.' };
    }
    log.debug("Leaving DpopAssertionGrant.refusal(). " + (out ? out.code : ''));
    return out;
  }
}

export = DpopAssertionGrant;
