// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: continuation_assertion_issuer.ts
//
// ---------------------------------------------------------------------------
// THE SERVER THAT ACCEPTED AN ID-JAG SAYS SO (#3513,
// draft-mcguinness-oauth-id-continuation-assertion-02 sections 5.2 to 5.4):
// a Resource Authorization Server that is its own Continuation Assertion
// Issuer. The identity provider's half is `identity_continuation.ts`.
//
//   1. ACCEPTING (`bound()`). The handle of an accepted ID-JAG goes on the
//      register row of the access token issued for it, in the write that
//      records the token, so there is never one without the other. Whether
//      work may go on from it is this server's own word: the row of the
//      trusted issuer has a `continuation` member, or it does not.
//   2. ATTESTING (`issue()`). An API of this server's that was called with
//      that token exchanges it for the assertion. The handle comes off the
//      row. The caller chooses which token to present and nothing else.
//
// WHAT IS ASKED AGAIN EACH TIME is whether the token still stands
// (`token_standing.ts`: revoked, the delegation, the account, the session)
// and whether the row still allows it, so withdrawing either stops the next
// assertion and not only the next token.
//
// A TRANSACTION TOKEN CARRIES THE HANDLE INSIDE THIS TRUST DOMAIN, in
// `tctx.identity_continuation`, put there by this service from the row of the
// token it was made from. The workload that may present one is the last one
// it was issued to. It is compared with the row again here.
//
// A library: it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import realms = require('../common/realms');
import OauthOidcProperties = require('./properties');
import authorizationServers = require('./authorization_servers');
import ContinuationPolicy = require('./continuation_policy');
import IdentityContinuation = require('./identity_continuation');
import TrustedIssuers = require('./trusted_issuers');

type Json = any;

/** What the row of an access token keeps of the ID-JAG it was issued for. */
interface Binding {
  iss: string;
  handle: string;
  tenant: string;
  jkt: string;
  eligible: boolean;
}

interface Refused {
  ok: false;
  code: string;
  error: string;
  sentence: string;
  status: number;
}

const { log } = helpers;

const ACCESS_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const TXN_TYPE = 'urn:ietf:params:oauth:token-type:txn_token';
// Section 4, rule 2: 128 bits at the least, and 256 characters at the most.
const HANDLE = /^[A-Za-z0-9_-]{22,256}$/;

/**
 * Binds the handle of an accepted ID-JAG, and attests the acceptance.
 */
class ContinuationAssertionIssuer {
  /** The grant profile a server that binds the handle advertises. */
  static readonly PROFILE =
    'urn:ietf:params:oauth:grant-profile:id-jag-continuation';

  /**
   * What the access token's row keeps of an accepted ID-JAG.
   *
   * @param resourceAs - the server's configuration, or null
   * @param claims - the verified claims of the ID-JAG
   * @param tenant - the issuer's tenant, or nothing
   * @returns the binding, or undefined where there is nothing to bind
   */
  static bound(resourceAs: Json, claims: Json, tenant?: unknown):
      Binding | undefined {
    log.debug("Entering ContinuationAssertionIssuer.bound().");
    const handle = claims.identity_continuation_handle;
    if (!resourceAs || !IdentityContinuation.enabled() ||
        typeof handle !== 'string' || !HANDLE.test(handle)) {
      log.debug("Leaving ContinuationAssertionIssuer.bound(). None.");
      return undefined;
    }
    const row = TrustedIssuers.row(resourceAs, claims.iss);
    log.debug("Leaving ContinuationAssertionIssuer.bound().");
    return { iss: claims.iss, handle: handle, tenant: String(tenant || ''),
             jkt: String((claims.cnf && claims.cnf.jkt) || ''),
             eligible: !!(row && row.continuation) };
  }

  /**
   * The binding a token's row keeps. A token issued for one transaction is
   * for that operation at that service, so no work goes on from it.
   *
   * @param binding - what `bound()` answered, or the row it was made from
   * @param details - the token's `authorization_details`
   * @returns the binding, or null for none
   */
  static kept(binding: Json, details: unknown): Binding | null {
    log.debug("Entering ContinuationAssertionIssuer.kept().");
    const one = !!binding && require('../common/agent_approvals')
      .carriesTransaction(details);
    log.debug("Leaving ContinuationAssertionIssuer.kept(). " + !one);
    return one ? Object.assign({}, binding, { eligible: false })
      : binding || null;
  }

  /**
   * What a Transaction Token made from an access token carries.
   *
   * @param binding - the binding on the access token's row, or nothing
   * @returns the member, or undefined for none
   */
  static carried(binding: Json): Json | undefined {
    log.debug("Entering ContinuationAssertionIssuer.carried().");
    const goes = !!binding && binding.eligible === true &&
      IdentityContinuation.enabled();
    log.debug("Leaving ContinuationAssertionIssuer.carried(). " + goes);
    return goes ? Object.assign({ iss: binding.iss, handle: binding.handle },
      binding.tenant ? { tenant: binding.tenant } : {}) : undefined;
  }

  private static refusal(code: string, error: string, sentence: string,
      status: number = HttpStatus.BAD_REQUEST): Refused {
    log.debug("Entering ContinuationAssertionIssuer.refusal(). " + code);
    log.debug("Leaving ContinuationAssertionIssuer.refusal().");
    return { ok: false, code: code, error: error, sentence: sentence,
             status: status };
  }

  // One sentence for every way a token is not one to continue from.
  private static unacceptable(): Refused {
    log.debug("Entering ContinuationAssertionIssuer.unacceptable().");
    log.debug("Leaving ContinuationAssertionIssuer.unacceptable().");
    return ContinuationAssertionIssuer.refusal('STS-AGENT-0964',
      'invalid_request', 'The subject_token is not one from which this ' +
      'client can continue the work.');
  }

  /**
   * Whether a request asks for an Identity Continuation Assertion, while the
   * profile is on.
   *
   * @param body - the request's parameters
   * @returns true when it does
   */
  static isAsked(body: Json): boolean {
    log.debug("Entering ContinuationAssertionIssuer.isAsked().");
    const asked = String((body && body.requested_token_type) || '')
      .trim() === IdentityContinuation.TYPE && IdentityContinuation.enabled();
    log.debug("Leaving ContinuationAssertionIssuer.isAsked(). " + asked);
    return asked;
  }

  // The access token as its own claims, or null. `opaque` answers for a
  // token that is a reference.
  private static accessToken(input: Json, clientId: string): Json | null {
    log.debug("Entering ContinuationAssertionIssuer.accessToken().");
    const token = String(input.subjectToken || '');
    let read: Json = null;
    try {
      const held = require('./opaque_access_token').lookup(token);
      read = held.kind === 'active' ? held.claims
        : (held.kind === 'inactive' ? null
          : helpers.verifyOwnJws(token, { clockTolerance: 0 }));
      if (held.kind !== 'active' && read &&
          input.tokenKind(token, read) !== 'access_token') {
        read = null;
      }
    } catch (e) {
      log.debug("Caught in ContinuationAssertionIssuer.accessToken(): " +
        ((e && (e as Error).message) || e));
      read = null;
    }
    // Section 5.4.3: for an API this client operates. The client it was
    // issued to is not one unless it is also the API.
    const applications = require('../common/applications');
    const operates = !!read && [].concat(read.aud || []).map(String)
      .some(function (one: string): boolean {
        const entry = applications.forAudience(one);
        return one === clientId || (!!entry &&
          [].concat((entry.fields || {}).oauthClientId || []).map(String)
            .indexOf(clientId) >= 0);
      });
    log.debug("Leaving ContinuationAssertionIssuer.accessToken(). " +
              operates);
    return operates && read.iss === input.issuer ? read : null;
  }

  // What the Transaction Token was made from, in the claims a token has.
  private static transaction(input: Json, clientId: string):
      { standing: Json, exp: number, handle: string } | null {
    log.debug("Entering ContinuationAssertionIssuer.transaction().");
    let held: Json = null;
    try {
      held = helpers.verifyOwnJws(String(input.subjectToken || ''), {
        transactionToken: true, clockTolerance: 0, issuer: input.issuer,
        audience: input.issuer });
    } catch (e) {
      log.debug("Caught in ContinuationAssertionIssuer.transaction(): " +
        ((e && (e as Error).message) || e));
      held = null;
    }
    const about = (held && held.tctx) || {};
    const carried = about.identity_continuation || {};
    if (!held || held.req_wl !== clientId || !about.subject_token ||
        !carried.handle) {
      log.debug("Leaving ContinuationAssertionIssuer.transaction(). No.");
      return null;
    }
    // When the access token it was made from was issued, which is what that
    // token's client is held to (#3426). Not known counts as before any end.
    const record = require('../common/admin_stats')
      .tokenRecordOf(String(about.subject_token));
    log.debug("Leaving ContinuationAssertionIssuer.transaction().");
    return { exp: held.exp, handle: String(carried.handle), standing: {
      jti: String(about.subject_token), sub: held.sub,
      client_id: String((held.rctx || {}).client || ''),
      origin_at: Number(record && record.issuedAt) || 0,
      // And the clients it descends from, in whichever form it lists them.
      sts_origin_clients: held.sts_origin_clients, sts_oc: held.sts_oc,
      sts_agent: about.agent, relationshipId: about.delegation,
      sessionId: about.session } };
  }

  // Section 5.4.1's request, before anything is read.
  private static asked(input: Json): Refused | null {
    log.debug("Entering ContinuationAssertionIssuer.asked().");
    const type = String(input.subjectTokenType || '');
    let out: Refused | null = null;
    if (!input.resourceAs) {
      out = ContinuationAssertionIssuer.refusal('STS-AGENT-0965',
        'unauthorized_client', 'This authorization server accepts no ' +
        'identity assertions, so it has nothing to attest.');
    } else if (input.clientAuthenticated !== true || !input.clientId) {
      out = ContinuationAssertionIssuer.refusal('STS-AGENT-0900',
        'invalid_client', 'The client that asks for an Identity ' +
        'Continuation Assertion has to authenticate.',
        HttpStatus.UNAUTHORIZED);
    } else if ((input.sent || []).length || input.repeated) {
      out = ContinuationAssertionIssuer.refusal('STS-AGENT-0964',
        'invalid_request', (input.repeated || input.sent[0]) + ' may not ' +
        'be sent ' + (input.repeated ? 'more than once.' : 'here. The ' +
        'target and the scope are chosen at the identity provider.'));
    } else if (type !== ACCESS_TYPE && type !== TXN_TYPE) {
      out = ContinuationAssertionIssuer.refusal('STS-AGENT-0964',
        'invalid_request', 'The subject_token has to be the access token ' +
        'or the Transaction Token of the call that is continued.');
    } else if (!input.dpopJkt) {
      out = ContinuationAssertionIssuer.refusal('STS-AGENT-0966',
        'invalid_dpop_proof', 'The request has to carry a DPoP proof from ' +
        'the key the assertion will be bound to.');
    }
    log.debug("Leaving ContinuationAssertionIssuer.asked(). " + !out);
    return out;
  }

  /**
   * One Identity Continuation Assertion, or a refusal.
   *
   * @param input - `issuer`, this server's; `resourceAs`, its configuration;
   *   `clientId` and `clientAuthenticated`; `subjectToken` and
   *   `subjectTokenType`; `sent`, the names of parameters that were sent and
   *   may not be; `repeated`, one that was sent more than once; `dpopJkt`;
   *   `algorithm`; and `tokenKind(token, claims)`
   * @returns the token response, or a refusal
   */
  static issue(input: Json): { ok: true, response: Json } | Refused {
    log.debug("Entering ContinuationAssertionIssuer.issue().");
    let out: { ok: true, response: Json } | Refused;
    try {
      out = ContinuationAssertionIssuer.asked(input) ||
        ContinuationAssertionIssuer.attested(input);
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0962') + 'identity continuation: ' +
        'an assertion could not be judged: ' +
        ((e && (e as Error).message) || e));
      out = ContinuationAssertionIssuer.refusal('STS-AGENT-0962',
        'temporarily_unavailable', 'The request could not be judged. Try ' +
        'again.', HttpStatus.SERVICE_UNAVAILABLE);
    }
    log.debug("Leaving ContinuationAssertionIssuer.issue(). " + out.ok);
    return out;
  }

  private static attested(input: Json):
      { ok: true, response: Json } | Refused {
    log.debug("Entering ContinuationAssertionIssuer.attested().");
    const clientId = String(input.clientId);
    const passed = String(input.subjectTokenType) === TXN_TYPE
      ? ContinuationAssertionIssuer.transaction(input, clientId) : null;
    const token = String(input.subjectTokenType) === ACCESS_TYPE
      ? ContinuationAssertionIssuer.accessToken(input, clientId) : null;
    const standing = passed ? passed.standing : token;
    const binding: Binding | null = standing && standing.jti
      ? require('../common/admin_stats').restsOnOrThrow(standing.jti)
        .continuation : null;
    const row = binding ? TrustedIssuers.row(input.resourceAs, binding.iss)
      : null;
    if (!binding || binding.eligible !== true || !row || !row.continuation ||
        (passed && passed.handle !== binding.handle)) {
      log.debug("Leaving ContinuationAssertionIssuer.attested(). Not bound.");
      return ContinuationAssertionIssuer.unacceptable();
    }
    const fallen = require('../common/token_standing')
      .refusal(standing, realms.currentId());
    if (fallen === 'unreadable') {
      // error-code: none — answered as STS-AGENT-0962 by issue()
      throw new Error('what the token stands on could not be read');
    }
    const now = Math.floor(Date.now() / 1000);
    const life = Math.min(Number(row.continuation.lifetime ||
      OauthOidcProperties.CONTINUATION_LIFE_S),
    Number(passed ? passed.exp : token.exp) - now);
    if (fallen || !(life >= 1)) {
      log.debug("Leaving ContinuationAssertionIssuer.attested(). " + fallen);
      return ContinuationAssertionIssuer.unacceptable();
    }
    const actor = ContinuationPolicy.identity(row.continuation, clientId,
                                              binding.iss);
    // certificate-header: none — an assertion is verified against this
    // server's JWKS by `kid`, and names no certificate.
    const signed = helpers.signJwt({ iss: input.issuer, aud: binding.iss,
      identity_continuation_handle: binding.handle,
      act: { iss: actor.iss, sub: actor.sub },
      cnf: { jkt: input.dpopJkt }, iat: now, nbf: now, exp: now + life,
      jti: stsCrypto.randomUuid() }, {
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
      client_id: clientId
    }, { algorithm: input.algorithm,
         header: { typ: IdentityContinuation.TYP } });
    log.debug("Leaving ContinuationAssertionIssuer.attested(). Issued.");
    return { ok: true, response: { access_token: signed,
      issued_token_type: IdentityContinuation.TYPE, token_type: 'N_A',
      identity_continuation_authorization_server: binding.iss,
      expires_in: life } };
  }

  /**
   * The grant profiles this adds to a server's metadata (section 7.2).
   *
   * @param profileId - the server's profile
   * @returns the profile, or none
   */
  static profiles(profileId: unknown): string[] {
    log.debug("Entering ContinuationAssertionIssuer.profiles().");
    const on = IdentityContinuation.enabled() &&
      authorizationServers.isResourceAuthorization(profileId);
    log.debug("Leaving ContinuationAssertionIssuer.profiles(). " + on);
    return on ? [ContinuationAssertionIssuer.PROFILE] : [];
  }
}

export = ContinuationAssertionIssuer;
