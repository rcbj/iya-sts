// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: continuation_policy.ts
//
// ---------------------------------------------------------------------------
// WHAT AN ADMINISTRATOR WRITES ABOUT IDENTITY CONTINUATION (#3513,
// draft-mcguinness-oauth-id-continuation-assertion-02), under the reserved
// member `continuation` of two records.
//
// AT THE IDENTITY PROVIDER, on the record of one Resource Authorization
// Server (`identity_assertion_targets.ts`). It says what may follow an
// ID-JAG issued for that server, and its absence is that nothing may:
//
//   actors      the clients here that may continue
//   audiences   the servers they may continue to
//   scopes      the most a later ID-JAG may ask for; left out, any
//   resources   the same for `resource`
//   attesters   [{ issuer, jwksUri, jwks, actorIssuers }]: who may say that
//               the server accepted an ID-JAG. The server itself is one only
//               where it is named here, with its keys: their address, or the
//               key set itself, as a platform's registration takes either.
//               `actorIssuers` are
//               the namespaces it may name an actor in, this issuer when
//               left out (section 9.4)
//   clients     the clients whose first ID-JAG may begin a chain; left out,
//               any that may have one
//   anchors     what a chain may hang on: `session`, `grant`, or both
//   identities  [{ client, iss, sub }]: a client's canonical identity where
//               it is not this issuer and its client id (section 5.5.2)
//
// AT THE RESOURCE AUTHORIZATION SERVER, on its row for a trusted issuer
// (`trusted_issuers.ts`). Its presence makes an accepted ID-JAG eligible:
//
//   identities  as above: what the issuer calls a client of this server
//   lifetime    how long an assertion lives, in seconds
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import OauthOidcProperties = require('./properties');

type Json = any;

const { log } = helpers;

const ANCHORS = ['session', 'grant'];
const LISTS = ['actors', 'audiences', 'scopes', 'resources', 'clients',
  'anchors'];
const ISSUER = LISTS.concat(['attesters', 'identities']);
const SERVER = ['identities', 'lifetime'];

/**
 * Checks the two records, and reads an actor's name from either.
 */
class ContinuationPolicy {
  // A non-empty text with no space in it.
  private static text(value: unknown): boolean {
    log.debug("Entering ContinuationPolicy.text().");
    const ok = typeof value === 'string' && /^\S+$/.test(value) &&
      value.length <= OauthOidcProperties.RESOURCE_TEXT_MAX;
    log.debug("Leaving ContinuationPolicy.text(). " + ok);
    return ok;
  }

  private static list(value: unknown, each: (one: Json) => boolean): boolean {
    log.debug("Entering ContinuationPolicy.list().");
    const ok = Array.isArray(value) && value.length > 0 &&
      value.length <= OauthOidcProperties.TARGET_CLIENTS_MAX &&
      value.every(each);
    log.debug("Leaving ContinuationPolicy.list(). " + ok);
    return ok;
  }

  // An object of only those members.
  // An attester's keys: where they are, or the set itself, and not both.
  private static keys(one: Json): boolean {
    log.debug("Entering ContinuationPolicy.keys().");
    let ok = false;
    if (one.jwks === undefined) {
      ok = /^https?:\/\/\S+$/i.test(String(one.jwksUri || '')) &&
        ContinuationPolicy.text(one.jwksUri);
    } else if (one.jwksUri === undefined && one.jwks &&
        typeof one.jwks === 'object' && Array.isArray(one.jwks.keys) &&
        one.jwks.keys.length) {
      ok = !require('../common/truststores').Truststores.keySetProblem(
        { jwks: JSON.stringify(one.jwks), jwksUri: '' }, false);
    }
    log.debug("Leaving ContinuationPolicy.keys(). " + ok);
    return ok;
  }

  private static only(value: Json, members: string[]): boolean {
    log.debug("Entering ContinuationPolicy.only().");
    const ok = !!value && typeof value === 'object' &&
      !Array.isArray(value) && Object.keys(value).every(function (key) {
      return members.indexOf(key) >= 0;
    });
    log.debug("Leaving ContinuationPolicy.only(). " + ok);
    return ok;
  }

  private static identities(value: unknown): boolean {
    log.debug("Entering ContinuationPolicy.identities().");
    const ok = value === undefined || (ContinuationPolicy.list(value,
      function (one: Json): boolean {
        return ContinuationPolicy.only(one, ['client', 'iss', 'sub']) &&
          ['client', 'iss', 'sub'].every(function (key): boolean {
            return ContinuationPolicy.text(one[key]);
          });
      }) && new Set((value as Json[]).map((one: Json) => one.client))
      .size === (value as Json[]).length);
    log.debug("Leaving ContinuationPolicy.identities(). " + ok);
    return ok;
  }

  /**
   * Why the identity provider's record cannot be stored.
   *
   * @param value - the member
   * @returns the sentence, or ''
   */
  static issuerProblem(value: Json): string {
    log.debug("Entering ContinuationPolicy.issuerProblem().");
    const applications = require('../common/applications');
    const P = value;
    const wrong = ContinuationPolicy.only(P, ISSUER)
      ? LISTS.filter(function (key): boolean {
        return P[key] !== undefined &&
          !ContinuationPolicy.list(P[key], ContinuationPolicy.text);
      })[0] : 'It';
    let why = '';
    if (wrong === 'It') {
      why = 'continuation is an object with ' + ISSUER.join(', ') + '.';
    } else if (wrong || !P.actors || !P.audiences) {
      why = 'continuation.' + (wrong || (P.actors ? 'audiences'
        : 'actors')) + ' is a list of at least one value with no space in ' +
        'it.';
    } else if (P.audiences.some((one: string) =>
      applications.identityAssertionAudienceProblem(one))) {
      why = 'continuation.audiences are issuer identifiers.';
    } else if (P.anchors && !P.anchors.every((one: string) =>
      ANCHORS.indexOf(one) >= 0)) {
      why = 'continuation.anchors holds session, grant or both.';
    } else if (!ContinuationPolicy.identities(P.identities)) {
      why = 'continuation.identities is a list of { client, iss, sub }, ' +
        'naming each client once.';
    } else if (!ContinuationPolicy.list(P.attesters, function (one: Json) {
      return ContinuationPolicy.only(one, ['issuer', 'jwksUri', 'jwks',
        'actorIssuers']) && ContinuationPolicy.text(one.issuer) &&
        ContinuationPolicy.keys(one) &&
        (one.actorIssuers === undefined || ContinuationPolicy.list(
          one.actorIssuers, ContinuationPolicy.text));
    }) || new Set(P.attesters.map((one: Json) => one.issuer)).size !==
      P.attesters.length) {
      why = 'continuation.attesters is a list of { issuer, jwksUri }, or ' +
        '{ issuer, jwks } with the public keys themselves, with an ' +
        'optional actorIssuers, naming each issuer once.';
    }
    log.debug("Leaving ContinuationPolicy.issuerProblem(). " + why);
    return why;
  }

  /**
   * Whether the Resource Authorization Server's record can be stored.
   *
   * @param value - the member
   * @returns true when it can
   */
  static serverAccepts(value: Json): boolean {
    log.debug("Entering ContinuationPolicy.serverAccepts().");
    const ok = ContinuationPolicy.only(value, SERVER) &&
      ContinuationPolicy.identities(value.identities) &&
      (value.lifetime === undefined || (Number.isInteger(value.lifetime) &&
        value.lifetime >= 1 &&
        value.lifetime <= OauthOidcProperties.CONTINUATION_LIFE_S));
    log.debug("Leaving ContinuationPolicy.serverAccepts(). " + ok);
    return ok;
  }

  /**
   * A client's canonical actor identity.
   *
   * @param record - either record, or null
   * @param clientId - the authenticated client
   * @param issuer - the identity provider's issuer
   * @returns `{ iss, sub }`
   */
  static identity(record: Json, clientId: string, issuer: string):
      { iss: string, sub: string } {
    log.debug("Entering ContinuationPolicy.identity().");
    const row = ((record && record.identities) || [])
      .filter(function (one: Json): boolean {
        return one.client === clientId;
      })[0];
    log.debug("Leaving ContinuationPolicy.identity(). " + !!row);
    return row ? { iss: row.iss, sub: row.sub }
      : { iss: issuer, sub: clientId };
  }
}

export = ContinuationPolicy;
