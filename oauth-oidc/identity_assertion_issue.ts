// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_assertion_issue.ts
//
// ---------------------------------------------------------------------------
// ISSUING AN IDENTITY ASSERTION (#3028, 2026-12-26).
//
// The identity provider's authorization server authenticates a person and
// may issue an ID-JAG. That issuance is not the decision to allow a
// downstream API. The Resource Authorization Server, whose issuer is the
// assertion's audience, makes that decision when the assertion is redeemed
// (`agent_platform_grant.ts`). This module only mints the assertion, and
// only at a server that advertises issuance. A named Resource Authorization
// Server redeems and does not issue; advertising issuance there would
// describe a server that is not there.
//
// The subject token is an ID Token this server issued, or a refresh token
// it issued to the same client (draft section 4.3.2 and 4.3.3). An access
// token is not an identity assertion. A SAML assertion is not accepted
// here. `sub` is copied: the draft's pairwise subject for the Resource
// Authorization Server is not computed.
// `client_id` is the authenticated client. The draft's out-of-band mapping
// from the identity provider's client to the Resource Authorization
// Server's client is not built; a redemption presents whatever `client_id`
// the assertion carries, and that client is registered in this realm.
// Mail, name and preferred_username are not copied. A mail address links
// nobody, and copying one into the assertion would invite a later reader
// to treat it as an identifier.
//
// Nothing here asks the policies, creates a delegation or shows consent,
// with one exception, below.
//
// ONE TRANSACTION MAY BE CARRIED (#3028, rcbj 2026-12-28). The draft lets
// an assertion carry `authorization_details` (section 3.1), which the
// identity provider processes on the exchange. Here that is ONE RFC 9396
// entry of type `agent_transaction`, asked for by an agent's own client,
// about an operation and a resource the person's delegation to that agent
// covers now (STS-AGENT-0909 to 0911 otherwise). Nobody is asked here:
// the person approves when the Resource Authorization Server redeems the
// assertion (`agent_platform_grant.ts`), because the approval is of the
// one token that server issues, in the agent's execution session, and
// that token does not exist until then. Checking the delegation first
// means an assertion that could never be approved is not signed.
//
// THE AUDIENCE IS AN AUTHORIZATION SERVER THE REALM KNOWS, ASKED FOR BY A
// CLIENT ALLOWED TO ASK FOR IT (2026-12-28). The draft leaves the choice of
// audience to the identity provider's policy, and an assertion is this
// realm's signed statement about a person, so it is made only for:
//   * ONE value naming one server. A value holding a comma or white space
//     is a list, not an issuer identifier, and is refused (STS-AGENT-0906),
//     whatever the rest of it names;
//   * a server the CLIENT'S OWN application lists in
//     `oauthIdentityAssertionAudience` (STS-AGENT-0908 otherwise): an
//     administrator's word, per client, which nothing a request sends can
//     add to. A client id, this realm's own issuer and a URL nobody wrote
//     there are refused by it;
//   * and, where that server is one of THIS PROCESS'S, of any realm, a
//     Resource Authorization Server that trusts the issuing server's
//     issuer (STS-AGENT-0907 otherwise), judged by its own realm's
//     configuration. A server here that would not redeem the assertion is
//     not its audience. Whose a server is is told by its path, relative to
//     a realm's prefix, never by the Host header the request came by
//     (`oauth2.ts`'s `identityAssertionServer()`). An outside server is
//     declared by being listed: there is nothing here to ask it.
// A refusal signs nothing, so no assertion and no jti is recorded.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
import OauthOidcProperties = require('./properties');
import authorizationServers = require('./authorization_servers');
import dpop = require('./dpop');
import refreshTokenCrypto = require('./refresh_token_crypto');
import TokenOrigins = require('./token_origins');

type Json = any;

interface Issued {
  ok: true;
  response: Json;
}

interface Refused {
  ok: false;
  code: string;
  error: string;
  sentence: string;
  status: number;
}

interface Opened {
  ok: true;
  claims: Json;
}

const { log } = helpers;

const ID_JAG_TYPE = 'urn:ietf:params:oauth:token-type:id-jag';
const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';
const REFRESH_TYPE = 'urn:ietf:params:oauth:token-type:refresh_token';
const ID_JAG_TYP = 'oauth-id-jag+jwt';

/**
 * Issues an identity assertion authorization grant at the identity
 * provider's authorization server.
 */
class IdentityAssertionIssue {
  /**
   * Issues one assertion, or refuses. It does not reject.
   *
   * @param input - `profileId`; `issuer`, this server's issuer identifier;
   *   `clientId` and whether it is `clientAuthenticated`; `audiences`, the
   *   token-exchange audience parameter; `resources` and `scope` as asked;
   *   `subjectToken` and `subjectTokenType`; `algorithm`;
   *   `permittedAudiences` and `serverOf`, which `targetRefusal()` reads;
   *   `details`, the request's authorization_details, or null
   * @returns the token response, or a refusal
   */
  static issue(input: Json): Issued | Refused {
    log.debug("Entering IdentityAssertionIssue.issue().");
    const made = IdentityAssertionIssue.mint(input || {});
    log.debug("Leaving IdentityAssertionIssue.issue(). " + made.ok);
    return made;
  }

  // The refusal, with the status the token endpoint answers.
  private static refusal(code: string, error: string, sentence: string,
      status: number = HttpStatus.BAD_REQUEST): Refused {
    log.debug("Entering IdentityAssertionIssue.refusal(). " + code);
    log.debug("Leaving IdentityAssertionIssue.refusal().");
    return { ok: false, code: code, error: error, sentence: sentence,
             status: status };
  }

  // Exactly one audience, or null.
  private static oneAudience(values: unknown): string | null {
    log.debug("Entering IdentityAssertionIssue.oneAudience().");
    const list = [].concat(values === undefined ? [] : values as Json)
      .map(function (one: unknown): string {
        return String(one || '').trim();
      }).filter(Boolean);
    const unique = Array.from(new Set(list));
    log.debug("Leaving IdentityAssertionIssue.oneAudience(). " +
              unique.length);
    return unique.length === 1 ? unique[0] : null;
  }

  /**
   * Why the one audience may not be this assertion's, or null when it may.
   *
   * @param audience - the one value the request named
   * @param input - `permittedAudiences`, what the client's application
   *   lists; `serverOf(audience)`, the server of this process the audience
   *   names (`{ trusts }`, whether it would redeem one from this issuer) or
   *   null for an outside one
   * @returns the refusal, or null
   */
  private static targetRefusal(audience: string, input: Json):
      Refused | null {
    log.debug("Entering IdentityAssertionIssue.targetRefusal().");
    const listOf = function (value: unknown): string[] {
      log.debug("Entering listOf().");
      const out = ([] as unknown[]).concat(value || []).map(function (one) {
        return String(one || '').trim();
      }).filter(Boolean);
      log.debug("Leaving listOf().");
      return out;
    };
    if (/[\s,]/.test(audience)) {
      log.debug("Leaving IdentityAssertionIssue.targetRefusal(). A list.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0906',
        'invalid_target',
        'The audience of an identity assertion is one authorization ' +
        'server\'s issuer identifier, and this value is a list.');
    }
    if (listOf(input.permittedAudiences).indexOf(audience) < 0) {
      log.debug("Leaving IdentityAssertionIssue.targetRefusal(). Not " +
                "allowed for this client.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0908',
        'invalid_target',
        'This client is not allowed an identity assertion for that ' +
        'authorization server.');
    }
    const own = typeof input.serverOf === 'function'
      ? input.serverOf(audience) : null;
    if (own && own.trusts !== true) {
      log.debug("Leaving IdentityAssertionIssue.targetRefusal(). A " +
                "server of this realm that does not redeem it.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0907',
        'invalid_target',
        'That authorization server of this realm does not accept identity ' +
        'assertions from this one.');
    }
    log.debug("Leaving IdentityAssertionIssue.targetRefusal(). Allowed.");
    return null;
  }

  // Whether the ID Token was issued to this client.
  private static hears(claims: Json, clientId: string): boolean {
    log.debug("Entering IdentityAssertionIssue.hears().");
    const list = [].concat(claims && claims.aud !== undefined
      ? claims.aud : []);
    const ok = list.indexOf(clientId) >= 0;
    log.debug("Leaving IdentityAssertionIssue.hears(). " + ok);
    return ok;
  }

  // Mint, or the refusal. `issue()` logs the outcome.
  private static mint(input: Json): Issued | Refused {
    log.debug("Entering IdentityAssertionIssue.mint().");
    if (!authorizationServers.issuesIdentityAssertion(input.profileId)) {
      log.debug("Leaving IdentityAssertionIssue.mint(). This server " +
                "redeems.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0603',
        'invalid_request',
        'This authorization server redeems an identity assertion and ' +
        'does not issue one.');
    }
    const clientId = String(input.clientId || '');
    if (input.clientAuthenticated !== true || !clientId) {
      log.debug("Leaving IdentityAssertionIssue.mint(). The client.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0900',
        'invalid_client',
        'The client that asks for an identity assertion has to ' +
        'authenticate.', HttpStatus.UNAUTHORIZED);
    }
    // The kind is refused before the audience is required. An exchange
    // that asks for an identity assertion and presents an access token
    // often names no audience, and the recorded failure is that the
    // access token is not an identity assertion.
    const kind = String(input.subjectTokenType || '');
    if (kind !== REFRESH_TYPE && kind !== ID_TOKEN_TYPE) {
      log.debug("Leaving IdentityAssertionIssue.mint(). Not an identity.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0902',
        'invalid_request',
        'The subject_token of an identity assertion has to be an ID ' +
        'Token or a refresh token. An access token is not an identity ' +
        'assertion.');
    }
    const audience = IdentityAssertionIssue.oneAudience(input.audiences);
    if (!audience) {
      log.debug("Leaving IdentityAssertionIssue.mint(). The audience.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0901',
        'invalid_target',
        'Name the one authorization server the identity assertion is ' +
        'for, in audience.');
    }
    const target = IdentityAssertionIssue.targetRefusal(audience, input);
    if (target) {
      log.debug("Leaving IdentityAssertionIssue.mint(). Not a server " +
                "this client may ask for.");
      return target;
    }
    const opened = IdentityAssertionIssue.subject(input, clientId,
      audience);
    if (opened.ok === false) {
      log.debug("Leaving IdentityAssertionIssue.mint(). The subject.");
      return opened;
    }
    const claims = opened.claims;
    const now = Math.floor(Date.now() / 1000);
    const left = typeof claims.exp === 'number'
      ? claims.exp - now : OauthOidcProperties.ID_JAG_LIFE_S;
    const life = Math.min(OauthOidcProperties.ID_JAG_LIFE_S, left);
    if (!(life >= 1)) {
      log.debug("Leaving IdentityAssertionIssue.mint(). Expired.");
      const refresh = String(input.subjectTokenType || '') ===
        REFRESH_TYPE;
      return refresh
        ? IdentityAssertionIssue.refusal('STS-OAUTH-0213',
          'invalid_grant',
          'The refresh token is expired, so no identity assertion is ' +
          'issued from it.')
        : IdentityAssertionIssue.refusal('STS-AGENT-0902',
          'invalid_request',
          'The ID Token is expired, so no identity assertion is issued ' +
          'from it.');
    }
    // A resource names an application, and that application is issued
    // only by the authorization server it maps to. The audience of this
    // assertion is that server's issuer, which is not the server issuing
    // the assertion. No resource leaves this as it was.
    const mapped = IdentityAssertionIssue.resourceMapping(input, audience);
    if (mapped) {
      log.debug("Leaving IdentityAssertionIssue.mint(). The mapping.");
      return mapped;
    }
    const transaction = IdentityAssertionIssue.transactionOf(input,
      claims, clientId);
    if (transaction && transaction.ok === false) {
      log.debug("Leaving IdentityAssertionIssue.mint(). The transaction.");
      return transaction;
    }
    const payload: Json = {
      iss: input.issuer, sub: claims.sub, aud: audience,
      client_id: clientId, iat: now, exp: now + life,
      jti: require('../common/crypto').randomUuid()
    };
    if (typeof claims.auth_time === 'number') {
      payload.auth_time = claims.auth_time;
    }
    if (Array.isArray(claims.amr) && claims.amr.length) {
      payload.amr = claims.amr;
    }
    // The other clients the subject_token descends from (#3426), so what is
    // issued from this assertion ends with them too (`oauth2.ts`'s
    // `originClientsOf()`). Its own client is this one.
    TokenOrigins.stamp(payload, TokenOrigins.of(claims));
    // The identity provider's inputs, not an entitlement. Mail and name
    // stay out: a later redemption must not be able to treat them as a
    // subject.
    const scope = String(input.scope || '').trim();
    if (scope) {
      payload.scope = scope;
    }
    const resources = (input.resources || []).map(String).filter(Boolean);
    if (resources.length === 1) {
      payload.resource = resources[0];
    } else if (resources.length > 1) {
      payload.resource = resources;
    }
    if (transaction && transaction.ok === true) {
      payload.authorization_details = [transaction.entry];
    }
    // certificate-header: none — an identity assertion is verified against
    // the issuer's JWKS by `kid`, and names no certificate.
    const signed = helpers.signJwt(payload, {
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
      client_id: clientId
    }, { algorithm: input.algorithm, header: { typ: ID_JAG_TYP } });
    const response: Json = {
      access_token: signed, issued_token_type: ID_JAG_TYPE,
      token_type: 'N_A', expires_in: life
    };
    if (scope) {
      response.scope = scope;
    }
    log.debug("Leaving IdentityAssertionIssue.mint(). Issued.");
    return { ok: true, response: response };
  }

  // The one transaction the assertion carries, or null where the request
  // names none. A refusal where it names more than one, one that is not an
  // `agent_transaction`, one an ordinary client asks for, or one outside
  // the person's delegation to the client's agent.
  private static transactionOf(input: Json, claims: Json,
      clientId: string): { ok: true, entry: Json } | Refused | null {
    log.debug("Entering IdentityAssertionIssue.transactionOf().");
    const details = Array.isArray(input.details) ? input.details : [];
    if (!details.length) {
      log.debug("Leaving IdentityAssertionIssue.transactionOf(). None.");
      return null;
    }
    const approvals = require('../common/agent_approvals');
    const read = details.length === 1
      ? approvals.readTransaction(details[0]) : {};
    if (!read.transaction) {
      log.debug("Leaving IdentityAssertionIssue.transactionOf(). " +
                "Not one transaction.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0909',
        'invalid_authorization_details',
        'An identity assertion carries one authorization_details entry, ' +
        'of type agent_transaction, or none.');
    }
    let agentId = '';
    let relationshipId = '';
    try {
      const owner = require('../common/agents').agentForOauthClient(
        clientId);
      agentId = owner && owner.ok === true ? String(owner.agentId || '')
        : '';
      const TokenParty = require('../common/token_party');
      const person = TokenParty.dnOf(TokenParty.of(claims));
      const hop = agentId && person ? require('../common/agent_delegations')
        .live(person, agentId) : null;
      relationshipId = hop && hop.ok === true
        ? String(hop.relationship.id) : '';
    } catch (e) {
      // The register could not be asked, which is not the answer that the
      // client is no agent's: the assertion is refused.
      log.debug("Caught in IdentityAssertionIssue.transactionOf(): " +
                ((e && (e as Error).message) || e));
      agentId = '';
    }
    if (!agentId) {
      log.debug("Leaving IdentityAssertionIssue.transactionOf(). " +
                "No agent's client.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0910',
        'invalid_authorization_details',
        'Only an agent\'s own client may ask for an identity assertion ' +
        'that carries a transaction.');
    }
    const entry = read.transaction;
    let covered = false;
    try {
      covered = !!relationshipId && approvals.covers(relationshipId,
        entry.actions[0], entry.identifier);
    } catch (e) {
      // A delegation that could not be read covers nothing.
      log.debug("Caught in IdentityAssertionIssue.transactionOf(): " +
                ((e && (e as Error).message) || e));
      covered = false;
    }
    if (!covered) {
      log.debug("Leaving IdentityAssertionIssue.transactionOf(). " +
                "Outside the delegation.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0911',
        'invalid_authorization_details',
        'The person\'s delegation to this agent does not cover that ' +
        'transaction.');
    }
    log.debug("Leaving IdentityAssertionIssue.transactionOf().");
    return { ok: true, entry: details[0] };
  }

  // The resources, when they name registered applications, must map to
  // one profile, and `audience` must be that profile's issuer. Compared
  // with the issuer rather than with this server: an identity provider
  // issues the assertion, and the Resource Authorization Server is who
  // `audience` names. A request that names no resource is unchanged.
  private static resourceMapping(input: Json, audience: string):
      Refused | null {
    log.debug("Entering IdentityAssertionIssue.resourceMapping().");
    const resources = (input.resources || []).map(String).filter(Boolean);
    if (!resources.length) {
      log.debug("Leaving IdentityAssertionIssue.resourceMapping(). " +
                "No resource.");
      return null;
    }
    const applications = require('../common/applications');
    const ids: string[] = [];
    resources.forEach(function (one: string): void {
      const entry = applications.applicationForTarget(one);
      if (!entry) {
        return;
      }
      const id = applications.resourceAuthorizationServerOf(entry);
      if (ids.indexOf(id) < 0) {
        ids.push(id);
      }
    });
    if (!ids.length) {
      log.debug("Leaving IdentityAssertionIssue.resourceMapping(). None.");
      return null;
    }
    if (ids.length !== 1) {
      log.debug("Leaving IdentityAssertionIssue.resourceMapping(). " +
                "Several.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0905',
        'invalid_target',
        'Name resources that are mapped to one authorization server.');
    }
    const mapped = ids[0];
    const issuer = IdentityAssertionIssue.issuerForProfile(input, mapped);
    if (issuer && audience === issuer) {
      log.debug("Leaving IdentityAssertionIssue.resourceMapping(). " +
                "The issuer.");
      return null;
    }
    // A stored id that is not a profile id has no issuer to invent.
    const where = issuer
      ? ' Put "' + issuer + '" in audience.'
      : ' audience has to be that authorization server\'s issuer.';
    log.debug("Leaving IdentityAssertionIssue.resourceMapping(). Refused.");
    return IdentityAssertionIssue.refusal('STS-AGENT-0905', 'invalid_target',
      'The resources are mapped to "' + mapped + '".' + where);
  }

  // This server's issuer, without a named profile's own segment.
  private static realmRoot(input: Json): string {
    log.debug("Entering IdentityAssertionIssue.realmRoot().");
    const issuer = String(input.issuer || '').replace(/\/+$/, '');
    const profile = String(input.profileId ||
      authorizationServers.DEFAULT_ID);
    const suffix = '/' + profile;
    const root = profile !== authorizationServers.DEFAULT_ID &&
      issuer.endsWith(suffix)
      ? issuer.slice(0, issuer.length - suffix.length) : issuer;
    log.debug("Leaving IdentityAssertionIssue.realmRoot().");
    return root;
  }

  // The issuer identifier of the profile the resources map to, or ''
  // when that id is not one an issuer can be built for.
  private static issuerForProfile(input: Json, profileId: string): string {
    log.debug("Entering IdentityAssertionIssue.issuerForProfile().");
    const fallback = authorizationServers.DEFAULT_ID;
    const id = String(profileId || fallback);
    if (id !== fallback && !authorizationServers.ID_SHAPE.test(id)) {
      log.debug("Leaving IdentityAssertionIssue.issuerForProfile(). " +
                "No issuer.");
      return '';
    }
    const root = IdentityAssertionIssue.realmRoot(input);
    if (!root) {
      log.debug("Leaving IdentityAssertionIssue.issuerForProfile(). " +
                "No root.");
      return '';
    }
    const jwt = require('./jwt_access_token');
    const base = id === fallback ? root : root + '/' + id;
    const issuer = String(jwt.issuerFor(base) || '');
    log.debug("Leaving IdentityAssertionIssue.issuerForProfile().");
    return issuer;
  }

  // An ID Token, or a refresh token this server issued to this client.
  private static subject(input: Json, clientId: string,
      audience: string): Opened | Refused {
    log.debug("Entering IdentityAssertionIssue.subject().");
    const kind = String(input.subjectTokenType || '');
    const opened = kind === REFRESH_TYPE
      ? IdentityAssertionIssue.refreshClaims(input, clientId, audience)
      : IdentityAssertionIssue.idTokenClaims(input, clientId);
    // ISSUED BEFORE ITS CLIENT'S TOKENS ENDED (#3426): the registration
    // withdrawn or the entry deleted since, as at every exchange.
    const ended = opened.ok
      ? dpop.endedTokenCode(opened.claims,
                            kind === REFRESH_TYPE ? undefined : 'id_token')
      : '';
    if (ended) {
      log.debug("Leaving IdentityAssertionIssue.subject(). Ended.");
      // error-code: none — the ended-client slot's own code, carried
      return IdentityAssertionIssue.refusal(ended, 'invalid_request',
        'The subject_token was issued before the registration of its ' +
        'client was withdrawn or its entry deleted, and that ended it.');
    }
    log.debug("Leaving IdentityAssertionIssue.subject(). " + opened.ok);
    return opened;
  }

  // The ID Token, verified as one this server issued to this client.
  private static idTokenClaims(input: Json, clientId: string):
      Opened | Refused {
    log.debug("Entering IdentityAssertionIssue.idTokenClaims().");
    let claims: Json = null;
    try {
      claims = helpers.verifyOwnJws(String(input.subjectToken || ''));
    } catch (e) {
      log.debug("Caught in IdentityAssertionIssue.idTokenClaims(): " +
        ((e && (e as Error).message) || e));
      claims = null;
    }
    // AN ID TOKEN IS NAMED BY WHAT IT IS, NOT BY WHAT IT IS NOT (2026-12-28).
    // The token endpoint's `ownTokenKind()` is asked: no `typ` claim, no
    // `events`, a header that is no Logout Token's and no identity
    // assertion's. A list of other kinds let an identity assertion, a Logout
    // Token or a signed UserInfo answer through, and an assertion whose
    // audience was the client's own id renewed itself without end.
    const kind = claims && typeof input.tokenKind === 'function'
      ? String(input.tokenKind(String(input.subjectToken || ''), claims))
      : '';
    if (!claims || claims.iss !== input.issuer ||
        typeof claims.sub !== 'string' || !claims.sub ||
        typeof claims.exp !== 'number' ||
        !IdentityAssertionIssue.hears(claims, clientId) ||
        kind !== 'id_token' ||
        (claims.jti && IdentityAssertionIssue.spent(String(claims.jti)))) {
      log.debug("Leaving IdentityAssertionIssue.idTokenClaims().");
      return IdentityAssertionIssue.refusal('STS-AGENT-0902',
        'invalid_request',
        'The ID Token could not be verified as one this authorization ' +
        'server issued for the client that asks, and still stands by.');
    }
    // Native SSO's two other questions of the same token: a key-bound ID
    // Token is used only with a proof from its key, and one that names a
    // sign-on session lasts only as long as that session. The token
    // endpoint answers the first; with nobody to ask, nothing is issued,
    // as refreshClaims() does without its question.
    const keyBound = typeof input.boundIdTokenRefusal === 'function'
      ? input.boundIdTokenRefusal(claims)
      : { code: 'STS-AGENT-0902', error: 'invalid_request',
          description: 'The ID Token\'s key binding could not be checked.' };
    if (keyBound) {
      log.debug("Leaving IdentityAssertionIssue.idTokenClaims(). Key " +
                "Binding.");
      return IdentityAssertionIssue.refusal(String(keyBound.code),
        String(keyBound.error), String(keyBound.description));
    }
    if (claims.sid &&
        !IdentityAssertionIssue.liveSession(String(claims.sid), input)) {
      log.debug("Leaving IdentityAssertionIssue.idTokenClaims(). The " +
                "session.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0568',
        'invalid_grant',
        'This ID Token came from a sign-on session that has ended, so no ' +
        'identity assertion is issued from it.');
    }
    log.debug("Leaving IdentityAssertionIssue.idTokenClaims(). Open.");
    return { ok: true, claims: claims };
  }

  // The refresh token, opened and held to the same facts the refresh
  // grant holds it to. Scope and resource are compared only when audience
  // names this server: for any other server they are that server's words.
  private static refreshClaims(input: Json, clientId: string,
      audience: string): Opened | Refused {
    log.debug("Entering IdentityAssertionIssue.refreshClaims().");
    let claims: Json = null;
    try {
      claims = helpers.verifyOwnJws(refreshTokenCrypto.open(
        String(input.subjectToken || '')));
    } catch (e) {
      log.debug("Caught in IdentityAssertionIssue.refreshClaims(): " +
        ((e && (e as Error).message) || e));
      claims = null;
    }
    if (!claims || claims.typ !== 'Refresh' ||
        claims.iss !== input.issuer ||
        typeof claims.sub !== 'string' || !claims.sub) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Not this server's.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0213',
        'invalid_grant',
        'The refresh token could not be verified as one this ' +
        'authorization server issued.');
    }
    if (String(claims.client_id || '') !== clientId) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Another client.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0141',
        'invalid_grant',
        'The refresh token was issued to another client.');
    }
    if (!claims.jti || IdentityAssertionIssue.spent(String(claims.jti))) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). Revoked.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0214',
        'invalid_grant', 'The refresh token was revoked.');
    }
    const bound = dpop.jktOf(claims);
    const proof = String(input.dpopJkt || '');
    if (bound && !proof) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). No proof.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0215',
        'invalid_grant',
        'This refresh token is bound to a DPoP key, so the request ' +
        'must carry a DPoP proof from that key.');
    }
    if (bound && bound !== proof) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Another key.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0216',
        'invalid_grant',
        'This refresh token is bound to a different DPoP key than the ' +
        'proof.');
    }
    if (claims.kb_jkt && proof !== String(claims.kb_jkt)) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Key binding.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0706',
        'invalid_dpop_proof',
        'This grant\'s ID Token is bound to a DPoP key, so the request ' +
        'must carry a proof from that key.');
    }
    const online = claims.sid &&
      !helpers.hasScope(String(claims.scope || ''), 'offline_access');
    if (online &&
        !IdentityAssertionIssue.liveSession(String(claims.sid), input)) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "The session.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0568',
        'invalid_grant',
        'This refresh token lasts only as long as the sign-on session ' +
        'it came from, and that session has ended.');
    }
    // THE REST OF WHAT THE REFRESH GRANT ASKS (2026-12-28): the grant is
    // not revoked or superseded, the consent it stood on is not withdrawn,
    // and a token bound to an attested instance or to a certificate is used
    // with it. The token endpoint answers, from the refresh grant's own
    // checks; nothing here can say yes without it.
    const standing = typeof input.refreshStanding === 'function'
      ? input.refreshStanding(claims)
      : { code: 'STS-OAUTH-0213', error: 'invalid_grant',
          description: 'The refresh token\'s grant could not be read.' };
    if (standing) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Its grant.");
      return IdentityAssertionIssue.refusal(String(standing.code),
        String(standing.error), String(standing.description));
    }
    const limited = IdentityAssertionIssue.limited(claims, input, audience);
    if (limited) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). Limited.");
      return limited;
    }
    log.debug("Leaving IdentityAssertionIssue.refreshClaims(). Open.");
    return { ok: true, claims: claims };
  }

  // Scope and resource, only when the assertion's audience is this server.
  private static limited(claims: Json, input: Json,
      audience: string): Refused | null {
    log.debug("Entering IdentityAssertionIssue.limited().");
    if (audience !== String(input.issuer || '')) {
      log.debug("Leaving IdentityAssertionIssue.limited(). Another server.");
      return null;
    }
    if (!IdentityAssertionIssue.scopeFits(claims.scope, input.scope)) {
      log.debug("Leaving IdentityAssertionIssue.limited(). The scope.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0142',
        'invalid_scope',
        'The refresh token was not granted the scope this request ' +
        'asks for.');
    }
    const granted = [].concat(claims.resources || []).map(String)
      .filter(Boolean);
    const asked = (input.resources || []).map(String).filter(Boolean);
    const outside = granted.length > 0 && asked.some(function (
        one: string): boolean {
      return granted.indexOf(one) < 0;
    });
    if (outside) {
      log.debug("Leaving IdentityAssertionIssue.limited(). A resource.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0217',
        'invalid_target',
        'The refresh token was not granted a resource this request ' +
        'asks for.');
    }
    log.debug("Leaving IdentityAssertionIssue.limited().");
    return null;
  }

  // Whether every asked scope is one the refresh token carries.
  private static scopeFits(granted: unknown, asked: unknown): boolean {
    log.debug("Entering IdentityAssertionIssue.scopeFits().");
    const have = String(granted || '').split(/ +/).filter(Boolean);
    const want = String(asked || '').split(/ +/).filter(Boolean);
    const ok = want.every(function (one: string): boolean {
      return have.indexOf(one) >= 0;
    });
    log.debug("Leaving IdentityAssertionIssue.scopeFits(). " + ok);
    return ok;
  }

  // Whether that jti is in the revocation set. Unreadable means revoked:
  // a set that cannot be read is not evidence the token is still good.
  private static spent(jti: string): boolean {
    log.debug("Entering IdentityAssertionIssue.spent().");
    let gone = false;
    try {
      gone = require('../common/admin_stats').isRevoked(jti) === true;
    } catch (e) {
      log.debug("Caught in IdentityAssertionIssue.spent(): " +
        ((e && (e as Error).message) || e));
      gone = true;
    }
    log.debug("Leaving IdentityAssertionIssue.spent(). " + gone);
    return gone;
  }

  // Whether the sign-on session the refresh token names is still live.
  private static liveSession(sid: string, input: Json): boolean {
    log.debug("Entering IdentityAssertionIssue.liveSession().");
    let live = false;
    try {
      if (typeof input.sessionLive === 'function') {
        live = input.sessionLive(sid) === true;
      } else {
        const sessions = require('../authn/authn');
        const held = sessions.sessionById(sid);
        live = !!held && !sessions.sessionEnded(held);
      }
    } catch (e) {
      log.debug("Caught in IdentityAssertionIssue.liveSession(): " +
        ((e && (e as Error).message) || e));
      live = false;
    }
    log.debug("Leaving IdentityAssertionIssue.liveSession(). " + live);
    return live;
  }
}

export = IdentityAssertionIssue;
