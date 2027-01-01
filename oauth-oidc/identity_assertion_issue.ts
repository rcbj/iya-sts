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
// The subject token is an ID Token this server issued, a refresh token it
// issued to the same client (draft section 4.3.2 and 4.3.3), or a SAML 2.0
// assertion this realm issued to the same application
// (`own_saml_subject.ts`). An access token is not an identity assertion.
//
// WHO IT NAMES, AND AS WHOM (#3513). `sub`, `client_id`, the tenants, the
// SAML name and the person's id there are the ones recorded for that server
// (`identity_assertion_targets.ts`). A mail address is stated only where an
// administrator asked for it, and links nobody at redemption. Name and
// preferred_username are never stated.
//
// IT IS BOUND TO A KEY (section 9.11): the DPoP proof's or the client
// certificate's, so a copy of the assertion is worth nothing without it.
// `oauth2.identityAssertionBinding` says whether one without a key is issued
// at all; where the request proves a key it is always bound.
//
// WHAT IS ASKED BEFORE IT IS SIGNED (#3513). The realm's issuance policy,
// about the person and the client, as for any token. And, for an agent's own
// client, the person's live delegation to that agent and the agent policies,
// which narrow the scopes and resources; what is left is what the assertion
// says. No delegation is created, no consent is shown, no session is opened,
// and none of it is the other server's allow.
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
//
// THE SAME CODE ISSUES THE JWT AUTHORIZATION GRANT OF RFC 10092 (#3513), which
// the ID-JAG profiles, where the two domains share no identity provider
// (`grantKind: 'jwt'`). Two things differ. An access token is a subject too,
// because that is what a service in this domain has, and it may never ask for
// a scope the token lacks. And whether the other server trusts this one is
// asked when it is redeemed: its trust is an RFC 7523 issuer's, not a
// Resource Authorization Server's.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
import OauthOidcProperties = require('./properties');
import authorizationServers = require('./authorization_servers');
import dpop = require('./dpop');
import refreshTokenCrypto = require('./refresh_token_crypto');
import TokenOrigins = require('./token_origins');
import errorCodes = require('../common/error_codes');
import config = require('../common/config');
import mode = require('../common/mode');
import Targets = require('./identity_assertion_targets');
import ActorProfile = require('./actor_profile');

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
  // The subject's client's tokens ended (#3426): the answer at every
  // exchange, so no other reading of the same subject is tried.
  ended?: boolean;
  // RFC 9470's parameters, beside `insufficient_user_authentication`.
  extra?: Json;
}

// Why nobody is named: the person is gone, or the directory did not say.
type Missing = 'gone' | 'unread';

interface Person {
  username: string;
  localSub: string;
  missing?: Missing;
}

/** Everything an assertion will say, before it is signed. */
interface Prepared {
  ok: true;
  payload: Json;
  clientId: string;
  algorithm: string;
  scope: string;
  life: number;
  // What the subject token said, the person, and the agent whose client asks.
  claims: Json;
  person: Person;
  agentId: string;
  /** The person's delegation to that agent, or ''. */
  relationshipId: string;
  // Whether it is RFC 10092's grant, and not an ID-JAG.
  chains: boolean;
}

interface Opened {
  ok: true;
  claims: Json;
}

const { log } = helpers;

const ID_JAG_TYPE = 'urn:ietf:params:oauth:token-type:id-jag';
const ID_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id_token';
const REFRESH_TYPE = 'urn:ietf:params:oauth:token-type:refresh_token';
const SAML2_TYPE = 'urn:ietf:params:oauth:token-type:saml2';
const ACCESS_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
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
   *   `details`, the request's authorization_details, or null; `dpopJkt`
   *   and `x5t`, the keys the request proved; `sessionOf(sid)`, a live
   *   sign-on session's person; `samlIssuer`, this realm's entity ID; and
   *   `mayIssue(facts)`, the issuance policy, which throws its refusal; and
   *   `actor`, what `ActorProfile.credential()` made of the actor_token.
   *   `grantKind` is `jwt` for RFC 10092's grant
   * @returns the token response, or a refusal
   */
  static issue(input: Json): Issued | Refused {
    log.debug("Entering IdentityAssertionIssue.issue().");
    const ready = IdentityAssertionIssue.prepare(input || {});
    const made = ready.ok === true ? IdentityAssertionIssue.sign(ready)
      : ready;
    log.debug("Leaving IdentityAssertionIssue.issue(). " + made.ok);
    return made;
  }

  /**
   * Signs what `prepare()` made.
   *
   * @param ready - its answer
   * @returns the token response
   */
  static sign(ready: Prepared): Issued {
    log.debug("Entering IdentityAssertionIssue.sign().");
    // certificate-header: none — an identity assertion is verified against
    // the issuer's JWKS by `kid`, and names no certificate.
    const signed = helpers.signJwt(ready.payload, {
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
      client_id: ready.clientId
    }, { algorithm: ready.algorithm, header: { typ: ready.chains
      ? OauthOidcProperties.JWT_GRANT_TYP : ID_JAG_TYP } });
    const response: Json = {
      access_token: signed,
      issued_token_type: ready.chains ? JWT_TYPE : ID_JAG_TYPE,
      token_type: 'N_A', expires_in: ready.life
    };
    if (ready.scope) {
      response.scope = ready.scope;
    }
    // The assertion itself is written nowhere: whoever holds it can use it.
    const said = ready.payload;
    require('../common/audit').record({
      category: 'authentication', action: 'agent.identity-assertion.issued',
      actor: ready.clientId, target: said.sub, outcome: 'success',
      summary: 'An identity assertion was issued.',
      detail: { jti: said.jti, audience: said.aud,
                kind: ready.chains ? 'jwt' : 'id-jag',
                resource: [].concat(said.resource || []).join(', '),
                scope: ready.scope || '', person: ready.person.username,
                agentId: ready.agentId || '',
                actor: said.act ? said.act.iss + ' ' + said.act.sub : '' }
    });
    log.debug("Leaving IdentityAssertionIssue.sign().");
    return { ok: true, response: response };
  }

  // The refusal, with the status the token endpoint answers.
  private static refusal(code: string, error: string, sentence: string,
      status: number = HttpStatus.BAD_REQUEST): Refused {
    log.debug("Entering IdentityAssertionIssue.refusal(). " + code);
    log.debug("Leaving IdentityAssertionIssue.refusal().");
    return { ok: false, code: code, error: error, sentence: sentence,
             status: status };
  }

  // Exactly one audience, or null. The draft's section 4.3.3 counts the
  // VALUES sent ("more than one audience value"), so the same value sent
  // twice is two and is refused like any other two (#3682).
  private static oneAudience(values: unknown): string | null {
    log.debug("Entering IdentityAssertionIssue.oneAudience().");
    const list = [].concat(values === undefined ? [] : values as Json)
      .map(function (one: unknown): string {
        return String(one || '').trim();
      }).filter(Boolean);
    log.debug("Leaving IdentityAssertionIssue.oneAudience(). " +
              list.length);
    return list.length === 1 ? list[0] : null;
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
      // A list is more than one value: section 4.3.3's invalid_request.
      return IdentityAssertionIssue.refusal('STS-AGENT-0906',
        'invalid_request',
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
    const own = input.grantKind !== 'jwt' &&
      typeof input.serverOf === 'function' ? input.serverOf(audience) : null;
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

  /**
   * Judges the request and makes the claims, and signs nothing: a caller that
   * has something to record first (`identity_continuation.ts`) does it
   * between this and `sign()`.
   *
   * @param input - `issue()`'s. `opened`, where the caller has verified the
   *   subject itself, is `{ claims, person }` in place of a subject token
   * @returns the claims, or a refusal
   */
  static prepare(input: Json): Prepared | Refused {
    log.debug("Entering IdentityAssertionIssue.prepare().");
    if (!authorizationServers.issuesIdentityAssertion(input.profileId)) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). This server " +
                "redeems.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0603',
        'invalid_request',
        'This authorization server redeems an identity assertion and ' +
        'does not issue one.');
    }
    const clientId = String(input.clientId || '');
    if (input.clientAuthenticated !== true || !clientId) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). The client.");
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
    const chains = input.grantKind === 'jwt';
    if (!input.opened && kind !== REFRESH_TYPE && kind !== ID_TOKEN_TYPE &&
        kind !== SAML2_TYPE && !(chains && kind === ACCESS_TYPE)) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). Not an identity.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0902',
        'invalid_request',
        'The subject_token of an identity assertion has to be an ID ' +
        'Token, a refresh token or a SAML 2.0 assertion. An access token ' +
        'is not an identity assertion.');
    }
    // NO AUDIENCE, OR MORE THAN ONE, IS A REQUEST THAT IS NOT VALID
    // (#3682): the draft's section 4.3.3 says `invalid_request` for more
    // than one, section 4.3 makes audience REQUIRED, and RFC 8693 section
    // 2.2.2 answers a request that is not valid with `invalid_request`. One
    // value that names no server this client may use, or one that would not
    // redeem it, is `targetRefusal()`'s `invalid_target`, below.
    const named = IdentityAssertionIssue.oneAudience(input.audiences);
    const audience = named ? Targets.issuerNamed(input.profileId, named) : '';
    if (!audience) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). The audience.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0901',
        'invalid_request',
        'Name the one authorization server the identity assertion is ' +
        'for, in audience.');
    }
    const target = IdentityAssertionIssue.targetRefusal(audience, input);
    if (target) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). Not a server " +
                "this client may ask for.");
      return target;
    }
    const opened = input.opened
      ? { ok: true as const, claims: input.opened.claims }
      : IdentityAssertionIssue.subject(input, clientId, audience);
    if (opened.ok === false) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). The subject.");
      return opened;
    }
    const claims = opened.claims;
    const now = Math.floor(Date.now() / 1000);
    const left = typeof claims.exp === 'number'
      ? claims.exp - now : OauthOidcProperties.ID_JAG_LIFE_S;
    const life = Math.min(OauthOidcProperties.ID_JAG_LIFE_S, left);
    if (!(life >= 1)) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). Expired.");
      const refresh = String(input.subjectTokenType || '') ===
        REFRESH_TYPE;
      return refresh
        ? IdentityAssertionIssue.refusal('STS-OAUTH-0213',
          'invalid_request',
          'The refresh token is expired, so no identity assertion is ' +
          'issued from it.')
        : IdentityAssertionIssue.refusal('STS-AGENT-0902',
          'invalid_request',
          'The ID Token is expired, so no identity assertion is issued ' +
          'from it.');
    }
    const facts = Targets.of(input.profileId, audience);
    if (!(input.resources || []).length && facts.requireResource) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). No resource.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0949',
        'invalid_target',
        'Name the resource the identity assertion is for, in resource.');
    }
    // Section 4.3.3: with no resource asked for, the ones recorded.
    // And with no scope, the ones recorded.
    const forWhat = Object.assign({}, input, {
      resources: (input.resources || []).length ? input.resources
        : facts.resources || [],
      scope: String(input.scope || '').trim() ? input.scope
        : (facts.scopes || []).join(' ') });
    if (chains && kind === ACCESS_TYPE &&
        !IdentityAssertionIssue.scopeFits(claims.scope, forWhat.scope)) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). The scope.");
      return IdentityAssertionIssue.refusal('STS-AGENT-1003',
        'invalid_scope',
        'The access token does not have the scope this request asks for.');
    }
    // A resource names an application, and that application is issued
    // only by the authorization server it maps to. The audience of this
    // assertion is that server's issuer, which is not the server issuing
    // the assertion. No resource leaves this as it was.
    const mapped = IdentityAssertionIssue.resourceMapping(forWhat, audience);
    if (mapped) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). The mapping.");
      return mapped;
    }
    const weak = IdentityAssertionIssue.stepUp(facts, claims);
    if (weak) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). Step-up.");
      return weak;
    }
    const bound = IdentityAssertionIssue.holder(input, facts);
    if (bound.ok === false) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). No key.");
      return bound;
    }
    const person: Person = input.opened ? input.opened.person
      : IdentityAssertionIssue.personOf(claims, input);
    if (person.missing) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). About nobody.");
      return person.missing === 'unread'
        ? IdentityAssertionIssue.refusal('STS-AGENT-0962',
          'temporarily_unavailable', 'The request could not be judged. Try ' +
          'again.', HttpStatus.SERVICE_UNAVAILABLE)
        : IdentityAssertionIssue.refusal('STS-AGENT-1013', 'invalid_request',
          'The subject_token is about nobody this authorization server ' +
          'holds now.');
    }
    if (person.username && require('../common/account_state')
      .isDisabled(person.username)) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). Disabled.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0995',
        'access_denied', 'That person\'s account cannot be used.');
    }
    const names = person.localSub ? Targets.claims(facts, {
      clientId: clientId, localSub: person.localSub,
      username: person.username }) : null;
    if (!names) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). No subject for it.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0943',
        'invalid_target',
        'This service has no identifier of the person that it may tell ' +
        'that authorization server.');
    }
    // With no identity provider in common, the person is named as the other
    // server knows them, where its record says how (RFC 10092 section 2.5).
    if (chains && names.aud_sub) {
      names.sub = names.aud_sub;
      delete names.aud_sub;
    }
    const agent = IdentityAssertionIssue.deputy(person.username, clientId);
    const transaction = IdentityAssertionIssue.transactionOf(input, agent);
    if (transaction && transaction.ok === false) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). The transaction.");
      return transaction;
    }
    const asked = IdentityAssertionIssue.allowed(forWhat, agent, audience,
      { clientId: clientId, username: person.username, claims: claims },
      transaction && transaction.ok === true ? transaction.wanted : null);
    if (asked.ok === false) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). Not allowed.");
      return asked;
    }
    const acting = IdentityAssertionIssue.actorOf(input, agent, clientId,
      claims);
    if (acting.ok === false) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). The actor.");
      return acting;
    }
    const payload: Json = Object.assign({ iss: input.issuer, aud: audience },
      names, { iat: now, exp: now + life,
               jti: require('../common/crypto').randomUuid() });
    if (bound.cnf) {
      payload.cnf = bound.cnf;
    }
    Object.assign(payload, acting.claims);
    if (typeof claims.auth_time === 'number') {
      payload.auth_time = claims.auth_time;
    }
    if (typeof claims.acr === 'string' && claims.acr) {
      payload.acr = claims.acr;
    }
    if (Array.isArray(claims.amr) && claims.amr.length) {
      payload.amr = claims.amr;
    }
    const origins = IdentityAssertionIssue.descent(claims, kind, clientId,
      ((input.actor || {}).origins) || []);
    if (!origins) {
      log.debug("Leaving IdentityAssertionIssue.prepare(). Descent.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-1063',
        'invalid_request',
        'What this request presents descends from more clients than an ' +
        'identity assertion issued from it may.');
    }
    TokenOrigins.stamp(payload, origins,
      IdentityAssertionIssue.seals(origins, clientId, audience, input));
    // What was GRANTED, which may be less than was asked for (section
    // 4.3.3): the server that reads this has no other record of it.
    const scope = asked.scopes.join(' ');
    if (scope) {
      payload.scope = scope;
    }
    if (asked.resources.length) {
      payload.resource = asked.resources.length === 1 ? asked.resources[0]
        : asked.resources;
    }
    if (transaction && transaction.ok === true) {
      payload.authorization_details = [transaction.entry];
    }
    log.debug("Leaving IdentityAssertionIssue.prepare(). Ready.");
    return { ok: true, payload: payload, clientId: clientId,
             algorithm: input.algorithm, scope: scope, life: life,
             claims: claims, person: person, agentId: agent.agentId,
             relationshipId: agent.relationshipId, chains: chains };
  }

  // The other clients this assertion descends from (#3426), so what is issued
  // from it ends with them too (`oauth2.ts`'s `originClientsOf()`): those the
  // subject_token lists, its own client where another client presents it (an
  // access token sent to this one, RFC 10092), and those of the actor_token.
  // Null where they are more than a token may list.
  private static descent(claims: Json, kind: string, clientId: string,
      actors: Json[]): Json[] | null {
    log.debug("Entering IdentityAssertionIssue.descent().");
    const type = kind === REFRESH_TYPE || kind === ACCESS_TYPE ? undefined
      : 'id_token';
    const others = TokenOrigins.clientsOf(claims, type)
      .some((one: string) => one !== clientId);
    const out = TokenOrigins.from([
      kind === ACCESS_TYPE && others ? { claims: claims }
        : { origins: TokenOrigins.of(claims) },
      { origins: actors }], require('../common/admin_stats'));
    log.debug("Leaving IdentityAssertionIssue.descent(). " +
              (out ? out.length : 'Too many.'));
    return out;
  }

  // Whether the list is sealed for that server (#3587, rcbj 2026-12-29): the
  // application this is issued to, or one it lists, asks for it, and the
  // server is outside this realm. A server of this realm has the key anyway.
  private static seals(origins: Json[], clientId: string, audience: string,
      input: Json): boolean {
    log.debug("Entering IdentityAssertionIssue.seals().");
    const applications = require('../common/applications');
    const asked = origins.length > 0 && [clientId]
      .concat(origins.map((one) => String(one.client_id)))
      .some((one) => applications.sealsOriginClients(one));
    const server = asked && typeof input.serverOf === 'function'
      ? input.serverOf(audience) : null;
    const out = asked &&
      !(server && server.realm ===
        String(require('../common/realms').currentId()));
    log.debug("Leaving IdentityAssertionIssue.seals(). " + out);
    return out;
  }

  // Who acts, and what the parties are (`actor_profile.ts`), or no claims
  // where the profile is off. The chain a refresh token's grant recorded is
  // carried; an ID Token and a SAML assertion have none.
  private static actorOf(input: Json, agent: Json, clientId: string,
      claims: Json): { ok: true, claims: Json } | Refused {
    log.debug("Entering IdentityAssertionIssue.actorOf().");
    if (!ActorProfile.enabled()) {
      log.debug("Leaving IdentityAssertionIssue.actorOf(). Off.");
      return { ok: true, claims: {} };
    }
    const named = input.actor || {};
    const actor = named.actor || ActorProfile.preAuthorized({
      issuer: input.issuer, clientId: clientId, agentId: agent.agentId },
      claims);
    const inbound = claims.typ === 'Refresh' && claims.agent_binding
      ? claims.agent_binding.act
      : (claims.typ === 'Bearer' ? claims.act : undefined);
    const made = named.problem ? named
      : ActorProfile.chained(actor, inbound || undefined);
    if (made.problem) {
      log.debug("Leaving IdentityAssertionIssue.actorOf(). Refused.");
      return IdentityAssertionIssue.refusal(made.problem.code,
        made.problem.error, made.problem.sentence);
    }
    // AN ACCESS TOKEN ANOTHER CLIENT WAS ISSUED (RFC 10092's subject) BEGINS
    // THE CHAIN WITH THAT CLIENT (rcbj, 2026-12-30; #443): the person signed
    // in to it, and the agent now acting is the next party, so the client is
    // nested beneath the agent as every agent path nests it
    // (`agent_act_chain.ts`, *The parties before the first agent*). Not
    // where it is the agent's own client, nor where the chain would pass
    // `oauth2.actorChainDepth`: a chain is carried whole or as it was.
    let act = made.act;
    if (act && inbound === undefined && claims.typ === 'Bearer') {
      const chain = require('./agent_act_chain');
      const longer = chain.withPriorParties(act, chain.signInClient(claims,
        true, require('./oauth2_bcp').enabled(),
        String(input.issuer || '')));
      if (longer !== act && !ActorProfile.chainProblem(longer)) {
        act = longer;
      }
    }
    log.debug("Leaving IdentityAssertionIssue.actorOf(). " + !!act);
    return { ok: true, claims: Object.assign({ sub_profile: 'user' },
      agent.agentId ? { client_profile: 'ai_agent' } : {},
      act ? { act: act } : {}) };
  }

  // The sign-in the target's record asks for (section 9.3). A stale or weak
  // one is answered with what a new authorization request has to ask for.
  private static stepUp(facts: Json, claims: Json): Refused | null {
    log.debug("Entering IdentityAssertionIssue.stepUp().");
    const acrValues = facts.acrValues || [];
    const maxAge = facts.maxAge === undefined ? null : Number(facts.maxAge);
    const weak = require('./step_up').tokenRefusal({
      present: maxAge !== null || acrValues.length > 0,
      acrValues: acrValues, maxAge: maxAge }, claims);
    if (!weak) {
      log.debug("Leaving IdentityAssertionIssue.stepUp(). Met.");
      return null;
    }
    const out = IdentityAssertionIssue.refusal(
      String(errorCodes.codeOf(weak)), 'insufficient_user_authentication',
      weak.reason === 'max_age'
        ? 'That authorization server needs a more recent sign-in.'
        : 'That authorization server needs a stronger sign-in.');
    out.extra = {};
    if (maxAge !== null) {
      out.extra.max_age = maxAge;
    }
    if (acrValues.length) {
      out.extra.acr_values = acrValues.join(' ');
    }
    log.debug("Leaving IdentityAssertionIssue.stepUp(). " + weak.reason);
    return out;
  }

  /**
   * Whether an identity assertion has to be bound to a key here:
   * `oauth2.identityAssertionBinding`, whose `auto` asks the mode.
   *
   * @returns whether one without a key is refused
   */
  static bindingRequired(): boolean {
    log.debug("Entering IdentityAssertionIssue.bindingRequired().");
    const set = String(config.value('oauth2.identityAssertionBinding'));
    const out = set === 'auto' ? mode.bindsIdentityAssertions()
      : set === 'required';
    log.debug("Leaving IdentityAssertionIssue.bindingRequired(). " + out);
    return out;
  }

  // The one key the assertion is bound to (section 9.11): the DPoP proof's,
  // or the client certificate's where the target's record prefers it or
  // there is no proof and a key is required. A certificate that merely came
  // with the connection binds nothing otherwise: the client may have no way
  // to present it to the other server.
  private static holder(input: Json, facts: Json):
      { ok: true, cnf: Json } | Refused {
    log.debug("Entering IdentityAssertionIssue.holder().");
    const jkt = String(input.dpopJkt || '');
    const x5t = String(input.x5t || '');
    const required = IdentityAssertionIssue.bindingRequired();
    const certificate = !!x5t && (facts.binding === 'mtls' ||
      (required && !jkt && facts.binding !== 'dpop'));
    if (!certificate && !jkt && required) {
      log.debug("Leaving IdentityAssertionIssue.holder(). None.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0940',
        'invalid_dpop_proof',
        'An identity assertion is issued only to a client that proves a ' +
        'key, with a DPoP proof on this request.');
    }
    log.debug("Leaving IdentityAssertionIssue.holder().");
    return { ok: true, cnf: certificate ? { 'x5t#S256': x5t }
      : (jkt ? { jkt: jkt } : null) };
  }

  // Who the subject token is about: the username, and the public `sub`. A
  // pairwise `sub` is one-way, so the sign-on session says who it is; an
  // ephemeral one is mapped back. Neither known is nobody.
  private static personOf(claims: Json, input: Json): Person {
    log.debug("Entering IdentityAssertionIssue.personOf().");
    const sub = String(claims.sub || '');
    const ephemeral = String(require('./pairwise_subjects').localFor(sub) ||
                             '');
    const now = IdentityAssertionIssue.nameNow(ephemeral || sub);
    if (now.missing) {
      log.debug("Leaving IdentityAssertionIssue.personOf(). " + now.missing);
      return { username: '', localSub: '', missing: now.missing };
    }
    const session = claims.sid && typeof input.sessionOf === 'function'
      ? input.sessionOf(String(claims.sid)) : null;
    const username = String(now.username || claims.username ||
      (session && session.username) || '');
    const own = username ? helpers.subjectForName(username) : '';
    log.debug("Leaving IdentityAssertionIssue.personOf(). " + !!username);
    // A subject with no directory entry, which development issues for, has
    // the one `sub` its token carries.
    return { username: username, localSub: String(own || ephemeral ||
      (/^urn:/i.test(sub) ? sub : '')) };
  }

  /**
   * What the person a `urn:uuid:` subject names is called NOW. The subject is
   * the entry and a name beside it may be an old one, or somebody else's by
   * now, so the name is read off the subject wherever there is one.
   *
   * @param sub - the subject
   * @returns `username`, '' for any other form of subject; and `missing`,
   *   'gone' where the subject is nobody's and 'unread' where the directory
   *   could not say
   */
  static nameNow(sub: string): { username: string, missing?: Missing } {
    log.debug("Entering IdentityAssertionIssue.nameNow().");
    let out: { username: string, missing?: Missing } = { username: '' };
    try {
      out.username = String(helpers.nameForSubjectOrThrow(sub) || '');
      if (!out.username && /^urn:uuid:/i.test(sub)) {
        out = { username: '', missing: 'gone' };
      }
    } catch (e) {
      log.debug("Caught in IdentityAssertionIssue.nameNow(): " +
                ((e && (e as Error).message) || e));
      out = { username: '', missing: 'unread' };
    }
    log.debug("Leaving IdentityAssertionIssue.nameNow().");
    return out;
  }

  /**
   * Whom the subject token names, for the question that is asked before
   * anything is judged (`IdentityContinuation.issue()`). It says nothing of
   * whether the request is allowed: `prepare()` does, and reads it all again.
   *
   * @param input - `issue()`'s
   * @returns `whoIs()`, or '' where the token is no good or names nobody
   */
  static namedBy(input: Json): string {
    log.debug("Entering IdentityAssertionIssue.namedBy().");
    const clientId = String(input.clientId || '');
    const audience = IdentityAssertionIssue.oneAudience(input.audiences);
    const opened = input.clientAuthenticated === true && clientId
      ? IdentityAssertionIssue.subject(input, clientId, audience
        ? Targets.issuerNamed(input.profileId, audience) : '') : null;
    const who = opened && opened.ok === true ? IdentityAssertionIssue.whoIs(
      IdentityAssertionIssue.personOf(opened.claims, input)) : '';
    log.debug("Leaving IdentityAssertionIssue.namedBy(). " + !!who);
    return who;
  }

  /**
   * What a home cell is asked about a person by: their entry, which a rename
   * does not change, and their name only where they have none.
   *
   * @param person - the person
   * @returns their `urn:uuid:` subject, or their username, or ''
   */
  static whoIs(person: Person): string {
    log.debug("Entering IdentityAssertionIssue.whoIs().");
    log.debug("Leaving IdentityAssertionIssue.whoIs().");
    return /^urn:uuid:/i.test(person.localSub) ? person.localSub
      : person.username;
  }

  // The agent whose own client asks, and its live delegation from the
  // person. `agentId` is empty for an ordinary client, and `read` false
  // where the register could not say.
  private static deputy(username: string, clientId: string):
      { read: boolean, agentId: string, relationshipId: string } {
    log.debug("Entering IdentityAssertionIssue.deputy().");
    const out = { read: false, agentId: '', relationshipId: '' };
    try {
      const agents = require('../common/agents');
      const owner = agents.agentForOauthClient(clientId);
      // A client whose agent is suspended or revoked is not an ordinary one,
      // which is how the lookup answers for it.
      out.read = !!owner && owner.ok === true &&
        !agents.oauthClientBlock(clientId);
      out.agentId = out.read ? String(owner.agentId || '') : '';
      const person = out.agentId ? require('../common/token_party').dnOf({
        kind: 'person', name: username }) : '';
      const hop = person ? require('../common/agent_delegations')
        .live(person, out.agentId) : null;
      out.relationshipId = hop && hop.ok === true
        ? String(hop.relationship.id) : '';
    } catch (e) {
      // Not the answer that the client is no agent's: it is refused.
      log.debug("Caught in IdentityAssertionIssue.deputy(): " +
                ((e && (e as Error).message) || e));
      out.read = false;
    }
    log.debug("Leaving IdentityAssertionIssue.deputy(). " + out.read);
    return out;
  }

  /**
   * Whether a person's delegation to an agent, and the policies, still allow
   * everything that work the agent began now asks for, whoever asks.
   *
   * @param root - the `agentId` and `relationshipId` the work began under,
   *   and the `clientId` it began at
   * @param audience - the authorization server the assertion is for
   * @param scopes - its scopes
   * @param resources - its resources
   * @returns whether all of it is allowed
   */
  static coveredBy(root: Json, audience: string, scopes: string[],
      resources: string[]): boolean {
    log.debug("Entering IdentityAssertionIssue.coveredBy().");
    const left = require('../common/agent_issuance').mayCarry({
      agentId: root.agentId, relationshipId: root.relationshipId,
      audience: audience, scopes: scopes, targets: resources,
      clientIds: [root.clientId], credentials: true,
      door: 'identity-assertion',
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange' });
    const ok = !!left && left.ok === true &&
      scopes.every((one) => left.scopes.indexOf(one) >= 0) &&
      resources.every((one) => left.targets.indexOf(one) >= 0);
    log.debug("Leaving IdentityAssertionIssue.coveredBy(). " + ok);
    return ok;
  }

  // What may be put in the assertion. The issuance policy is asked about
  // the client and the person whoever the client is, and throws its
  // refusal. An agent's client also needs the person's live delegation,
  // which narrows what it asked for. Another client's scopes are not
  // narrowed here: they are the other server's words, and it decides them.
  // The transaction the assertion carries goes with the question: a scope
  // that names an operation somebody has to approve is dropped without it.
  private static allowed(input: Json, agent: Json, audience: string,
      who: Json, transaction: Json): { ok: true, scopes: string[],
        resources: string[] } | Refused {
    log.debug("Entering IdentityAssertionIssue.allowed().");
    const scopes: string[] = Array.from(new Set(String(input.scope || '')
      .split(/\s+/).filter(Boolean)));
    const resources: string[] = Array.from(new Set<string>(
      (input.resources || []).map(String).filter(Boolean)));
    if (!agent.read || (agent.agentId && !agent.relationshipId)) {
      log.debug("Leaving IdentityAssertionIssue.allowed(). No delegation.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0941',
        'access_denied',
        'The person has not delegated to this agent, so no identity ' +
        'assertion is issued to it.');
    }
    if (typeof input.mayIssue === 'function') {
      input.mayIssue(Object.assign({ scope: scopes.join(' ') }, who));
    }
    if (!agent.agentId) {
      log.debug("Leaving IdentityAssertionIssue.allowed(). A client.");
      return { ok: true, scopes: scopes, resources: resources };
    }
    const left = require('../common/agent_issuance').mayCarry({
      agentId: agent.agentId, relationshipId: agent.relationshipId,
      audience: audience, scopes: scopes, targets: resources,
      transaction: transaction, clientIds: [who.clientId], credentials: true,
      door: 'identity-assertion',
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange' });
    if (!left || left.ok !== true) {
      log.debug("Leaving IdentityAssertionIssue.allowed(). The policies.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0942',
        'access_denied',
        'The person\'s delegation to this agent, or this service\'s ' +
        'policy, does not allow what was asked for.');
    }
    const kept = transaction ? IdentityAssertionIssue.forTransaction(
      left.scopes, left.targets, transaction, agent, String(who.clientId ||
        '')) : left.scopes;
    if (left.scopes.length && !kept.length) {
      // An assertion that names no scope limits none where it is redeemed.
      log.debug("Leaving IdentityAssertionIssue.allowed(). No scope left.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0942',
        'access_denied',
        'None of the scopes asked for is one that transaction needs.');
    }
    log.debug("Leaving IdentityAssertionIssue.allowed(). An agent.");
    return { ok: true, scopes: kept, resources: left.targets };
  }

  // The scopes an assertion for one transaction carries, which are those the
  // token of an approved one has (`OAuth2Server.transactionScopes()`): of the
  // scopes that name an operation, the transaction's own at its service, and
  // those the chain's classes make only `read` (#3584): the hosts of the
  // delegation's agents over the realm's, and the asking client's host,
  // which only adds (#3589). The server that redeems it may not narrow it,
  // so no other operation is put in front of it. Where the operation is at a
  // service behind a gateway, the gateway's own scope for it is one that
  // transaction needs too (`leadsTo()`). ONE APPROVAL IS FOR ONE PLACE:
  // where the service's own scope is asked for beside it, or the scopes of
  // two gateways that lead there, no gateway's is carried.
  private static forTransaction(scopes: string[], targets: string[],
      transaction: Json, agent: Json, clientId: string): string[] {
    log.debug("Entering IdentityAssertionIssue.forTransaction().");
    const { OAuth2Server } = require('./oauth2');
    const held = require('../common/agent_delegations').liveById(
      agent.relationshipId);
    const { operation, resource } = transaction;
    const relationship = held.ok === true ? held.relationship : null;
    const audiences = OAuth2Server.transactionAudiences(targets, resource,
                                                        operation);
    const classes = OAuth2Server.chainClasses(relationship,
      clientId ? { clientIds: [clientId] } : undefined);
    const own: string[] = String(OAuth2Server.transactionScopes(scopes,
      operation, resource, relationship, audiences,
      clientId ? { clientIds: [clientId] } : undefined))
      .split(' ').filter(Boolean);
    const gateways = own.some(function (one: string): boolean {
      return OAuth2Server.namesApproved(one, operation, resource,
                                        relationship, audiences, classes);
    }) ? [] : scopes.map(function (one: string): string {
      return IdentityAssertionIssue.leadsTo(one, targets, transaction,
                                            relationship, classes);
    });
    const single = new Set(gateways.filter(Boolean)).size === 1;
    const out = scopes.filter(function (one: string, i: number): boolean {
      return own.indexOf(one) >= 0 || (single && !!gateways[i]);
    });
    log.debug("Leaving IdentityAssertionIssue.forTransaction(). " +
              out.length + " of " + scopes.length);
    return out;
  }

  // The gateway whose permission a scope is for the transaction's operation
  // at the service behind it, or ''. A gateway is called with a token of
  // its own, so the scope the agent asks for is the gateway's, and the
  // operation a person approves is the service's. All of it is the realm's
  // word: the gateway's application lists the service
  // (`appAllowedToDelegateTo`), the resource is at that service, and both
  // define a permission of the operation's name. Another permission of the
  // gateway's is for another call, whatever its class.
  private static leadsTo(scope: string, targets: string[],
      transaction: Json, relationship: Json, classes: Json[] | null): string {
    log.debug("Entering IdentityAssertionIssue.leadsTo().");
    const applications = require('../common/applications');
    const { AgentDecision } = require('../authzen/agent_decision');
    const operation = String(transaction.operation);
    const asked = AgentDecision.applicationAt(targets);
    const whole = applications.forPermission(scope);
    // A bare name is a permission of the one application that is asked for.
    const gateway = whole ? String(whole.identifier) : asked;
    const defines = function (identifier: string): boolean {
      log.debug("Entering defines().");
      const entry = applications.get(identifier);
      log.debug("Leaving defines().");
      return !!entry && applications.permissionsOf(entry).some(
        function (one: Json): boolean {
          return String(one.name).toLowerCase() === operation.toLowerCase();
        });
    };
    const named = String(require('../common/agent_operations').scopeOperation(
      scope, { operations: (relationship || {}).operations,
               audiences: targets, classes: classes }) || '');
    if (!gateway || (targets.length && gateway !== asked) ||
        named.toLowerCase() !== operation.toLowerCase()) {
      log.debug("Leaving IdentityAssertionIssue.leadsTo(). Not its scope.");
      return '';
    }
    const service = AgentDecision.serviceBehind(gateway,
      String(transaction.resource), operation);
    const out = service && defines(gateway) && defines(service) ? gateway
      : '';
    log.debug("Leaving IdentityAssertionIssue.leadsTo(). " + !!out);
    return out;
  }

  // The one transaction the assertion carries, or null where the request
  // names none. A refusal where it names more than one, one that is not an
  // `agent_transaction`, one an ordinary client asks for, or one outside
  // the person's delegation to the client's agent.
  private static transactionOf(input: Json, agent: Json):
      { ok: true, entry: Json, wanted: Json } | Refused | null {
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
    const relationshipId = agent.relationshipId;
    if (!agent.read || !agent.agentId) {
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
    return { ok: true, entry: details[0], wanted: {
      operation: entry.actions[0], resource: entry.identifier,
      id: entry.transaction_id } };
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

  // An ID Token, a refresh token this server issued to this client, a SAML
  // assertion, or, for RFC 10092's grant alone, an access token.
  private static subject(input: Json, clientId: string,
      audience: string): Opened | Refused {
    log.debug("Entering IdentityAssertionIssue.subject().");
    const kind = String(input.subjectTokenType || '');
    const opened = kind === REFRESH_TYPE
      ? IdentityAssertionIssue.refreshClaims(input, clientId, audience)
      : (kind === SAML2_TYPE
        ? IdentityAssertionIssue.samlClaims(input, clientId)
        : (kind === ACCESS_TYPE
          ? IdentityAssertionIssue.accessClaims(input, clientId)
          : IdentityAssertionIssue.idTokenClaims(input, clientId)));
    // `samlClaims()` has asked already: another exchange calls it too.
    const ended = kind === SAML2_TYPE ? null
      : IdentityAssertionIssue.ended(opened,
        kind === REFRESH_TYPE || kind === ACCESS_TYPE ? undefined
          : 'id_token');
    if (ended) {
      log.debug("Leaving IdentityAssertionIssue.subject(). Ended.");
      return ended;
    }
    // A STATEMENT ABOUT A PERSON FOR ANOTHER SERVER RESTS ON A VERIFIED ONE,
    // in every mode: that server cannot see that nobody verified it here. The
    // claim is a token exchange's (`oauth2.ts`'s `aboutPerson()`), and is on
    // everything refreshed or exchanged from such a token.
    if (opened.ok === true && opened.claims.sts_unverified_subject === true) {
      log.debug("Leaving IdentityAssertionIssue.subject(). Not verified.");
      return IdentityAssertionIssue.refusal('STS-AGENT-1076',
        'invalid_request',
        'The subject_token names somebody this authorization server never ' +
        'verified, so it issues no grant about them for another one.');
    }
    log.debug("Leaving IdentityAssertionIssue.subject(). " + opened.ok);
    return opened;
  }

  // ISSUED BEFORE ITS CLIENT'S TOKENS ENDED (#3426): the registration
  // withdrawn or the entry deleted since, as at every exchange. A SAML
  // assertion names an entity ID and no client, so it is asked by that name
  // as well: the entry that has it now may not be the one it was issued to.
  private static ended(opened: Opened | Refused, kind?: string):
      Refused | null {
    log.debug("Entering IdentityAssertionIssue.ended().");
    const claims: Json = opened.ok === true ? opened.claims : null;
    const code = !claims ? '' : dpop.endedTokenCode(claims, kind) ||
      (claims.saml_audience && require('../common/applications')
        .audienceTokensEnded(claims.saml_audience, claims.origin_at)
        ? 'STS-OAUTH-1060' : '');
    log.debug("Leaving IdentityAssertionIssue.ended(). " + !!code);
    // error-code: none — the ended-client slot's own code, carried
    return code ? Object.assign(IdentityAssertionIssue.refusal(code,
      'invalid_request', 'The subject_token was issued before the ' +
      'registration of its client was withdrawn or its entry deleted, and ' +
      'that ended it.'), { ended: true }) : null;
  }

  /**
   * The SAML 2.0 assertion, verified as one this realm issued to this
   * client's application in a session that is still live.
   *
   * @param input - `subjectToken`, `samlIssuer` and `sessionOf`
   * @param clientId - the client that authenticated
   * @returns the claims an ID Token of that sign-in would carry, or a refusal
   */
  static samlClaims(input: Json, clientId: string):
      Opened | Refused {
    log.debug("Entering IdentityAssertionIssue.samlClaims().");
    const claims = typeof input.sessionOf === 'function' && input.samlIssuer
      ? require('./own_saml_subject').claims(String(input.subjectToken || ''),
        clientId, String(input.samlIssuer), input.sessionOf) : null;
    if (!claims) {
      log.debug("Leaving IdentityAssertionIssue.samlClaims(). Refused.");
      return IdentityAssertionIssue.refusal('STS-AGENT-0944',
        'invalid_request',
        'The SAML assertion could not be verified as one this service ' +
        'issued to the application that asks, in a session that is still ' +
        'live.');
    }
    const opened: Opened = { ok: true, claims: claims };
    const ended = IdentityAssertionIssue.ended(opened, 'id_token') ||
      IdentityAssertionIssue.audienceEnded(clientId, claims);
    log.debug("Leaving IdentityAssertionIssue.samlClaims(). " +
              (ended ? 'Ended.' : 'Open.'));
    return ended || opened;
  }

  // ISSUED BEFORE THE END OF THE ENTRY ITS AUDIENCE NAMED THEN (#3426): the
  // assertion was addressed to the entityID the asking client's application
  // answers to now (`own_saml_subject.ts` checked that), and an end is
  // recorded under that name when an entry gives it up, deleted or edited
  // (`applications.audienceTokensEnded()`). So one issued to another entry
  // before it gave the name up is not this client's, whatever the client's
  // own end says.
  private static audienceEnded(clientId: string, claims: Json):
      Refused | null {
    log.debug("Entering IdentityAssertionIssue.audienceEnded().");
    const applications = require('../common/applications');
    const entry = applications.forClientId(clientId);
    const entityId = String((entry && entry.fields &&
      [].concat(entry.fields.samlEntityId || [])[0]) || '');
    const ended = !entityId || applications.audienceTokensEnded(entityId,
      Number(claims && claims.origin_at) || 0);
    log.debug("Leaving IdentityAssertionIssue.audienceEnded(). " + ended);
    return ended ? Object.assign(IdentityAssertionIssue.refusal(
      'STS-OAUTH-1060', 'invalid_request', 'The subject_token was issued ' +
      'before the application it was addressed to gave up that name, and ' +
      'that ended it.'), { ended: true }) : null;
  }

  // The access token of a person, which this server issued to this client or
  // for it (RFC 10092 section 5.3): live, in a live session, under a live
  // delegation, and with a proof of its key where this client holds it. A
  // service the token was sent to cannot prove the sender's key.
  private static accessClaims(input: Json, clientId: string):
      Opened | Refused {
    log.debug("Entering IdentityAssertionIssue.accessClaims().");
    const refuse = function (): Refused {
      log.debug("Entering refuse().");
      log.debug("Leaving refuse().");
      return IdentityAssertionIssue.refusal('STS-AGENT-1002',
        'invalid_request',
        'The access token could not be verified as a person\'s, issued by ' +
        'this authorization server to or for the client that asks, and ' +
        'still in force.');
    };
    let claims: Json = null;
    let session = '';
    try {
      claims = helpers.verifyOwnJws(String(input.subjectToken || ''));
      session = String(claims.sid || claims.session_id ||
        require('../common/admin_stats').restsOnOrThrow(claims.jti)
          .sessionId || '');
    } catch (e) {
      log.debug("Caught in IdentityAssertionIssue.accessClaims(): " +
        ((e && (e as Error).message) || e));
      claims = null;
    }
    const holds = !!claims && String(claims.client_id || '') === clientId;
    const cnf = (claims && claims.cnf) || {};
    const proved = !holds ||
      ((!cnf.jkt || cnf.jkt === String(input.dpopJkt || '')) &&
       (!cnf['x5t#S256'] || cnf['x5t#S256'] === String(input.x5t || '')));
    if (!claims || claims.iss !== input.issuer ||
        typeof input.tokenKind !== 'function' ||
        input.tokenKind(String(input.subjectToken), claims) !==
          'access_token' || typeof claims.exp !== 'number' ||
        !claims.jti || !(holds || [clientId].concat(input.clientNames || [])
          .some(function (one: string): boolean {
            return IdentityAssertionIssue.hears(claims, one);
          })) ||
        !(claims.username || helpers.nameForSubject(String(claims.sub ||
                                                           ''))) ||
        !proved || IdentityAssertionIssue.spent(String(claims.jti)) ||
        (session && !IdentityAssertionIssue.liveSession(session, input)) ||
        !IdentityAssertionIssue.delegated(claims)) {
      log.debug("Leaving IdentityAssertionIssue.accessClaims(). Refused.");
      return refuse();
    }
    // A token issued for one transaction is for that operation, once, at its
    // own service (`carriedApproval()` in oauth2.ts).
    if (require('../common/agent_approvals')
      .carriesTransaction(claims.authorization_details)) {
      log.debug("Leaving IdentityAssertionIssue.accessClaims(). For one " +
                "transaction.");
      return IdentityAssertionIssue.refusal('STS-AGENT-1005',
        'invalid_request',
        'The access token was issued for one transaction, at one service, ' +
        'so no grant for another authorization server is issued from it.');
    }
    log.debug("Leaving IdentityAssertionIssue.accessClaims(). Open.");
    return { ok: true, claims: session
      ? Object.assign({}, claims, { sid: session }) : claims };
  }

  // Whether the delegation an agent's token was issued under still stands. A
  // token of nobody's agent has none to ask about.
  private static delegated(claims: Json): boolean {
    log.debug("Entering IdentityAssertionIssue.delegated().");
    let out = !claims.relationshipId;
    if (!out) {
      try {
        const read = require('../common/agent_delegations')
          .liveById(String(claims.relationshipId));
        out = !!read && read.ok === true;
      } catch (e) {
        // A register that cannot answer has not said that it stands.
        log.debug("Caught in IdentityAssertionIssue.delegated(): " +
                  ((e && (e as Error).message) || e));
        out = false;
      }
    }
    log.debug("Leaving IdentityAssertionIssue.delegated(). " + out);
    return out;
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
        'invalid_request',
        'This ID Token came from a sign-on session that has ended, so no ' +
        'identity assertion is issued from it.');
    }
    log.debug("Leaving IdentityAssertionIssue.idTokenClaims(). Open.");
    return { ok: true, claims: claims };
  }

  // The refresh token, opened and held to the same facts the refresh
  // grant holds it to. Scope and resource are compared only when audience
  // names this server: for any other server they are that server's words.
  //
  // THE SAME CHECKS, NOT THE SAME ERROR (#3682). The refresh grant answers
  // `invalid_grant`; here the token is an RFC 8693 subject_token, and
  // section 2.2.2 (repeated by the ID-JAG draft's section 4.3.4.3, which
  // names "a Refresh Token is expired or revoked") makes every refusal of
  // one `invalid_request`. Each keeps the refresh grant's STS code. A key
  // binding refused by its proof stays `invalid_dpop_proof` (RFC 9449), and
  // a grant that could not be read stays `temporarily_unavailable`: neither
  // is a statement about the token.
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
        'invalid_request',
        'The refresh token could not be verified as one this ' +
        'authorization server issued.');
    }
    if (String(claims.client_id || '') !== clientId) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Another client.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0141',
        'invalid_request',
        'The refresh token was issued to another client.');
    }
    if (!claims.jti || IdentityAssertionIssue.spent(String(claims.jti))) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). Revoked.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0214',
        'invalid_request', 'The refresh token was revoked.');
    }
    const bound = dpop.jktOf(claims);
    const proof = String(input.dpopJkt || '');
    if (bound && !proof) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). No proof.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0215',
        'invalid_request',
        'This refresh token is bound to a DPoP key, so the request ' +
        'must carry a DPoP proof from that key.');
    }
    if (bound && bound !== proof) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Another key.");
      return IdentityAssertionIssue.refusal('STS-OAUTH-0216',
        'invalid_request',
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
        'invalid_request',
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
      : { code: 'STS-OAUTH-0213', error: 'invalid_request',
          description: 'The refresh token\'s grant could not be read.' };
    if (standing) {
      log.debug("Leaving IdentityAssertionIssue.refreshClaims(). " +
                "Its grant.");
      // The refresh grant's `invalid_grant` is this exchange's
      // `invalid_request` (above); its other answers stand.
      const said = String(standing.error) === 'invalid_grant'
        ? 'invalid_request' : String(standing.error);
      return IdentityAssertionIssue.refusal(String(standing.code),
        said, String(standing.description),
        standing.error === 'temporarily_unavailable'
          ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST);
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
