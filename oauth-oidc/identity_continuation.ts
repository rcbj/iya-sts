// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: identity_continuation.ts
//
// ---------------------------------------------------------------------------
// THE NEXT ID-JAG OF A CHAIN, AT THE IDENTITY PROVIDER (#3513,
// draft-mcguinness-oauth-id-continuation-assertion-02 sections 5.1, 5.5
// and 6). `oauth2.identityContinuation` names the revision, or is `off`.
//
// An ID-JAG is good at one Resource Authorization Server. A service that was
// called with the access token it bought may have to call a further service
// for the same person, and holds nothing that person's identity provider
// would take. With this profile the first ID-JAG carries a HANDLE, the server
// that accepted it says so in a signed Identity Continuation Assertion
// (`continuation_assertion_issuer.ts`), and that is exchanged here for the
// next ID-JAG.
//
//   * THE ASSERTION SAYS WHERE THE WORK CAME FROM, AND NOTHING ELSE. The
//     person, the sign-in and the limits are the chain's
//     (`continuation_register.ts`), the target is the request's, and the
//     policy asked is the one an ID-JAG is always asked
//     (`IdentityAssertionIssue.prepare()`).
//   * WHAT THE FIRST EXCHANGE ALLOWED IS A CEILING. A later change of the
//     records can narrow it and never widen it.
//   * WORK AN AGENT BEGAN IS UNDER THE PERSON'S DELEGATION TO THAT AGENT, at
//     every step and whoever asks. Taking it back stops the work.
//   * ONE ASSERTION BUYS ONE ID-JAG. It is claimed for the whole cluster
//     after every check has passed and before anything is signed. The same
//     request sent again inside `oauth2.continuationRetryS` is given the
//     same ID-JAG. What is kept for that is encrypted under a key made from
//     the assertion, which is not kept, so the row alone gives nothing.
//   * NOTHING IS SAID ABOUT A CHAIN TO A CALLER THAT HAS NOT PROVED IT IS
//     THE ACTOR: its credential and its key are checked first.
//
// A library: it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import realms = require('../common/realms');
import stsCrypto = require('../common/crypto');
import claims = require('../cluster/cluster_claims');
import OauthOidcProperties = require('./properties');
import authorizationServers = require('./authorization_servers');
import IdentityAssertionIssue = require('./identity_assertion_issue');
import Targets = require('./identity_assertion_targets');
import ContinuationPolicy = require('./continuation_policy');
import Register = require('./continuation_register');
import TokenOrigins = require('./token_origins');

type Json = any;

/** What the token endpoint answers with. */
type Answer = ReturnType<typeof IdentityAssertionIssue.issue>;
type Refused = Extract<Answer, { ok: false }>;
type Prepared = Extract<ReturnType<typeof IdentityAssertionIssue.prepare>,
  { ok: true }>;
type Found = NonNullable<ReturnType<typeof Register.find>>;

/** The assertion, verified, with who signed it for which hop. */
interface Presented {
  claims: Json;
  found: Found;
  attester: Json;
}

const { log } = helpers;

const TYPE = 'urn:ietf:params:oauth:token-type:identity-continuation';
const TYP = 'oauth-identity-continuation+jwt';
const CLAIM = 'oauth2.identityContinuation';
const REFRESH_TYPE = 'urn:ietf:params:oauth:token-type:refresh_token';

// Section 3.2: what an assertion, and the actor in it, may not say.
const FORBIDDEN = ['sub', 'auth_time', 'acr', 'amr', 'sid', 'audience',
  'resource', 'scope', 'authorization_details', 'requested_token_type'];
const ACTOR_FORBIDDEN = ['exp', 'nbf', 'aud', 'scope', 'cnf', 'act'];

// What a refresh token's grant is asked by later. No token is kept.
const GRANT_CLAIMS = ['client_id', 'username', 'scope', 'grant_id',
  'grant_gen', 'grant_at', 'grant_type', 'refresh_family', 'jti',
  'origin_at', 'iat'];

// The refusals of `prepare()` in the words section 5.5.6 has for them.
const SAID: Record<string, string> = {
  access_denied: 'unauthorized_client',
  insufficient_user_authentication: 'invalid_target'
};

// assertion -> what was issued for it, for a retry. The key is a hash.
const issued = realms.map({ persist: 'oauth2.continuationIssued',
  expiresAt: realms.expiryField('expiresAt', 1) });

/**
 * Begins chains and continues them.
 */
class IdentityContinuation {
  /** The token type of the assertion. */
  static readonly TYPE = TYPE;
  /** Its JOSE `typ`. */
  static readonly TYP = TYP;

  /**
   * Whether the profile is on in this realm.
   *
   * @returns true where `oauth2.identityContinuation` names a revision
   */
  static enabled(): boolean {
    log.debug("Entering IdentityContinuation.enabled().");
    const out = String(config.value('oauth2.identityContinuation')) !== 'off';
    log.debug("Leaving IdentityContinuation.enabled(). " + out);
    return out;
  }

  /**
   * The metadata member of an identity provider (section 7.1).
   *
   * @param issues - whether this server issues ID-JAGs
   * @returns the member, or nothing
   */
  static metadata(issues: boolean): Json {
    log.debug("Entering IdentityContinuation.metadata().");
    log.debug("Leaving IdentityContinuation.metadata().");
    return issues && IdentityContinuation.enabled()
      ? { identity_continuation_supported: true } : {};
  }

  private static refusal(code: string, error: string, sentence: string,
      status: number = HttpStatus.BAD_REQUEST): Refused {
    log.debug("Entering IdentityContinuation.refusal(). " + code);
    log.debug("Leaving IdentityContinuation.refusal().");
    return { ok: false, code: code, error: error, sentence: sentence,
             status: status };
  }

  // The store could not be asked, so nothing is issued.
  private static later(): Refused {
    log.debug("Entering IdentityContinuation.later().");
    log.debug("Leaving IdentityContinuation.later().");
    return IdentityContinuation.refusal('STS-AGENT-0962',
      'temporarily_unavailable', 'The request could not be judged. Try ' +
      'again.', HttpStatus.SERVICE_UNAVAILABLE);
  }

  /**
   * One ID-JAG: the first of a chain where policy lets one begin, the next
   * of one where an Identity Continuation Assertion is the subject, and an
   * ordinary one otherwise.
   *
   * @param input - `IdentityAssertionIssue.issue()`'s, and `detailsText`,
   *   `authorization_details` as the request spelled it, `repeated`, a
   *   parameter sent more than once that may not be, and `actorToken`,
   *   whether an actor was named; `home`, which asks the person's home cell
   *   about a subject or a name; and `readActor`, a promise of `actor`
   * @returns a promise of the token response, or a refusal. A refusal of the
   *   issuance policy is thrown, as `issue()` throws it
   */
  static async issue(input: Json): Promise<Answer> {
    log.debug("Entering IdentityContinuation.issue().");
    let out: Answer;
    if (IdentityContinuation.enabled() && input.grantKind !== 'jwt' &&
        String(input.subjectTokenType || '') === TYPE) {
      out = await IdentityContinuation.next(input);
    } else {
      // A PERSON HOMED IN ANOTHER CELL IS CONFIRMED THERE FIRST (#98 D6), as
      // for every refresh. First, because the answer takes time and may end
      // what the person has here: everything else is read after it.
      const named = IdentityAssertionIssue.namedBy(input);
      const refused = await IdentityContinuation.homeRefusal(input, named);
      // Where nobody can be named, `prepare()` refuses, and an actor's own
      // credential is not spent on that.
      if (!refused && named && typeof input.readActor === 'function') {
        input.actor = await input.readActor();
      }
      const ready = refused || IdentityAssertionIssue.prepare(input);
      if (ready.ok === false) {
        out = ready;
      } else if (IdentityAssertionIssue.whoIs(ready.person) !== named) {
        // Not whom home was asked about: only now readable.
        out = IdentityContinuation.later();
      } else {
        // RFC 10092's grant begins no chain: a continuation is for servers
        // that trust one identity provider.
        if (IdentityContinuation.enabled() && input.grantKind !== 'jwt') {
          await IdentityContinuation.begin(input, ready);
        }
        out = IdentityAssertionIssue.sign(ready);
      }
    }
    log.debug("Leaving IdentityContinuation.issue(). " + out.ok);
    return out;
  }

  // Why the person's home cell does not let anything be issued about them,
  // or null: it does, they are homed here, or nobody is named.
  private static async homeRefusal(input: Json, person: string):
      Promise<Refused | null> {
    log.debug("Entering IdentityContinuation.homeRefusal().");
    const home = person && typeof input.home === 'function'
      ? await input.home(person) : { ok: true };
    log.debug("Leaving IdentityContinuation.homeRefusal(). " + home.ok);
    if (home.ok) {
      return null;
    }
    // No answer is not a refusal: the token is good for another try.
    return home.unanswered
      ? IdentityContinuation.refusal('STS-CELL-0056',
        'temporarily_unavailable', home.why, HttpStatus.SERVICE_UNAVAILABLE)
      : IdentityContinuation.refusal('STS-CELL-0056', 'invalid_request',
        home.why);
  }

  // What a chain may hang on: the person's live session, or the grant of the
  // refresh token presented. Null where neither can be named.
  private static anchorOf(input: Json, ready: Prepared): Json {
    log.debug("Entering IdentityContinuation.anchorOf().");
    const said = ready.claims;
    let out: Json = null;
    if (String(input.subjectTokenType) === REFRESH_TYPE) {
      const kept: Json = {};
      GRANT_CLAIMS.forEach(function (name): void {
        if (said[name] !== undefined) {
          kept[name] = said[name];
        }
      });
      out = { kind: 'grant', claims: kept };
      // A refresh token without offline_access is the session's, and so is
      // what it began.
      if (said.sid && !helpers.hasScope(String(said.scope || ''),
                                        'offline_access')) {
        out.sid = String(said.sid);
      }
    } else if (said.sid) {
      out = { kind: 'session', sid: String(said.sid) };
    }
    // The clients the subject_token descends from (#3426): `holds()` asks
    // about them at every step, and every assertion of the chain lists them.
    const origins = out ? TokenOrigins.plain(TokenOrigins.of(ready.payload))
      : undefined;
    if (origins) {
      out.origins = origins;
    }
    log.debug("Leaving IdentityContinuation.anchorOf(). " +
              (out ? out.kind : 'None.'));
    return out;
  }

  // Whether what a chain hangs on is still there. It throws where a register
  // cannot say.
  private static async holds(anchor: Json, input: Json): Promise<boolean> {
    log.debug("Entering IdentityContinuation.holds(). " + anchor.kind);
    // A grant ends with its own client's tokens, and a chain of either kind
    // with those of every client it descends from (#3426).
    let live = (!anchor.sid || input.sessionLive(anchor.sid) === true) &&
      !require('./dpop').endedTokenCode(Object.assign({}, anchor.claims,
        { sts_origin_clients: anchor.origins }), 'refresh_token');
    if (live && anchor.kind === 'grant') {
      const said = anchor.claims;
      const bcp = require('./oauth2_bcp');
      const family = bcp.familyOfRefresh(said);
      const read = bcp.grantMembersRead(family, said.jti);
      const stats = require('../common/admin_stats');
      if (read.unread) {
        // error-code: none — answered as STS-AGENT-0962 by the caller
        throw new Error('the members of a grant could not be read');
      }
      live = !require('./grant_management').refreshRefusal(said.grant_id,
        said.grant_gen, said.client_id) &&
        !require('../common/consent').refreshRefusal({
          username: String(said.username || ''),
          clientId: String(said.client_id || ''),
          scope: String(said.scope || ''), grantAt: said.grant_at,
          grantType: String(said.grant_type || '') }) &&
        // Rotation revokes one member and leaves another. A revoked grant
        // has none left.
        Array.from(read.jtis as Iterable<string>).some(function (jti) {
          return !stats.isRevoked(jti);
        }) && !(await claims.isClaimed({
          scope: 'oauth.refresh-family-revoked', value: family }));
    }
    log.debug("Leaving IdentityContinuation.holds(). " + live);
    return live;
  }

  /**
   * Puts a handle in the first ID-JAG, where the record of its audience lets
   * work go on from there and there is a session or grant for it to hang on.
   * Otherwise the ID-JAG is an ordinary one (section 5.1.2).
   *
   * @param input - `issue()`'s
   * @param ready - `prepare()`'s answer, whose payload is given the handle
   * @returns a promise of nothing
   */
  private static async begin(input: Json, ready: Prepared): Promise<void> {
    log.debug("Entering IdentityContinuation.begin().");
    const audience = String(ready.payload.aud);
    const permits = Targets.of(input.profileId, audience).continuation;
    const anchor = permits && ready.person.username &&
      (!permits.clients || permits.clients.indexOf(ready.clientId) >= 0)
      ? IdentityContinuation.anchorOf(input, ready) : null;
    if (!anchor || (permits.anchors &&
        permits.anchors.indexOf(anchor.kind) < 0) ||
        !(await IdentityContinuation.holds(anchor, input))) {
      log.debug("Leaving IdentityContinuation.begin(). No chain.");
      return;
    }
    const root = ContinuationPolicy.identity(permits, ready.clientId,
      input.issuer);
    const now = Date.now();
    // A grant's chain ends with the refresh token that began it at the
    // latest, though rotation may have made the grant last longer.
    const until = Math.min(now +
      Number(config.value('oauth2.continuationLifetimeS')) * 1000,
    anchor.kind === 'grant' && Number(ready.claims.exp) > 0
      ? Number(ready.claims.exp) * 1000 : Infinity);
    // One count for every chain of the same person's grant, client and
    // server, so asking again for the first ID-JAG starts no new count.
    const budget = stsCrypto.sha256Base64Url(JSON.stringify([
      anchor.sid || '', anchor.claims ? require('./oauth2_bcp')
        .familyOfRefresh(anchor.claims) : '', ready.person.localSub,
      ready.clientId, audience]));
    const taken = await Register.take('hops', budget,
      Number(config.value('oauth2.continuationHops')), 0, until);
    if (!taken.ok) {
      log.debug("Leaving IdentityContinuation.begin(). " + taken.why);
      return;
    }
    const signIn: Json = {};
    ['auth_time', 'acr', 'amr'].forEach(function (name): void {
      if (ready.payload[name] !== undefined) {
        signIn[name] = ready.payload[name];
      }
    });
    const chain = Register.open({ profileId: String(input.profileId || ''),
      audience: audience, username: ready.person.username,
      sub: ready.person.localSub, root: root, client: ready.clientId,
      signIn: signIn, anchor: anchor,
      agent: ready.agentId ? { agentId: String(ready.agentId),
        relationshipId: String(ready.relationshipId || ''),
        clientId: ready.clientId } : null,
      permits: { actors: permits.actors, audiences: permits.audiences,
                 scopes: permits.scopes || null,
                 resources: permits.resources || null },
      budget: budget, createdAt: now, expiresAt: until });
    const handle = Register.handle();
    Register.add(handle, chain, null, { audience: audience, actor: root,
      client: ready.clientId, jti: ready.payload.jti });
    ready.payload.identity_continuation_handle = handle;
    log.debug("Leaving IdentityContinuation.begin(). A chain.");
  }

  // Section 5.5.3, in the order section 5.5.6 gives the answers.
  private static async next(input: Json): Promise<Answer> {
    log.debug("Entering IdentityContinuation.next().");
    const clientId = String(input.clientId || '');
    let out: Answer;
    try {
      const wrong = IdentityContinuation.parameters(input);
      const seen = wrong || await IdentityContinuation.presented(input);
      const actor = 'ok' in seen ? seen
        : IdentityContinuation.actorRefusal(input, seen, clientId);
      if (actor) {
        out = actor;
      } else {
        out = await IdentityContinuation.judged(input, seen as Presented,
          clientId);
      }
    } catch (e) {
      if (errorCodes.codeOf(e as Json)) {
        // The issuance policy's own refusal, which the endpoint answers.
        log.debug("Leaving IdentityContinuation.next(). The policy.");
        throw e;
      }
      log.error(errorCodes.tag('STS-AGENT-0962') + 'identity continuation: ' +
        'a request could not be judged: ' +
        ((e && (e as Error).message) || e));
      out = IdentityContinuation.later();
    }
    log.debug("Leaving IdentityContinuation.next(). " + out.ok);
    return out;
  }

  // Rule 1.
  private static parameters(input: Json): Refused | null {
    log.debug("Entering IdentityContinuation.parameters().");
    const audiences = [].concat(input.audiences || []).filter(Boolean);
    let why = '';
    if (!authorizationServers.issuesIdentityAssertion(input.profileId)) {
      why = 'This authorization server does not issue identity assertions.';
    } else if (input.repeated) {
      why = input.repeated + ' may be sent once.';
    } else if (audiences.length !== 1) {
      why = 'Name one authorization server in audience.';
    } else if (input.actorToken) {
      why = 'A continuation names no actor_token: the client is the actor.';
    }
    log.debug("Leaving IdentityContinuation.parameters(). " + why);
    return why ? IdentityContinuation.refusal('STS-AGENT-0955',
      'invalid_request', why) : null;
  }

  private static unacceptable(): Refused {
    log.debug("Entering IdentityContinuation.unacceptable().");
    log.debug("Leaving IdentityContinuation.unacceptable().");
    // One sentence for all of them, an unknown handle included: a caller
    // learns nothing about which handles there are.
    return IdentityContinuation.refusal('STS-AGENT-0955', 'invalid_request',
      'The Identity Continuation Assertion is not one this server accepts.');
  }

  // Why the claims are not an assertion's (section 3.2), or ''.
  private static shape(header: Json, said: Json, issuer: string): string {
    log.debug("Entering IdentityContinuation.shape().");
    const text = function (value: unknown): boolean {
      log.debug("Entering text().");
      log.debug("Leaving text().");
      return typeof value === 'string' && value.length > 0;
    };
    const number = function (value: unknown): boolean {
      log.debug("Entering number().");
      log.debug("Leaving number().");
      return typeof value === 'number' && isFinite(value);
    };
    const object = function (value: unknown): boolean {
      log.debug("Entering object().");
      log.debug("Leaving object().");
      return !!value && typeof value === 'object' && !Array.isArray(value);
    };
    let why = '';
    if (!object(header) || header.typ !== TYP) {
      why = 'typ';
    } else if (stsCrypto.JWS_ASYMMETRIC_ALGS.indexOf(header.alg) < 0) {
      why = 'alg';
    } else if (!object(said) || !['iss', 'aud', 'jti',
      'identity_continuation_handle'].every((one) => text(said[one]))) {
      why = 'a claim is missing';
    } else if (said.aud !== issuer) {
      why = 'aud';
    } else if (FORBIDDEN.some((one) => said[one] !== undefined)) {
      why = 'a claim it may not have';
    } else if (!object(said.act) || !text(said.act.iss) ||
        !text(said.act.sub) || ACTOR_FORBIDDEN.some((one) =>
      said.act[one] !== undefined)) {
      why = 'act';
    } else if (!object(said.cnf) || Object.keys(said.cnf).length !== 1 ||
        !text(said.cnf.jkt)) {
      why = 'cnf';
    } else if (!number(said.iat) || !number(said.exp) ||
        (said.nbf !== undefined && !number(said.nbf))) {
      why = 'a time';
    }
    log.debug("Leaving IdentityContinuation.shape(). " + why);
    return why;
  }

  // Rules 2 and 3: the assertion, signed by one this realm lets attest for
  // the server the hop was issued to.
  private static async presented(input: Json): Promise<Presented | Refused> {
    log.debug("Entering IdentityContinuation.presented().");
    const token = String(input.subjectToken || '');
    const parts = token.split('.');
    let header: Json = null;
    let said: Json = null;
    try {
      header = helpers.jsonFromB64u(parts[0]);
      said = parts.length === 3 ? helpers.jsonFromB64u(parts[1]) : null;
    } catch (e) {
      log.debug("Caught in IdentityContinuation.presented(): " +
        ((e && (e as Error).message) || e));
      said = null;
    }
    const why = IdentityContinuation.shape(header, said,
      String(input.issuer));
    const found = why ? null
      : Register.find(said.identity_continuation_handle);
    const attester = found ? IdentityContinuation.attesterOf(found, said)
      : null;
    if (!attester) {
      log.debug("Leaving IdentityContinuation.presented(). " + why);
      return IdentityContinuation.unacceptable();
    }
    const kid = typeof header.kid === 'string' ? header.kid : '';
    const fetched = attester.jwks ? { jwks: attester.jwks }
      : await require('./client_jwks').ensure(attester.jwksUri, kid);
    if (!fetched || !fetched.jwks) {
      log.debug("Leaving IdentityContinuation.presented(). No keys.");
      return IdentityContinuation.refusal('STS-AGENT-0963',
        'temporarily_unavailable', 'The keys of the assertion\'s issuer ' +
        'could not be fetched. Try again.', HttpStatus.SERVICE_UNAVAILABLE);
    }
    const keys: Json[] = (require('./assertion_grant')
      .keysFrom(fetched.jwks).keys || []).filter(function (one: Json) {
      return (!kid || one.kid === kid) && one.jwk.use !== 'enc' &&
        (!one.jwk.alg || one.jwk.alg === header.alg);
    });
    let good = false;
    for (let i = 0; i < keys.length && !good; i += 1) {
      try {
        // Its times are rule 6, asked once the actor is known.
        good = !!(await stsCrypto.verifyJwsAsync(token, keys[i].key,
          { algorithms: [header.alg], ignoreExpiration: true,
            ignoreNotBefore: true }));
      } catch (e) {
        // Another key of the set may be the one that signed it.
        log.debug("Caught in IdentityContinuation.presented(): " +
          ((e && (e as Error).message) || e));
      }
    }
    log.debug("Leaving IdentityContinuation.presented(). " + good);
    return good ? { claims: said, found: found!, attester: attester }
      : IdentityContinuation.unacceptable();
  }

  // Who the current record lets attest for the hop's server, and in whose
  // names it may name an actor (section 9.4).
  private static attesterOf(found: Found, said: Json): Json {
    log.debug("Entering IdentityContinuation.attesterOf().");
    const now = Targets.of(found.chain.profileId, found.path[0].audience)
      .continuation;
    const out = ((now && now.attesters) || []).filter(function (one: Json) {
      return one.issuer === said.iss;
    })[0];
    log.debug("Leaving IdentityContinuation.attesterOf(). " + !!out);
    return out || null;
  }

  // Rule 5: the client is the actor, and holds the key.
  private static actorRefusal(input: Json, seen: Presented,
      clientId: string): Refused | null {
    log.debug("Entering IdentityContinuation.actorRefusal().");
    const own = ContinuationPolicy.identity(
      Targets.of(seen.found.chain.profileId, seen.found.path[0].audience)
        .continuation, clientId, String(input.issuer));
    const named = seen.claims.act;
    const paired = seen.attester.actorIssuers || [String(input.issuer)];
    let out: Refused | null = null;
    if (input.clientAuthenticated !== true || !clientId) {
      out = IdentityContinuation.refusal('STS-AGENT-0900', 'invalid_client',
        'The client that continues has to authenticate.',
        HttpStatus.UNAUTHORIZED);
    } else if (named.iss !== own.iss || named.sub !== own.sub ||
        paired.indexOf(named.iss) < 0 ||
        String(input.profileId || '') !== seen.found.chain.profileId) {
      out = IdentityContinuation.unacceptable();
    } else if (!input.dpopJkt || input.dpopJkt !== seen.claims.cnf.jkt) {
      out = IdentityContinuation.refusal('STS-AGENT-0956',
        'invalid_dpop_proof', 'The request has to carry a DPoP proof from ' +
        'the key the assertion is bound to.');
    }
    log.debug("Leaving IdentityContinuation.actorRefusal(). " + !out);
    return out;
  }

  // Whether the hop can still be used at all. A chain whose anchor is gone,
  // or whose permission was withdrawn, is ended here and stays ended.
  private static async unusable(input: Json, found: Found):
      Promise<Refused | null> {
    log.debug("Entering IdentityContinuation.unusable().");
    const chain = found.chain;
    let why = chain.ended;
    if (!why && chain.expiresAt <= Date.now()) {
      why = 'expired';
    }
    if (!why && !Targets.of(chain.profileId, chain.audience).continuation) {
      why = 'withdrawn';
    }
    if (!why && !(await IdentityContinuation.holds(chain.anchor, input))) {
      why = chain.anchor.kind;
    }
    if (why && !chain.ended && why !== 'expired') {
      Register.end(chain.id, why);
    }
    // A step ends with the tokens of the client it was issued to (#3426),
    // and what was continued from it ends too. Asked at every use and not
    // written down: the other branches of the chain go on.
    if (!why && found.path.some((hop) => hop.revoked ||
        !!require('./dpop').endedTokenCode({ client_id: hop.client,
                                             origin_at: hop.createdAt }))) {
      why = 'revoked';
    }
    log.debug("Leaving IdentityContinuation.unusable(). " + why);
    return why ? IdentityContinuation.over() : null;
  }

  private static over(): Refused {
    log.debug("Entering IdentityContinuation.over().");
    log.debug("Leaving IdentityContinuation.over().");
    return IdentityContinuation.refusal('STS-AGENT-0954',
      'invalid_continuation', 'The work can no longer be continued. Begin ' +
      'again with the person\'s own identity assertion.');
  }

  // Rules 4, 6 and 7, and the issuance.
  private static async judged(input: Json, seen: Presented,
      clientId: string): Promise<Answer> {
    log.debug("Entering IdentityContinuation.judged().");
    const said = seen.claims;
    const chain = seen.found.chain;
    const reservation = said.iss + ' ' + said.jti;
    const print = IdentityContinuation.fingerprint(input, said);
    // The person as they are called now, confirmed at home before anything
    // is read, for a retry as for the first request (`issue()`).
    const now = IdentityAssertionIssue.nameNow(String(chain.sub));
    const username = now.username || chain.username;
    const home = !now.missing && typeof input.home === 'function'
      ? await input.home(IdentityAssertionIssue.whoIs({ username: username,
        localSub: String(chain.sub) })) : { ok: true };
    if (now.missing === 'unread' || home.unanswered) {
      log.debug("Leaving IdentityContinuation.judged(). Not known.");
      return IdentityContinuation.later();
    }
    if (!home.ok) {
      log.debug("Leaving IdentityContinuation.judged(). Home.");
      return IdentityContinuation.refusal('STS-AGENT-0961',
        'unauthorized_client', 'The person\'s home does not let that work ' +
        'go on.');
    }
    if (now.missing) {
      log.debug("Leaving IdentityContinuation.judged(). The person is gone.");
      return IdentityContinuation.over();
    }
    const before = await IdentityContinuation.again(input, seen, reservation,
                                                    print);
    if (before) {
      log.debug("Leaving IdentityContinuation.judged(). A second time.");
      return before;
    }
    const gone = await IdentityContinuation.unusable(input, seen.found);
    if (gone) {
      log.debug("Leaving IdentityContinuation.judged(). Ended.");
      return gone;
    }
    const lineage = IdentityContinuation.lineage(seen);
    if (lineage.length > Number(config.value('oauth2.actorChainDepth'))) {
      log.debug("Leaving IdentityContinuation.judged(). Too deep.");
      return IdentityContinuation.limited('more actors');
    }
    if (IdentityContinuation.stale(said)) {
      log.debug("Leaving IdentityContinuation.judged(). Stale.");
      return IdentityContinuation.unacceptable();
    }
    const ready = IdentityContinuation.permitted(input, seen, clientId,
                                                 lineage, username);
    if (ready.ok === false) {
      log.debug("Leaving IdentityContinuation.judged(). Not permitted.");
      return ready;
    }
    const held = await claims.claim({ scope: CLAIM, value: reservation,
      ttlMs: Math.max(1000, (said.exp +
        OauthOidcProperties.CONTINUATION_SKEW_S) * 1000 - Date.now()) });
    if (held.ok !== true) {
      log.debug("Leaving IdentityContinuation.judged(). Not ours.");
      return held.reason === 'used' ? IdentityContinuation.unacceptable()
        : IdentityContinuation.later();
    }
    const spent = await IdentityContinuation.counted(chain, seen.found);
    if (spent.ok === false) {
      // Nothing was issued for it, so it has not been used.
      await claims.release(held.handle);
      log.debug("Leaving IdentityContinuation.judged(). A limit.");
      return spent.refused;
    }
    const handle = Register.handle();
    Register.add(handle, chain, seen.found.path[0], {
      audience: String(ready.payload.aud), actor: said.act,
      client: clientId, jti: ready.payload.jti });
    ready.payload.identity_continuation_handle = handle;
    const made = IdentityAssertionIssue.sign(ready);
    IdentityContinuation.keep(reservation, print, String(input.subjectToken),
                              made.response, ready.payload.exp);
    log.debug("Leaving IdentityContinuation.judged(). Continued.");
    return made;
  }

  // Rule 6, but for the replay.
  private static stale(said: Json): boolean {
    log.debug("Entering IdentityContinuation.stale().");
    const now = Date.now() / 1000;
    const skew = Math.min(OauthOidcProperties.CONTINUATION_SKEW_S,
      Math.max(0, Number(config.value('oauth2.clockSkewS'))));
    const out = said.iat > now + skew || said.exp <= said.iat ||
      said.exp + skew <= now ||
      (said.nbf !== undefined && said.nbf > now + skew) ||
      said.exp - said.iat > OauthOidcProperties.CONTINUATION_LIFE_S;
    log.debug("Leaving IdentityContinuation.stale(). " + out);
    return out;
  }

  private static limited(what: string): Refused {
    log.debug("Entering IdentityContinuation.limited(). " + what);
    log.debug("Leaving IdentityContinuation.limited().");
    return IdentityContinuation.refusal('STS-AGENT-0958', 'invalid_request',
      'The work would be continued with ' + what + ' than this service ' +
      'allows.');
  }

  // The actor on top of the hop's own line. Two entries for one actor in a
  // row are one.
  private static lineage(seen: Presented): Json[] {
    log.debug("Entering IdentityContinuation.lineage().");
    const line = Register.lineage(seen.found.path);
    const top = seen.claims.act;
    const same = line[0] && line[0].iss === top.iss && line[0].sub === top.sub;
    log.debug("Leaving IdentityContinuation.lineage().");
    return same ? line : [{ iss: top.iss, sub: top.sub }].concat(line);
  }

  // Rule 7: the chain's own limits and the record as it is now, and then
  // everything any ID-JAG is asked.
  private static permitted(input: Json, seen: Presented, clientId: string,
      lineage: Json[], username: string): Prepared | Refused {
    log.debug("Entering IdentityContinuation.permitted().");
    const chain = seen.found.chain;
    const now = Targets.of(chain.profileId, seen.found.path[0].audience)
      .continuation || {};
    const within = function (member: string, value: string): boolean {
      log.debug("Entering within().");
      const ok = [chain.permits, now].every(function (one: Json): boolean {
        return !one[member] || one[member].indexOf(value) >= 0;
      });
      log.debug("Leaving within(). " + ok);
      return ok;
    };
    const audience = Targets.issuerNamed(chain.profileId,
      String([].concat(input.audiences)[0]));
    const target = Targets.of(chain.profileId, audience);
    if (!within('actors', clientId)) {
      log.debug("Leaving IdentityContinuation.permitted(). The actor.");
      return IdentityContinuation.refusal('STS-AGENT-0957',
        'unauthorized_client', 'This client may not continue that work.');
    }
    if (!within('audiences', audience)) {
      log.debug("Leaving IdentityContinuation.permitted(). The server.");
      return IdentityContinuation.refusal('STS-AGENT-0959', 'invalid_target',
        'That work may not be continued to that authorization server.');
    }
    // It ends with whatever the chain descends from, and with the client of
    // every step above it, as `unusable()` judges the step itself.
    const origins = TokenOrigins.from([{ origins: chain.anchor.origins || [] },
      { origins: seen.found.path.map((hop) => ({ client_id: hop.client,
                                                 at: hop.createdAt })) }],
    null);
    if (!origins) {
      log.debug("Leaving IdentityContinuation.permitted(). Descent.");
      return IdentityContinuation.refusal('STS-OAUTH-1063',
        'invalid_continuation', 'That work descends from more clients than ' +
        'an identity assertion may.');
    }
    // The key is the one proved, whatever the record prefers: the assertion
    // is bound to it. No actor is read but the one above.
    const asked = Object.assign({}, input, { x5t: '', actor: null,
      opened: { claims: Object.assign({ exp: Math.floor(
        chain.expiresAt / 1000), sub: chain.sub, username: username,
        sts_origin_clients: origins }, chain.signIn),
      person: { username: username, localSub: chain.sub } } });
    const ready = IdentityAssertionIssue.prepare(asked);
    if (ready.ok === false) {
      log.debug("Leaving IdentityContinuation.permitted(). " + ready.code);
      return Object.assign({}, ready, { extra: undefined,
        error: SAID[ready.error] || ready.error });
    }
    const scopes = String(ready.payload.scope || '').split(' ')
      .filter(Boolean);
    const resources = [].concat(ready.payload.resource || []).map(String);
    if (!scopes.length || !scopes.every((one) => within('scopes', one))) {
      log.debug("Leaving IdentityContinuation.permitted(). The scope.");
      return IdentityContinuation.refusal('STS-AGENT-0960', 'invalid_scope',
        scopes.length ? 'That work may not be continued with that scope.'
          : 'Name the scope that is needed, in scope.');
    }
    if (!resources.every((one) => within('resources', one))) {
      log.debug("Leaving IdentityContinuation.permitted(). The resource.");
      return IdentityContinuation.refusal('STS-AGENT-0959', 'invalid_target',
        'That work may not be continued to that resource.');
    }
    // Work an agent began is under the person's delegation to it, however far
    // it has gone: one that was narrowed or taken back narrows or stops it.
    if (chain.agent && !IdentityAssertionIssue.coveredBy(chain.agent,
      audience, scopes, resources)) {
      log.debug("Leaving IdentityContinuation.permitted(). The delegation.");
      return IdentityContinuation.refusal('STS-AGENT-1004',
        'unauthorized_client',
        'The person\'s delegation to the agent that began that work, or ' +
        'this service\'s policy, does not allow what was asked for.');
    }
    const shown = lineage.slice(0, target.actorDepth || lineage.length);
    ready.payload.act = shown.reduceRight(function (inner: Json, one: Json) {
      return Object.assign({ iss: one.iss, sub: one.sub },
                           inner ? { act: inner } : {});
    }, null);
    log.debug("Leaving IdentityContinuation.permitted(). Yes.");
    return ready;
  }

  // Section 6.3's counts, each given back where a later one refuses.
  private static async counted(chain: Found['chain'], found: Found):
      Promise<{ ok: true } | { ok: false, refused: Refused }> {
    log.debug("Entering IdentityContinuation.counted().");
    const minute = Math.floor(Date.now() / 60000);
    const limits: Array<[string, string, number, number, number, string]> = [
      ['children', found.path[0].id,
        Number(config.value('oauth2.continuationFanOut')), 0,
        chain.expiresAt, 'more branches'],
      ['rate', chain.budget,
        Number(config.value('oauth2.continuationRate')), minute,
        (minute + 2) * 60000, 'more requests a minute'],
      ['hops', chain.budget, Number(config.value('oauth2.continuationHops')),
        0, chain.expiresAt, 'more steps']];
    const taken: Array<{ undo: () => Promise<void> }> = [];
    let refused: Refused | null = null;
    for (let i = 0; i < limits.length && !refused; i += 1) {
      const [what, key, limit, period, until, said] = limits[i];
      // 0 is no limit, and the steps always have one.
      const one = limit > 0
        ? await Register.take(what, key, limit, period, until) : null;
      if (one && one.ok) {
        taken.push(one);
      } else if (one) {
        refused = one.why === 'store' ? IdentityContinuation.later()
          : IdentityContinuation.limited(said);
      }
    }
    for (const one of refused ? taken : []) {
      await one.undo();
    }
    log.debug("Leaving IdentityContinuation.counted(). " + !refused);
    return refused ? { ok: false, refused: refused } : { ok: true };
  }

  // Section 5.5.7.1: which request a retry has to be.
  private static fingerprint(input: Json, said: Json): string {
    log.debug("Entering IdentityContinuation.fingerprint().");
    const set = function (values: Json): string[] {
      log.debug("Entering set().");
      log.debug("Leaving set().");
      return Array.from(new Set<string>(values.map(String))).sort();
    };
    log.debug("Leaving IdentityContinuation.fingerprint().");
    return stsCrypto.sha256Base64Url(JSON.stringify([
      String([].concat(input.audiences)[0]), set(input.resources || []),
      set(String(input.scope || '').split(/\s+/).filter(Boolean)),
      String(input.detailsText || ''), said.act.iss, said.act.sub,
      said.cnf.jkt, stsCrypto.sha256Base64Url(String(input.subjectToken))]));
  }

  private static windowMs(): number {
    log.debug("Entering IdentityContinuation.windowMs().");
    log.debug("Leaving IdentityContinuation.windowMs().");
    return Number(config.value('oauth2.continuationRetryS')) * 1000;
  }

  // The key what was issued is encrypted under: made from the assertion,
  // which the client still holds and this service does not keep.
  private static sealing(token: string): Buffer {
    log.debug("Entering IdentityContinuation.sealing().");
    log.debug("Leaving IdentityContinuation.sealing().");
    return Buffer.from(stsCrypto.sha256Base64Url(
      'iya-sts identity continuation retry ' + token), 'base64url');
  }

  private static keep(reservation: string, print: string, token: string,
      response: Json, exp: number): void {
    log.debug("Entering IdentityContinuation.keep().");
    const until = Math.min(exp * 1000,
                           Date.now() + IdentityContinuation.windowMs());
    if (until > Date.now()) {
      issued.set(stsCrypto.sha256Base64Url(reservation), { print: print,
        sealed: stsCrypto.encryptJweCompact(JSON.stringify(response),
          { alg: 'dir', enc: 'A256GCM',
            secret: IdentityContinuation.sealing(token) }),
        exp: exp, expiresAt: until });
    }
    log.debug("Leaving IdentityContinuation.keep().");
  }

  // An assertion that was already used: the same ID-JAG for the same request
  // while it can still be redeemed, and otherwise a refusal. Null for one
  // that was not.
  private static async again(input: Json, seen: Presented,
      reservation: string, print: string): Promise<Answer | null> {
    log.debug("Entering IdentityContinuation.again().");
    if (!(await claims.isClaimed({ scope: CLAIM, value: reservation }))) {
      log.debug("Leaving IdentityContinuation.again(). The first time.");
      return null;
    }
    const row = issued.getOrThrow(stsCrypto.sha256Base64Url(reservation));
    const now = Date.now();
    if (!row || row.print !== print || row.expiresAt <= now ||
        row.exp * 1000 <= now) {
      log.debug("Leaving IdentityContinuation.again(). Used.");
      return IdentityContinuation.unacceptable();
    }
    const gone = await IdentityContinuation.unusable(input, seen.found);
    if (gone) {
      log.debug("Leaving IdentityContinuation.again(). Ended.");
      return gone;
    }
    const response = JSON.parse(stsCrypto.decryptJweCompact(row.sealed,
      { secret: IdentityContinuation.sealing(String(input.subjectToken)),
        allowedAlg: 'dir', allowedEnc: 'A256GCM' }).plaintext.toString());
    response.expires_in = Math.max(1, Math.floor(row.exp - now / 1000));
    log.debug("Leaving IdentityContinuation.again(). The same one.");
    return { ok: true, response: response };
  }

  /**
   * Registers the job that removes what has expired, once.
   */
  static scheduleJobs(): void {
    log.debug("Entering IdentityContinuation.scheduleJobs().");
    const scheduler = require('../cluster/scheduler');
    if (!scheduler.job(Register.PURGE_JOB)) {
      scheduler.register({
        id: Register.PURGE_JOB,
        title: 'Identity continuation: expired chains',
        describe: 'Removes each chain of continued work once it has ' +
                  'expired, with its steps and counts, and each answer kept ' +
                  'for a retry (#3513).',
        owner: 'oauth-oidc/identity_continuation.ts',
        kind: 'cluster', scope: 'realm', everyMs: function (): number {
          return 3600000;
        },
        manual: true,
        run: async function (): Promise<Json> {
          let gone = Register.purge();
          const now = Date.now();
          const old: string[] = [];
          issued.forEach(function (row: Json, key: string): void {
            if (Number(row.expiresAt) <= now) {
              old.push(key);
            }
          });
          old.forEach(function (key): void {
            issued.delete(key);
          });
          gone += old.length;
          return { summary: gone + ' row(s) removed' };
        }
      });
    }
    log.debug("Leaving IdentityContinuation.scheduleJobs().");
  }
}

export = IdentityContinuation;
