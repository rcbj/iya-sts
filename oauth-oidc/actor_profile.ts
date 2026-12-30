// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: actor_profile.ts
//
// ---------------------------------------------------------------------------
// THE OAUTH ACTOR PROFILE FOR DELEGATION, OVER ID-JAG (#3513,
// draft-ietf-oauth-actor-profile-00; `sub_profile` is
// draft-mora-oauth-entity-profiles-02).
//
// ID-JAG accepts an `actor_token` and leaves what it means to a later
// profile. This is that profile, at both of the servers an ID-JAG passes
// through. `oauth2.actorProfile` names the revision, or is `off`.
//
// THREE RULES CARRY THE REST.
//
//   1. AN ACTOR IS TWO VALUES, `iss` AND `sub`. `act.iss` is the namespace of
//      the identifier and never the token's issuer, so an inherited actor
//      without one is refused rather than completed.
//   2. THE CLIENT IS NOT THE ACTOR. An actor comes from a credential that
//      names it in its own `sub` (`credential()`), or from the subject
//      token's `may_act`. A request with neither names no actor, whoever the
//      client is.
//   3. AN ACTOR IS NOT AUTHORITY. The credential has to be the agent whose
//      client asks, and the person's live delegation to that agent is asked
//      for by the caller. Inner actors are history: nothing is decided by
//      them.
//
// A chain is preserved whole or the request is refused. Nothing here shortens
// one: the profile lets a chain be shortened only under a trust agreement
// that marks what was left out, and there is no such agreement to read.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import TokenOrigins = require('./token_origins');

type Json = any;

/** One actor, and the ones before it. */
interface Actor {
  iss: string;
  sub: string;
  sub_profile?: string;
  act?: Actor;
  [member: string]: unknown;
}

interface Problem {
  code: string;
  error: string;
  sentence: string;
}

const { log } = helpers;

/** A list of entity profiles, by that specification's syntax. */
const PROFILES =
  /^[\x21\x23-\x5B\x5D-\x7E]+( [\x21\x23-\x5B\x5D-\x7E]+)*$/;

const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
const ACCESS_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

// draft-mora-oauth-entity-profiles-02 section 3.1's values, by who carries
// one, as this server uses them.
const ENTITY_PROFILES = {
  client: ['native_app', 'web_app', 'browser_app', 'service', 'ai_agent'],
  subject: ['user', 'service', 'ai_agent'],
  actor: ['service', 'ai_agent']
};

/**
 * Establishes, checks and chains the actor of an identity assertion.
 */
class ActorProfile {
  /** The grant profile a server that processes actors advertises. */
  static readonly PROFILE =
    'urn:ietf:params:oauth:grant-profile:actor-profile';

  /**
   * Whether the profile is on in this realm.
   *
   * @returns true where `oauth2.actorProfile` names a revision
   */
  static enabled(): boolean {
    log.debug("Entering ActorProfile.enabled().");
    const out = String(config.value('oauth2.actorProfile')) !== 'off';
    log.debug("Leaving ActorProfile.enabled(). " + out);
    return out;
  }

  private static problem(code: string, error: string, sentence: string):
      Problem {
    log.debug("Entering ActorProfile.problem(). " + code);
    log.debug("Leaving ActorProfile.problem().");
    return { code: code, error: error, sentence: sentence };
  }

  // A StringOrURI: any text, and a URI where it has a colon.
  private static named(value: unknown): boolean {
    log.debug("Entering ActorProfile.named().");
    const ok = typeof value === 'string' && value.length > 0 &&
      value.length <= 2048 && (value.indexOf(':') < 0 ||
        /^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$/.test(value));
    log.debug("Leaving ActorProfile.named(). " + ok);
    return ok;
  }

  /**
   * Why a chain is not one this profile carries, or null.
   *
   * @param act - the outermost actor object
   * @returns the sentence, or null
   */
  static chainProblem(act: unknown): string | null {
    log.debug("Entering ActorProfile.chainProblem().");
    const most = Number(config.value('oauth2.actorChainDepth'));
    let depth = 0;
    let why: string | null = null;
    let at: Json = act;
    while (!why && at !== undefined) {
      depth += 1;
      if (depth > most) {
        why = 'The chain of actors is longer than this server accepts.';
      } else if (!at || typeof at !== 'object' || Array.isArray(at) ||
          !ActorProfile.named(at.sub) || !ActorProfile.named(at.iss)) {
        why = 'Each actor has to be named by iss and sub.';
      } else if (at.client_profile !== undefined) {
        why = 'An actor carries no client_profile.';
      } else if (at.sub_profile !== undefined &&
          !(typeof at.sub_profile === 'string' &&
            PROFILES.test(at.sub_profile))) {
        why = 'An actor\'s sub_profile is not a list of entity profiles.';
      }
      at = at && at.act;
    }
    log.debug("Leaving ActorProfile.chainProblem(). " + (why || depth));
    return why;
  }

  /**
   * Whether a resource says that a delegated token for it has to name its
   * actors as this profile does (section 10.2): its own metadata, published
   * here or loaded onto its application.
   *
   * @param targets - the audiences of the token
   * @returns whether one of them does
   */
  static requiredBy(targets: unknown): boolean {
    log.debug("Entering ActorProfile.requiredBy().");
    // Required here: both are above this library in the require order.
    const authorizationServers: Json = require('./authorization_servers');
    const applications: Json = require('../common/applications');
    const list: unknown[] = Array.isArray(targets) ? targets : [];
    const out = list.some(function (target: unknown): boolean {
      const found = authorizationServers.findProtectedResource(target);
      if (found && found.entry && found.entry.actorProfileRequired === true) {
        return true;
      }
      const entry: Json = applications.applicationForTarget(target);
      const held = entry && ((entry.fields || {}).oauthResourceMetadata ||
        entry.oauthResourceMetadata);
      if (!held) {
        return false;
      }
      try {
        return JSON.parse(String([].concat(held)[0]))
          .actor_profile_required === true;
      } catch (e: any) {
        // The attribute is validated when it is written, so this is a value
        // written another way; it states no requirement.
        log.debug("Caught in ActorProfile.requiredBy(): " +
                  ((e && e.message) || e));
        return false;
      }
    });
    log.debug("Leaving ActorProfile.requiredBy(). " + out);
    return out;
  }

  /**
   * The chain a new token carries: the actor unchanged where it is the one
   * already outermost, and outside the chain otherwise (table 4).
   *
   * @param actor - the new actor, or null where the request names none
   * @param inbound - the chain the subject token carried, or undefined
   * @returns the chain, undefined for none, or the problem
   */
  static chained(actor: Actor | null, inbound: Json):
      { act?: Actor, problem?: Problem } {
    log.debug("Entering ActorProfile.chained().");
    const bad = inbound === undefined ? null
      : ActorProfile.chainProblem(inbound);
    let out: { act?: Actor, problem?: Problem };
    if (bad) {
      out = { problem: ActorProfile.problem('STS-AGENT-0951',
        'invalid_request', bad) };
    } else if (!actor) {
      out = { act: inbound };
    } else if (inbound && inbound.iss === actor.iss &&
        inbound.sub === actor.sub) {
      out = { act: inbound };
    } else {
      const act = Object.assign({}, actor, inbound ? { act: inbound } : {});
      const long = ActorProfile.chainProblem(act);
      out = long ? { problem: ActorProfile.problem('STS-AGENT-0951',
        'invalid_request', long) } : { act: act };
    }
    log.debug("Leaving ActorProfile.chained().");
    return out;
  }

  /**
   * The chain of a Transaction Token (section 7.2). A workload that asks for
   * one is its new presenter, so it goes outside the chain its subject token
   * carried. Work nobody was named in stays so: that the subject and the
   * workload differ is not a delegation.
   *
   * @param issuer - this server, where the workload's client is registered
   * @param clientId - the authenticated client
   * @param inbound - the subject token's `act`, or nothing
   * @returns the chain, undefined for none, or the problem
   */
  static forTransaction(issuer: string, clientId: string, inbound: Json):
      { act?: Actor, problem?: Problem } {
    log.debug("Entering ActorProfile.forTransaction().");
    const out = inbound && ActorProfile.enabled() ? ActorProfile.chained(
      ActorProfile.actorOf({ agentId: ActorProfile.agentOf(clientId) },
                           issuer, clientId), inbound) : {};
    log.debug("Leaving ActorProfile.forTransaction(). " + !!out.act);
    return out;
  }

  // The claims of a token nothing has verified yet: they choose which check
  // is made of it, and are read again from the verified one.
  private static peek(token: string): Json {
    log.debug("Entering ActorProfile.peek().");
    let out: Json = null;
    try {
      out = helpers.jsonFromB64u(token.split('.')[1]);
    } catch (e) {
      log.debug("Caught in ActorProfile.peek(): " +
                ((e && (e as Error).message) || e));
      out = null;
    }
    log.debug("Leaving ActorProfile.peek().");
    return out && typeof out === 'object' ? out : {};
  }

  /**
   * The actor an `actor_token` establishes (section 5.2). Exactly one of
   * three direct credentials: a client assertion, a SPIFFE JWT-SVID, or an
   * access token of this server's that carries no delegation. Whichever it
   * is, it has to be the calling client's own agent.
   *
   * @param given - `actorToken` and `actorTokenType`; `clientId`, the
   *   authenticated client; `issuer`; `audiences`, this server's names;
   *   `clientAssertion`, the request's own; `verifyAssertion(token)`, the RFC
   *   7523 check of a client assertion, as whether it holds;
   *   `tokenProblem(claims)`, why an access token is not the client's to act
   *   with, or null; and `dpopJkt` and `x5t`, the keys proved
   * @returns the actor, or the problem; and in `origins` the clients an
   *   access token descends from, whose end is the end of what is issued for
   *   that actor too (#3426, `token_origins.ts`)
   */
  static async credential(given: Json):
      Promise<{ actor?: Actor, problem?: Problem, origins?: Json[] }> {
    log.debug("Entering ActorProfile.credential().");
    const input = Object.assign({}, given,
      { agentId: ActorProfile.agentOf(given.clientId) });
    const token = String(input.actorToken || '');
    const type = String(input.actorTokenType || '');
    const claims = ActorProfile.peek(token);
    const invalid = function (sentence: string): { problem: Problem } {
      log.debug("Entering invalid().");
      log.debug("Leaving invalid().");
      return { problem: ActorProfile.problem('STS-AGENT-0950',
        'invalid_request', sentence) };
    };
    let out: { actor?: Actor, problem?: Problem, origins?: Json[] };
    if (claims.act !== undefined) {
      out = invalid('The actor_token carries an act, so it does not name ' +
        'its own holder.');
    } else if (type === JWT_TYPE &&
        require('./agent_workload_actor').claimed(token)) {
      out = await ActorProfile.workload(input, token, claims);
    } else if (type === JWT_TYPE && claims.sub === input.clientId &&
        (claims.iss === input.clientId || token === input.clientAssertion)) {
      // The request's own client assertion was checked when the client
      // authenticated with it, and is not spent twice.
      const held = token === input.clientAssertion ||
        await input.verifyAssertion(token) === true;
      out = held
        ? { actor: ActorProfile.actorOf(input, input.issuer, input.clientId) }
        : invalid('The actor_token is a client assertion that did not ' +
          'verify.');
    } else if (type === ACCESS_TYPE) {
      out = ActorProfile.accessToken(input, token, invalid);
    } else {
      out = invalid('The actor_token has to be a client assertion, a ' +
        'JWT-SVID or an access token of this authorization server.');
    }
    if (out.actor && !input.agentId) {
      out = { problem: ActorProfile.problem('STS-AGENT-0952',
        'actor_unauthorized', 'The actor_token names no agent this service knows, so nobody has ' +
        'delegated to it.') };
    }
    log.debug("Leaving ActorProfile.credential(). " + !!out.actor);
    return out;
  }

  // The agent whose own client that is, or '' for none and for a register
  // that cannot say: either way nobody is known to have delegated to it.
  private static agentOf(clientId: string): string {
    log.debug("Entering ActorProfile.agentOf().");
    let out = '';
    try {
      const owner = require('../common/agents').agentForOauthClient(clientId);
      out = owner && owner.ok === true ? String(owner.agentId || '') : '';
    } catch (e) {
      log.debug("Caught in ActorProfile.agentOf(): " +
                ((e && (e as Error).message) || e));
      out = '';
    }
    log.debug("Leaving ActorProfile.agentOf(). " + !!out);
    return out;
  }

  // The actor object. An agent's own credentials name an agent, which is all
  // `sub_profile` says; another actor is not classified.
  private static actorOf(input: Json, iss: string, sub: string): Actor {
    log.debug("Entering ActorProfile.actorOf().");
    log.debug("Leaving ActorProfile.actorOf().");
    return Object.assign({ iss: iss, sub: sub },
      input.agentId ? { sub_profile: 'ai_agent' } : {});
  }

  // A JWT-SVID: `agent_workload_actor.ts` verifies it and holds it to the
  // calling agent. Its namespace is its issuer, or its trust domain.
  private static async workload(input: Json, token: string, claims: Json):
      Promise<{ actor?: Actor, problem?: Problem }> {
    log.debug("Entering ActorProfile.workload().");
    const { refused } = await require('./agent_workload_actor').check({
      token: token, agentId: input.agentId, clientId: input.clientId,
      audiences: input.audiences });
    if (refused) {
      log.debug("Leaving ActorProfile.workload(). Refused.");
      return { problem: ActorProfile.problem(refused.code, 'invalid_request',
                                             refused.sentence) };
    }
    const sub = String(claims.sub);
    const domain = sub.split('/').slice(0, 3).join('/');
    log.debug("Leaving ActorProfile.workload().");
    return { actor: ActorProfile.actorOf(input, claims.iss || domain, sub) };
  }

  // An access token this server issued to the calling client about itself. A
  // token bound to a key is used with that key.
  private static accessToken(input: Json, token: string,
      invalid: (sentence: string) => { problem: Problem }):
      { actor?: Actor, problem?: Problem, origins?: Json[] } {
    log.debug("Entering ActorProfile.accessToken().");
    let claims: Json = null;
    try {
      claims = helpers.verifyOwnJws(token);
    } catch (e) {
      log.debug("Caught in ActorProfile.accessToken(): " +
                ((e && (e as Error).message) || e));
      claims = null;
    }
    const cnf = (claims && claims.cnf) || {};
    const proven = (!cnf.jkt || cnf.jkt === input.dpopJkt) &&
      (!cnf['x5t#S256'] || cnf['x5t#S256'] === input.x5t);
    const own = !!claims && claims.typ === 'Bearer' &&
      claims.iss === input.issuer && claims.client_id === input.clientId &&
      claims.act === undefined &&
      [input.clientId, 'urn:sts:client:' + input.clientId]
        .indexOf(claims.sub) >= 0 && !input.tokenProblem(claims);
    let live = false;
    try {
      live = own && !!claims.jti &&
        require('../common/admin_stats').isRevoked(claims.jti) !== true &&
        !require('./dpop').endedTokenCode(claims);
    } catch (e) {
      // Not known to be good is not good.
      log.debug("Caught in ActorProfile.accessToken(): " +
                ((e && (e as Error).message) || e));
      live = false;
    }
    log.debug("Leaving ActorProfile.accessToken(). " + (live && proven));
    return live && proven
      ? { actor: ActorProfile.actorOf(input, claims.iss, claims.sub),
          origins: TokenOrigins.of(claims) }
      : invalid('The actor_token is not a live access token this server ' +
        'issued to the calling client about itself, used with its key.');
  }

  /**
   * The actor a subject token's `may_act` names, where it is the calling
   * client (section 5.3). A claim that names somebody else establishes
   * nobody and refuses nothing.
   *
   * @param input - `issuer`, `clientId` and `agentId`, that client's agent
   * @param claims - the verified subject token's claims
   * @returns the actor, or null
   */
  static preAuthorized(input: Json, claims: Json): Actor | null {
    log.debug("Entering ActorProfile.preAuthorized().");
    const said = claims && claims.may_act;
    const iss = said && said.iss !== undefined ? said.iss : claims.iss;
    const ok = !!said && typeof said === 'object' && !!input.agentId &&
      iss === input.issuer &&
      [input.clientId, 'urn:sts:client:' + input.clientId]
        .indexOf(said.sub) >= 0;
    log.debug("Leaving ActorProfile.preAuthorized(). " + ok);
    return ok ? ActorProfile.actorOf(input, input.issuer, input.clientId)
      : null;
  }

  /**
   * What the subject of a token is, as the assertion it was issued for said
   * (section 6.1): values this server does not know are kept.
   *
   * @param claims - the validated assertion's claims
   * @returns the `sub_profile`, undefined where the profile is off or the
   *   assertion has none, or the problem with one that is not a list
   */
  static subjectClass(claims: Json): { value?: string, problem?: Problem } {
    log.debug("Entering ActorProfile.subjectClass().");
    const said = ActorProfile.enabled() ? claims && claims.sub_profile
      : undefined;
    const bad = said !== undefined &&
      !(typeof said === 'string' && PROFILES.test(said));
    log.debug("Leaving ActorProfile.subjectClass(). " + bad);
    return bad ? { problem: ActorProfile.problem('STS-AGENT-0951',
      'invalid_grant', 'The assertion\'s sub_profile is not a list of ' +
      'entity profiles.') } : { value: said };
  }

  /**
   * What introspection adds for a delegated token (section 8.3). This server
   * leaves no actor out, so a chain that conforms is a whole one.
   *
   * @param claims - the active token's claims
   * @returns the members, each undefined where it does not apply
   */
  static introspected(claims: Json): Json {
    log.debug("Entering ActorProfile.introspected().");
    const whole = ActorProfile.enabled() && !!claims.act &&
      !ActorProfile.chainProblem(claims.act);
    log.debug("Leaving ActorProfile.introspected(). " + whole);
    return { sub_profile: claims.sub_profile,
             chain_complete: whole ? true : undefined };
  }

  /**
   * What the authorization server metadata says of the profile (section
   * 10.1).
   *
   * @param issues - whether this server issues identity assertions
   * @returns the members, each undefined where the profile is off
   */
  static metadata(issues: boolean): Json {
    log.debug("Entering ActorProfile.metadata().");
    const on = ActorProfile.enabled();
    const T = 'urn:ietf:params:oauth:token-type:';
    log.debug("Leaving ActorProfile.metadata(). " + on);
    return {
      // A Transaction Token names its actors whether or not this server
      // issues identity assertions, and the profile says it MUST be listed.
      actor_profile_token_exchange: on ? {
        subject_token_types_supported: (issues
          ? [T + 'id_token', T + 'refresh_token'] : [])
          .concat([ACCESS_TYPE, T + 'txn_token']),
        actor_token_types_supported: issues ? [JWT_TYPE, ACCESS_TYPE]
          : undefined,
        requested_token_types_supported: (issues ? [T + 'id-jag'] : [])
          .concat([T + 'txn_token'])
      } : undefined,
      entity_profiles_supported: on ? ENTITY_PROFILES : undefined
    };
  }
}

export = ActorProfile;
