// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_platform_grant.ts
//
// ---------------------------------------------------------------------------
// A PLATFORM'S ASSERTION ABOUT AN AGENT: IS IT VALID, AND WHAT IS TRUE
// (#3028, section 20).
//
// Two assertions arrive under RFC 7523's grant type and are told apart from
// it, and from each other, by the `typ` they declare: `wag`, a platform naming
// one of its own agents, and `id-jag`, an identity provider naming a PERSON
// for the client of an agent.
//
// THIS MODULE CHECKS VALIDITY AND GATHERS FACTS. IT PERMITS NOTHING. Whether
// this platform, client, host and agent may have what is asked for is the
// embedded XACML PDP's decision, on the facts `gather()` returns: the records'
// own state, and what the delegator holds now, for the rules to compare.
//
// WHO IS BELIEVED is a registration a Security Administrator made
// (`common/agent_platforms.ts`), for that profile. Its keys are the only ones
// that verify: a key, a certificate or a URL in the assertion's own header is
// never read. With no registration nothing is accepted.
//
// WHO IT IS ABOUT is the issuer AND the subject, with the tenant where the
// issuer has several. A subject that looks like a local name is only that
// issuer's word for somebody. A `wag` subject is the agent whose `workload`
// credential records the three; an `id-jag` subject is the person whose entry
// carries the federation link for it, never one found by a name or a mail
// address the assertion states.
//
// NOTHING IS SAID about an agent or a person before the signature has
// verified. RFC 10070 (rfc7523bis) and RFC 10092 (identity chaining) hold an
// authorization server to ONE audience, its issuer identifier, so the token
// endpoint's URL is not accepted here, though the plain grant still takes it.
//
// ANYTHING THAT CANNOT BE READ IS A REFUSAL, never a missing fact.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import OauthOidcProperties = require('./properties');
import AgentAssertion = require('./agent_assertion');

type Json = any;

interface Refused {
  ok: false;
  code: string;
  error: string;
  sentence: string;
  status: number;
}

const { log } = helpers;

/**
 * A refusal thrown out of the steps below and answered by `gather()`.
 */
class PlatformRefusal extends Error {
  constructor(readonly code: string, readonly error: string,
              readonly sentence: string,
              readonly status: number = HttpStatus.BAD_REQUEST) {
    super(sentence);
    log.debug("Entering PlatformRefusal.constructor(). " + code);
    log.debug("Leaving PlatformRefusal.constructor().");
  }
}

/**
 * Validates a workload authorization grant or an identity assertion
 * authorization grant, and gathers what a decision about it needs.
 */
class AgentPlatformGrant {
  /**
   * Redeems one assertion: valid, then permitted. THE DECISION IS THE
   * EMBEDDED PDP'S, and until the policy that makes it is here a valid
   * assertion is refused, never issued on.
   *
   * @param input - as for `gather()`
   * @returns a promise of the refusal. It never rejects.
   */
  static async redeem(input: Json): Promise<Refused> {
    log.debug("Entering AgentPlatformGrant.redeem().");
    const got = await AgentPlatformGrant.gather(input);
    const out: Refused = got.ok === false ? got : {
      ok: false, code: 'STS-AGENT-0625', error: 'access_denied',
      sentence: 'No policy of this realm permits this grant.',
      status: HttpStatus.BAD_REQUEST };
    log.debug("Leaving AgentPlatformGrant.redeem(). " + out.code);
    return out;
  }

  /**
   * The facts about one valid assertion, or why it is not valid. A valid
   * assertion has been spent: the history gives it back if the response is
   * a refusal.
   *
   * @param input - `assertion`, whose header declares its kind;
   *   `issuer`, this realm's issuer identifier; `clientId` and
   *   `clientAuthenticated`; `scope` and `resources` as asked; `jkt` and
   *   `x5t`, the thumbprints of the DPoP key and the client certificate the
   *   request proved, or ''; and `request`
   * @returns a promise of `{ ok: true, facts }` or a refusal. It never
   *   rejects.
   */
  static async gather(input: Json): Promise<{ ok: true, facts: Json } |
      Refused> {
    log.debug("Entering AgentPlatformGrant.gather().");
    let out: { ok: true, facts: Json } | Refused;
    try {
      const platform = AgentPlatformGrant.registered(input);
      const claims = await AgentPlatformGrant.verified(input, platform);
      AgentPlatformGrant.checked(input, platform, claims);
      AgentPlatformGrant.heldBy(input, claims);
      const who = platform.profile === 'wag'
        ? AgentPlatformGrant.workload(input, platform, claims)
        : AgentPlatformGrant.identity(input, platform, claims);
      const facts = AgentPlatformGrant.facts(input, platform, claims, who);
      await AgentPlatformGrant.spend(input, platform, claims);
      out = { ok: true, facts: facts };
    } catch (e) {
      const known = e instanceof PlatformRefusal;
      log.debug("Caught in AgentPlatformGrant.gather(): " +
        ((e && (e as Error).message) || e));
      if (!known) {
        log.error(errorCodes.tag('STS-AGENT-0619') + 'agent platforms: an ' +
          'assertion could not be judged: ' +
          ((e && (e as Error).message) || e));
      }
      const why = known ? e as PlatformRefusal : AgentPlatformGrant.later();
      out = { ok: false, code: why.code, error: why.error,
              sentence: why.sentence, status: why.status };
    }
    log.debug("Leaving AgentPlatformGrant.gather(). " + out.ok);
    return out;
  }

  /**
   * The refusal of something that could not be read.
   *
   * @returns the refusal
   */
  private static later(): PlatformRefusal {
    log.debug("Entering AgentPlatformGrant.later().");
    log.debug("Leaving AgentPlatformGrant.later().");
    return new PlatformRefusal('STS-AGENT-0619', 'temporarily_unavailable',
      'The assertion could not be judged. Try again.',
      HttpStatus.SERVICE_UNAVAILABLE);
  }

  /**
   * The registration an assertion matches, read from claims nothing has
   * verified yet: it decides only whose keys to verify with.
   *
   * @param input - `gather()`'s
   * @returns the registration
   * @throws PlatformRefusal when there is not exactly one
   */
  private static registered(input: Json): Json {
    log.debug("Entering AgentPlatformGrant.registered().");
    let claims: Json = null;
    let kind = '';
    try {
      const parts = String(input.assertion).split('.');
      kind = AgentAssertion.kindOf((helpers.jsonFromB64u(parts[0]) || {})
        .typ);
      claims = helpers.jsonFromB64u(parts[1]);
    } catch (e) {
      log.debug("Caught in AgentPlatformGrant.registered(): " +
        ((e && (e as Error).message) || e));
      claims = null;
    }
    const platform = kind && claims && typeof claims === 'object' &&
      typeof claims.iss === 'string' && claims.iss !== input.issuer
      ? require('../common/agent_platforms').match(kind, claims) : null;
    if (!platform) {
      log.debug("Leaving AgentPlatformGrant.registered(). None.");
      throw new PlatformRefusal('STS-AGENT-0600', 'invalid_grant',
        'No platform registered here issues this assertion. An ' +
        'administrator of this service registers a platform before its ' +
        'agents can use it.');
    }
    log.debug("Leaving AgentPlatformGrant.registered().");
    return platform;
  }

  /**
   * The assertion's claims, once one of the registration's own keys has
   * verified its signature.
   *
   * @param input - `gather()`'s
   * @param platform - the registration
   * @returns a promise of the claims
   * @throws PlatformRefusal when no key does
   */
  private static async verified(input: Json, platform: Json): Promise<Json> {
    log.debug("Entering AgentPlatformGrant.verified().");
    const stsCrypto = require('../common/crypto');
    const header = helpers.jsonFromB64u(String(input.assertion)
      .split('.')[0]) || {};
    const kid = typeof header.kid === 'string' ? header.kid : '';
    if (stsCrypto.JWS_ASYMMETRIC_ALGS.indexOf(header.alg) < 0) {
      log.debug("Leaving AgentPlatformGrant.verified(). The algorithm.");
      throw new PlatformRefusal('STS-AGENT-0613', 'invalid_grant',
        'The assertion is not signed with a public key algorithm. The ' +
        'platform has to sign it with one.');
    }
    let document: Json = platform.jwks;
    if (platform.jwksUri) {
      const fetched = await require('./client_jwks')
        .ensure(platform.jwksUri, kid);
      document = fetched && fetched.jwks;
      if (!document) {
        log.debug("Leaving AgentPlatformGrant.verified(). No key set.");
        throw new PlatformRefusal('STS-AGENT-0620', 'temporarily_unavailable',
          'The platform\'s public keys could not be fetched. Try again.',
          HttpStatus.SERVICE_UNAVAILABLE);
      }
    }
    const read = require('./assertion_grant').keysFrom(document);
    const keys: Json[] = (read.keys || []).filter(function (one: Json) {
      return (!kid || one.kid === kid) && one.jwk.use !== 'enc' &&
        (!one.jwk.alg || one.jwk.alg === header.alg);
    });
    let claims: Json = null;
    for (let i = 0; i < keys.length && !claims; i++) {
      try {
        claims = await stsCrypto.verifyJwsAsync(input.assertion, keys[i].key,
          { algorithms: [header.alg],
            clockTolerance: AgentPlatformGrant.skew() });
      } catch (e) {
        // Another key of the set may be the one that signed it.
        log.debug("Caught in AgentPlatformGrant.verified(): " +
          ((e && (e as Error).message) || e));
        if (e && (e as Error).name === 'TokenExpiredError') {
          throw AgentPlatformGrant.time();
        }
      }
    }
    if (!claims || typeof claims !== 'object') {
      log.debug("Leaving AgentPlatformGrant.verified(). Not verified.");
      throw new PlatformRefusal('STS-AGENT-0614', 'invalid_grant',
        'None of the keys registered for this platform verifies the ' +
        'assertion. An administrator of this service checks the ' +
        'registration\'s keys.');
    }
    log.debug("Leaving AgentPlatformGrant.verified().");
    return claims;
  }

  /**
   * The clock difference an assertion is allowed, in seconds.
   *
   * @returns the seconds
   */
  private static skew(): number {
    log.debug("Entering AgentPlatformGrant.skew().");
    const seconds = Number(require('../common/config')
      .value('oauth2.clientAssertionSkewS'));
    log.debug("Leaving AgentPlatformGrant.skew().");
    return seconds > 0 ? seconds : 0;
  }

  /**
   * The refusal of an assertion that is not good now.
   *
   * @returns the refusal
   */
  private static time(): PlatformRefusal {
    log.debug("Entering AgentPlatformGrant.time().");
    log.debug("Leaving AgentPlatformGrant.time().");
    return new PlatformRefusal('STS-AGENT-0616', 'invalid_grant',
      'The assertion is expired, not valid yet, or valid for longer than ' +
      'this service accepts. The platform has to issue a new one.');
  }

  /**
   * Every claim that does not depend on this realm's records.
   *
   * @param input - `gather()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @throws PlatformRefusal for the first that does not hold
   */
  private static checked(input: Json, platform: Json, claims: Json): void {
    log.debug("Entering AgentPlatformGrant.checked().");
    const text = function (value: unknown): boolean {
      return typeof value === 'string' && value.length > 0 &&
        value.length <= OauthOidcProperties.PLATFORM_CLAIM_MAX;
    };
    const number = function (value: unknown): boolean {
      return typeof value === 'number' && isFinite(value);
    };
    const resources: Json[] = [].concat(
      claims.resource === undefined ? [] : claims.resource);
    // The registration was chosen on the same claims before they were
    // verified, so the issuer and the tenant are compared again.
    if (claims.iss !== platform.issuer || !text(claims.sub) ||
        !text(claims.jti) || (platform.tenantClaim &&
          claims[platform.tenantClaim] !== platform.tenantValue) ||
        (claims.scope !== undefined && typeof claims.scope !== 'string') ||
        !resources.every(text)) {
      log.debug("Leaving AgentPlatformGrant.checked(). The claims.");
      throw new PlatformRefusal('STS-AGENT-0613', 'invalid_grant',
        'The assertion lacks a claim its profile requires, or one of them ' +
        'cannot be read. The platform has to issue a complete one.');
    }
    const audiences: Json[] = [].concat(claims.aud);
    if (audiences.length !== 1 || audiences[0] !== input.issuer) {
      log.debug("Leaving AgentPlatformGrant.checked(). The audience.");
      throw new PlatformRefusal('STS-AGENT-0615', 'invalid_grant',
        'The assertion\'s audience has to be this service\'s issuer ' +
        'identifier and nothing else. The platform has to issue it for ' +
        input.issuer + '.');
    }
    const now = Math.floor(Date.now() / 1000);
    const skew = AgentPlatformGrant.skew();
    const longest = require('./assertion_grant').maxLifetimeSeconds() ||
      OauthOidcProperties.PLATFORM_ASSERTION_MAX_S;
    if (!number(claims.exp) || !number(claims.iat) ||
        claims.exp <= now - skew || claims.iat > now + skew ||
        (claims.nbf !== undefined &&
          (!number(claims.nbf) || claims.nbf > now + skew)) ||
        claims.exp - claims.iat > longest) {
      log.debug("Leaving AgentPlatformGrant.checked(). The times.");
      throw AgentPlatformGrant.time();
    }
    log.debug("Leaving AgentPlatformGrant.checked().");
  }

  /**
   * Whether the request proved a key the token can be bound to, and the one
   * the assertion names where it names one. A confirmation this service does
   * not know is refused, never ignored.
   *
   * @param input - `gather()`'s
   * @param claims - the verified claims
   * @throws PlatformRefusal when it did not
   */
  private static heldBy(input: Json, claims: Json): void {
    log.debug("Entering AgentPlatformGrant.heldBy().");
    const proven: Record<string, string> = { jkt: String(input.jkt || ''),
      'x5t#S256': String(input.x5t || '') };
    let ok = !!(proven.jkt || proven['x5t#S256']);
    if (ok && claims.cnf !== undefined) {
      const named = claims.cnf && typeof claims.cnf === 'object' &&
        !Array.isArray(claims.cnf) ? Object.keys(claims.cnf) : [];
      ok = named.length > 0 && named.every(function (one: string): boolean {
        return Object.prototype.hasOwnProperty.call(proven, one) &&
          !!proven[one] && claims.cnf[one] === proven[one];
      });
    }
    if (!ok) {
      log.debug("Leaving AgentPlatformGrant.heldBy(). Not proven.");
      throw new PlatformRefusal('STS-AGENT-0617', 'invalid_grant',
        'The request has to prove the key the token is bound to, with a ' +
        'DPoP proof or a client certificate, and it has to be the key the ' +
        'assertion names, where it names one.');
    }
    log.debug("Leaving AgentPlatformGrant.heldBy().");
  }

  /**
   * Spends the assertion. Two requests with one assertion, in one process or
   * in two, get one answer between them: the claim is one statement in the
   * store. The history gives it back when the response is a refusal.
   *
   * @param input - `gather()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @throws PlatformRefusal when it was used, or nobody can say
   */
  private static async spend(input: Json, platform: Json, claims: Json):
      Promise<void> {
    log.debug("Entering AgentPlatformGrant.spend().");
    const claimed = await require('../common/used_assertions').claim({
      format: 'jwt', use: 'authorization-grant',
      // Each registration is a namespace of its own, so two tenants of one
      // issuer do not share a `jti`.
      issuer: 'agent-platform:' + platform.id + ' ' + platform.issuer,
      identifier: claims.jti, clientId: String(input.clientId || ''),
      subject: claims.sub, request: input.request,
      expiresAt: (claims.exp + AgentPlatformGrant.skew()) * 1000
    });
    if (!claimed || claimed.ok !== true) {
      const used = !!claimed && claimed.reason === 'replay';
      log.debug("Leaving AgentPlatformGrant.spend(). Used: " + used);
      throw used ? new PlatformRefusal('STS-AGENT-0618', 'invalid_grant',
        'The assertion has already been used. The platform has to issue a ' +
        'new one.') : AgentPlatformGrant.later();
    }
    log.debug("Leaving AgentPlatformGrant.spend().");
  }

  /**
   * The agent the client is a credential of, or ''.
   *
   * @param clientId - the client, or ''
   * @returns the agent
   * @throws PlatformRefusal when the register cannot say
   */
  private static agentOf(clientId: string): string {
    log.debug("Entering AgentPlatformGrant.agentOf().");
    const owner = clientId ? require('../common/agents')
      .agentForOauthClient(clientId) : { ok: true, agentId: '' };
    if (!owner || owner.ok !== true) {
      log.debug("Leaving AgentPlatformGrant.agentOf(). Not known.");
      throw AgentPlatformGrant.later();
    }
    log.debug("Leaving AgentPlatformGrant.agentOf().");
    return String(owner.agentId || '');
  }

  /**
   * Whom a workload authorization grant is about: the agent recorded for
   * the workload, or nobody yet.
   *
   * @param input - `gather()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns the agent, the principal it acts for, and its host
   * @throws PlatformRefusal when several agents record it
   */
  private static workload(input: Json, platform: Json, claims: Json): Json {
    log.debug("Entering AgentPlatformGrant.workload().");
    const known = require('../common/agents').workloadOf(platform.issuer,
      claims.sub, String(platform.tenantValue || ''));
    if (known.known && !known.agentId) {
      log.debug("Leaving AgentPlatformGrant.workload(). Several.");
      throw AgentPlatformGrant.later();
    }
    log.debug("Leaving AgentPlatformGrant.workload(). " + known.known);
    return { agentId: known.agentId, workloadActive: known.active,
             principal: platform.sponsor, username: '',
             host: platform.host,
             clientAgent: AgentPlatformGrant.agentOf(input.clientId) };
  }

  /**
   * Whom an identity assertion authorization grant is about: the one person
   * linked to its subject, and the agent whose client presents it.
   *
   * @param input - `gather()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns the agent, the principal it acts for, and its host
   * @throws PlatformRefusal when it was issued to another client, names
   *   another actor, or nobody is linked
   */
  private static identity(input: Json, platform: Json, claims: Json): Json {
    log.debug("Entering AgentPlatformGrant.identity().");
    const clientId = String(input.clientId || '');
    if (!clientId || claims.client_id !== clientId) {
      log.debug("Leaving AgentPlatformGrant.identity(). The client.");
      throw new PlatformRefusal('STS-AGENT-0621', 'invalid_grant',
        'The assertion was issued to another client than the one that ' +
        'presents it.');
    }
    const agentId = AgentPlatformGrant.agentOf(clientId);
    AgentPlatformGrant.actor(platform, claims, agentId, clientId);
    const people = require('../federation/federation').peopleLinkedBy(
      require('../federation/federation_links').linkValue(
        platform.federation, platform.issuer, claims.sub)) || [];
    if (people.length !== 1 || !people[0].username || !people[0].dn) {
      log.debug("Leaving AgentPlatformGrant.identity(). No person.");
      throw new PlatformRefusal('STS-AGENT-0622', 'access_denied',
        'No one person here is linked to the assertion\'s subject. They ' +
        'link their account by signing in here through that identity ' +
        'provider.');
    }
    log.debug("Leaving AgentPlatformGrant.identity().");
    return { agentId: agentId, workloadActive: null,
             principal: String(people[0].dn),
             username: String(people[0].username),
             host: require('../common/agent_hosts').hostForClient(clientId),
             clientAgent: agentId };
  }

  /**
   * Holds an `act` claim to this agent. The identity provider knows the
   * agent by its client id, or by the subject an outside issuer gives it: a
   * local identifier it states is nobody's. An `act` establishes nothing,
   * and one naming another actor, or a chain of them, is refused.
   *
   * @param platform - the registration
   * @param claims - the verified claims
   * @param agentId - the agent whose client presents it, or ''
   * @param clientId - that client
   * @throws PlatformRefusal when it names somebody else
   */
  private static actor(platform: Json, claims: Json, agentId: string,
      clientId: string): void {
    log.debug("Entering AgentPlatformGrant.actor().");
    if (claims.act !== undefined) {
      const act = claims.act && typeof claims.act === 'object'
        ? claims.act : {};
      const issuer = act.iss === undefined ? platform.issuer : act.iss;
      const own = issuer === platform.issuer;
      const same = typeof act.sub === 'string' && act.act === undefined &&
        typeof issuer === 'string' &&
        ((own && act.sub === clientId) || (!!agentId &&
          require('../common/agents').workloadOf(issuer, act.sub, own
            ? String(platform.tenantValue || '') : '').agentId === agentId));
      if (!same) {
        log.debug("Leaving AgentPlatformGrant.actor(). Another.");
        throw new PlatformRefusal('STS-AGENT-0623', 'invalid_grant',
          'The assertion names an actor that is not the agent whose client ' +
          'presents it.');
      }
    }
    log.debug("Leaving AgentPlatformGrant.actor().");
  }

  /**
   * The delegation from the principal to the agent as it is stored, whatever
   * its status, or null for none.
   *
   * @param principal - who delegates
   * @param agentId - the agent, or ''
   * @returns the relationship, or null
   * @throws PlatformRefusal when the register cannot say
   */
  private static stored(principal: string, agentId: string): Json | null {
    log.debug("Entering AgentPlatformGrant.stored().");
    const hop = agentId ? require('../common/agent_delegations')
      .directHop(principal, agentId) : null;
    if (hop && hop.ok !== true &&
        errorCodes.codeOf(hop) !== 'STS-AGENT-0072') {
      log.debug("Leaving AgentPlatformGrant.stored(). Unreadable.");
      throw AgentPlatformGrant.later();
    }
    log.debug("Leaving AgentPlatformGrant.stored().");
    return hop && hop.ok === true ? hop.relationship : null;
  }

  /**
   * What is true, from this service's own records. Nothing here is a
   * decision: a delegation that has expired, a hold, an agent that is
   * suspended and a scope nobody holds are each a fact.
   *
   * What a request leaves out is filled in before anybody is asked: the
   * assertion's own scopes and resources, then the registration's scopes,
   * and its audience where it has exactly one.
   *
   * @param input - `gather()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @param who - `workload()`'s or `identity()`'s answer
   * @returns the facts
   * @throws PlatformRefusal when no audience is named and there are several,
   *   or something could not be read
   */
  private static facts(input: Json, platform: Json, claims: Json,
      who: Json): Json {
    log.debug("Entering AgentPlatformGrant.facts().");
    const agents = require('../common/agents');
    const party = require('../common/agent_delegations').AgentDelegations
      .party(who.principal);
    const words = function (text: unknown): string[] {
      return Array.from(new Set(String(text || '').split(/\s+/)
        .filter(Boolean)));
    };
    const saidScopes = claims.scope === undefined ? null
      : words(claims.scope);
    const saidResources: string[] | null = claims.resource === undefined
      ? null : [].concat(claims.resource);
    const asked = words(input.scope);
    const named: string[] = (input.resources || []).map(String);
    const targets = named.length ? named : (saidResources ||
      (platform.audiences.length === 1 ? platform.audiences : []));
    if (!targets.length) {
      log.debug("Leaving AgentPlatformGrant.facts(). No audience.");
      throw new PlatformRefusal('STS-AGENT-0624', 'invalid_target',
        'Name the resource the token is for.');
    }
    const scopes = asked.length ? asked : (saidScopes || platform.scopes);
    const row = AgentPlatformGrant.stored(who.principal, who.agentId);
    const holds = require('../common/delegator_authority').holding(party,
      scopes, [], { audiences: targets, resources: targets });
    const evidence = who.agentId ? agents.attestationRefusal(who.agentId)
      : null;
    const facts = {
      kind: platform.profile,
      requested: { scopes: scopes, resources: targets,
                   resourcesNamed: named.length > 0 },
      assertion: { subject: claims.sub, scopes: saidScopes,
        resources: saidResources, bound: claims.cnf !== undefined,
        expiresAt: claims.exp },
      client: { id: String(input.clientId || ''),
        authenticated: input.clientAuthenticated === true,
        agentId: who.clientAgent, proof: input.jkt ? 'dpop' : 'mtls' },
      agent: { id: who.agentId, workloadActive: who.workloadActive,
        lifecycle: who.agentId ? agents.lifecycleOf(who.agentId) : '',
        evidenceStale: !!evidence },
      platform: { id: platform.id, issuer: platform.issuer,
        tenant: platform.tenantValue, scopes: platform.scopes,
        audiences: platform.audiences, firstUse: platform.firstUse,
        status: platform.status },
      principal: { dn: who.principal, username: who.username,
        kind: party ? party.kind : '', stands: holds.stands,
        heldScopes: holds.scopes, heldAudiences: holds.audiences,
        heldResources: holds.resources },
      delegation: row ? { id: String(row.id), status: row.status,
        expiresAt: row.expiresAt, notBefore: row.notBefore,
        scopes: row.scopes, audiences: row.audiences,
        resources: row.resources, depth: row.depth,
        approval: row.approval } : null,
      host: { id: String(who.host || ''),
        held: AgentPlatformGrant.heldOn(who.agentId, row, who.host) }
    };
    log.debug("Leaving AgentPlatformGrant.facts().");
    return facts;
  }

  /**
   * Whether a restriction hold covers this agent for this person at this
   * host, or null when there is no host or no delegation to ask about.
   *
   * @param agentId - the agent
   * @param row - the stored delegation, or null
   * @param host - the host, or ''
   * @returns the fact
   * @throws PlatformRefusal when the holds cannot be read
   */
  private static heldOn(agentId: string, row: Json, host: unknown):
      boolean | null {
    log.debug("Entering AgentPlatformGrant.heldOn().");
    if (!row || !host) {
      log.debug("Leaving AgentPlatformGrant.heldOn(). Nothing to ask.");
      return null;
    }
    // The delegator is the person, so the chain above is not walked: a
    // delegation that is not live is a fact of its own.
    const holds = require('../common/agent_holds');
    const asked = holds.check({ agentId: agentId, userId: row.delegator,
      hostId: String(host), hosts: [{ id: String(host) }] });
    const held = asked.ok !== true && errorCodes.codeOf(asked) ===
      holds.constructor.CODE_HELD;
    if (asked.ok !== true && !held) {
      log.debug("Leaving AgentPlatformGrant.heldOn(). Unreadable.");
      throw AgentPlatformGrant.later();
    }
    log.debug("Leaving AgentPlatformGrant.heldOn(). " + held);
    return held;
  }
}

export = AgentPlatformGrant;
