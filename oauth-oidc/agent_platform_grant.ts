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
// VALIDITY IS DECIDED HERE AND PERMISSION IS NOT. Whether this platform,
// client, host and agent may have what is asked for is asked of the embedded
// PDP (`common/agent_issuance.ts`), one value at a time. What a registration
// allows at most, and what the assertion says, are holders of the same
// question as each link of the delegation: every one has to pass a value on.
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
import IssuerMetadata = require('./issuer_metadata');
import AgentAssertion = require('./agent_assertion');
import ActorProfile = require('./actor_profile');
import AssertionIssuerTrust = require('./assertion_issuer_trust');
import ContinuationIssuer = require('./continuation_assertion_issuer');
import TrustedIssuers = require('./trusted_issuers');
import dpop = require('./dpop');

type Json = any;

interface Refused {
  ok: false;
  code: string;
  error: string;
  sentence: string;
  status: number;
  // The page that says what to do about it, or absent.
  help?: string;
}

const { log } = helpers;

/** Who work began with at another issuer. */
interface Origin {
  iss: string;
  sub: string;
  tenant?: string;
}

/**
 * A refusal thrown out of the steps below and answered by `redeem()`.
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
 * Redeems a workload authorization grant or an identity assertion
 * authorization grant.
 */
class AgentPlatformGrant {
  /**
   * The grant profiles this realm redeems now, as its metadata names them.
   *
   * @returns the profiles, or undefined for none, or where the registrations
   *   cannot be read
   */
  static profiles(): string[] | undefined {
    log.debug("Entering AgentPlatformGrant.profiles().");
    let out: string[] = [];
    try {
      out = require('../common/agent_platforms').profiles().map(
        function (one: string): string {
          return 'urn:ietf:params:oauth:grant-profile:' + one;
        });
    } catch (e) {
      log.debug("Caught in AgentPlatformGrant.profiles(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving AgentPlatformGrant.profiles(). " + out.length);
    return out.length ? out : undefined;
  }

  /**
   * The grant profiles one authorization server advertises.
   *
   * A workload grant is advertised wherever a platform is registered for
   * it. An identity assertion is advertised only by a Resource
   * Authorization Server: the identity provider issues one and is not,
   * by that alone, the server that redeems it. A Resource Authorization
   * Server advertises the profile even with no registration, because the
   * role is what the document describes; redemption still needs a
   * registration and answers as it always has without one.
   *
   * @param resourceServer - this server redeems as a Resource
   *   Authorization Server
   * @param more - what else it does with an identity assertion
   * @returns the profiles, or undefined for none
   */
  static grantProfiles(resourceServer: boolean, more: string[] = []):
      string[] | undefined {
    log.debug("Entering AgentPlatformGrant.grantProfiles().");
    const idJag = 'urn:ietf:params:oauth:grant-profile:id-jag';
    let out = (AgentPlatformGrant.profiles() || []).filter(
      function (one: string): boolean {
        return one !== idJag || resourceServer === true;
      });
    if (resourceServer === true && out.indexOf(idJag) < 0) {
      out = out.concat([idJag]);
    }
    if (out.length && ActorProfile.enabled()) {
      out = out.concat([ActorProfile.PROFILE]);
    }
    out = out.concat(more);
    log.debug("Leaving AgentPlatformGrant.grantProfiles(). " + out.length);
    return out.length ? out : undefined;
  }

  /**
   * Who an agent's work began with at another issuer, off a token this realm
   * signed. That token is about somebody of this realm, so `sts_origin` is
   * what says where the work came from: the issuer and its own `sub`, always
   * the pair, copied by every later exchange.
   *
   * It is not authority. Only the Transaction Token policy is given its
   * issuer (`xacml/transaction_token_policy.ts`). It limits: what is made
   * from such a token lives no longer than the token, with no refresh token,
   * so the other issuer's withdrawal takes effect here too.
   *
   * An ordinary client's token does not say it. What this service wrote down
   * when it redeemed that client's assertion does, and stands in for it.
   *
   * @param subject - the claims of a subject_token this realm signed, or null
   * @param recorded - who the token's record says it began with, or null
   * @returns the claim and how long the token still lives, or null for work
   *   that began here
   */
  static originOf(subject: Json, recorded?: Json): { claim: Origin,
      secondsLeft: number } | null {
    log.debug("Entering AgentPlatformGrant.originOf().");
    const held = subject && (subject.sts_origin || recorded);
    log.debug("Leaving AgentPlatformGrant.originOf(). " + !!held);
    return held ? { claim: AgentPlatformGrant.origin(held.iss, held.sub,
                                                     held.tenant),
      secondsLeft: Math.max(1, Number(subject.exp) -
        Math.floor(Date.now() / 1000)) } : null;
  }

  /**
   * Who that is, as `sts_origin` says it. Where one issuer has several
   * tenants the same subject is somebody else in each, so the tenant is said.
   *
   * @param issuer - the issuer
   * @param subject - its own `sub`
   * @param tenant - the tenant's value, or nothing
   * @returns the claim
   */
  static origin(issuer: unknown, subject: unknown, tenant?: unknown): Origin {
    log.debug("Entering AgentPlatformGrant.origin().");
    log.debug("Leaving AgentPlatformGrant.origin().");
    return Object.assign({ iss: String(issuer), sub: String(subject) },
      tenant ? { tenant: String(tenant) } : {});
  }

  /**
   * Redeems one assertion: valid, then permitted, then what may happen once.
   *
   * @param input - `assertion`, whose header declares its kind; `issuer`,
   *   this realm's issuer identifier, and `ownIssuer`, false when it is not
   *   one of this service's own names; `clientId`, and
   *   whether it is `clientAuthenticated`; `scope` and `resources` as
   *   asked; `jkt` and `x5t`, the thumbprints of the DPoP key and the client
   *   certificate the request proved, or ''; `agentSession`, a session it
   *   names; and `request`
   * @returns a promise of `{ ok: true, grant }`, what a token is issued
   *   with, or a refusal. It never rejects.
   */
  static async redeem(input: Json): Promise<{ ok: true, grant: Json } |
      Refused> {
    log.debug("Entering AgentPlatformGrant.redeem().");
    let out: { ok: true, grant: Json } | Refused;
    try {
      const valid = await AgentPlatformGrant.validated(input);
      if (valid.platform.profile === 'id-jag' && !valid.who.agentId) {
        out = { ok: true, grant: AgentPlatformGrant.continued(input, valid,
          AgentPlatformGrant.forClient(input, valid)) };
        AgentPlatformGrant.recorded(input, valid, out.grant);
        log.debug("Leaving AgentPlatformGrant.redeem(). A client.");
        return out;
      }
      if (!valid.who.agentId) {
        valid.who = await AgentPlatformGrant.firstUse(input, valid);
      }
      const grant = AgentPlatformGrant.permitted(input, valid);
      out = { ok: true,
        grant: AgentPlatformGrant.continued(input, valid,
          await AgentPlatformGrant.approved(input, valid, grant)) };
      AgentPlatformGrant.recorded(input, valid, out.grant);
    } catch (e) {
      const known = e instanceof PlatformRefusal;
      log.debug("Caught in AgentPlatformGrant.redeem(): " +
        ((e && (e as Error).message) || e));
      if (!known) {
        log.error(errorCodes.tag('STS-AGENT-0619') + 'agent platforms: an ' +
          'assertion could not be judged: ' +
          ((e && (e as Error).message) || e));
      }
      const why = known ? e as PlatformRefusal : AgentPlatformGrant.later();
      out = { ok: false, code: why.code, error: why.error,
              sentence: why.sentence, status: why.status,
              help: AgentPlatformGrant.helpFor(input, why.status) };
    }
    log.debug("Leaving AgentPlatformGrant.redeem(). " + out.ok);
    return out;
  }

  // The audit row of one that was accepted. The assertion is not in it.
  private static recorded(input: Json, valid: Json, grant: Json): void {
    log.debug("Entering AgentPlatformGrant.recorded().");
    const said = valid.claims;
    require('../common/audit').record({
      category: 'authentication', action: 'agent.identity-assertion.accepted',
      actor: input.clientId, target: grant.user && grant.user.username,
      outcome: 'success', summary: 'An identity assertion was accepted.',
      detail: { jti: said.jti || '', issuer: said.iss,
                tenant: said.tenant || '', subject: said.sub,
                audience: [].concat(grant.audience || []).join(', '),
                scope: grant.scope || '', agentId: valid.who.agentId || '',
                relationshipId: grant.relationshipId || '',
                actor: said.act ? said.act.iss + ' ' + said.act.sub : '' }
    });
    log.debug("Leaving AgentPlatformGrant.recorded().");
  }

  /**
   * Whether an identity assertion of an issuer would be accepted for one
   * client, before it has one (ID-JAG section 9.7). It says nothing of a
   * person, a scope or a delegation, which only an assertion can be asked.
   *
   * @param input - `issuer`, this realm's; `resourceAs`; the `clientId`, which
   *   authenticated; and the `from` issuer and `tenant` asked about
   * @returns whether it would
   */
  static wouldAccept(input: Json): boolean {
    log.debug("Entering AgentPlatformGrant.wouldAccept().");
    const claims: Json = { iss: String(input.from || '') };
    const platforms = require('../common/agent_platforms');
    const named = platforms.list().filter(function (one: Json): boolean {
      return one.status === 'active' && one.profile === 'id-jag' &&
        one.issuer === claims.iss && String(one.tenantValue || '') ===
          String(input.tenant || '');
    });
    const row = TrustedIssuers.row(input.resourceAs, claims.iss);
    const trusted = !!input.resourceAs && !!row && claims.iss !==
      input.issuer && (!input.resourceAs.trustPolicy ||
        AssertionIssuerTrust.enabled()) && (named.length === 1 ||
        (!input.tenant &&
          !!AgentPlatformGrant.unlisted(input, 'id-jag', claims)));
    const clientId = String(input.clientId || '');
    const out = trusted && !require('../common/agents')
      .oauthClientBlock(clientId) && (row.clients === 'any' ||
        !!AgentPlatformGrant.agentOf(clientId));
    log.debug("Leaving AgentPlatformGrant.wouldAccept(). " + out);
    return out;
  }

  // The hop of a continuation chain an identity assertion names goes on the
  // row of the token issued for it.
  private static continued(input: Json, valid: Json, grant: Json): Json {
    log.debug("Entering AgentPlatformGrant.continued().");
    if (valid.platform.profile === 'id-jag') {
      // Whose word it is, and through which relationship: when that partner
      // says the person's session or account has ended, this ends too
      // (`ssf/ssf_transmitters.ts`). The token does not say the relationship.
      grant.asserted_by = Object.assign(AgentPlatformGrant.origin(
        valid.platform.issuer, valid.claims.sub, valid.platform.tenantValue),
      { relationship: valid.who.relationship });
    }
    const binding = valid.platform.profile === 'id-jag'
      ? ContinuationIssuer.bound(input.resourceAs, valid.claims,
        valid.platform.tenantValue) : undefined;
    log.debug("Leaving AgentPlatformGrant.continued(). " + !!binding);
    return binding ? Object.assign({}, grant, { continuation: binding })
      : grant;
  }

  /**
   * The page a refused workload grant points its reader at (`error_uri`):
   * the platform and this service's administrator each find what is theirs
   * to change there. It is one address for every refusal, so it says nothing
   * the sentence beside it does not.
   *
   * @param input - `redeem()`'s
   * @param status - the refusal's status
   * @returns the address, or undefined where asking again is the answer, and
   *   for an identity assertion
   */
  private static helpFor(input: Json, status: number): string | undefined {
    log.debug("Entering AgentPlatformGrant.helpFor().");
    const kind = AgentAssertion.kindIn(input.assertion);
    log.debug("Leaving AgentPlatformGrant.helpFor(). " + kind);
    return kind === 'wag' && status === HttpStatus.BAD_REQUEST
      ? OauthOidcProperties.WAG_HELP_URI : undefined;
  }

  /**
   * One valid assertion, spent: the history gives it back if the response is
   * a refusal.
   *
   * @param input - `redeem()`'s
   * @returns a promise of the registration, the claims, whom it is about
   *   and what is asked
   * @throws PlatformRefusal when it is not valid
   */
  private static async validated(input: Json): Promise<Json> {
    log.debug("Entering AgentPlatformGrant.validated().");
    const platform = AgentPlatformGrant.registered(input);
    const read = await AgentPlatformGrant.verified(input, platform);
    const own = AgentPlatformGrant.notEnded(input, read);
    AgentPlatformGrant.checked(input, platform, read);
    if (AgentPlatformGrant.keyNeeded(input, platform, read)) {
      AgentPlatformGrant.heldBy(Object.assign({}, input, {
        unbound: !(platform.profile === 'id-jag' &&
          require('./identity_assertion_issue').bindingRequired()) }),
      read);
    }
    const claims = platform.profile === 'id-jag'
      ? await AgentPlatformGrant.trusted(input, platform, read) : read;
    const who = platform.profile === 'wag'
      ? AgentPlatformGrant.workload(input, platform, claims)
      : AgentPlatformGrant.identity(input, platform, claims);
    await AgentPlatformGrant.confirmedAtHome(who);
    const asked = AgentPlatformGrant.asked(input, platform, claims);
    await AgentPlatformGrant.spend(input, platform, claims);
    log.debug("Leaving AgentPlatformGrant.validated().");
    return { platform: platform, claims: claims, who: who, asked: asked,
             own: own };
  }

  // The home cell of the person an identity assertion is about is asked
  // whether they may be issued anything (#98 D6), before it is spent.
  private static async confirmedAtHome(who: Json): Promise<void> {
    log.debug("Entering AgentPlatformGrant.confirmedAtHome().");
    const said = who.username
      ? await require('../common/cell_sessions').confirmSubject(
        require('../common/realms').currentId(), String(who.username), true)
      : { ok: true };
    if (!said.ok) {
      log.debug("Leaving AgentPlatformGrant.confirmedAtHome(). Refused.");
      throw new PlatformRefusal('STS-CELL-0056', said.unanswered
        ? 'temporarily_unavailable' : 'access_denied', said.why,
        said.unanswered ? HttpStatus.SERVICE_UNAVAILABLE
          : HttpStatus.BAD_REQUEST);
    }
    log.debug("Leaving AgentPlatformGrant.confirmedAtHome().");
  }

  /**
   * What an ordinary client's token is issued with: the plain case of the
   * draft, where this server's row for the issuer says `clients: 'any'`. No
   * delegation is asked for, because no agent acts. The registration, the
   * assertion and this server's own policy each narrow the scopes, and the
   * issuance policy is asked when the token is minted, as for any client.
   *
   * @param input - `redeem()`'s
   * @param valid - `validated()`'s answer
   * @returns what the token is issued with
   * @throws PlatformRefusal when nothing of what was asked for is left
   */
  private static forClient(input: Json, valid: Json): Json {
    log.debug("Entering AgentPlatformGrant.forClient().");
    const { platform, claims, who, asked } = valid;
    if (asked.transaction ||
        (claims.act !== undefined && !ActorProfile.enabled())) {
      log.debug("Leaving AgentPlatformGrant.forClient(). An agent's.");
      throw new PlatformRefusal(asked.transaction ? 'STS-AGENT-0912'
        : 'STS-AGENT-0623', 'invalid_grant',
      'The assertion is an agent\'s, and the client that presents it is ' +
        'not one.');
    }
    const limits = [AgentPlatformGrant.limitOf(platform), asked.said];
    const within = function (member: string, value: string): boolean {
      return limits.every(function (one: Json): boolean {
        return !Array.isArray(one[member]) || one[member].indexOf(value) >= 0;
      });
    };
    const scopes = asked.scopes.filter(function (one: string): boolean {
      return within('scopes', one);
    });
    if ((asked.scopes.length && !scopes.length) ||
        !within('audiences', asked.target)) {
      log.debug("Leaving AgentPlatformGrant.forClient(). Nothing left.");
      const target = !within('audiences', asked.target);
      throw new PlatformRefusal('STS-AGENT-0953',
        target ? 'invalid_target' : 'invalid_scope', 'The assertion, or ' +
        'the registration of its issuer, does not allow that ' +
        (target ? 'resource' : 'scope') + '.');
    }
    const kept = AgentPlatformGrant.narrowed(input.resourceAs, scopes, [],
      asked.target).scopes;
    log.debug("Leaving AgentPlatformGrant.forClient().");
    return { user: helpers.userFor(who.username), scope: kept.join(' '),
      idTokenFollowsIssuedScope: true, withRefresh: false,
      audience: asked.target, resources: [asked.target],
      lifetimeCapS: Math.max(1, claims.exp - Math.floor(Date.now() / 1000)),
      act: claims.act,
      sub_profile: AgentPlatformGrant.subjectClass(claims),
      asserted_by: AgentPlatformGrant.origin(platform.issuer, claims.sub,
                                             platform.tenantValue),
      // As for an agent's (`permitted()`): this realm's own assertion hands
      // on its client and every client it descends from (#3426).
      origin_sources: valid.own ? [{ claims: claims }] : undefined };
  }

  /**
   * An assertion this realm issued (an ID-JAG from
   * `identity_assertion_issue.ts`) to a client whose tokens ended since: its
   * registration withdrawn or its entry deleted (#3426), as at every door
   * that reads a token this realm issued. An assertion is this realm's when
   * this realm's own key verifies it, which is the one fact `iss` alone
   * cannot be trusted for here; another issuer's is not asked about, since
   * its client is not one of this realm's. An ID-JAG another realm of this
   * service minted is signed with that realm's key, so it reads as foreign
   * here and is not asked about either: its client is that realm's.
   *
   * @param input - `redeem()`'s
   * @param claims - the verified claims
   * @returns whether it is this realm's own
   * @throws PlatformRefusal when its client's tokens ended
   */
  private static notEnded(input: Json, claims: Json): boolean {
    log.debug("Entering AgentPlatformGrant.notEnded().");
    let own = false;
    try {
      own = !!helpers.verifyOwnJws(String(input.assertion || ''),
                                   { ignoreExpiration: true });
    } catch (e) {
      // Another issuer's key signed it: not this realm's assertion.
      log.debug("Caught in AgentPlatformGrant.notEnded(): " +
        ((e && (e as Error).message) || e));
      own = false;
    }
    const code = own ? dpop.endedTokenCode(claims) : '';
    if (code) {
      log.debug("Leaving AgentPlatformGrant.notEnded(). Ended.");
      // error-code: none — the ended-client slot's own code, carried
      throw new PlatformRefusal(code, 'invalid_grant',
        'The assertion was issued before the registration of its client ' +
        'was withdrawn or its entry deleted, and that ended it.');
    }
    log.debug("Leaving AgentPlatformGrant.notEnded(). " + own);
    return own;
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
   * The claims an identity assertion's issuer is believed about, by this
   * server's trust policy (#3513, `assertion_issuer_trust.ts`). Everything
   * that costs nothing has been asked by now.
   *
   * @param input - `redeem()`'s
   * @param platform - the registration
   * @param claims - the claims, verified only where the platform has keys
   * @returns a promise of the claims
   * @throws PlatformRefusal when the policy is not met
   */
  private static async trusted(input: Json, platform: Json, claims: Json):
      Promise<Json> {
    log.debug("Entering AgentPlatformGrant.trusted().");
    if (platform.unlisted && (input.clientAuthenticated !== true ||
        claims.client_id !== String(input.clientId || ''))) {
      log.debug("Leaving AgentPlatformGrant.trusted(). The client.");
      throw AgentPlatformGrant.clientRefusal(input);
    }
    const judged = await AssertionIssuerTrust.judge({ claims: claims,
      resourceAs: input.resourceAs, request: input.request,
      assertion: input.assertion, verified: !platform.unlisted });
    if (!judged.claims) {
      log.debug("Leaving AgentPlatformGrant.trusted(). Refused.");
      // error-code: none — the policy's own
      throw new PlatformRefusal(String(judged.code), 'invalid_grant',
        'This authorization server does not accept that assertion. Its ' +
        'trust policy says what it accepts.');
    }
    log.debug("Leaving AgentPlatformGrant.trusted().");
    return judged.claims;
  }

  /**
   * What stands in for a registration where nobody registered the issuer and
   * this server's trust policy may still accept it. An issuer somebody did
   * register, and suspended, is not one of these.
   *
   * @param input - `redeem()`'s
   * @param kind - the assertion's profile
   * @param claims - the claims, which nothing has verified
   * @returns the stand-in, or null
   */
  private static unlisted(input: Json, kind: string, claims: Json):
      Json | null {
    log.debug("Entering AgentPlatformGrant.unlisted().");
    const policy = input.resourceAs && input.resourceAs.trustPolicy;
    const may = kind === 'id-jag' && !!policy && !!policy.unlisted &&
      AssertionIssuerTrust.enabled() &&
      !require('../common/agent_platforms').list().some(
        function (one: Json): boolean {
          return one.issuer === claims.iss;
        });
    log.debug("Leaving AgentPlatformGrant.unlisted(). " + may);
    return may ? { id: 'trust-policy', name: claims.iss, profile: kind,
      issuer: claims.iss, unlisted: true,
      // Its limits are the assertion's own, there being no others. One that
      // says nothing of a scope limits none (`scope` is optional, ID-JAG
      // section 3.1), and the delegation is what does.
      scopes: String(claims.scope || input.scope || '').split(/\s+/)
        .filter(Boolean),
      audiences: [].concat(claims.resource || input.resources || []) }
      : null;
  }

  /**
   * The registration an assertion matches, read from claims nothing has
   * verified yet: it decides only whose keys to verify with.
   *
   * @param input - `redeem()`'s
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
      ? require('../common/agent_platforms').match(kind, claims) ||
        AgentPlatformGrant.unlisted(input, kind, claims) : null;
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
   * @param input - `redeem()`'s
   * @param platform - the registration
   * @returns a promise of the claims
   * @throws PlatformRefusal when no key does
   */
  private static async verified(input: Json, platform: Json): Promise<Json> {
    log.debug("Entering AgentPlatformGrant.verified().");
    const stsCrypto = require('../common/crypto');
    const parts = String(input.assertion).split('.');
    const header = helpers.jsonFromB64u(parts[0]) || {};
    const kid = typeof header.kid === 'string' ? header.kid : '';
    if (platform.unlisted) {
      // `trusted()` verifies it, once what costs nothing has been asked.
      log.debug("Leaving AgentPlatformGrant.verified(). Not yet.");
      return helpers.jsonFromB64u(parts[1]) || {};
    }
    if (stsCrypto.JWS_ASYMMETRIC_ALGS.indexOf(header.alg) < 0) {
      log.debug("Leaving AgentPlatformGrant.verified(). The algorithm.");
      throw new PlatformRefusal('STS-AGENT-0613', 'invalid_grant',
        'The assertion is not signed with a public key algorithm. The ' +
        'platform has to sign it with one.');
    }
    let document: Json = platform.jwks;
    const jwksUri = platform.issuerMetadata
      ? await AgentPlatformGrant.published(platform) : platform.jwksUri;
    if (jwksUri) {
      const fetched = await require('./client_jwks').ensure(jwksUri, kid);
      document = fetched && fetched.jwks;
      if (!document) {
        log.debug("Leaving AgentPlatformGrant.verified(). No key set.");
        throw new PlatformRefusal('STS-AGENT-0620', 'temporarily_unavailable',
          'The platform\'s public keys could not be fetched. Try again.',
          HttpStatus.SERVICE_UNAVAILABLE);
      }
    }
    const claims = await AgentPlatformGrant.signedBy(input.assertion,
                                                     document);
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
   * The claims of an assertion a key of a set verifies, or null.
   *
   * @param assertion - the assertion
   * @param document - the JWK Set
   * @returns a promise of the claims
   * @throws PlatformRefusal for one that is not good now
   */
  static async signedBy(assertion: string, document: Json): Promise<Json> {
    log.debug("Entering AgentPlatformGrant.signedBy().");
    const stsCrypto = require('../common/crypto');
    const header = helpers.jsonFromB64u(String(assertion)
      .split('.')[0]) || {};
    const kid = typeof header.kid === 'string' ? header.kid : '';
    if (stsCrypto.JWS_ASYMMETRIC_ALGS.indexOf(header.alg) < 0) {
      log.debug("Leaving AgentPlatformGrant.signedBy(). The algorithm.");
      return null;
    }
    const read = require('./assertion_grant').keysFrom(document);
    const keys: Json[] = (read.keys || []).filter(function (one: Json) {
      return (!kid || one.kid === kid) && one.jwk.use !== 'enc' &&
        (!one.jwk.alg || one.jwk.alg === header.alg);
    });
    let claims: Json = null;
    for (let i = 0; i < keys.length && !claims; i++) {
      try {
        claims = await stsCrypto.verifyJwsAsync(assertion, keys[i].key,
          { algorithms: [header.alg],
            clockTolerance: AgentPlatformGrant.skew() });
      } catch (e) {
        // Another key of the set may be the one that signed it.
        log.debug("Caught in AgentPlatformGrant.signedBy(): " +
          ((e && (e as Error).message) || e));
        // Both are asked after the signature.
        if (['TokenExpiredError', 'NotBeforeError'].indexOf(
          String(e && (e as Error).name)) >= 0 ||
            /^invalid (exp|nbf) value$/.test(
              String(e && (e as Error).message))) {
          throw AgentPlatformGrant.time();
        }
      }
    }
    log.debug("Leaving AgentPlatformGrant.signedBy(). " + !!claims);
    return claims;
  }

  /**
   * Where a registered issuer says its keys are.
   *
   * @param platform - the registration
   * @returns a promise of the `jwks_uri`
   * @throws PlatformRefusal when its metadata cannot be used
   */
  private static async published(platform: Json): Promise<string> {
    log.debug("Entering AgentPlatformGrant.published().");
    const answer = await IssuerMetadata
      .document(platform.issuer);
    if (!answer.ok) {
      log.debug("Leaving AgentPlatformGrant.published(). Not usable.");
      throw new PlatformRefusal('STS-AGENT-0980', 'temporarily_unavailable',
        'The platform\'s metadata, which says where its public keys are, ' +
        'could not be used. Try again.', HttpStatus.SERVICE_UNAVAILABLE);
    }
    log.debug("Leaving AgentPlatformGrant.published().");
    return String(answer.metadata.jwks_uri);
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
   * @param input - `redeem()`'s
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
    // The issuer is the audience only where it is one of this service's own
    // names (`ownIssuer`, from `helpers.ownAudiences()`).
    const audiences: Json[] = [].concat(claims.aud);
    if (audiences.length !== 1 || audiences[0] !== input.issuer ||
        input.ownIssuer === false) {
      log.debug("Leaving AgentPlatformGrant.checked(). The audience.");
      throw new PlatformRefusal('STS-AGENT-0615', 'invalid_grant',
        'The assertion\'s audience has to be this service\'s issuer ' +
        'identifier and nothing else. The platform has to issue it for ' +
        input.issuer + '.');
    }
    // `verified()` has asked `nbf`.
    const now = Math.floor(Date.now() / 1000);
    const skew = AgentPlatformGrant.skew();
    const longest = require('./assertion_grant').maxLifetimeSeconds() ||
      OauthOidcProperties.PLATFORM_ASSERTION_MAX_S;
    if (!number(claims.exp) || !number(claims.iat) ||
        claims.exp <= now - skew || claims.iat > now + skew ||
        claims.exp - claims.iat > longest) {
      log.debug("Leaving AgentPlatformGrant.checked(). The times.");
      throw AgentPlatformGrant.time();
    }
    log.debug("Leaving AgentPlatformGrant.checked().");
  }

  /**
   * Whether the request has to prove a key, as the registration says
   * (`binding`). An assertion that names a key is only ever its holder's,
   * whatever the registration says, and only a workload grant can do without
   * one.
   *
   * @param input - `redeem()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns whether `heldBy()` is asked
   * @throws PlatformRefusal when the assertion has to name a key and does not
   */
  private static keyNeeded(input: Json, platform: Json, claims: Json):
      boolean {
    log.debug("Entering AgentPlatformGrant.keyNeeded(). " +
              platform.binding);
    if (claims.cnf === undefined && platform.binding === 'assertion') {
      log.debug("Leaving AgentPlatformGrant.keyNeeded(). No key named.");
      throw new PlatformRefusal('STS-AGENT-0979', 'invalid_grant',
        'The assertion has no cnf member. This platform is registered as ' +
        'one whose assertions name the key of the agent that presents ' +
        'them, as cnf.jkt or cnf.x5t#S256. The platform has to issue it ' +
        'for that key.');
    }
    log.debug("Leaving AgentPlatformGrant.keyNeeded().");
    return claims.cnf !== undefined || platform.profile !== 'wag' ||
      platform.binding !== 'none';
  }

  /**
   * Whether the request proved a key the token can be bound to, and the one
   * the assertion names where it names one. A confirmation this service does
   * not know is refused, never ignored.
   *
   * @param input - `redeem()`'s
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
    if (ok && claims.cnf === undefined && input.unbound === false) {
      log.debug("Leaving AgentPlatformGrant.heldBy(). Not bound.");
      throw new PlatformRefusal('STS-AGENT-0948', 'invalid_grant',
        'The identity assertion is bound to no key, and this authorization ' +
        'server accepts only one that is.');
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
   * @param input - `redeem()`'s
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
   * the workload, or nobody yet. It needs no client. A client it names has
   * the token issued to it, with the permissions it holds, so it has to
   * authenticate: a name alone, a public client's too, proves nothing.
   *
   * @param input - `redeem()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns the agent, its credential's state and whom it acts for
   * @throws PlatformRefusal when a client is named and did not authenticate,
   *   or several agents record the workload
   */
  private static workload(input: Json, platform: Json, claims: Json): Json {
    log.debug("Entering AgentPlatformGrant.workload().");
    if (input.clientId && input.clientAuthenticated !== true) {
      log.debug("Leaving AgentPlatformGrant.workload(). The client.");
      throw new PlatformRefusal('STS-AGENT-0621', 'invalid_grant',
        'The client that presents the assertion did not authenticate. ' +
        'Authenticate it, or send the request with no client.');
    }
    const known = require('../common/agents').workloadOf(platform.issuer,
      claims.sub, String(platform.tenantValue || ''));
    if (known.known && !known.agentId) {
      log.debug("Leaving AgentPlatformGrant.workload(). Several.");
      throw AgentPlatformGrant.later();
    }
    log.debug("Leaving AgentPlatformGrant.workload(). " + known.known);
    return { agentId: known.agentId, username: '',
             credential: known.active ? 'active' : 'inactive',
             principal: platform.sponsor, hostIds: [platform.host] };
  }

  /**
   * The refusal of an identity assertion's client (STS-AGENT-0621), in the
   * error the draft names for it (#3682). A client that did not
   * authenticate is `invalid_client` (401): section 4.4 says a request with
   * neither client authentication nor a sender-constrained ID-JAG MUST be
   * refused so, and this server takes none without authentication (the
   * section's SHOULD), bound or not, so every such request is refused the
   * same way. An authenticated client the assertion was not issued to is
   * section 4.4.1's `invalid_grant`. In product mode the token endpoint
   * refuses the unauthenticated client first (STS-OAUTH-0019), with the
   * same `invalid_client`.
   *
   * @param input - `redeem()`'s
   * @returns the refusal
   */
  private static clientRefusal(input: Json): PlatformRefusal {
    log.debug("Entering AgentPlatformGrant.clientRefusal().");
    if (input.clientAuthenticated !== true || !input.clientId) {
      log.debug("Leaving AgentPlatformGrant.clientRefusal(). Not " +
                "authenticated.");
      return new PlatformRefusal('STS-AGENT-0621', 'invalid_client',
        'The client that presents the assertion has to authenticate.',
        HttpStatus.UNAUTHORIZED);
    }
    log.debug("Leaving AgentPlatformGrant.clientRefusal(). Another client.");
    return new PlatformRefusal('STS-AGENT-0621', 'invalid_grant',
      'The assertion was issued to another client than the one that ' +
      'presents it.');
  }

  /**
   * Whom an identity assertion authorization grant is about: the one person
   * linked to its subject, and the agent whose client presents it. A
   * Resource Authorization Server resolves that person through the
   * federation relationship it configured for the assertion's issuer.
   * The registration's relationship is not that server's.
   *
   * @param input - `redeem()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns the agent and the person it acts for
   * @throws PlatformRefusal when its client did not present it, names
   *   another actor, the client is no agent's, or nobody is linked
   */
  private static identity(input: Json, platform: Json, claims: Json): Json {
    log.debug("Entering AgentPlatformGrant.identity().");
    const clientId = String(input.clientId || '');
    if (input.clientAuthenticated !== true || !clientId ||
        claims.client_id !== clientId) {
      log.debug("Leaving AgentPlatformGrant.identity(). The client.");
      throw AgentPlatformGrant.clientRefusal(input);
    }
    const agentId = AgentPlatformGrant.agentOf(clientId);
    const row = TrustedIssuers.row(input.resourceAs, platform.issuer);
    // A client whose agent is suspended is not an ordinary one, though the
    // lookup finds it no agent.
    if (!agentId && (!row || row.clients !== 'any' ||
        require('../common/agents').oauthClientBlock(clientId))) {
      log.debug("Leaving AgentPlatformGrant.identity(). No agent.");
      throw new PlatformRefusal('STS-AGENT-0627', 'access_denied',
        'No agent of this realm is known by that client.');
    }
    AgentPlatformGrant.actor(platform, claims, agentId, clientId,
      ActorProfile.enabled() && !!row && row.actors === 'chained');
    const federationId = AgentPlatformGrant.federationOf(input, platform);
    const person = TrustedIssuers.person(row, federationId, claims,
      input.resourceAs && input.resourceAs.trustPolicy
        ? String(claims.email || '') : '');
    if (!person) {
      log.debug("Leaving AgentPlatformGrant.identity(). No person.");
      throw new PlatformRefusal('STS-AGENT-0622', 'access_denied',
        'No one person here is linked to the assertion\'s subject. They ' +
        'link their account by signing in here through that identity ' +
        'provider.');
    }
    // The partner said not to take its word about this person any more, or
    // an administrator turned the account off.
    if (require('../federation/federation_blocks').blockOf(federationId,
      String(person.username)) || require('../common/account_state')
      .isDisabled(String(person.username))) {
      log.debug("Leaving AgentPlatformGrant.identity(). Blocked.");
      throw new PlatformRefusal('STS-AGENT-0994', 'access_denied',
        'That person\'s account cannot be used here through that identity ' +
        'provider.');
    }
    log.debug("Leaving AgentPlatformGrant.identity().");
    // The host is the one bound to the client, which the gatherer looks up.
    return { agentId: agentId, principal: String(person.dn),
             username: String(person.username),
             relationship: federationId };
  }

  /**
   * Holds an `act` claim to this agent. The identity provider knows the
   * agent by its client id, or by the subject an outside issuer gives it: a
   * local identifier it states is nobody's. An `act` establishes nothing,
   * and one naming another actor is refused. So is one whose actor is the
   * issuer itself, and a chain of them, unless this server was told to take
   * chains from that issuer (`actors: 'chained'`, with the actor profile on).
   *
   * @param platform - the registration
   * @param claims - the verified claims
   * @param agentId - the agent whose client presents it, or ''
   * @param clientId - that client
   * @param chains - whether an actor may itself have been delegated to
   * @throws PlatformRefusal when it names somebody else
   */
  private static actor(platform: Json, claims: Json, agentId: string,
      clientId: string, chains: boolean): void {
    log.debug("Entering AgentPlatformGrant.actor().");
    if (claims.act !== undefined) {
      const act = claims.act && typeof claims.act === 'object'
        ? claims.act : {};
      const issuer = act.iss === undefined ? platform.issuer : act.iss;
      const own = issuer === platform.issuer;
      const same = typeof act.sub === 'string' &&
        (act.act === undefined || chains) &&
        typeof issuer === 'string' && act.sub !== claims.iss &&
        ((own && act.sub === clientId) || (!!agentId &&
          require('../common/agents').workloadOf(issuer, act.sub, own
            ? String(platform.tenantValue || '') : '').agentId === agentId));
      if (!same) {
        log.debug("Leaving AgentPlatformGrant.actor(). Another.");
        throw new PlatformRefusal('STS-AGENT-0623', 'invalid_grant',
          'The assertion names an actor that is not the agent whose client ' +
          'presents it.');
      }
      const bad = ActorProfile.enabled() ? ActorProfile.chainProblem(act)
        : null;
      if (bad) {
        log.debug("Leaving AgentPlatformGrant.actor(). The chain.");
        throw new PlatformRefusal('STS-AGENT-0951', 'invalid_grant', bad);
      }
    }
    log.debug("Leaving AgentPlatformGrant.actor().");
  }

  // What the assertion says its subject is, for the token to say too.
  private static subjectClass(claims: Json): string | undefined {
    log.debug("Entering AgentPlatformGrant.subjectClass().");
    const said = ActorProfile.subjectClass(claims);
    if (said.problem) {
      log.debug("Leaving AgentPlatformGrant.subjectClass(). Refused.");
      throw new PlatformRefusal(said.problem.code, said.problem.error,
                                said.problem.sentence);
    }
    log.debug("Leaving AgentPlatformGrant.subjectClass().");
    return said.value;
  }

  /**
   * Which federation relationship identifies the person. Without a
   * Resource Authorization Server, it is the registration's. With one, it
   * is the relationship that server configured for this issuer: a link on
   * the registration's relationship is a different person, and a display
   * name or a mail address is still nobody.
   *
   * @param input - `redeem()`'s, including `resourceAs` when this server
   *   is a Resource Authorization Server
   * @param platform - the registration
   * @returns the federation relationship id
   * @throws PlatformRefusal when this server does not trust the issuer
   */
  private static federationOf(input: Json, platform: Json): string {
    log.debug("Entering AgentPlatformGrant.federationOf().");
    if (!input.resourceAs) {
      log.debug("Leaving AgentPlatformGrant.federationOf(). The " +
                "registration.");
      return String(platform.federation || '');
    }
    const row = TrustedIssuers.row(input.resourceAs, platform.issuer);
    if (!row) {
      log.debug("Leaving AgentPlatformGrant.federationOf(). Untrusted.");
      throw new PlatformRefusal('STS-AGENT-0903', 'invalid_grant',
        'This authorization server does not accept an identity assertion ' +
        'from that issuer. It trusts only the identity providers it was ' +
        'configured with, not every platform registered in the realm.');
    }
    log.debug("Leaving AgentPlatformGrant.federationOf().");
    return String(row.federation);
  }

  /**
   * What is asked for. What a request leaves out is filled in before anybody
   * is asked: the assertion's own scopes and resource, then the
   * registration's scopes, and its audience where it has exactly one. A
   * token is for one audience.
   *
   * @param input - `redeem()`'s
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns the scopes, the audience, and what the assertion itself allows
   * @throws PlatformRefusal when that is not one audience
   */
  private static asked(input: Json, platform: Json, claims: Json): Json {
    log.debug("Entering AgentPlatformGrant.asked().");
    const words = function (text: unknown): string[] {
      return Array.from(new Set(String(text || '').split(/\s+/)
        .filter(Boolean)));
    };
    if (input.details && input.details.length) {
      log.debug("Leaving AgentPlatformGrant.asked(). Details.");
      throw new PlatformRefusal('STS-AGENT-0631', 'invalid_request',
        'This grant carries no authorization_details.');
    }
    const said: Json = { id: 'assertion' };
    if (claims.scope !== undefined) {
      said.scopes = words(claims.scope);
    }
    if (claims.resource !== undefined) {
      said.audiences = [].concat(claims.resource);
    }
    const scopes = words(input.scope);
    const named: string[] = (input.resources || []).map(String);
    // What the server's own record says of an assertion that names none
    // (ID-JAG section 4.4.1).
    const server = platform.profile === 'id-jag' && !said.audiences
      ? (input.resourceAs || {}) : {};
    if (server.requireResource) {
      log.debug("Leaving AgentPlatformGrant.asked(). No resource claim.");
      throw new PlatformRefusal('STS-AGENT-1000', 'invalid_grant',
        'This authorization server takes only an assertion that names its ' +
        'resource.');
    }
    const targets = named.length ? named : (said.audiences ||
      (server.defaultResource ? [server.defaultResource]
        : platform.audiences));
    if (targets.length !== 1) {
      log.debug("Leaving AgentPlatformGrant.asked(). The audience.");
      throw new PlatformRefusal('STS-AGENT-0624', 'invalid_target',
        'Name the one resource the token is for.');
    }
    // Before the assertion is spent. The token endpoint's plan asks the
    // same question again when it mints; this is the one that still holds
    // the assertion.
    const fromClaim = platform.profile === 'id-jag' && !named.length &&
      !!said.audiences;
    const mismatch = AgentPlatformGrant.resourceMapping(input, targets[0],
      fromClaim);
    if (mismatch) {
      log.debug("Leaving AgentPlatformGrant.asked(). The mapping.");
      throw mismatch;
    }
    const transaction = AgentPlatformGrant.transactionOf(platform, claims);
    const ruled = AgentPlatformGrant.ruledBy(platform, claims, targets[0]);
    log.debug("Leaving AgentPlatformGrant.asked().");
    return { scopes: scopes.length ? scopes
      : (said.scopes || (ruled && ruled.scopes) || platform.scopes),
      target: targets[0], said: said, ruled: ruled,
      transaction: transaction };
  }

  /**
   * What the registration's rules allow what the assertion says of its agent
   * (#3517), as one more holder of the coverage question.
   *
   * @param platform - the registration
   * @param claims - the verified claims
   * @param target - the one audience
   * @returns the holder, or null for a registration with no rules
   * @throws PlatformRefusal when it has rules and none of them holds
   */
  private static ruledBy(platform: Json, claims: Json, target: string):
      Json {
    log.debug("Entering AgentPlatformGrant.ruledBy().");
    const scopes = require('../common/agent_platforms').ruled(platform,
      claims, target);
    if (scopes && !scopes.length) {
      log.debug("Leaving AgentPlatformGrant.ruledBy(). None holds.");
      throw new PlatformRefusal('STS-AGENT-0978', 'access_denied',
        'Nothing this platform says about the agent allows it that ' +
        'resource here. An administrator of this service says which of its ' +
        'claims do.');
    }
    log.debug("Leaving AgentPlatformGrant.ruledBy().");
    return scopes ? { id: 'rules', scopes: scopes } : null;
  }

  /**
   * The one transaction an identity assertion carries, or null (#3028). The
   * identity provider checked it against the delegation before it signed;
   * the person approves it here, at the token it is for. The request's own
   * authorization_details are refused above: the draft's redemption has
   * none, so what is approved is what was signed.
   *
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns the entry and its reading, or null
   * @throws PlatformRefusal when it is not one transaction
   */
  private static transactionOf(platform: Json, claims: Json):
      { entry: Json, transaction: Json } | null {
    log.debug("Entering AgentPlatformGrant.transactionOf().");
    if (claims.authorization_details === undefined) {
      log.debug("Leaving AgentPlatformGrant.transactionOf(). None.");
      return null;
    }
    const details = claims.authorization_details;
    const read = platform.profile === 'id-jag' && Array.isArray(details) &&
      details.length === 1 ? require('../common/agent_approvals')
        .readTransaction(details[0]) : {};
    if (!read.transaction) {
      log.debug("Leaving AgentPlatformGrant.transactionOf(). Unreadable.");
      throw new PlatformRefusal('STS-AGENT-0912', 'invalid_grant',
        'The assertion\'s authorization_details are not one transaction ' +
        'of type agent_transaction.');
    }
    log.debug("Leaving AgentPlatformGrant.transactionOf().");
    return { entry: details[0], transaction: read.transaction };
  }

  /**
   * The application that resource names, when it is mapped to another
   * authorization server than the one this request asked.
   *
   * The request's mark is the server. An unmarked request, including one
   * made in process with no request, is the realm's default server.
   *
   * A RESOURCE THE ID-JAG ITSELF NAMES IS THIS SERVER'S, OR THE GRANT IS
   * REFUSED (#3682). The draft's section 4.4.1: "each identifier MUST be a
   * protected resource governed by this Resource Authorization Server", or
   * the request is refused with `invalid_grant`, because the assertion was
   * not issued for this server. So where the target came from the
   * `resource` claim, a resource mapped to another server is `invalid_grant`
   * (STS-AGENT-0905), and so is one that NO registered application maps
   * (STS-AGENT-1053): "not another server's" is not "this server's".
   * `resourceServerMismatch()` keeps its own contract, an unmapped target
   * passing, for every other token this service issues. A `resource` the
   * request sent is a target the client asked for, and stays
   * `invalid_target` (RFC 8707 section 2).
   *
   * @param input - `redeem()`'s
   * @param target - the one resource
   * @param fromClaim - whether it is the ID-JAG's `resource` claim
   * @returns the refusal, or null when this server may issue it
   */
  private static resourceMapping(input: Json, target: string,
      fromClaim: boolean = false): PlatformRefusal | null {
    log.debug("Entering AgentPlatformGrant.resourceMapping().");
    const applications = require('../common/applications');
    const servers = require('./authorization_servers');
    const marked = input.request && input.request.__asProfile;
    const here = String(marked || servers.DEFAULT_ID);
    if (fromClaim && !applications.applicationForTarget(target)) {
      log.debug("Leaving AgentPlatformGrant.resourceMapping(). Governed " +
                "by nobody here.");
      return new PlatformRefusal('STS-AGENT-1053', 'invalid_grant',
        'The identity assertion names a resource this authorization ' +
        'server does not govern.');
    }
    const mismatch = applications.resourceServerMismatch(target, here);
    if (!mismatch) {
      log.debug("Leaving AgentPlatformGrant.resourceMapping(). The same.");
      return null;
    }
    log.debug("Leaving AgentPlatformGrant.resourceMapping(). Refused.");
    return new PlatformRefusal('STS-AGENT-0905',
      fromClaim ? 'invalid_grant' : 'invalid_target',
      'This authorization server is "' + mismatch.here + '", and "' +
      mismatch.target + '" is mapped to "' + mismatch.mapped +
      '". Ask that authorization server.');
  }

  /**
   * A refusal of the policies as this endpoint says it. A value nobody
   * passes on is `invalid_scope` or `invalid_target`; anything about the
   * agent, its delegation or its host is `access_denied`; and what could not
   * be read may be asked again.
   *
   * @param verdict - the policies' verdict
   * @returns the refusal
   */
  private static denied(verdict: Json): PlatformRefusal {
    log.debug("Entering AgentPlatformGrant.denied().");
    const why = verdict.refused;
    const dropped = verdict.dropped.filter(function (one: Json): boolean {
      return one.reason === why.reason;
    })[0] || {};
    const value = ['uncovered', 'value'].indexOf(why.reason) >= 0;
    const unread = ['unreadable', 'risk-unknown'].indexOf(why.reason) >= 0;
    const kind = !value ? 'access_denied'
      : (dropped.question && dropped.question.scope !== undefined
        ? 'invalid_scope' : 'invalid_target');
    const sentence = value ? 'The agent may not have that ' +
      (kind === 'invalid_scope' ? 'scope' : 'resource') + '. Whoever it ' +
      'acts for has to delegate it, and the platform\'s registration has to ' +
      'allow it.'
      : require('../xacml/agent_verdicts').refusal(verdict).errors[0];
    log.debug("Leaving AgentPlatformGrant.denied(). " + why.reason);
    // error-code: none — the verdict's own code is carried on
    return new PlatformRefusal(why.code,
      unread ? 'temporarily_unavailable' : kind, String(sentence),
      unread ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST);
  }

  /**
   * The registration's limits, as a holder of the coverage question.
   *
   * @param platform - the registration
   * @returns the holder
   */
  private static limitOf(platform: Json): Json {
    log.debug("Entering AgentPlatformGrant.limitOf().");
    log.debug("Leaving AgentPlatformGrant.limitOf().");
    return { id: 'platform', scopes: platform.scopes,
             audiences: platform.audiences };
  }

  /**
   * The delegation from one party to the agent, whatever its state. The
   * policy says whether it is live.
   *
   * @param principal - who delegates
   * @param agentId - the agent
   * @returns its id, or '' where there is none
   * @throws PlatformRefusal when the register cannot say
   */
  private static delegationOf(principal: string, agentId: string): string {
    log.debug("Entering AgentPlatformGrant.delegationOf().");
    const hop = require('../common/agent_delegations').directHop(principal,
      agentId);
    if (hop.ok !== true && errorCodes.codeOf(hop) !== 'STS-AGENT-0072') {
      log.debug("Leaving AgentPlatformGrant.delegationOf(). Unreadable.");
      throw AgentPlatformGrant.later();
    }
    log.debug("Leaving AgentPlatformGrant.delegationOf(). " + hop.ok);
    return hop.ok === true ? String(hop.relationship.id) : '';
  }

  /**
   * The one question about a grant, asked before an agent is made at its
   * first use and again of the agent there is.
   *
   * @param input - `redeem()`'s
   * @param valid - `validated()`'s answer
   * @param refused - told the refusal
   * @returns what `common/agent_issuance.ts` is asked, but for the agent and
   *   its delegation
   */
  private static wanted(input: Json, valid: Json,
      refused: (why: PlatformRefusal) => void): Json {
    log.debug("Entering AgentPlatformGrant.wanted().");
    const { platform, who, asked } = valid;
    const clientId = String(input.clientId || '');
    log.debug("Leaving AgentPlatformGrant.wanted().");
    // An assertion that carries a transaction is settled after the
    // policies: its session is the one the person was asked in, if any.
    const transaction = asked.transaction ? {
      operation: asked.transaction.transaction.actions[0],
      resource: asked.transaction.transaction.identifier,
      id: asked.transaction.transaction.transaction_id } : null;
    return { sessionId: input.agentSession, audience: asked.target,
      settles: !!transaction, transaction: transaction,
      scopes: asked.scopes, audiences: [asked.target],
      clientIds: clientId ? [clientId] : undefined, hostIds: who.hostIds,
      credentials: true, credential: who.credential, door: 'platform',
      grant: require('./assertion_grant').GRANT_TYPE,
      limits: [AgentPlatformGrant.limitOf(platform), asked.said]
        .concat(asked.ruled || []),
      onRefusal: function (verdict: Json): void {
        refused(AgentPlatformGrant.denied(verdict));
      } };
  }

  /**
   * What this Resource Authorization Server will actually issue. The
   * assertion asked for more, and the realm's policy may have allowed it.
   * Neither is this server's allow. `deny` refuses. A scope list keeps the
   * intersection, and an empty intersection refuses. A resource list
   * refuses a target it does not name. Redeeming still does not create a
   * delegation.
   *
   * @param resourceAs - this server's configuration
   * @param scopes - what the realm's policy permitted
   * @param operations - the operations on that grant
   * @param target - the one resource the token is for
   * @returns the scopes and operations to issue
   * @throws PlatformRefusal when this server refuses
   */
  private static narrowed(resourceAs: Json, scopes: string[],
      operations: Json, target: string): { scopes: string[],
      operations: Json } {
    log.debug("Entering AgentPlatformGrant.narrowed().");
    const policy = resourceAs.policy && typeof resourceAs.policy === 'object'
      ? resourceAs.policy : {};
    const deny = new PlatformRefusal('STS-AGENT-0904', 'access_denied',
      'This authorization server refuses the access the assertion asked ' +
      'for. The identity provider issued the assertion, and that is not ' +
      'this server\'s decision to allow the API.');
    if (policy.deny === true) {
      log.debug("Leaving AgentPlatformGrant.narrowed(). Denied.");
      throw deny;
    }
    let kept = scopes.slice();
    if (Array.isArray(policy.scopes)) {
      const allowed: string[] = policy.scopes;
      kept = kept.filter(function (one: string): boolean {
        return allowed.indexOf(one) >= 0;
      });
      if (scopes.length > 0 && kept.length === 0) {
        log.debug("Leaving AgentPlatformGrant.narrowed(). No scope left.");
        throw deny;
      }
    }
    if (Array.isArray(policy.resources) &&
        policy.resources.indexOf(target) < 0) {
      log.debug("Leaving AgentPlatformGrant.narrowed(). The resource.");
      throw deny;
    }
    const dropped = scopes.filter(function (one: string): boolean {
      return kept.indexOf(one) < 0;
    });
    const left = Array.isArray(operations) ? operations.filter(
      function (one: string): boolean {
        return dropped.indexOf(one) < 0;
      }) : operations;
    log.debug("Leaving AgentPlatformGrant.narrowed(). " + kept.length);
    return { scopes: kept, operations: left };
  }

  /**
   * Asks `common/agent_issuance.ts`, which asks both policies and opens or
   * joins the execution session.
   *
   * @param input - `redeem()`'s
   * @param valid - `validated()`'s answer
   * @returns what the token is issued with
   * @throws PlatformRefusal when a policy does not permit it
   */
  private static permitted(input: Json, valid: Json): Json {
    log.debug("Entering AgentPlatformGrant.permitted().");
    const { platform, claims, who, asked } = valid;
    const clientId = String(input.clientId || '');
    const relationshipId = AgentPlatformGrant.delegationOf(who.principal,
                                                           who.agentId);
    if (!relationshipId) {
      log.debug("Leaving AgentPlatformGrant.permitted(). No delegation.");
      throw new PlatformRefusal('STS-AGENT-0398', 'access_denied',
        'Nobody has delegated to that agent here. Whoever it acts for does ' +
        'that first.');
    }
    let refused: PlatformRefusal | null = null;
    const granted = require('../common/agent_issuance').issue(Object.assign(
      AgentPlatformGrant.wanted(input, valid, function (why): void {
        refused = why;
      }), { agentId: who.agentId, relationshipId: relationshipId }));
    if (granted.ok !== true) {
      log.debug("Leaving AgentPlatformGrant.permitted(). Refused.");
      // error-code: none — the policies' code, or the session store's
      throw refused || new PlatformRefusal(
        String(errorCodes.codeOf(granted) || 'STS-AGENT-0619'),
        'access_denied', String(granted.errors[0]));
    }
    const person = platform.profile === 'id-jag';
    // THE RESOURCE AUTHORIZATION SERVER'S OWN ALLOW (#3028). The realm's
    // policy and the delegation have already permitted this. They are the
    // identity provider's question, answered in this process, and they are
    // not this server's decision: two Resource Authorization Servers in
    // one realm do not share an allow. The assertion's scopes are inputs.
    // This runs only for an identity assertion presented to a server that
    // was configured as one. A workload grant ignores `resourceAs`, and so
    // does redemption at a server that is not one, which is today's
    // same-server path when the audience really is that server.
    let scopes: string[] = granted.scopes.slice();
    let operations = granted.operations;
    if (person && input.resourceAs) {
      const narrowed = AgentPlatformGrant.narrowed(input.resourceAs,
        scopes, operations, asked.target);
      scopes = narrowed.scopes;
      operations = narrowed.operations;
    }
    // The chain begins with the token's subject: the person, or the agent
    // that acts for its sponsor.
    // The actor profile carries the assertion's own chain on unchanged
    // (section 3.6.2): redeeming establishes no new actor.
    const act = ActorProfile.enabled() && claims.act !== undefined
      ? claims.act : require('./agent_act_chain').onRelationship(undefined,
      person ? who.username : who.agentId, input.issuer, clientId,
      relationshipId);
    log.debug("Leaving AgentPlatformGrant.permitted().");
    return {
      user: person ? helpers.userFor(who.username)
        : { sub: who.agentId, username: who.agentId },
      token_client_id: clientId || 'urn:sts:agent-platform:' + platform.id,
      scope: scopes.join(' '), operations: operations,
      idTokenFollowsIssuedScope: true, withRefresh: false,
      audience: asked.target, resources: [asked.target],
      // The token does not outlive the platform's own word for the agent.
      lifetimeCapS: Math.max(1, claims.exp - Math.floor(Date.now() / 1000)),
      situation: person ? 'agent-for-person' : 'agent-for-sponsor',
      subject: person ? who.username : who.agentId,
      actor: person ? who.agentId : '', act: act || undefined,
      sub_profile: AgentPlatformGrant.subjectClass(claims),
      origin: AgentPlatformGrant.origin(platform.issuer, claims.sub,
                                        platform.tenantValue),
      sts_agent: who.agentId, relationshipId: relationshipId,
      sessionId: granted.sessionId,
      // Read by `approved()`, and taken off before the token is issued.
      asks: granted.asks === true,
      // An assertion this realm issued: what is issued from it ends with
      // its client and with every client it descends from (#3426).
      origin_sources: valid.own ? [{ claims: claims }] : undefined
    };
  }

  /**
   * The person's approval of the one transaction the assertion carries
   * (#3028, rcbj 2026-12-28): asked for, and spent once, here, because it
   * is of this token, in this session. Until it is answered the grant is
   * refused `authorization_pending`, and the assertion is given back, so
   * the client presents it again. The token then names that operation
   * alone, carries the entry, and is not renewed.
   *
   * @param input - `redeem()`'s
   * @param valid - `validated()`'s answer
   * @param grant - `permitted()`'s answer
   * @returns a promise of what the token is issued with
   * @throws PlatformRefusal when it is not approved
   */
  private static async approved(input: Json, valid: Json, grant: Json):
      Promise<Json> {
    log.debug("Entering AgentPlatformGrant.approved().");
    const approvals = require('../common/agent_approvals');
    const held = require('../common/agent_delegations').liveById(
      String(grant.relationshipId));
    if (!held || held.ok !== true) {
      log.debug("Leaving AgentPlatformGrant.approved(). No delegation.");
      throw new PlatformRefusal('STS-AGENT-0105', 'access_denied',
        'Nobody has delegated to that agent here. Whoever it acts for does ' +
        'that first.');
    }
    // AN ASSERTION THAT NAMES NO TRANSACTION, on a delegation that asks for
    // an approval, is refused as the RFC 8693 exchange refuses it: what a
    // person would approve is not there to show them. The realm's policy
    // refuses it first as it is written (STS-AGENT-0353); this holds when a
    // policy an administrator wrote does not.
    if (!valid.asked.transaction) {
      const asks = grant.asks === true ||
        approvals.requiresApproval(held.relationship);
      delete grant.asks;
      if (asks) {
        log.debug("Leaving AgentPlatformGrant.approved(). No transaction.");
        throw new PlatformRefusal(approvals.CODE_NO_TRANSACTION,
          'invalid_request', 'The delegation requires an approval. The ' +
          'assertion has to carry the transaction in one ' +
          'authorization_details entry of type agent_transaction.');
      }
      log.debug("Leaving AgentPlatformGrant.approved(). Nothing to approve.");
      return grant;
    }
    const entry = valid.asked.transaction.transaction;
    const out = Object.assign({}, grant, {
      operations: entry.actions.slice(),
      authorization_details: [valid.asked.transaction.entry],
      withRefresh: false, lifetimeCapS: Math.min(grant.lifetimeCapS,
        Number(require('../common/config').value(
          'agents.approvedTokenLifetimeS'))) });
    if (grant.asks !== true && !approvals.requiresApproval(held.relationship)) {
      delete out.asks;
      log.debug("Leaving AgentPlatformGrant.approved(). Nobody is asked.");
      return out;
    }
    const clientId = String(input.clientId || '');
    const settled = await approvals.settleIssuance({
      agentId: grant.sts_agent, relationship: held.relationship,
      sessionId: grant.sessionId, audiences: [grant.audience],
      scopes: String(grant.scope || '').split(' ').filter(Boolean),
      transaction: entry, door: 'platform',
      grant: require('./assertion_grant').GRANT_TYPE,
      sessionChosen: !input.agentSession,
      // What the token endpoint can still refuse, asked before the approval
      // is spent, so none is spent on a token nobody gets.
      lastRefusal: function (): Json {
        try {
          if (input.mayMint) {
            input.mayMint(out);
          }
        } catch (e) {
          log.debug("Caught in AgentPlatformGrant.approved(): " +
            ((e && (e as Error).message) || e));
          // The refusal keeps its own code and error, so the record names
          // what refused the token rather than an unconfirmed approval.
          const why = (e || {}) as Json;
          const refusal = { ok: false, errors: ['The token is refused.'],
            error: String(why.error || 'invalid_request') };
          const code = String(errorCodes.codeOf(why) || why.code || '');
          return code ? errorCodes.mark(refusal, code) : refusal;
        }
        return null;
      },
      hostId: require('../common/agent_hosts').hostForClient(clientId) });
    if (settled.ok !== true) {
      log.debug("Leaving AgentPlatformGrant.approved(). " + settled.error);
      // error-code: none — the approvals' own code
      throw new PlatformRefusal(String(settled.code), String(settled.error),
        String(settled.sentence));
    }
    delete out.asks;
    // The token minted on it is noted on the row (#3730). Taken off the
    // grant by the token endpoint before the mint, so no claim carries it.
    out.spentApprovalId = String(settled.approvalId || '');
    log.debug("Leaving AgentPlatformGrant.approved().");
    return out;
  }

  /**
   * Makes the agent a platform names for the first time, with a delegation
   * from the registration's sponsor. Whether one may be made, and what the
   * sponsor can delegate to it, is the policy's; how many there may be is a
   * bound, held by claiming one of its numbered places with the workload.
   *
   * What the agent would be refused once it was made refuses here, and no
   * agent is made: a hold, a scope, the realm's policy. `permitted()` asks
   * the same again of the agent there is.
   *
   * @param input - `redeem()`'s
   * @param valid - `validated()`'s answer
   * @returns a promise of `workload()`'s answer for the new agent
   * @throws PlatformRefusal when none is made
   */
  private static async firstUse(input: Json, valid: Json):
      Promise<Json> {
    log.debug("Entering AgentPlatformGrant.firstUse().");
    const { platform, claims } = valid;
    const verdicts = require('../xacml/agent_verdicts');
    // Who sponsors the platform may be homed in another cell (#3259).
    await require('../common/cell_people').prepare({
      people: [platform.sponsor] });
    const until = new Date(Date.now() + platform.delegationDays *
      OauthOidcProperties.DAY_MS).toISOString();
    const row = { id: 'proposed', status: 'active', expiresAt: until,
      notBefore: '', depth: 1, approval: 'none',
      delegator: platform.sponsor, sponsor: platform.sponsor,
      delegate: 'urn:uuid:' + require('../common/crypto').randomUuid(),
      delegates: [] as string[], scopes: platform.scopes,
      audiences: platform.audiences, resources: platform.audiences,
      operations: platform.operations };
    const ask = function (questions: Json[]): Json {
      return verdicts.ask({ action: verdicts.ACTION.FIRST_USE,
        questions: questions,
        about: require('../common/agent_question').gather({ rows: [row],
          only: 'chain', door: 'platform', firstUse: platform.firstUse }) });
    };
    const scopes = ask(platform.scopes.map(function (one: string) {
      return { scope: one };
    }));
    const targets = ask(platform.audiences.map(function (one: string) {
      return { target: one };
    }));
    const operations = ask(platform.operations.map(function (one: string) {
      return { operation: one };
    }));
    const refusal = [scopes, targets, operations].filter(function (one) {
      return !one.ok;
    })[0];
    if (refusal) {
      log.debug("Leaving AgentPlatformGrant.firstUse(). Refused.");
      if (refusal.refused.code === 'STS-AGENT-0625') {
        throw new PlatformRefusal('STS-AGENT-0625', 'invalid_grant',
          'This realm does not know that agent. An administrator of this ' +
          'service registers it.');
      }
      throw AgentPlatformGrant.denied(refusal);
    }
    const kept = Object.assign({}, row, {
      scopes: scopes.kept.map((one: Json) => one.scope),
      audiences: targets.kept.map((one: Json) => one.target),
      resources: targets.kept.map((one: Json) => one.target),
      operations: operations.kept.map((one: Json) => one.operation) });
    let refused: PlatformRefusal | null = null;
    const would = require('../common/agent_issuance').wouldIssue(
      Object.assign(AgentPlatformGrant.wanted(input,
        Object.assign({}, valid, { who: Object.assign({}, valid.who,
          { credential: 'active' }) }), function (why): void {
          refused = why;
        }), { agentId: row.delegate, rows: [kept],
              proposed: { owner: platform.sponsor,
                          sponsor: platform.sponsor } }));
    if (!would) {
      log.debug("Leaving AgentPlatformGrant.firstUse(). Would be refused.");
      // error-code: none — the policies' code, on what `wanted()` told
      throw refused || AgentPlatformGrant.later();
    }
    const handles = await AgentPlatformGrant.place(platform, claims);
    const made = await AgentPlatformGrant.make(platform, claims, kept);
    if (!made) {
      await require('../cluster/cluster_claims').releaseMany(handles);
      log.debug("Leaving AgentPlatformGrant.firstUse(). Not made.");
      throw new PlatformRefusal('STS-AGENT-0630', 'temporarily_unavailable',
        'The agent could not be registered. Try again.',
        HttpStatus.SERVICE_UNAVAILABLE);
    }
    log.debug("Leaving AgentPlatformGrant.firstUse(). Made.");
    return AgentPlatformGrant.workload(input, platform, claims);
  }

  /**
   * Claims the workload and one free place of the registration together, in
   * the store every process shares. They are kept on success for as long as
   * another process may take to hear of the new agent.
   *
   * @param platform - the registration
   * @param claims - the verified claims
   * @returns a promise of the claims' handles
   * @throws PlatformRefusal when another request makes this agent, or there
   *   is no place
   */
  private static async place(platform: Json, claims: Json): Promise<Json[]> {
    log.debug("Entering AgentPlatformGrant.place().");
    const first = require('../common/agents').madeBy(platform.id) + 1;
    for (let n = first; n <= platform.agentLimit; n++) {
      const got = await require('../cluster/cluster_claims').claimMany({
        ttlMs: OauthOidcProperties.PLATFORM_FIRST_USE_MS,
        entries: [
          { scope: 'agent-first-use', value: platform.id + ' ' + claims.sub },
          { scope: 'agent-first-use-place', value: platform.id + ' ' + n }] });
      if (got.ok === true) {
        log.debug("Leaving AgentPlatformGrant.place(). " + n);
        return got.handles;
      }
      if (got.reason !== 'used' || got.index === 0) {
        log.debug("Leaving AgentPlatformGrant.place(). " + got.reason);
        throw got.reason === 'used'
          ? new PlatformRefusal('STS-AGENT-0629', 'temporarily_unavailable',
            'The agent is being registered. Try again.',
            HttpStatus.SERVICE_UNAVAILABLE)
          : AgentPlatformGrant.later();
      }
    }
    log.debug("Leaving AgentPlatformGrant.place(). Full.");
    throw new PlatformRefusal('STS-AGENT-0628', 'access_denied',
      'This platform has as many agents here as it may have. An ' +
      'administrator of this service changes that.');
  }

  /**
   * Registers the agent, its delegation and its workload. What fails part
   * way is terminated, so nothing half made is left to act.
   *
   * @param platform - the registration
   * @param claims - the verified claims
   * @param row - the delegation as it was permitted
   * @returns a promise of whether all of it was stored
   */
  private static async make(platform: Json, claims: Json, row: Json):
      Promise<boolean> {
    log.debug("Entering AgentPlatformGrant.make().");
    const agents = require('../common/agents');
    const name = 'urn:sts:agent-platform:' + platform.id;
    const actor = { name: name, platform: platform.id };
    const label = typeof claims.nickname === 'string' && claims.nickname
      ? claims.nickname : claims.sub;
    const created = agents.act('create', { owner: platform.sponsor,
      sponsor: platform.sponsor,
      displayName: (platform.name + ': ' + label)
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .slice(0, OauthOidcProperties.PLATFORM_LABEL_MAX),
      purpose: 'Made at its first use by ' + platform.name + '.' }, actor);
    const id = created.ok === true ? String(created.agent.id) : '';
    const steps: Array<() => Json> = [
      () => created,
      () => agents.act('activate', { id: id }, actor),
      () => agents.delegate({ delegator: platform.sponsor,
        delegate: 'urn:uuid:' + id, sponsor: platform.sponsor,
        scopes: row.scopes, audiences: row.audiences,
        resources: row.audiences, operations: row.operations,
        expiresAt: row.expiresAt },
      { actor: name, through: 'platform' }),
      () => agents.act('issueCredential', { id: id, kind: 'workload',
        issuer: platform.issuer, subject: claims.sub,
        tenant: platform.tenantValue || undefined }, actor)];
    let failed: Json = null;
    for (const step of steps) {
      const answer = failed ? null : await step();
      failed = failed || (answer.ok === true ? null : answer);
    }
    if (failed) {
      log.warn(errorCodes.tag('STS-AGENT-0630') + 'agent platforms: an ' +
        'agent was not made at its first use (' +
        errorCodes.codeOf(failed) + '): ' + (failed.errors || [])[0]);
      if (id) {
        agents.act('terminate', { id: id }, actor);
      }
    }
    log.debug("Leaving AgentPlatformGrant.make(). " + !failed);
    return !failed;
  }
}

export = AgentPlatformGrant;
