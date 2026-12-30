// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: kaif_exchange.ts
//
// ---------------------------------------------------------------------------
// THE KAIF TOKEN EXCHANGE (#3625; draft-lundholm-kaif-00 sections 3.2 and 6):
// a delegation grant, or an access token an earlier exchange issued, and the
// JWT-SVID of the agent that acts next, for an access token.
//
// THE DRAFT'S SIX STEPS, IN ITS ORDER: the subject token, the actor's SVID,
// the scopes, the tier, the depth, and the token. Its error for each.
//
// THE AGENT IS TOLD APART BY `common/agent_proof.ts` AND NOWHERE ELSE: the
// SVID, and, where a client authenticates, that the client is a host of that
// agent. `oauth2.kaifClientAuthentication` = `optional` takes the SVID alone.
//
// THE GRANT IS NOT THE AUTHORITY, THE DELEGATION IS. It is read again here
// and at every use of the token, and `common/agent_issuance.ts` asks both
// policies, as every agent grant does. This file narrows what they allow.
//
// GOING ON TO ANOTHER AGENT NEEDS A DELEGATION OF ITS OWN: the first agent's,
// to the second, made under the one the token was issued on
// (`agent_exchange.ts`'s `onward()`). The draft's flag, tiers and depth only
// refuse beside it. THE DEPTH IS HELD TO BOTH AGENTS' TIERS: section 3.2 says
// the actor's, and section 6 the parent token's.
//
// WHAT A TOKEN CAME FROM ENDS IT. `kaif.derived_from` names the grant and
// the tokens above it by their `jti`, and one of them revoked ends this one
// where it is next asked about (`ended()`, by `agent_renewal.ts`). So does
// the realm turning KAIF off. Nothing is searched for at a revocation.
//
// A LIBRARY: it registers no route, stores nothing and mints nothing. It
// answers what `oauth2.ts` mints the token with.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import KaifRules = require('./kaif_rules');
import KaifSettings = require('./kaif_settings');

const { log } = helpers;

type Json = any;

const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const JWT = 'urn:ietf:params:oauth:token-type:jwt';
const UNREADABLE = ['STS-AGENT-0330', 'STS-AGENT-0181'];
// `agent_proof.ts`: which agent it is could not be read.
const UNPROVABLE = 'STS-AGENT-1044';
const URN = 'urn:uuid:';

/** A refusal: the code to record, the OAuth error, its status and words. */
interface Refusal {
  code: string;
  error: string;
  status: number;
  sentence: string;
}

/** What the token endpoint knows about one request. */
interface Asked {
  body: Json;
  /** RFC 8693's `audience` and `resource` values. */
  audiences: string[];
  /** Whether the request carries `authorization_details`. */
  detailed: boolean;
  clientId: string;
  clientAuthenticated: boolean;
  issuer: string;
  /** The authorization server's base URL the request came to. */
  base: string;
  /** The claims of an access token of this realm that is good now, or null. */
  ownAccessToken(token: string): Json | null;
  /** The username of a subject of this realm, or ''. */
  personOf(claims: Json): string;
  homeRefusal(username: string): Promise<string>;
  emailOf(username: string): string;
  /** What the delegation policy says of this act, or null for yes. */
  policyRefusal(act: { username: string, clientId: string, agent: string,
    audience: string }): { target: boolean } | null;
}

interface ExchangeDeps {
  now(): number;
  isRevoked(jti: string): boolean;
  endedTokenCode(claims: Json): string;
  proof(): Json;
  agents(): Json;
  delegations(): Json;
  onward(claims: Json, agent: string): Json | null;
  issue(wanted: Json): Json;
  act(username: string, issuer: string, clientId: string,
      relationshipId: string): unknown;
}

/** What the subject token says, once it is verified. */
interface Subject {
  claims: Json;
  /** Whether it is an access token, so that the work goes on. */
  onward: boolean;
  username: string;
  scopes: string[];
  /** The agents that acted so far, by SPIFFE ID and by id. */
  chain: string[];
  principals: string[];
  derivedFrom: string[];
}

/** Which agent acts next, as its proof said. */
interface Actor {
  agent: string;
  hosts: string[];
  spiffeId: string;
  expiresAt: number;
}

type Step<T> = { refused: Refusal, value?: undefined } |
  { refused?: undefined, value: T };

const NOT_GOOD = 'The subject_token is not a KAIF delegation grant or ' +
  'access token this authorization server issued and still stands by.';
const NOT_NOW = 'The delegation behind the subject_token does not let that ' +
  'agent do this now.';

/**
 * Decides one KAIF exchange, and whether a KAIF token still stands.
 */
class KaifExchange {
  private readonly deps: ExchangeDeps;

  /**
   * Builds it over the registers it asks.
   *
   * @param deps - what a test replaces of the defaults
   */
  constructor(deps?: Partial<ExchangeDeps>) {
    log.debug("Entering KaifExchange.constructor().");
    this.deps = Object.assign(KaifExchange.defaultDeps(), deps || {});
    log.debug("Leaving KaifExchange.constructor().");
  }

  /**
   * The registers of this process.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): ExchangeDeps {
    log.debug("Entering KaifExchange.defaultDeps().");
    log.debug("Leaving KaifExchange.defaultDeps().");
    return {
      now: (): number => Date.now(),
      isRevoked: (jti: string): boolean =>
        require('../common/admin_stats').isRevoked(jti) === true,
      endedTokenCode: (claims: Json): string =>
        require('./dpop').endedTokenCode(claims),
      proof: () => require('../common/agent_proof'),
      agents: () => require('../common/agents'),
      delegations: () => require('../common/agent_delegations'),
      onward: (claims: Json, agent: string): Json | null =>
        require('./agent_exchange').onward(claims, agent),
      issue: (wanted: Json): Json =>
        require('../common/agent_issuance').issue(wanted),
      act: (username: string, issuer: string, clientId: string,
        relationshipId: string): unknown =>
        require('./agent_act_chain').onRelationship(undefined, username,
          issuer, clientId, relationshipId)
    };
  }

  /**
   * Whether a request is a KAIF exchange: its subject or its actor is a
   * delegation grant, or its subject an access token that says `kaif`.
   * Nothing is believed of it yet. Whose it is is not asked either: one of
   * another authorization server is refused here, and not exchanged as a
   * token of another protocol. Where KAIF is off, that claim means nothing
   * on a token this realm did not sign.
   *
   * @param body - the Token Request
   * @returns true when `exchange()` answers it, on or off
   */
  static isPresented(body: Json): boolean {
    log.debug("Entering KaifExchange.isPresented().");
    const subject = String((body && body.subject_token) || '');
    let yes = [subject, String((body && body.actor_token) || '')]
      .some((one) => !!one && KaifExchange.isGrant(one));
    if (!yes && subject) {
      let claims: Json = null;
      if (subject.indexOf('.') < 0) {
        const held = require('./opaque_access_token').lookup(subject);
        claims = held && held.claims;
      } else {
        try {
          claims = helpers.jsonFromB64u(subject.split('.')[1]);
        } catch (e) {
          log.debug("Caught in KaifExchange.isPresented(): " +
            ((e && (e as Error).message) || e));
        }
      }
      yes = !!claims && !!claims.kaif && (KaifSettings.enabled() ||
        subject.indexOf('.') < 0 || KaifExchange.isOurs(subject));
    }
    log.debug("Leaving KaifExchange.isPresented(). " + yes);
    return yes;
  }

  // Whether this realm signed a token, ended or not.
  private static isOurs(token: string): boolean {
    log.debug("Entering KaifExchange.isOurs().");
    let yes = false;
    try {
      yes = !!helpers.verifyOwnJws(token, { ignoreExpiration: true });
    } catch (e) {
      log.debug("Caught in KaifExchange.isOurs(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving KaifExchange.isOurs(). " + yes);
    return yes;
  }

  /**
   * The delegation's scope that each scope is inside (`KaifRules.within()`).
   * A scope that a role or a declaration guards is inside no pattern: whoever
   * delegated was asked whether they hold what they listed, so it counts only
   * where it is listed by its name. A pattern asked for as one is good for
   * all that is inside it, so it is covered only where none of that is
   * guarded, and a short name is the permission of the API it is asked at.
   *
   * @param held - the delegation's scopes
   * @param asked - the scopes asked for, or on a token
   * @param audiences - the APIs they are for
   * @returns the delegation's scope, by each scope one covers
   */
  static within(held: string[], asked: string[], audiences: string[]):
      Record<string, string> {
    log.debug("Entering KaifExchange.within().");
    const out = KaifRules.within(held, asked);
    const authority = require('../common/delegator_authority');
    const applications = require('../common/applications');
    // What else a scope may be the name of, by what guards it.
    const known: string[][] = require('../common/scope_policy')
      .protectedScopes().map((one: string) => [one]);
    audiences.forEach(function (audience) {
      const app = applications.forAudience(audience);
      (app ? applications.permissionsOf(app) : []).forEach((one: Json) =>
        known.push([String(one.id), String(one.name)]));
    });
    Object.keys(out).forEach(function (one) {
      const hidden = known.some((names) =>
        names.some((name) => KaifRules.meets(one, name)) &&
        !names.some((name) => held.indexOf(name) >= 0) &&
        authority.isGuarded(names[0]));
      if (hidden || (out[one] !== one && authority.isGuarded(one))) {
        delete out[one];
      }
    });
    log.debug("Leaving KaifExchange.within().");
    return out;
  }

  /**
   * Whether a token says it is a delegation grant.
   *
   * @param token - the token
   * @returns true when its `typ` is the grant's
   */
  static isGrant(token: string): boolean {
    log.debug("Entering KaifExchange.isGrant().");
    const typ = String((helpers.peekJoseHeader(token) || {}).typ || '')
      .toLowerCase().replace(/^application\//, '');
    log.debug("Leaving KaifExchange.isGrant().");
    return typ === helpers.KAIF_GRANT_TYPE;
  }

  private refuse(code: string, error: string, status: number,
      sentence: string): { refused: Refusal } {
    log.debug("Entering KaifExchange.refuse(). " + code);
    log.debug("Leaving KaifExchange.refuse().");
    return { refused: { code: code, error: error, status: status,
                        sentence: sentence } };
  }

  private unread(): { refused: Refusal } {
    log.debug("Entering KaifExchange.unread().");
    log.debug("Leaving KaifExchange.unread().");
    return this.refuse('STS-KAIF-0026', 'temporarily_unavailable', 503,
      'What this exchange rests on could not be read. Try again.');
  }

  /**
   * Decides one exchange.
   *
   * @param asked - the request, and what the token endpoint knows about it
   * @returns a promise of what the token is minted with, or of a refusal
   */
  async exchange(asked: Asked):
      Promise<{ refused?: Refusal, grant?: Json }> {
    log.debug("Entering KaifExchange.exchange().");
    let out: { refused?: Refusal, grant?: Json };
    try {
      out = await this.decide(asked);
    } catch (e) {
      // A register that cannot be read has not said yes.
      log.error(errorCodes.tag('STS-KAIF-0026') + 'KAIF: an exchange could ' +
        'not be decided: ' + ((e && (e as Error).message) || e));
      out = this.unread();
    }
    log.debug("Leaving KaifExchange.exchange(). " + !out.refused);
    return out;
  }

  private async decide(asked: Asked):
      Promise<{ refused?: Refusal, grant?: Json }> {
    log.debug("Entering KaifExchange.decide().");
    const shape = this.shapeRefusal(asked);
    const opened = shape || this.open(asked);
    if (!opened.value) {
      log.debug("Leaving KaifExchange.decide(). The subject token.");
      return { refused: opened.refused };
    }
    const subject = opened.value;
    const proved = await this.actorOf(asked);
    if (!proved.value) {
      log.debug("Leaving KaifExchange.decide(). The actor token.");
      return { refused: proved.refused };
    }
    const actor = proved.value;
    if (!subject.onward && subject.claims.aud !== actor.spiffeId) {
      log.debug("Leaving KaifExchange.decide(). Another agent's grant.");
      return this.refuse('STS-KAIF-0019', 'invalid_grant', 400,
        'The delegation grant was issued for another agent.');
    }
    if (await asked.homeRefusal(subject.username)) {
      log.debug("Leaving KaifExchange.decide(). Their home cell refused.");
      return this.refuse('STS-KAIF-0025', 'invalid_grant', 400, NOT_GOOD);
    }
    const out = this.allowed(asked, subject, actor);
    log.debug("Leaving KaifExchange.decide(). " + !out.refused);
    return out;
  }

  // What is refused before any token is read, or null.
  private shapeRefusal(asked: Asked): { refused: Refusal, value?: undefined } |
      null {
    log.debug("Entering KaifExchange.shapeRefusal().");
    const body = asked.body || {};
    const word = (name: string): string => String(body[name] || '').trim();
    const requested = word('requested_token_type');
    const scopes = word('scope').split(/\s+/).filter(Boolean);
    let why = '';
    if (word('subject_token_type') !== ACCESS_TOKEN) {
      why = 'subject_token_type must be ' + ACCESS_TOKEN + '.';
    } else if (!word('actor_token') || word('actor_token_type') !== JWT ||
               KaifExchange.isGrant(word('actor_token'))) {
      why = 'actor_token must be the agent\'s JWT-SVID, and ' +
        'actor_token_type ' + JWT + '.';
    } else if (requested && requested !== ACCESS_TOKEN && requested !== JWT) {
      why = 'A KAIF exchange issues an access token.';
    } else if (asked.audiences.length !== 1) {
      why = 'One audience is required.';
    } else if (asked.detailed) {
      why = 'authorization_details is not used in a KAIF exchange.';
    } else if (!scopes.every((one) => KaifRules.covers([one], one))) {
      why = 'Each scope is segments joined by colons, where a segment may ' +
        'be *.';
    }
    // A client that is named proves it is that client, whatever the realm
    // says of one that is not.
    const client = !why && (asked.clientId || KaifSettings.
      clientAuthenticates()) && !(asked.clientId &&
      asked.clientAuthenticated);
    log.debug("Leaving KaifExchange.shapeRefusal(). " + (!why && !client));
    return why ? this.refuse('STS-KAIF-0016', 'invalid_request', 400, why)
      : client ? this.refuse('STS-KAIF-0018', 'invalid_client', 401,
        'A client that is named authenticates here, beside the agent\'s ' +
        'JWT-SVID.')
        : null;
  }

  // Step 1: the grant, or the access token the work goes on from.
  private open(asked: Asked): Step<Subject> {
    log.debug("Entering KaifExchange.open().");
    const token = String(asked.body.subject_token).trim();
    const grant = KaifExchange.isGrant(token);
    let claims: Json = null;
    if (grant) {
      try {
        claims = helpers.verifyOwnJws(token, { kaifGrant: true,
          clockTolerance: KaifSettings.clockSkew(asked.clientId) });
      } catch (e) {
        log.debug("Caught in KaifExchange.open(): " +
          ((e && (e as Error).message) || e));
      }
    } else {
      claims = asked.ownAccessToken(token);
    }
    const said = (claims && claims.kaif) || {};
    const good = !!claims && claims.iss === asked.issuer &&
      typeof claims.exp === 'number' && !!claims.jti &&
      !this.deps.isRevoked(String(claims.jti)) &&
      !this.deps.endedTokenCode(claims) &&
      (grant ? !!claims.delegation_id
        : !!claims.relationshipId && !!claims.sts_agent &&
          !!(claims.actor && claims.actor.sub) &&
          Array.isArray(said.principal_chain) &&
          Array.isArray(said.derived_from));
    const username = good ? asked.personOf(claims) : '';
    if (!username) {
      log.debug("Leaving KaifExchange.open(). Not good.");
      return this.refuse('STS-KAIF-0017', 'invalid_grant', 400, NOT_GOOD);
    }
    const acted = grant ? [] : [String(claims.actor.sub)];
    const principals: string[] = grant ? [String(claims.sub)]
      : said.principal_chain.map(String).concat(acted);
    log.debug("Leaving KaifExchange.open(). " + (grant ? 'A grant.'
      : 'An access token.'));
    return { value: { claims: claims, onward: !grant, username: username,
      scopes: String(claims.scope || '').split(/\s+/).filter(Boolean),
      chain: principals.concat(KaifExchange.actors(claims.act)),
      principals: principals,
      derivedFrom: (grant ? [] : said.derived_from.map(String))
        .concat([String(claims.jti)]) } };
  }

  // Everybody an `act` names, the nested ones too.
  private static actors(act: Json): string[] {
    log.debug("Entering KaifExchange.actors().");
    const out: string[] = [];
    for (let one = act; one && typeof one === 'object'; one = one.act) {
      out.push(String(one.sub || ''));
    }
    log.debug("Leaving KaifExchange.actors(). " + out.length);
    return out;
  }

  // Step 2: the agent, from its JWT-SVID and the client's name.
  private async actorOf(asked: Asked): Promise<Step<Actor>> {
    log.debug("Entering KaifExchange.actorOf().");
    const svid = String(asked.body.actor_token).trim();
    const proof = this.deps.proof();
    const where = { base: asked.base,
      skewS: KaifSettings.clockSkew(asked.clientId) };
    const got = asked.clientId
      ? await proof.agentOf({ kind: 'jwt-svid', svid: svid }, asked.clientId,
        where)
      : await proof.svidAgent(svid, where);
    if (got.ok !== true && got.code === UNPROVABLE) {
      log.debug("Leaving KaifExchange.actorOf(). Unreadable.");
      return this.unread();
    }
    if (got.ok !== true || !got.spiffeId || !(got.expiresAt > 0)) {
      log.debug("Leaving KaifExchange.actorOf(). Not proved.");
      return this.refuse(String(got.code || 'STS-KAIF-0019'),
        'invalid_client', 401, 'The actor_token does not show an agent of ' +
        'this client that may act here.');
    }
    log.debug("Leaving KaifExchange.actorOf().");
    return { value: { agent: got.agent, hosts: got.hosts,
      spiffeId: got.spiffeId, expiresAt: got.expiresAt } };
  }

  // Steps 3 to 5, and the policies.
  private allowed(asked: Asked, subject: Subject, actor: Actor):
      { refused?: Refusal, grant?: Json } {
    log.debug("Entering KaifExchange.allowed().");
    const found = this.delegationOf(subject, actor);
    if (!found.value) {
      log.debug("Leaving KaifExchange.allowed(). No delegation.");
      return { refused: found.refused };
    }
    const relationship = found.value;
    const wanted = String(asked.body.scope || '').split(/\s+/)
      .filter(Boolean);
    const scopes = Array.from(new Set(wanted.length ? wanted
      : subject.scopes));
    const under = KaifExchange.within((relationship.scopes || [])
      .map(String), scopes, asked.audiences);
    if (!scopes.length || !scopes.every((one) => !!under[one]) ||
        KaifRules.uncovered(subject.scopes, scopes).length) {
      log.debug("Leaving KaifExchange.allowed(). The scope.");
      return this.beyond();
    }
    const value = this.tierValue(actor.agent);
    const tier = KaifRules.tierOf(value);
    if (!tier) {
      log.debug("Leaving KaifExchange.allowed(). No tier.");
      return this.refuse('STS-KAIF-0021', 'insufficient_trust', 403,
        'The agent has no usable authorization tier.');
    }
    const deep = this.depthOf(subject, actor, relationship, tier.depth);
    if (deep.refused) {
      log.debug("Leaving KaifExchange.allowed(). The depth.");
      return deep;
    }
    const now = Math.floor(this.deps.now() / 1000);
    const skew = KaifSettings.clockSkew(asked.clientId);
    const shown = KaifRules.endFor(actor.expiresAt, now, skew);
    const lives = KaifRules.lifetime(tier, now, [
      KaifRules.endFor(Number(subject.claims.exp), now, skew), shown,
      Date.parse(relationship.expiresAt) / 1000]);
    if (!lives) {
      log.debug("Leaving KaifExchange.allowed(). No time left.");
      return this.refuse('STS-KAIF-0024', 'invalid_grant', 400, NOT_GOOD);
    }
    const target = asked.audiences[0];
    const no = asked.policyRefusal({ username: subject.username,
      clientId: asked.clientId, agent: actor.agent, audience: target });
    if (no) {
      log.debug("Leaving KaifExchange.allowed(). The delegation policy.");
      return this.refuse('STS-KAIF-0029', no.target ? 'invalid_target'
        : 'invalid_grant', 400, NOT_NOW);
    }
    const granted = this.deps.issue({
      agentId: actor.agent, relationshipId: relationship.id,
      sessionId: String(asked.body.agent_session || ''), audience: target,
      scopes: scopes, under: under, audiences: [target],
      clientIds: asked.clientId ? [asked.clientId] : undefined,
      hostIds: actor.hosts, credentials: true, door: 'oauth',
      grant: GRANT_TYPE,
      fromSessionId: relationship.presentedSession || undefined,
      workload: { spiffeId: actor.spiffeId,
                  expiresAt: shown * 1000 } });
    if (!granted || granted.ok !== true) {
      log.debug("Leaving KaifExchange.allowed(). The policies.");
      const code = String(errorCodes.codeOf(granted || {}) ||
        'STS-KAIF-0023');
      return UNREADABLE.indexOf(code) >= 0 ? this.unread()
        // error-code: none — the policies' code, or the session store's
        : this.refuse(code, 'invalid_grant', 400, NOT_NOW);
    }
    if (!scopes.every((one) => granted.scopes.indexOf(one) >= 0)) {
      log.debug("Leaving KaifExchange.allowed(). A scope was refused.");
      return this.beyond();
    }
    log.debug("Leaving KaifExchange.allowed().");
    return { grant: this.mintedWith(asked, subject, actor, {
      relationshipId: String(relationship.id), scope: scopes.join(' '),
      target: target, lives: lives, sessionId: granted.sessionId,
      claims: { authorization_tier: tier.tier,
                authorization_tier_value: value,
                delegation_depth: deep.depth,
                delegation_id: String(relationship.id),
                principal_chain: subject.principals,
                derived_from: subject.derivedFrom } }) };
  }

  private beyond(): { refused: Refusal } {
    log.debug("Entering KaifExchange.beyond().");
    log.debug("Leaving KaifExchange.beyond().");
    return this.refuse('STS-KAIF-0020', 'invalid_scope', 400, 'The scope is ' +
      'more than the subject_token and the delegation behind it allow.');
  }

  // The delegation the token is issued on: the grant's own, or the one the
  // agent before made to this one under it.
  private delegationOf(subject: Subject, actor: Actor): Step<Json> {
    log.debug("Entering KaifExchange.delegationOf().");
    let found: Json = null;
    const delegations = this.deps.delegations();
    const read = delegations.read(String(subject.onward
      ? subject.claims.relationshipId : subject.claims.delegation_id));
    const own = read && read.ok === true ? read.relationship : null;
    const live = own ? delegations.live(subject.onward ? own.delegate
      : own.delegator, actor.agent) : null;
    const unread = KaifExchange.unreadable(read) ||
      KaifExchange.unreadable(live);
    if (unread) {
      log.debug("Leaving KaifExchange.delegationOf(). Unreadable.");
      return this.unread();
    }
    if (subject.onward) {
      found = this.deps.onward(subject.claims, actor.agent);
    } else {
      // The one the grant names, and not another made since.
      found = live && live.ok === true && live.relationship.id === own.id
        ? live.relationship : null;
    }
    log.debug("Leaving KaifExchange.delegationOf(). " + !!found);
    return found ? { value: found }
      : this.refuse('STS-KAIF-0023', 'invalid_grant', 400, NOT_NOW);
  }

  // Whether a register's answer is that it could not be read.
  private static unreadable(answer: Json): boolean {
    log.debug("Entering KaifExchange.unreadable().");
    log.debug("Leaving KaifExchange.unreadable().");
    return UNREADABLE.indexOf(errorCodes.codeOf(answer || {})) >= 0;
  }

  // An agent's tier value now, or null for one that cannot be used.
  private tierValue(agent: string): number | null {
    log.debug("Entering KaifExchange.tierValue().");
    const agents = this.deps.agents();
    const row = agents.one(agent.slice(URN.length));
    const out = row ? KaifRules.valueOf(agents.viewOf(row).authorizationTier)
      : null;
    log.debug("Leaving KaifExchange.tierValue(). " + out);
    return out;
  }

  // Step 5, and section 6 where the work goes on.
  private depthOf(subject: Subject, actor: Actor, relationship: Json,
      most: number): { refused: Refusal, depth?: undefined } |
      { refused?: undefined, depth: number } {
    log.debug("Entering KaifExchange.depthOf().");
    if (!subject.onward) {
      log.debug("Leaving KaifExchange.depthOf(). Direct.");
      return { depth: 0 };
    }
    const said = subject.claims.kaif;
    const before = this.tierValue(String(subject.claims.sts_agent));
    // The lower of what the token says and what that agent is rated now.
    const parent = before === null ||
      typeof said.authorization_tier_value !== 'number' ? null
      : KaifRules.tierOf(Math.min(before, said.authorization_tier_value));
    const again = subject.chain.indexOf(actor.agent) >= 0;
    // What is left of the delegation above, in agents. The one below it
    // exists, so its register has allowed one more.
    const above = this.deps.delegations()
      .read(String(relationship.parent || ''));
    if (KaifExchange.unreadable(above)) {
      log.debug("Leaving KaifExchange.depthOf(). Unreadable.");
      return this.unread();
    }
    const left = above && above.ok === true
      ? Number(above.relationship.depth) - 1 : 0;
    const on = KaifRules.goesOn({ depth: said.delegation_depth,
      maySubDelegate: subject.claims.may_sub_delegate, parent: parent,
      limit: Math.min(Number(said.delegation_depth) + left, most),
      chain: subject.chain, agent: again ? '' : actor.spiffeId });
    log.debug("Leaving KaifExchange.depthOf(). " + on.ok);
    return on.ok === true ? { depth: on.depth }
      : on.why === 'tier'
        ? this.refuse('STS-KAIF-0021', 'insufficient_trust', 403,
          'The agent that passes the work on has too low an authorization ' +
          'tier.')
        : this.refuse('STS-KAIF-0022', 'delegation_depth_exceeded', 403,
          'The work may not be passed on to that agent.');
  }

  // What `oauth2.ts` mints the access token with.
  private mintedWith(asked: Asked, subject: Subject, actor: Actor,
      it: Json): Json {
    log.debug("Entering KaifExchange.mintedWith().");
    const email = asked.emailOf(subject.username);
    const out: Json = {
      user: helpers.userFor(subject.username),
      // The SPIFFE ID stands where no client is named: RFC 9068 requires one.
      token_client_id: asked.clientId || actor.spiffeId,
      scope: it.scope, withRefresh: false,
      // An agent is given no ID Token: with one it could ask for a grant as
      // if the person had signed in to it.
      noIdToken: true,
      audience: it.target, resources: [it.target],
      lifetimeCapS: it.lives, situation: 'agent-for-person',
      subject: subject.username,
      act: this.deps.act(subject.username, asked.issuer, asked.clientId,
                         it.relationshipId) || undefined,
      sts_agent: actor.agent, relationshipId: it.relationshipId,
      sessionId: it.sessionId, origin_sources: [{ claims: subject.claims }],
      kaif: { claims: it.claims,
        actor: { sub: actor.spiffeId, svid_thumbprint: 'sha256:' +
          stsCrypto.sha256Hex(String(asked.body.actor_token).trim()) },
        mayAct: { sub: actor.spiffeId },
        maySubDelegate: subject.claims.may_sub_delegate === true,
        email: email }
    };
    log.debug("Leaving KaifExchange.mintedWith().");
    return out;
  }

  /**
   * Why a KAIF access token is no longer good beyond what ends any agent's:
   * the realm turned KAIF off, or the grant or a token it came from was
   * revoked.
   *
   * @param claims - the claims of an access token that says `kaif`
   * @returns the code to record, or ''
   */
  ended(claims: Json): string {
    log.debug("Entering KaifExchange.ended().");
    const from: Json = claims && claims.kaif && claims.kaif.derived_from;
    const good = KaifSettings.enabled() && Array.isArray(from) &&
      from.length > 0 &&
      !from.some((jti: unknown) => this.deps.isRevoked(String(jti)));
    log.debug("Leaving KaifExchange.ended(). " + !good);
    return good ? '' : 'STS-KAIF-0027';
  }
}

export = KaifExchange;
