// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: workload_grant_issue.ts
//
// ---------------------------------------------------------------------------
// ISSUING A WORKLOAD AUTHORIZATION GRANT (#3517).
//
// An agent of this realm that acts for ITSELF at a service of another
// authorization server is given a short JWT that says so: `iss` this server,
// `sub` the agent, `aud` the other server. It is
// `identity_assertion_issue.ts`'s twin, which says the same of a PERSON, and
// is asked for at the same endpoint with the same RFC 8693 exchange. The other
// server redeems it at its RFC 7523 grant, as this service does for a
// platform registered with it (`agent_platform_grant.ts`).
//
// IT IS THIS REALM'S WORD FOR WHO THE AGENT IS, AND NOT A PERMISSION. The
// other server decides what the agent may do there. What is decided here is
// whether the agent may go there at all:
//   * the CLIENT authenticated, and is an agent's (STS-AGENT-0970, 0973);
//   * the SUBJECT TOKEN is that agent's own: an access token this server
//     issued to that client about the agent itself, or a JWT-SVID of a
//     workload recorded for it (STS-AGENT-0974). A token about a person is
//     refused, though the agent holds one, because the grant would drop the
//     person and leave the agent with what was theirs;
//   * the AUDIENCE is ONE issuer identifier that the client's application
//     lists in `oauthWorkloadGrantAudience` (STS-AGENT-0971, 0972). It is a
//     list of its own: a server an agent may take a person's identity to is
//     not by that one it may go to as itself. This server is never one;
//   * the DELEGATION AND THE POLICIES permit it (`common/agent_issuance.ts`),
//     asked as a client credentials token of the agent is: on the delegation
//     that lets it run with nobody present, where it has one, or else as
//     itself. The scopes and the resources in the grant are the ones left of
//     the request. A delegation that wants a person's approval refuses
//     (STS-AGENT-0975): the other server asks nobody here.
//
// `sub` IS THE AGENT'S URN, as every token of it says, so it is stable and
// says nothing else. `nickname` is its display name, for a person who reads
// it over there. Whom the agent belongs to is not said.
//
// A KEY THE REQUEST PROVED IS NAMED in `cnf`, so that only its holder can
// redeem the grant.
//
// A refusal signs nothing. What cannot be read is a refusal.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import HttpStatus = require('../common/http_status');
import OauthOidcProperties = require('./properties');
import AgentWorkloadActor = require('./agent_workload_actor');

type Json = any;

interface Refused {
  ok: false;
  code: string;
  error: string;
  sentence: string;
  status: number;
}

const { log } = helpers;

const TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:';
const WAG_TYPE = TOKEN_TYPE + 'wag';
const WAG_TYP = 'oauth-wag+jwt';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

/**
 * A refusal thrown out of the steps below and answered by `issue()`.
 */
class IssueRefusal extends Error {
  constructor(readonly code: string, readonly error: string,
              readonly sentence: string,
              readonly status: number = HttpStatus.BAD_REQUEST) {
    super(sentence);
    log.debug("Entering IssueRefusal.constructor(). " + code);
    log.debug("Leaving IssueRefusal.constructor().");
  }
}

/**
 * Issues a workload authorization grant to an agent about itself.
 */
class WorkloadGrantIssue {
  /** The token type it is asked for by. */
  static readonly TYPE = WAG_TYPE;

  /**
   * Issues one grant, or refuses.
   *
   * @param input - `issuer`, this server's issuer identifier; `clientId` and
   *   whether it is `clientAuthenticated`; `audiences`, the exchange's
   *   audience parameter; `permittedAudiences`, those the client's
   *   application lists; `resources`, `scope` and `details` as asked;
   *   `subjectToken`, `subjectTokenType` and the `actorToken`, which there may
   *   not be; `ownToken`, which answers the
   *   claims of an access token of this server that is good now, or null;
   *   `svidAudiences`, whom an SVID may be addressed to; `agentSession` and
   *   `delegation`, those the request names; `jkt` and `x5t`, the thumbprints
   *   of the keys it proved, or ''; and `algorithm`
   * @returns a promise of `{ ok: true, response }`, the token response, or a
   *   refusal. It never rejects
   */
  static async issue(input: Json): Promise<{ ok: true, response: Json } |
      Refused> {
    log.debug("Entering WorkloadGrantIssue.issue().");
    let out: { ok: true, response: Json } | Refused;
    try {
      const agentId = WorkloadGrantIssue.agentOf(input);
      const audience = WorkloadGrantIssue.audienceOf(input);
      if (input.details && input.details.length) {
        throw new IssueRefusal('STS-AGENT-0976', 'invalid_request',
          'A workload authorization grant carries no authorization_details.');
      }
      if (input.actorToken) {
        throw new IssueRefusal('STS-AGENT-0976', 'invalid_request',
          'A workload authorization grant names no actor_token: it is about ' +
          'the agent that asks.');
      }
      const until = await WorkloadGrantIssue.shown(input, agentId);
      const kept = WorkloadGrantIssue.permitted(input, agentId, audience);
      out = { ok: true, response: WorkloadGrantIssue.signed(input, agentId,
        audience, until, kept) };
    } catch (e) {
      const known = e instanceof IssueRefusal;
      log.debug("Caught in WorkloadGrantIssue.issue(): " +
        ((e && (e as Error).message) || e));
      if (!known) {
        log.error(errorCodes.tag('STS-AGENT-0977') + 'a workload ' +
          'authorization grant could not be judged: ' +
          ((e && (e as Error).message) || e));
      }
      const why = known ? e as IssueRefusal : WorkloadGrantIssue.later();
      out = { ok: false, code: why.code, error: why.error,
              sentence: why.sentence, status: why.status };
    }
    log.debug("Leaving WorkloadGrantIssue.issue(). " + out.ok);
    return out;
  }

  // The refusal of something that could not be read.
  private static later(): IssueRefusal {
    log.debug("Entering WorkloadGrantIssue.later().");
    log.debug("Leaving WorkloadGrantIssue.later().");
    return new IssueRefusal('STS-AGENT-0977', 'temporarily_unavailable',
      'The request could not be judged. Try again.',
      HttpStatus.SERVICE_UNAVAILABLE);
  }

  /**
   * The agent whose client asks.
   *
   * @param input - `issue()`'s
   * @returns the agent, as a urn
   * @throws IssueRefusal when the client did not authenticate or is none's
   */
  private static agentOf(input: Json): string {
    log.debug("Entering WorkloadGrantIssue.agentOf().");
    const clientId = String(input.clientId || '');
    if (input.clientAuthenticated !== true || !clientId) {
      log.debug("Leaving WorkloadGrantIssue.agentOf(). The client.");
      throw new IssueRefusal('STS-AGENT-0970', 'invalid_client',
        'The client that asks for a workload authorization grant has to ' +
        'authenticate.', HttpStatus.UNAUTHORIZED);
    }
    const agents = require('../common/agents');
    const owner = agents.agentForOauthClient(clientId);
    if (!owner || owner.ok !== true) {
      log.debug("Leaving WorkloadGrantIssue.agentOf(). Not known.");
      throw WorkloadGrantIssue.later();
    }
    // A client whose agent or credential is suspended is found no agent, and
    // the block says which.
    const block = agents.oauthClientBlock(clientId);
    if (block || !owner.agentId) {
      log.debug("Leaving WorkloadGrantIssue.agentOf(). No agent.");
      throw new IssueRefusal(String((block && errorCodes.codeOf(block)) ||
        'STS-AGENT-0973'), 'unauthorized_client', block
        ? String(block.errors[0]) : 'Only an agent\'s own client may ask ' +
          'for a workload authorization grant, and this client is no ' +
          'agent\'s.');
    }
    log.debug("Leaving WorkloadGrantIssue.agentOf().");
    return String(owner.agentId);
  }

  /**
   * The one authorization server the grant is for.
   *
   * @param input - `issue()`'s
   * @returns its issuer identifier
   * @throws IssueRefusal when it is not one, or not one of this client's
   */
  private static audienceOf(input: Json): string {
    log.debug("Entering WorkloadGrantIssue.audienceOf().");
    const asked = (input.audiences || []).map(String).filter(Boolean);
    if (asked.length !== 1 || /[\s,]/.test(asked[0])) {
      log.debug("Leaving WorkloadGrantIssue.audienceOf(). Not one.");
      throw new IssueRefusal('STS-AGENT-0971', 'invalid_target',
        'Name the one authorization server the grant is for, by its issuer ' +
        'identifier, in audience.');
    }
    const audience = asked[0];
    if (audience === input.issuer ||
        (input.permittedAudiences || []).indexOf(audience) < 0) {
      log.debug("Leaving WorkloadGrantIssue.audienceOf(). Not allowed.");
      throw new IssueRefusal('STS-AGENT-0972', 'invalid_target',
        audience === input.issuer
          ? 'An agent of this authorization server needs no workload ' +
            'authorization grant here: it asks for an access token.'
          : 'This client may not be issued a workload authorization grant ' +
            'for that authorization server. An administrator lists it on ' +
            'the client\'s application.');
    }
    log.debug("Leaving WorkloadGrantIssue.audienceOf().");
    return audience;
  }

  /**
   * Holds the subject token to the agent.
   *
   * @param input - `issue()`'s
   * @param agentId - the agent whose client asks
   * @returns a promise of when that token runs out, in seconds
   * @throws IssueRefusal when it is not the agent's own, or not good now
   */
  private static async shown(input: Json, agentId: string): Promise<number> {
    log.debug("Entering WorkloadGrantIssue.shown().");
    const type = String(input.subjectTokenType || '');
    const token = String(input.subjectToken || '');
    const notOwn = new IssueRefusal('STS-AGENT-0974', 'invalid_request',
      'The subject_token has to be the agent\'s own: an access token this ' +
      'authorization server issued to this client about the agent itself, ' +
      'sent with the key it is bound to, or a JWT-SVID of the agent\'s ' +
      'workload. A token about a person is not one.');
    if (type === TOKEN_TYPE + 'jwt' && AgentWorkloadActor.claimed(token)) {
      const { refused, workload } = await AgentWorkloadActor.check({
        token: token, agentId: agentId, clientId: String(input.clientId),
        audiences: input.svidAudiences || [] });
      if (refused || !workload) {
        log.debug("Leaving WorkloadGrantIssue.shown(). The workload.");
        // error-code: none — the workload check's own, 0374 or 0375
        throw refused ? new IssueRefusal(refused.code, 'invalid_request',
          refused.sentence.replace('actor_token', 'subject_token')) : notOwn;
      }
      log.debug("Leaving WorkloadGrantIssue.shown(). A workload.");
      return Math.floor(workload.expiresAt / 1000);
    }
    const claims = type === TOKEN_TYPE + 'access_token'
      ? input.ownToken(token) : null;
    const clientId = String(input.clientId);
    const itself = [agentId, clientId, 'urn:sts:client:' + clientId];
    if (!claims || claims.iss !== input.issuer ||
        claims.sts_agent !== agentId || itself.indexOf(claims.sub) < 0 ||
        claims.client_id !== clientId ||
        !WorkloadGrantIssue.holds(input, claims.cnf)) {
      log.debug("Leaving WorkloadGrantIssue.shown(). Not its own.");
      throw notOwn;
    }
    log.debug("Leaving WorkloadGrantIssue.shown(). A token.");
    return Number(claims.exp) || 0;
  }

  // Whether the request proved every key a token is bound to.
  private static holds(input: Json, cnf: Json): boolean {
    log.debug("Entering WorkloadGrantIssue.holds().");
    const proven: Record<string, string> = { jkt: String(input.jkt || ''),
      'x5t#S256': String(input.x5t || '') };
    const ok = cnf === undefined || (!!cnf && typeof cnf === 'object' &&
      Object.keys(cnf).length > 0 && Object.keys(cnf).every(
      function (one: string): boolean {
        return Object.prototype.hasOwnProperty.call(proven, one) &&
          !!proven[one] && cnf[one] === proven[one];
      }));
    log.debug("Leaving WorkloadGrantIssue.holds(). " + ok);
    return ok;
  }

  /**
   * What the delegation and the policies leave of the request.
   *
   * @param input - `issue()`'s
   * @param agentId - the agent
   * @param audience - the authorization server the grant is for
   * @returns the scopes and the resources to say
   * @throws IssueRefusal when the agent may not go there
   */
  private static permitted(input: Json, agentId: string, audience: string):
      { scopes: string[], resources: string[] } {
    log.debug("Entering WorkloadGrantIssue.permitted().");
    const issuance = require('../common/agent_issuance');
    const delegations = require('../common/agent_delegations');
    const named = WorkloadGrantIssue.namedDelegation(input);
    const found = delegations.unattendedOf(agentId, named);
    const resources: string[] = Array.from(new Set((input.resources || [])
      .map(String).filter(Boolean)));
    let scopes: string[] = Array.from(new Set(String(input.scope || '')
      .split(/\s+/).filter(Boolean)));
    let made: Json = found;
    if (found.ok === true && found.id) {
      const held = delegations.liveById(found.id);
      if (held.ok === true && require('../common/agent_approvals')
        .requiresApproval(held.relationship)) {
        log.debug("Leaving WorkloadGrantIssue.permitted(). An approval.");
        throw new IssueRefusal('STS-AGENT-0975', 'access_denied',
          'The delegation the agent acts on needs a person\'s approval, ' +
          'which another authorization server cannot ask for.');
      }
      // A request that names no scope is one for what was delegated, and the
      // grant says so: the other server is never told less of a limit than
      // there is.
      if (!scopes.length && held.ok === true) {
        scopes = held.relationship.scopes.slice();
      }
    }
    if (found.ok === true) {
      const wanted = { agentId: agentId, clientIds: [String(input.clientId)],
        // It asks with its own credential alone and nobody is present, which
        // is what the policies know as client credentials. The exchange is
        // only how it asks.
        door: 'oauth', grant: 'client_credentials', credentials: true,
        scopes: scopes,
        // With no resource named, the server itself is where it goes.
        targets: resources.length ? resources : [audience],
        sessionId: input.agentSession };
      made = found.id ? issuance.mayCarry(Object.assign({}, wanted,
        { relationshipId: found.id })) : issuance.issueItself(wanted);
    }
    if (made.ok !== true) {
      log.debug("Leaving WorkloadGrantIssue.permitted(). Refused.");
      // error-code: none — the policies' own code, or the register's
      throw new IssueRefusal(String(errorCodes.codeOf(made) ||
        'STS-AGENT-0977'), 'access_denied', String(made.errors[0]));
    }
    log.debug("Leaving WorkloadGrantIssue.permitted().");
    return { scopes: made.scopes, resources: resources.length
      ? made.targets : [] };
  }

  // The delegation a request names, itself or by its session.
  private static namedDelegation(input: Json): string {
    log.debug("Entering WorkloadGrantIssue.namedDelegation().");
    let named = String(input.delegation || '');
    if (!named && input.agentSession) {
      const held = require('../common/agent_sessions')
        .get(input.agentSession);
      if (held.ok !== true) {
        log.debug("Leaving WorkloadGrantIssue.namedDelegation(). None.");
        // error-code: none — the session register's own code
        throw new IssueRefusal(String(errorCodes.codeOf(held) ||
          'STS-AGENT-0977'), 'access_denied', String(held.errors[0]));
      }
      named = String(held.session.delegationId);
    }
    log.debug("Leaving WorkloadGrantIssue.namedDelegation().");
    return named;
  }

  /**
   * Signs the grant.
   *
   * @param input - `issue()`'s
   * @param agentId - the agent
   * @param audience - the authorization server it is for
   * @param until - when the subject token runs out, in seconds
   * @param kept - `permitted()`'s answer
   * @returns the token response
   * @throws IssueRefusal when the subject token has run out
   */
  private static signed(input: Json, agentId: string, audience: string,
      until: number, kept: { scopes: string[], resources: string[] }): Json {
    log.debug("Entering WorkloadGrantIssue.signed().");
    const now = Math.floor(Date.now() / 1000);
    const life = Math.min(OauthOidcProperties.WAG_LIFE_S, until - now);
    if (!(life >= 1)) {
      log.debug("Leaving WorkloadGrantIssue.signed(). Expired.");
      throw new IssueRefusal('STS-AGENT-0974', 'invalid_request',
        'The subject_token has expired.');
    }
    const payload: Json = { iss: input.issuer, sub: agentId, aud: audience,
      iat: now, exp: now + life,
      jti: require('../common/crypto').randomUuid() };
    const agent = require('../common/agents').one(
      agentId.replace(/^urn:uuid:/i, ''));
    const name = String((agent && agent.displayName) || '')
      .replace(/[\u0000-\u001f\u007f]/g, ' ').trim()
      .slice(0, OauthOidcProperties.WAG_NICKNAME_MAX);
    if (name) {
      payload.nickname = name;
    }
    const scope = kept.scopes.join(' ');
    if (scope) {
      payload.scope = scope;
    }
    if (kept.resources.length) {
      payload.resource = kept.resources.length === 1 ? kept.resources[0]
        : kept.resources;
    }
    if (input.jkt) {
      payload.cnf = { jkt: String(input.jkt) };
    } else if (input.x5t) {
      payload.cnf = { 'x5t#S256': String(input.x5t) };
    }
    // certificate-header: none — it is verified against the issuer's JWKS by
    // `kid`, and names no certificate.
    const signed = helpers.signJwt(payload, { grant: EXCHANGE,
      client_id: String(input.clientId) }, { algorithm: input.algorithm,
      header: { typ: WAG_TYP } });
    const response: Json = { access_token: signed,
      issued_token_type: WAG_TYPE, token_type: 'N_A', expires_in: life };
    if (scope) {
      response.scope = scope;
    }
    log.debug("Leaving WorkloadGrantIssue.signed().");
    return response;
  }
}

export = WorkloadGrantIssue;
