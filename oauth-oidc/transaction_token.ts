// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: transaction_token.ts
//
// ---------------------------------------------------------------------------
// TRANSACTION TOKENS (#3028, section 22;
// draft-ietf-oauth-transaction-tokens-11).
//
// A token exchange with `requested_token_type=...:txn_token` is answered
// here, before the ordinary exchange reads anything. The answer is a signed
// record of one transaction, five minutes long at most, that a gateway sends
// on in the `Txn-Token` header BESIDE an access token for each tool. It is no
// access token: `helpers.verifyOwnJws()` refuses one at every other door.
//
// WHO MAY HAVE ONE IS TWO QUESTIONS TO THE POLICY ENGINE, and both have to
// permit. `xacml/transaction_token_policy.ts` is asked for every client: whose
// token it is made from, its scope, how often it was replaced and who asks.
// `xacml/agent_verdicts.ts` is asked where an agent acts: what the delegation
// covers, and that everything behind it stands. Code here reads and verifies,
// and refuses only what is not valid or cannot be read.
//
// EVERY FACT IN `tctx` IS THIS SERVICE'S. The delegation and the session are
// the subject token's, which this realm signed; the host, the risk and the
// approval are read from their registers when the token is issued. What the
// caller adds is under `requested` and nowhere else. No credential is in one,
// and none is stored: only the count of replacements is, by the digest of
// `txn` (`cluster_claims.js`).
//
// IT IS STRICTER THAN THE ORDINARY EXCHANGE, in every mode. The client has to
// have authenticated, the subject token has to be this realm's own access
// token, issued to that client or addressed to it, and its scope has to be
// known. Development's unverified read is not made here.
//
// WORK THAT BEGAN AT ANOTHER ISSUER keeps `sts_origin`, as an ordinary
// exchange does (`agent_platform_grant.ts`, `originOf()`), and the token ends
// no later than the access token it is made from. The claim is copied off a
// token this realm signed and off nothing else.
//
// A REPLACEMENT keeps `txn`, `sub`, `aud`, `rctx` and `tctx`, narrows `scope`,
// adds its client to the chain, and never outlives what it replaces. Both
// questions are asked again. The replacements of one `txn` are numbered and
// each number is claimed once for the cluster, so two at once, at one node or
// two, cannot both take the last one.
//
// A LIBRARY: it registers no route. `oauth2.ts` calls `exchange()`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import claims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');
import stats = require('../common/admin_stats');
import TransactionTokenContext = require('./transaction_token_context');
import ContinuationIssuer = require('./continuation_assertion_issuer');
import SelfSignedSubject = require('./self_signed_subject');
import properties = require('./properties');
import ActorProfile = require('./actor_profile');
import TokenOrigins = require('./token_origins');

type Json = any;

const { log } = helpers;

const URN = 'urn:ietf:params:oauth:token-type:';

const SCOPE = 'agent-transaction-token';

/** The OAuth error and the sentence for a denial of the realm's policy. */
const SAID: Record<string, [string, string]> = Object.freeze({
  'STS-AGENT-0648': ['invalid_scope',
    'scope is required, and may name only what the subject_token has.'],
  'STS-AGENT-0652': ['invalid_request', 'The subject_token was neither ' +
    'issued to this client nor is it addressed to it.'],
  'STS-AGENT-0653': ['invalid_request',
    'The session behind the subject_token has ended.'],
  'STS-AGENT-0655': ['invalid_request',
    'This Transaction Token has been replaced as often as it may be.'],
  'STS-AGENT-0663': ['invalid_request', 'The work behind the ' +
    'subject_token began at an issuer this realm issues no Transaction ' +
    'Token for.'],
  other: ['unauthorized_client',
    'This client may not be issued a Transaction Token.']
});

/** What `oauth2.ts` knows about the request. */
interface Asked {
  body: Json;
  /** Every value of `audience`, a repeated one included. */
  audiences: string[];
  /** The request's parsed `authorization_details`. */
  details: Json;
  clientId: string;
  authenticated: boolean;
  /** This authorization server, which is also the trust domain. */
  issuer: string;
  /** What the realm signs an access token for this request with. */
  algorithm: string;
  /** The request's HTTP credential, as it was sent. */
  authorization: string;
  /** Whether a sign-on session is still live. */
  sessionIsLive(id: string): boolean;
  /** Why the cell a person is homed in refuses them, or ''. */
  homeRefusal(claims: Json): Promise<string>;
}

/** What a token rests on, read again for every replacement. */
interface Rests {
  jti: string;
  signOnSession: string;
  agentId: string;
  relationshipId: string;
  sessionId: string;
  // The client the subject token was issued to: where it runs is where the
  // agent does. A gateway in front of it has a host of its own, or none.
  client: string;
  audiences: string[];
  approvalId: string;
  transactionId: string;
  // The other issuer the work began at, or ''.
  origin: string;
  // For a KAIF access token (#3625), what it came from: it ends with those.
  derivedFrom?: string[];
}

/** What is asked for, and how the client came by its subject token. */
interface Wanted {
  action: 'issue' | 'replace';
  relation: string;
  // The subject token's.
  scope: string;
  replacement: number;
}

/** Both answers, and what the registers say of an agent. */
interface Decided {
  refused: Refusal | null;
  risk: string;
  agentId: string;
  hostId: string;
  approvalId: string;
  standingId: string;
  transaction: Json;
}

interface Refusal {
  code: string;
  error: string;
  sentence: string;
}

interface TransactionDeps {
  claims: { claim(opts: Json): Promise<Json>;
            release(handle: Json): Promise<Json> };
  setting(key: string): number;
  now(): number;
  isRevoked(jti: string): boolean;
  // `dpop.endedTokenCode()` (#3426): '' or the code a token whose client's
  // tokens ended is refused under.
  endedTokenCode(claims: Json): string;
  opaque(): Json;
  applications(): Json;
  agents(): Json;
  approvals(): Json;
  hosts(): Json;
  question(): Json;
  verdicts(): Json;
  policy(): Json;
  selfSigned: Pick<SelfSignedSubject, 'read'>;
  audit(): Json;
  correlation(): Json;
}

/**
 * Issues and replaces Transaction Tokens (#3028).
 */
class TransactionToken {
  /** The `requested_token_type`, and a replacement's `subject_token_type`. */
  static readonly TYPE = URN + 'txn_token';

  /** The scope of the claims a replacement takes. */
  static readonly SCOPE = SCOPE;

  private readonly deps: TransactionDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<TransactionDeps>) {
    log.debug("Entering TransactionToken.constructor().");
    this.deps = Object.assign(TransactionToken.defaultDeps(), deps || {});
    log.debug("Leaving TransactionToken.constructor().");
  }

  /**
   * The registers a token rests on, required when they are first used.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): TransactionDeps {
    log.debug("Entering TransactionToken.defaultDeps().");
    log.debug("Leaving TransactionToken.defaultDeps().");
    return {
      claims: claims,
      setting: (key: string): number => Number(config.value(key)),
      now: (): number => Date.now(),
      isRevoked: (jti: string): boolean => stats.isRevoked(jti),
      endedTokenCode: (read: Json): string =>
        require('./dpop').endedTokenCode(read),
      opaque: () => require('./opaque_access_token'),
      applications: () => require('../common/applications'),
      agents: () => require('../common/agents'),
      approvals: () => require('../common/agent_approvals'),
      hosts: () => require('../common/agent_hosts'),
      question: () => require('../common/agent_question'),
      verdicts: () => require('../xacml/agent_verdicts'),
      policy: () => require('../xacml/transaction_token_policy'),
      selfSigned: new SelfSignedSubject(),
      audit: () => require('../common/audit'),
      correlation: () => require('../common/agent_correlation')
    };
  }

  /**
   * Whether a token request asks for a Transaction Token.
   *
   * @param body - the token request
   * @returns true when `requested_token_type` says so
   */
  static isAsked(body: Json): boolean {
    log.debug("Entering TransactionToken.isAsked().");
    log.debug("Leaving TransactionToken.isAsked().");
    return String((body && body.requested_token_type) || '').trim() ===
      TransactionToken.TYPE;
  }

  /**
   * Whether an ordinary exchange was given a Transaction Token, as its
   * subject or its actor, under whatever type it was declared.
   *
   * @param body - the token request
   * @returns true when it was
   */
  static isPresented(body: Json): boolean {
    log.debug("Entering TransactionToken.isPresented().");
    const out = [body.subject_token, body.actor_token]
      .some(function (one: Json): boolean {
        return helpers.isTransactionToken(String(one || ''));
      });
    log.debug("Leaving TransactionToken.isPresented(). " + out);
    return out;
  }

  private refuse(code: string, error: string, sentence: string): Refusal {
    log.debug("Entering TransactionToken.refuse(). " + code);
    log.debug("Leaving TransactionToken.refuse().");
    return { code: code, error: error, sentence: sentence };
  }

  /**
   * Answers one request for a Transaction Token.
   *
   * @param asked - the request, and what the token endpoint knows about it
   * @returns a promise of `{ response }`, or of `{ refused }` with the code
   *   to record, the OAuth error and its description
   */
  async exchange(asked: Asked):
      Promise<{ refused?: Refusal, response?: Json }> {
    log.debug("Entering TransactionToken.exchange().");
    const shape = this.shapeRefusal(asked);
    if (shape) {
      log.debug("Leaving TransactionToken.exchange(). Malformed.");
      return { refused: shape };
    }
    const type = String(asked.body.subject_token_type).trim();
    const out = type === TransactionToken.TYPE ? await this.replace(asked)
      : await this.issue(asked, type);
    log.debug("Leaving TransactionToken.exchange(). " + !out.refused);
    return out;
  }

  // What is refused before any token is read.
  private shapeRefusal(asked: Asked): Refusal | null {
    log.debug("Entering TransactionToken.shapeRefusal().");
    const body = asked.body;
    const type = String(body.subject_token_type || '').trim();
    let out: Refusal | null = null;
    if (!asked.authenticated || !asked.clientId) {
      out = this.refuse('STS-AGENT-0640', 'unauthorized_client',
        'A Transaction Token is issued only to a client that ' +
        'authenticated.');
    } else if (!type || !body.subject_token) {
      out = this.refuse('STS-AGENT-0642', 'invalid_request',
        'subject_token and subject_token_type are required.');
    } else if (['access_token', 'jwt', 'txn_token', 'self_signed']
        .indexOf(type.replace(URN, '')) < 0 || type.indexOf(URN) !== 0) {
      out = this.refuse('STS-AGENT-0642', 'invalid_request',
        'A Transaction Token is issued from an access token, a ' +
        'Transaction Token or a self-signed JWT. No other ' +
        'subject_token_type is taken, a refresh token included.');
    } else if (body.actor_token || body.actor_token_type) {
      out = this.refuse('STS-AGENT-0650', 'invalid_request',
        'A Transaction Token request takes no actor_token. The client ' +
        'that authenticates is the requesting workload.');
    } else if (body.authorization_details && type !== URN + 'self_signed') {
      out = this.refuse('STS-AGENT-0650', 'invalid_request',
        'authorization_details is only for a self-signed subject_token. ' +
        'The transaction is otherwise the one the access token was issued ' +
        'for.');
    } else if (asked.audiences.length !== 1 ||
               asked.audiences[0] !== asked.issuer) {
      out = this.refuse('STS-AGENT-0649', 'invalid_target',
        'audience must be this trust domain, ' + asked.issuer +
        ', and nothing else.');
    }
    log.debug("Leaving TransactionToken.shapeRefusal(). " + !out);
    return out;
  }

  // Everything a new token needs, in the order it is asked.
  private async issue(asked: Asked, type: string):
      Promise<{ refused?: Refusal, response?: Json }> {
    log.debug("Entering TransactionToken.issue().");
    const context = this.readContext(asked);
    if (context.refused) {
      log.debug("Leaving TransactionToken.issue(). The caller's context.");
      return { refused: context.refused };
    }
    const read = type === URN + 'self_signed'
      ? await this.scheduled(asked)
      : this.accessToken(asked, type);
    if (read.refused) {
      log.debug("Leaving TransactionToken.issue(). The subject token.");
      return { refused: read.refused };
    }
    const subject = read.claims;
    const home = subject.username
      ? await asked.homeRefusal(subject) : '';
    if (home) {
      log.debug("Leaving TransactionToken.issue(). Home refused.");
      return { refused: this.refuse('STS-AGENT-0653', 'invalid_request',
        home) };
    }
    const origin = this.originOf(subject);
    if (origin.refused) {
      log.debug("Leaving TransactionToken.issue(). The originator.");
      return { refused: origin.refused };
    }
    const acting = this.actors(asked, subject.act);
    if (acting.refused) {
      log.debug("Leaving TransactionToken.issue(). The actors.");
      return { refused: acting.refused };
    }
    let session = '';
    let continuation: Json;
    try {
      const row = stats.restsOnOrThrow(subject.jti);
      session = String(subject.sid || subject.session_id || row.sessionId);
      continuation = ContinuationIssuer.carried(row.continuation);
    } catch (e) {
      // The policy is told of the session, so it is never told of none.
      log.debug("Caught in TransactionToken.issue(): " +
        ((e && (e as Error).message) || e));
      log.debug("Leaving TransactionToken.issue(). The session.");
      return { refused: this.refuse('STS-AGENT-0871',
        'temporarily_unavailable', 'The subject_token could not be read ' +
        'now. Try again later.') };
    }
    const rests: Rests = {
      jti: String(subject.jti || ''),
      signOnSession: session,
      agentId: String(subject.sts_agent || ''),
      relationshipId: String(subject.relationshipId || ''),
      sessionId: String(subject.sessionId || ''),
      client: String(subject.client_id || ''),
      audiences: [].concat(subject.aud || []).map(String),
      approvalId: '',
      transactionId: String(read.transactionId || ''),
      origin: origin.issuer,
      derivedFrom: subject.kaif
        ? [].concat(subject.kaif.derived_from || []).map(String) : undefined
    };
    const held = this.decide(asked, rests, { action: 'issue',
      relation: String(read.relation), scope: String(subject.scope || ''),
      replacement: 0 });
    if (held.refused) {
      log.debug("Leaving TransactionToken.issue(). Refused.");
      return { refused: held.refused };
    }
    const at = Math.floor(this.deps.now() / 1000);
    const lifetime = this.deps.setting('agents.transactionTokenLifetimeS');
    const payload = {
      iss: asked.issuer, iat: at, exp: origin.issuer
        ? Math.min(subject.exp, at + lifetime) : at + lifetime,
      aud: asked.issuer,
      txn: stsCrypto.randomUuid(), sub: String(subject.sub),
      scope: this.carried(asked.body.scope, rests.audiences).join(' '),
      req_wl: asked.clientId, req_wl_chain: [asked.clientId],
      replacements: 0,
      // Undefined, and so absent, for work that began here.
      sts_origin: subject.sts_origin,
      act: acting.act,
      rctx: TransactionToken.known({
        client: rests.client, requested: context.rctx }),
      tctx: TransactionToken.known({
        subject_token: rests.jti, derived_from: rests.derivedFrom,
        sign_on_session: rests.signOnSession,
        agent: held.agentId, delegation: rests.relationshipId,
        session: rests.sessionId, host: held.hostId,
        audience: rests.audiences, risk: held.risk,
        approval: held.approvalId, standing_approval: held.standingId,
        transaction: held.transaction, requested: context.tctx,
        identity_continuation: continuation })
    };
    // The other clients the access token descends from (#3426), for whoever
    // issues from this one (`continuation_assertion_issuer.ts`). Every
    // replacement keeps the list. A self-signed subject has none of ours.
    if (type !== URN + 'self_signed') {
      TokenOrigins.stamp(payload, TokenOrigins.of(subject));
    }
    log.debug("Leaving TransactionToken.issue().");
    return { response: await this.sign(asked, payload, 'issued') };
  }

  // Who acts, where the Actor Profile is on and the subject token says.
  private actors(asked: Asked, inbound: Json):
      { act?: Json, refused?: Refusal } {
    log.debug("Entering TransactionToken.actors().");
    const made = ActorProfile.forTransaction(asked.issuer, asked.clientId,
                                             inbound);
    log.debug("Leaving TransactionToken.actors(). " + !!made.act);
    return made.problem ? { refused: this.refuse(made.problem.code,
      made.problem.error, made.problem.sentence) } : { act: made.act };
  }

  // Which other issuer the work began at, off the claims of a token this
  // realm signed: an issuer and its own subject, and the tenant where that
  // issuer has several (`AgentPlatformGrant.origin()`). A claim that is not
  // exactly those cannot be carried as it stands, and a token without it
  // would say the work began here.
  private originOf(claims: Json): { issuer: string,
      refused: Refusal | null } {
    log.debug("Entering TransactionToken.originOf().");
    const held = claims.sts_origin;
    const names = Object.keys(held || {}).sort().join();
    const whole = held === undefined ||
      ((names === 'iss,sub' || names === 'iss,sub,tenant') &&
      Object.values(held).every(function (one: Json): boolean {
        return typeof one === 'string' && !!one;
      }) && Number.isFinite(claims.exp));
    log.debug("Leaving TransactionToken.originOf(). " + whole);
    return { issuer: whole && held ? held.iss : '', refused: whole ? null
      : this.refuse('STS-AGENT-0662', 'invalid_request', 'The ' +
        'subject_token does not say whole where its work began.') };
  }

  // A copy without the members that have nothing to say.
  private static known(members: Json): Json {
    log.debug("Entering TransactionToken.known().");
    const out: Json = {};
    Object.keys(members).forEach(function (name) {
      const value = members[name];
      if (value !== null && value !== undefined && value !== '' &&
          !(Array.isArray(value) && !value.length)) {
        out[name] = value;
      }
    });
    log.debug("Leaving TransactionToken.known().");
    return out;
  }

  private static words(scope: Json): string[] {
    log.debug("Entering TransactionToken.words().");
    log.debug("Leaving TransactionToken.words().");
    return Array.from(new Set(String(scope || '').split(/\s+/)
      .filter(Boolean)));
  }

  // The scopes as a token for these APIs carries them. A client declares and
  // asks for a permission by its identifier, and its access token has the
  // bare name (`audienceScopes()` in `oauth2.ts`), so the two are compared
  // as names. The permission of an API the token is not for stays as it was
  // written, which is a scope that the token does not have.
  private carried(scope: Json, audiences: string[]): string[] {
    log.debug("Entering TransactionToken.carried().");
    const applications = this.deps.applications();
    const out = TransactionToken.words(scope).map(function (one): string {
      const found = applications.forPermission(one);
      return found && audiences.indexOf(String(found.baseUri)) >= 0
        ? String(found.name) : one;
    });
    log.debug("Leaving TransactionToken.carried().");
    return Array.from(new Set(out));
  }

  // What the caller adds, or why it may not.
  private readContext(asked: Asked):
      { tctx: Json, rctx: Json, refused: Refusal | null } {
    log.debug("Entering TransactionToken.readContext().");
    const body = asked.body;
    // The HTTP credential as sent, and the secret inside a Basic one.
    const sent = String(asked.authorization || '').replace(/^\S+\s+/, '');
    const basic = Buffer.from(sent, 'base64').toString('utf8');
    let secret = basic.slice(basic.indexOf(':') + 1);
    try {
      secret = decodeURIComponent(secret);
    } catch (e) {
      log.debug("Caught in TransactionToken.readContext(): " +
        ((e && (e as Error).message) || e));
    }
    const known = {
      presented: [body.subject_token, body.client_secret,
                  body.client_assertion, sent,
                  /^basic\s/i.test(asked.authorization) ? secret : '']
        .map(function (one: Json): string {
          return String(one || '');
        }),
      issued: (value: string): boolean => {
        const kind = this.deps.opaque().lookup(value).kind;
        return kind === 'active' || kind === 'inactive';
      }
    };
    const details = TransactionTokenContext.read('request_details',
      String(body.request_details || ''), known);
    const context = TransactionTokenContext.read('request_context',
      String(body.request_context || ''), known);
    const error = details.error || context.error;
    log.debug("Leaving TransactionToken.readContext(). " + !error);
    return { tctx: details.value, rctx: context.value, refused: error
      ? this.refuse('STS-AGENT-0651', 'invalid_request', error) : null };
  }

  // The claims of an access token of this realm's, and how this client came
  // by it.
  private accessToken(asked: Asked, type: string):
      { claims?: Json, relation?: string, transactionId?: string,
        refused?: Refusal } {
    log.debug("Entering TransactionToken.accessToken().");
    const token = String(asked.body.subject_token);
    const handle = this.deps.opaque().lookup(token);
    let read: Json = null;
    let refused: Refusal | null = null;
    if (handle.kind === 'inactive') {
      refused = handle.why === 'expired'
        ? this.expired() : this.revoked();
    } else if (handle.kind === 'active') {
      read = handle.claims;
    } else {
      const header: Json = helpers.peekJoseHeader(token);
      try {
        read = helpers.verifyOwnJws(token, { clockTolerance: 0 });
        // By what its header says it is and not by what it was declared as,
        // or by a claim: an ID Token's audience is a client, and it has no
        // scope to stay inside.
        if (header.typ !== 'at+jwt') {
          read = null;
        }
      } catch (e) {
        log.debug("Caught in TransactionToken.accessToken(): " +
          ((e && (e as Error).message) || e));
        refused = (e as Error).name === 'TokenExpiredError'
          ? this.expired() : null;
      }
    }
    if (!refused && (!read || typeof read.sub !== 'string' || !read.sub)) {
      refused = this.refuse('STS-AGENT-0644', 'invalid_request',
        'The subject_token is not an access token of this authorization ' +
        'server\'s.');
    } else if (!refused && !String(read.scope || '').trim()) {
      refused = this.refuse('STS-AGENT-0647', 'invalid_scope',
        'The scope of the subject_token cannot be determined.');
    }
    // An access token whose client's tokens ended (#3426) is not one to
    // derive a Transaction Token from.
    const endedCode = refused ? '' : this.deps.endedTokenCode(read);
    if (endedCode) {
      refused = this.refuse(endedCode, 'invalid_request',
        'The subject_token was issued to a client whose registration was ' +
        'withdrawn or whose entry was deleted since, or that is not ' +
        'registered.');
    }
    if (refused) {
      log.debug("Leaving TransactionToken.accessToken(). Refused.");
      return { refused: refused };
    }
    const TYPE = this.deps.approvals().constructor.TYPE;
    const named = [].concat(read.authorization_details || [])
      .filter(function (one: Json): boolean {
        return !!one && one.type === TYPE;
      });
    log.debug("Leaving TransactionToken.accessToken(). " + type);
    return { claims: read, relation: this.relationOf(read, asked.clientId),
      transactionId: named.length === 1
        ? String((named[0] as Json).transaction_id || '') : '' };
  }

  private expired(): Refusal {
    log.debug("Entering TransactionToken.expired().");
    log.debug("Leaving TransactionToken.expired().");
    return this.refuse('STS-AGENT-0645', 'invalid_request',
      'The subject_token has expired.');
  }

  private revoked(): Refusal {
    log.debug("Entering TransactionToken.revoked().");
    log.debug("Leaving TransactionToken.revoked().");
    return this.refuse('STS-AGENT-0646', 'invalid_request',
      'The subject_token has been revoked.');
  }

  // Whether an access token is the client's own, or names it as an API the
  // token is for.
  private relationOf(read: Json, clientId: string): string {
    log.debug("Entering TransactionToken.relationOf().");
    const applications = this.deps.applications();
    const addressed = [].concat(read.aud || [])
      .some(function (one: Json): boolean {
        const entry = applications.forAudience(String(one));
        return String(one) === clientId || (!!entry &&
          [].concat((entry.fields || {}).oauthClientId || [])
            .map(String).indexOf(clientId) >= 0);
      });
    const out = read.client_id === clientId ? 'issued-to'
      : (addressed ? 'addressed-to' : 'none');
    log.debug("Leaving TransactionToken.relationOf(). " + out);
    return out;
  }

  // A scheduled run's subject (`self_signed_subject.ts`). Both questions are
  // asked before it takes a run, which is spent last.
  private async scheduled(asked: Asked):
      Promise<{ claims?: Json, relation?: string, transactionId?: string,
                refused?: Refusal }> {
    log.debug("Entering TransactionToken.scheduled().");
    const relation = 'self-signed';
    const read = await this.deps.selfSigned.read({
      token: String(asked.body.subject_token), clientId: asked.clientId,
      issuer: asked.issuer, details: asked.details,
      permits: (run: Json): Json => {
        const rests: Rests = { jti: '', signOnSession: '',
          agentId: run.agentId, relationshipId: run.relationshipId,
          sessionId: run.sessionId, client: asked.clientId,
          audiences: run.audiences, approvalId: '', transactionId: '',
          origin: '' };
        const own = this.judged(asked, rests, { action: 'issue',
          relation: relation, scope: run.scopes.join(' '), replacement: 0 });
        return own ? { refused: own, risk: '' }
          : this.asAgent(asked, rests, run.action, run.approval);
      }
    });
    log.debug("Leaving TransactionToken.scheduled(). " + read.ok);
    return read.ok === true
      ? { claims: read.claims, relation: relation,
          transactionId: read.transactionId }
      : { refused: read.refused || this.refuse(
        String(errorCodes.codeOf(read) || 'STS-AGENT-0659'),
        String(read.error || 'invalid_request'),
        String((read.errors && read.errors[0]) || '')) };
  }

  // Both questions, from what the registers say now. It awaits nothing, so it
  // can be asked again after something that did.
  private decide(asked: Asked, rests: Rests, wanted: Wanted): Decided {
    log.debug("Entering TransactionToken.decide(). " + wanted.action);
    const out: Decided = { refused: null, risk: '', agentId: '', hostId: '',
      approvalId: '', standingId: '', transaction: null };
    // A client that is an agent's acts as that agent, whatever its token
    // says or leaves out. A register that cannot tell is asked about as one.
    const owner = rests.client
      ? this.deps.agents().agentForOauthClient(rests.client) : null;
    const agent = !!(rests.agentId || rests.relationshipId ||
      rests.sessionId || (owner && (owner.ok !== true || owner.agentId)));
    if ((rests.jti && this.deps.isRevoked(rests.jti)) ||
        (rests.derivedFrom && require('./agent_renewal').kaifEnded(
          { kaif: { derived_from: rests.derivedFrom } }))) {
      out.refused = this.revoked();
    } else {
      out.refused = this.judged(asked, agent
        ? Object.assign({}, rests, { signOnSession: '' }) : rests, wanted);
    }
    if (!out.refused && agent) {
      const found = rests.approvalId || rests.transactionId
        ? this.deps.approvals().evidence({
          agentId: rests.agentId || (owner && owner.agentId),
          relationshipId: rests.relationshipId, sessionId: rests.sessionId,
          approvalId: rests.approvalId, transactionId: rests.transactionId })
        : null;
      const verdicts = this.deps.verdicts();
      const said = this.asAgent(asked, Object.assign({}, rests, {
        agentId: rests.agentId || String((owner && owner.agentId) || '') }),
      wanted.action === 'replace' ? verdicts.ACTION.RENEW
        : verdicts.ACTION.ISSUE, found && {
          operation: String((found.transaction.actions || [])[0] || ''),
          resource: String(found.transaction.identifier || '') });
      out.refused = said.refused;
      out.risk = said.risk;
      out.agentId = said.agentId;
      out.hostId = said.hostId;
      if (found) {
        out.approvalId = found.approvalId;
        out.standingId = found.standingId;
        out.transaction = TransactionToken.transactionOf(found.transaction);
      }
    }
    log.debug("Leaving TransactionToken.decide(). " + !out.refused);
    return out;
  }

  // The realm's Transaction Token policy (`transaction_token_policy.ts`).
  private judged(asked: Asked, rests: Rests, wanted: Wanted):
      Refusal | null {
    log.debug("Entering TransactionToken.judged().");
    const verdict = this.deps.policy().judge({
      clientId: asked.clientId, action: wanted.action,
      hostId: String(this.deps.hosts().hostForClient(asked.clientId) || ''),
      audience: asked.issuer, relation: wanted.relation,
      requested: this.carried(asked.body.scope, rests.audiences),
      scopes: this.carried(wanted.scope, rests.audiences),
      signOn: !rests.signOnSession ? ''
        : (asked.sessionIsLive(rests.signOnSession) ? 'live' : 'ended'),
      replacement: wanted.replacement, originIssuer: rests.origin });
    let out: Refusal | null = null;
    if (verdict.permit !== true) {
      log.info(errorCodes.tag(verdict.code) + 'oauth2: the client "' +
        asked.clientId + '" was refused a Transaction Token: ' +
        verdict.why + '.');
      const said = SAID[verdict.code] || SAID.other;
      out = this.refuse(verdict.code, said[0], said[1]);
    }
    log.debug("Leaving TransactionToken.judged(). " + verdict.permit);
    return out;
  }

  // What every policy about an agent says of these scopes at these APIs, and
  // of the approved action, where there is one. A token is for all of what
  // was asked or it is not issued.
  private asAgent(asked: Asked, rests: Rests, action: string,
      approval: Json): Json {
    log.debug("Entering TransactionToken.asAgent(). " + action);
    const verdicts = this.deps.verdicts();
    const about = this.deps.question().gather({ agentId: rests.agentId,
      relationshipId: rests.relationshipId, sessionId: rests.sessionId,
      clientIds: rests.client ? [rests.client] : undefined,
      door: 'txn', grant: 'token-exchange', approval: approval || null });
    const facts: Json = about.facts || {};
    const questions: Json[] = [];
    const scopes = this.spelled(TransactionToken.words(asked.body.scope),
                                rests.audiences, facts);
    const within = rests.derivedFrom ? require('./agent_renewal').kaifWithin(
      rests.relationshipId, scopes, rests.audiences) : {};
    scopes.forEach(function (scope): void {
      const under = within[scope] !== undefined
        ? { under: within[scope] } : {};
      (rests.audiences.length ? rests.audiences : [undefined])
        .forEach(function (target): void {
          questions.push(target === undefined ? { scope: scope, ...under }
            : { scope: scope, target: target, ...under });
        });
    });
    if (approval) {
      questions.push({ operation: approval.operation,
                       resource: approval.resource });
    }
    const verdict = verdicts.ask({ action: action, about: about,
                                   questions: questions });
    let refused: Refusal | null = null;
    if (verdict.ok !== true || verdict.dropped.length) {
      const first = verdict.dropped[0] || verdict.refused;
      const marked = verdicts.refusal(Object.assign({}, verdict,
                                                    { refused: first }));
      refused = this.refuse(String(errorCodes.codeOf(marked)),
        ['uncovered', 'scope-lost'].indexOf(first && first.reason) >= 0
          ? 'invalid_scope' : 'invalid_request', String(marked.errors[0]));
    }
    // What it issues on is written down, as every issuance's is.
    if (!refused) {
      require('../common/agent_issuance').recordIssued(about);
    }
    log.debug("Leaving TransactionToken.asAgent(). " + !refused);
    return { refused: refused, risk: String(facts.risk || ''),
             agentId: String(facts.agentId || ''),
             principal: String(facts.principal || ''),
             approvalKind: String(facts.approvalKind || ''),
             hostId: String((facts.hostIds || [])[0] || '') };
  }

  // The scopes as the delegation spells them. A permission is on a token for
  // its one API by its bare name, and on the delegation by its identifier.
  private spelled(scopes: string[], audiences: string[], facts: Json):
      string[] {
    log.debug("Entering TransactionToken.spelled().");
    const applications = this.deps.applications();
    const listed: string[] = ((facts.chain || [])[0] || {}).scopes || [];
    const out = scopes.map(function (scope): string {
      return listed.indexOf(scope) >= 0 ? scope
        : listed.filter(function (one): boolean {
          const found = applications.forPermission(one);
          return !!found && String(found.name) === scope &&
            audiences.indexOf(String(found.baseUri)) >= 0;
        })[0] || scope;
    });
    log.debug("Leaving TransactionToken.spelled().");
    return out;
  }

  // What was approved, as a tool compares it. A payment has its three
  // members and any other action has none of them.
  private static transactionOf(transaction: Json): Json {
    log.debug("Entering TransactionToken.transactionOf().");
    const t = transaction;
    log.debug("Leaving TransactionToken.transactionOf().");
    return TransactionToken.known({
      id: t.transaction_id, operation: t.actions && t.actions[0],
      resource: t.identifier, details: t.details,
      payee: t.payee, amount: t.amount, currency: t.currency });
  }

  // A token in place of one that is still good (section 13.15).
  private async replace(asked: Asked):
      Promise<{ refused?: Refusal, response?: Json }> {
    log.debug("Entering TransactionToken.replace().");
    let held: Json = null;
    let refused: Refusal | null = null;
    try {
      held = helpers.verifyOwnJws(String(asked.body.subject_token), {
        transactionToken: true, clockTolerance: 0, issuer: asked.issuer,
        audience: asked.issuer });
    } catch (e) {
      log.debug("Caught in TransactionToken.replace(): " +
        ((e && (e as Error).message) || e));
      refused = (e as Error).name === 'TokenExpiredError' ? this.expired()
        : this.refuse('STS-AGENT-0644', 'invalid_request',
          'The subject_token is not a Transaction Token of this trust ' +
          'domain\'s.');
    }
    if (!refused && (asked.body.request_details ||
        asked.body.request_context)) {
      refused = this.refuse('STS-AGENT-0661', 'invalid_request',
        'A replacement keeps the context of the token it replaces. Send ' +
        'neither request_details nor request_context.');
    }
    const origin = refused ? null : this.originOf(held);
    const acting = refused ? {} : this.actors(asked, held.act);
    refused = refused || origin!.refused || acting.refused || null;
    if (refused) {
      log.debug("Leaving TransactionToken.replace(). Refused.");
      return { refused: refused };
    }
    const about = held.tctx || {};
    const rests: Rests = {
      jti: String(about.subject_token || ''),
      signOnSession: String(about.sign_on_session || ''),
      agentId: String(about.agent || ''),
      relationshipId: String(about.delegation || ''),
      sessionId: String(about.session || ''),
      client: String((held.rctx || {}).client || ''),
      audiences: [].concat(about.audience || []).map(String),
      approvalId: String(about.approval || ''),
      transactionId: '',
      origin: origin!.issuer,
      derivedFrom: about.derived_from === undefined ? undefined
        : [].concat(about.derived_from).map(String)
    };
    const now = (n: number): Refusal | null => {
      return this.decide(asked, rests, { action: 'replace',
        relation: 'transaction', scope: String(held.scope || ''),
        replacement: n }).refused;
    };
    const slot = await this.takeSlot(held, now);
    // A sign-out, a revocation or a hold may have come while the number was
    // claimed. It stays taken: nothing is owed to a dead token.
    refused = slot.refused || now(Number(slot.number));
    if (refused) {
      log.debug("Leaving TransactionToken.replace(). Not replaced.");
      return { refused: refused };
    }
    const at = Math.floor(this.deps.now() / 1000);
    const payload = Object.assign({}, held, {
      iat: at, exp: Math.min(held.exp, at +
        this.deps.setting('agents.transactionTokenLifetimeS')),
      scope: this.carried(asked.body.scope, rests.audiences).join(' '),
      req_wl: asked.clientId,
      req_wl_chain: held.req_wl_chain.concat([asked.clientId]),
      replacements: slot.number,
      act: acting.act
    });
    log.debug("Leaving TransactionToken.replace().");
    return { response: await this.sign(asked, payload, 'replaced') };
  }

  // The next free replacement of a `txn`, where the policies permit that one.
  // A number is claimed once for the cluster, so the limit holds whichever
  // tokens of the chain are presented and wherever.
  private async takeSlot(held: Json, refusal: (n: number) => Refusal | null):
      Promise<{ number?: number, refused?: Refusal }> {
    log.debug("Entering TransactionToken.takeSlot().");
    const ttlMs = Math.max(1000, held.exp * 1000 - this.deps.now()) + 60000;
    let taken = 0;
    let refused: Refusal | null = null;
    for (let n = Number(held.replacements) + 1; !taken && !refused; n += 1) {
      refused = n > properties.TXN_REPLACEMENTS
        ? this.refuse('STS-AGENT-0655', ...SAID['STS-AGENT-0655'])
        : refusal(n);
      const got = refused ? null : await this.deps.claims.claim({
        scope: SCOPE, value: held.txn + '#' + n, ttlMs: ttlMs });
      if (got && got.ok === true) {
        taken = n;
        writeScope.compensate(() => this.deps.claims.release(got.handle));
      } else if (got && got.reason !== 'used') {
        refused = this.refuse('STS-AGENT-0656', 'temporarily_unavailable',
          'The replacements of this Transaction Token could not be ' +
          'counted.');
      }
    }
    log.debug("Leaving TransactionToken.takeSlot(). " + taken);
    return refused ? { refused: refused } : { number: taken };
  }

  // Signs and records one. The token itself is written nowhere: not in the
  // register of issued tokens, not in the audit log and not in the log
  // (section 15.2).
  private async sign(asked: Asked, payload: Json, act: string):
      Promise<Json> {
    log.debug("Entering TransactionToken.sign(). " + act);
    const token = await helpers.signJwtAsOffLoop(payload, asked.algorithm,
      undefined, { header: { typ: helpers.TRANSACTION_TOKEN_TYPE },
                   certificateHeader: 'access-token' });
    const about = payload.tctx;
    this.deps.audit().record({
      category: 'authentication',
      action: act === 'issued' ? 'agent.transaction-token.issued'
        : 'agent.transaction-token.replaced',
      actor: asked.clientId, target: payload.sub, outcome: 'success',
      summary: act === 'issued' ? 'A Transaction Token was issued.'
        : 'A Transaction Token was replaced.',
      detail: { txn: payload.txn, sessionId: about.session || '',
                relationshipId: about.delegation || '',
                agentId: about.agent || '', approvalId: about.approval || '',
                scope: payload.scope, replacements: payload.replacements,
                chain: payload.req_wl_chain.join(', ') }
    });
    if (about.session) {
      this.deps.correlation().append(about.session, 'issuance',
        'txn:' + payload.txn);
    }
    log.debug("Leaving TransactionToken.sign().");
    return { access_token: token, issued_token_type: TransactionToken.TYPE,
             token_type: 'N_A', expires_in: payload.exp - payload.iat };
  }
}

export = TransactionToken;
