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
// A REPLACEMENT keeps `txn`, `sub`, `aud`, `rctx` and `tctx`, narrows `scope`,
// adds its client to the chain, and never outlives what it replaces. Whether
// the session, the delegation, the agent and the approval still stand is asked
// again. The replacements of one `txn` are numbered slots claimed once for the
// cluster, so two at once, at one node or two, cannot both take the last one.
//
// A LIBRARY: it registers no route. `oauth2.ts` calls `exchange()`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import claims = require('../cluster/cluster_claims');
import writeScope = require('../persistence/write_scope');
import realms = require('../common/realms');
import stats = require('../common/admin_stats');
import TransactionTokenContext = require('./transaction_token_context');
import SelfSignedSubject = require('./self_signed_subject');

type Json = any;

const { log } = helpers;

const URN = 'urn:ietf:params:oauth:token-type:';

const SCOPE = 'agent-transaction-token';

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
  homeRefusal(username: string): Promise<string>;
}

/** What a token rests on, read again for every replacement. */
interface Rests {
  jti: string;
  signOnSession: string;
  agentId: string;
  relationshipId: string;
  sessionId: string;
  hostId: string;
  approvalId: string;
  transactionId: string;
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
  opaque(): Json;
  applications(): Json;
  delegations(): Json;
  approvals(): Json;
  hosts(): Json;
  renewal(): Json;
  facts(): Json;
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
      opaque: () => require('./opaque_access_token'),
      applications: () => require('../common/applications'),
      delegations: () => require('../common/agent_delegations'),
      approvals: () => require('../common/agent_approvals'),
      hosts: () => require('../common/agent_hosts'),
      renewal: () => require('./agent_renewal'),
      facts: () => require('../risk/agent_facts'),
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
      ? await asked.homeRefusal(String(subject.username)) : '';
    if (home) {
      log.debug("Leaving TransactionToken.issue(). Home refused.");
      return { refused: this.refuse('STS-AGENT-0653', 'invalid_request',
        home) };
    }
    const hosts = this.deps.hosts();
    const rests: Rests = {
      jti: String(subject.jti || ''),
      signOnSession: String(subject.sid || subject.session_id ||
        stats.sessionIdOfJti(subject.jti) || ''),
      agentId: String(subject.sts_agent || ''),
      relationshipId: String(subject.relationshipId || ''),
      sessionId: String(subject.sessionId || ''),
      // Where the agent runs is where the client its token was issued to
      // runs. A gateway in front of it has a host of its own, or none.
      hostId: String(hosts.hostForClient(subject.client_id) || ''),
      approvalId: '',
      transactionId: String(read.transactionId || '')
    };
    const held = this.stands(rests, asked);
    const scope = held.refused ? null
      : this.scopeRefusal(asked, String(this.deps.renewal()
        .scopeNow(subject) || ''));
    const refused = held.refused || scope ||
      this.policyRefusal(asked, 'issue', rests, String(subject.sub),
                         held.risk);
    if (refused) {
      log.debug("Leaving TransactionToken.issue(). Refused.");
      return { refused: refused };
    }
    const at = Math.floor(this.deps.now() / 1000);
    const lifetime = this.deps.setting('agents.transactionTokenLifetimeS');
    const payload = {
      iss: asked.issuer, iat: at, exp: at + lifetime, aud: asked.issuer,
      txn: stsCrypto.randomUuid(), sub: String(subject.sub),
      scope: TransactionToken.words(asked.body.scope).join(' '),
      req_wl: asked.clientId, req_wl_chain: [asked.clientId],
      replacements: 0,
      rctx: TransactionToken.known({
        client: String(subject.client_id || ''), requested: context.rctx }),
      tctx: TransactionToken.known({
        subject_token: rests.jti, sign_on_session: rests.signOnSession,
        agent: rests.agentId || held.agentId, delegation: rests.relationshipId,
        session: rests.sessionId, host: rests.hostId,
        audience: [].concat(subject.aud || []).map(String),
        risk: held.risk === 'NONE' ? '' : held.risk,
        approval: held.approvalId, standing_approval: held.standingId,
        transaction: held.transaction, requested: context.tctx })
    };
    log.debug("Leaving TransactionToken.issue().");
    return { response: await this.sign(asked, payload, 'issued') };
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

  // The claims of an access token of this realm's, that this client was
  // issued or that is addressed to it.
  private accessToken(asked: Asked, type: string):
      { claims?: Json, transactionId?: string, refused?: Refusal } {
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
        // By what it is and not by what it was declared as: an ID Token's
        // audience is a client, and it has no scope to stay inside.
        if (read.typ !== 'Bearer' && header.typ !== 'at+jwt') {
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
    } else if (!refused && !this.isTheirs(read, asked.clientId)) {
      refused = this.refuse('STS-AGENT-0652', 'invalid_request',
        'The subject_token was neither issued to this client nor is it ' +
        'addressed to it.');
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
    return { claims: read, transactionId: named.length === 1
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

  // Whether a client may act on an access token: its own, or one that names
  // it as an API the token is for.
  private isTheirs(read: Json, clientId: string): boolean {
    log.debug("Entering TransactionToken.isTheirs().");
    const applications = this.deps.applications();
    const yes = read.client_id === clientId || [].concat(read.aud || [])
      .some(function (one: Json): boolean {
        const entry = applications.forAudience(String(one));
        return String(one) === clientId || (!!entry &&
          [].concat((entry.fields || {}).oauthClientId || [])
            .map(String).indexOf(clientId) >= 0);
      });
    log.debug("Leaving TransactionToken.isTheirs(). " + yes);
    return yes;
  }

  // A scheduled run's subject (`self_signed_subject.ts`).
  private async scheduled(asked: Asked):
      Promise<{ claims?: Json, transactionId?: string, refused?: Refusal }> {
    log.debug("Entering TransactionToken.scheduled().");
    const read = await this.deps.selfSigned.read({
      token: String(asked.body.subject_token), clientId: asked.clientId,
      issuer: asked.issuer, details: asked.details,
      risk: (agentId: string, relationshipId: string, sessionId: string) =>
        this.riskOf(agentId, relationshipId, sessionId)
    });
    log.debug("Leaving TransactionToken.scheduled(). " + read.ok);
    return read.ok === true
      ? { claims: read.claims, transactionId: read.transactionId }
      : { refused: this.refuse(
        String(errorCodes.codeOf(read) || 'STS-AGENT-0659'),
        String(read.error || 'invalid_request'),
        String((read.errors && read.errors[0]) || '')) };
  }

  // The agent's risk level as the facts are now, or '' when it is not known.
  private riskOf(agentId: string, relationshipId: string,
      sessionId: string): string {
    log.debug("Entering TransactionToken.riskOf().");
    let out = '';
    try {
      const read = this.deps.facts().evaluate({ subject: agentId,
        relationshipId: relationshipId, sessionId: sessionId,
        realm: realms.currentId() });
      out = read && read.ok === true ? String(read.level || '') : '';
    } catch (e) {
      log.debug("Caught in TransactionToken.riskOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving TransactionToken.riskOf(). " + out);
    return out;
  }

  // Whether everything a token rests on is still there, read now. It awaits
  // nothing, so it can be asked again after something that did.
  private stands(rests: Rests, asked: Asked): Json {
    log.debug("Entering TransactionToken.stands().");
    const renewal = this.deps.renewal();
    const out: Json = { refused: null, risk: 'NONE', agentId: '',
                        approvalId: '', standingId: '', transaction: null };
    const ended = this.refuse('STS-AGENT-0653', 'invalid_request',
      'The session, the delegation or the agent behind this token has ' +
      'ended.');
    if (rests.jti && this.deps.isRevoked(rests.jti)) {
      out.refused = this.revoked();
    } else if (!rests.relationshipId && !rests.sessionId) {
      // A person's or a service's own token. One that names a sign-on
      // session is good while that is.
      out.refused = rests.agentId || (rests.signOnSession &&
        !asked.sessionIsLive(rests.signOnSession)) ? ended : null;
    } else {
      const live = this.deps.delegations().liveById(rests.relationshipId);
      const row = live && live.ok === true ? live.relationship : null;
      if (!row || renewal.ended({ relationshipId: rests.relationshipId,
        sessionId: rests.sessionId,
        sts_agent: rests.agentId || undefined })) {
        out.refused = ended;
      } else {
        out.agentId = rests.agentId || String(row.delegate);
        this.readAgent(rests, row, out);
      }
    }
    log.debug("Leaving TransactionToken.stands(). " + !out.refused);
    return out;
  }

  // The hold, the approval and the risk of an agent whose delegation and
  // session are live.
  private readAgent(rests: Rests, row: Json, out: Json): void {
    log.debug("Entering TransactionToken.readAgent().");
    const held = this.deps.renewal().hold(out.agentId, rests.relationshipId,
                                          rests.hostId);
    const approvals = this.deps.approvals();
    out.risk = this.riskOf(out.agentId, rests.relationshipId,
                           rests.sessionId);
    if (held) {
      out.refused = this.refuse(
        String(errorCodes.codeOf(held) || 'STS-AGENT-0653'),
        'invalid_request', String((held.errors && held.errors[0]) || ''));
    } else if (!out.risk) {
      out.refused = this.refuse('STS-AGENT-0660', 'invalid_request',
        'The agent\'s risk could not be read.');
    } else if (approvals.requiresApproval(row)) {
      const found = rests.approvalId || rests.transactionId
        ? approvals.evidence({ agentId: out.agentId,
          relationshipId: rests.relationshipId, sessionId: rests.sessionId,
          approvalId: rests.approvalId, transactionId: rests.transactionId })
        : null;
      if (found) {
        out.approvalId = found.approvalId;
        out.standingId = found.standingId;
        out.transaction = TransactionToken.transactionOf(found.transaction);
      } else {
        out.refused = this.refuse('STS-AGENT-0654', 'invalid_request',
          'The delegation requires an approval, and there is none in ' +
          'effect for this transaction.');
      }
    }
    log.debug("Leaving TransactionToken.readAgent(). " + !out.refused);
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

  // `scope` is required, and never more than `available`.
  private scopeRefusal(asked: Asked, available: string): Refusal | null {
    log.debug("Entering TransactionToken.scopeRefusal().");
    const wanted = TransactionToken.words(asked.body.scope);
    const held = TransactionToken.words(available);
    let out: Refusal | null = null;
    if (!held.length) {
      out = this.refuse('STS-AGENT-0647', 'invalid_scope',
        'The scope of the subject_token cannot be determined.');
    } else if (!wanted.length || wanted.some(function (one) {
      return held.indexOf(one) < 0;
    })) {
      out = this.refuse('STS-AGENT-0648', 'invalid_scope',
        'scope is required, and may name only what the subject_token has.');
    }
    log.debug("Leaving TransactionToken.scopeRefusal(). " + !out);
    return out;
  }

  // The realm's policy on who may ask (`transaction_token_policy.ts`).
  private policyRefusal(asked: Asked, action: string, rests: Rests,
      subject: string, risk: string): Refusal | null {
    log.debug("Entering TransactionToken.policyRefusal().");
    const verdict = this.deps.policy().judge({
      clientId: asked.clientId, action: action, audience: asked.issuer,
      hostId: String(this.deps.hosts().hostForClient(asked.clientId) || ''),
      subject: subject, relationshipId: rests.relationshipId,
      sessionId: rests.sessionId, risk: risk });
    if (verdict.permit !== true) {
      log.info(errorCodes.tag('STS-AGENT-0641') + 'oauth2: the client "' +
        asked.clientId + '" was refused a Transaction Token: ' +
        verdict.why + '.');
    }
    log.debug("Leaving TransactionToken.policyRefusal(). " + verdict.permit);
    return verdict.permit === true ? null
      : this.refuse('STS-AGENT-0641', 'unauthorized_client',
        'This client may not be issued a Transaction Token.');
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
      hostId: String(about.host || ''),
      approvalId: String(about.approval || ''),
      transactionId: ''
    };
    const now = (): Refusal | null => {
      const read = this.stands(rests, asked);
      return read.refused || this.scopeRefusal(asked, String(
        this.deps.renewal().scopeNow({ relationshipId: about.delegation,
          scope: held.scope, aud: about.audience }) || '')) ||
        this.policyRefusal(asked, 'replace', rests, held.sub, read.risk);
    };
    refused = now();
    const slot = refused ? null : await this.takeSlot(held);
    if (refused || !slot || slot.refused) {
      log.debug("Leaving TransactionToken.replace(). Not replaced.");
      return { refused: refused || slot.refused };
    }
    // A sign-out, a revocation or a hold may have come while the slot was
    // asked for. The slot stays taken: nothing is owed to a dead token.
    refused = now();
    if (refused) {
      log.debug("Leaving TransactionToken.replace(). Ended meanwhile.");
      return { refused: refused };
    }
    const at = Math.floor(this.deps.now() / 1000);
    const payload = Object.assign({}, held, {
      iat: at, exp: Math.min(held.exp, at +
        this.deps.setting('agents.transactionTokenLifetimeS')),
      scope: TransactionToken.words(asked.body.scope).join(' '),
      req_wl: asked.clientId,
      req_wl_chain: held.req_wl_chain.concat([asked.clientId]),
      replacements: slot.number
    });
    log.debug("Leaving TransactionToken.replace().");
    return { response: await this.sign(asked, payload, 'replaced') };
  }

  // The next free replacement of a `txn`. A slot is claimed once for the
  // cluster, so the limit holds whichever tokens of the chain are presented
  // and wherever.
  private async takeSlot(held: Json):
      Promise<{ number?: number, refused?: Refusal }> {
    log.debug("Entering TransactionToken.takeSlot().");
    const limit = this.deps.setting('agents.transactionTokenReplacements');
    const ttlMs = Math.max(1000, held.exp * 1000 - this.deps.now()) + 60000;
    let taken = 0;
    let lost = false;
    for (let n = Number(held.replacements) + 1; n <= limit && !taken && !lost;
         n += 1) {
      const got = await this.deps.claims.claim({ scope: SCOPE,
        value: held.txn + '#' + n, ttlMs: ttlMs });
      if (got.ok === true) {
        taken = n;
        writeScope.compensate(() => this.deps.claims.release(got.handle));
      } else {
        lost = got.reason !== 'used';
      }
    }
    log.debug("Leaving TransactionToken.takeSlot(). " + taken);
    return taken ? { number: taken } : { refused: lost
      ? this.refuse('STS-AGENT-0656', 'temporarily_unavailable',
        'The replacements of this Transaction Token could not be counted.')
      : this.refuse('STS-AGENT-0655', 'invalid_request',
        'This Transaction Token has been replaced as often as it may be.') };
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
      category: 'authentication', action: 'agent.transaction-token.' + act,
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
