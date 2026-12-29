// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: self_signed_subject.ts
//
// ---------------------------------------------------------------------------
// A SCHEDULED RUN'S SUBJECT TOKEN (#3028, section 22;
// draft-ietf-oauth-transaction-tokens-11 section 11.2.1).
//
// A job that runs with nobody present has no access token of a person's to
// show. It signs a JWT with its own registered key that says whom it acts
// for. The signature proves who the CLIENT is and nothing about the person,
// so what decides is a standing approval that person gave: it has to be for
// this client's agent, on the host this client is bound to, for this person,
// and has to cover the one transaction the request names. Everything the
// token is then issued for comes from that approval's row and never from the
// JWT.
//
// A transaction the agent already took a run for is not counted twice. The
// job gets the tool's access token by an exchange, and this token beside it.
//
// NOBODY IS ASKED HERE. A transaction no standing approval covers is refused
// and is not put to the person: a job has nobody to wait for.
//
// A LIBRARY: it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import stsCrypto = require('../common/crypto');
import properties = require('./properties');
import ClientIdUrl = require('./client_id_url');

type Json = any;

const { log } = helpers;

const UNVERIFIED = 'The self-signed subject_token could not be verified: it ' +
  'is signed by a key the client registered, names the client in iss and ' +
  'this issuer in aud, and carries sub, iat and exp.';

const UNCOVERED = 'No standing approval of that person covers this ' +
  'transaction for this client.';
const ORIGIN = 'A self-signed subject_token may not say where work began.';

interface SelfSignedDeps {
  /** The keys a client registered, and how they are fetched. */
  assertions(): Json;
  applications(): Json;
  trust(): Json;
  revocation(): Json;
  agents(): Json;
  hosts(): Json;
  delegations(): Json;
  sessions(): Json;
  approvals(): Json;
  standing(): Json;
  /** The username behind a subject, or empty. */
  nameFor(sub: string): string;
  now(): number;
}

/**
 * A self-signed subject token, and the standing approval behind it.
 */
class SelfSignedSubject {
  private readonly deps: SelfSignedDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<SelfSignedDeps>) {
    log.debug("Entering SelfSignedSubject.constructor().");
    this.deps = Object.assign(SelfSignedSubject.defaultDeps(), deps || {});
    log.debug("Leaving SelfSignedSubject.constructor().");
  }

  /**
   * The real registers, required when they are first used.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): SelfSignedDeps {
    log.debug("Entering SelfSignedSubject.defaultDeps().");
    log.debug("Leaving SelfSignedSubject.defaultDeps().");
    return {
      assertions: () => require('./assertion_grant'),
      applications: () => require('../common/applications'),
      trust: () => require('../common/certificate_trust'),
      revocation: () => require('../common/revocation_status'),
      agents: () => require('../common/agents'),
      hosts: () => require('../common/agent_hosts'),
      delegations: () => require('../common/agent_delegations'),
      sessions: () => require('../common/agent_sessions'),
      approvals: () => require('../common/agent_approvals'),
      standing: () => require('../common/agent_standing'),
      nameFor: (sub: string) => helpers.nameForSubject(sub),
      now: () => Date.now()
    };
  }

  private refuse(code: string, sentence: string): Json {
    log.debug("Entering SelfSignedSubject.refuse(). " + code);
    log.debug("Leaving SelfSignedSubject.refuse().");
    return errorCodes.mark({ ok: false, errors: [sentence] }, code);
  }

  /**
   * Verifies the JWT under the client's registered keys.
   *
   * @param token - the presented subject_token
   * @param clientId - the client that authenticated
   * @param issuer - this authorization server
   * @returns a promise of the claims, or null
   */
  async verify(token: string, clientId: string, issuer: string):
      Promise<Json> {
    log.debug("Entering SelfSignedSubject.verify().");
    const assertions = this.deps.assertions();
    const registered = this.deps.applications().clientConfigOf(clientId);
    const header: Json = helpers.peekJoseHeader(token);
    const spec = stsCrypto.JWS_ALGS[String(header.alg || '')];
    // A shared secret, no algorithm, or a JWT made for another purpose.
    if (!registered || !spec || spec.family === 'hmac' ||
        helpers.isTransactionToken(token)) {
      log.debug("Leaving SelfSignedSubject.verify(). Not one.");
      return null;
    }
    const party = { oauthJwks: registered.jwks,
                    oauthAssertionJwks: registered.assertion_jwks,
                    oauthJwksUri: registered.jwks_uri,
                    // Whose keys may only come from a public address (#3516).
                    appRegisteredBy: registered.metadata_document
                      ? ClientIdUrl.REGISTERED_BY : undefined };
    await assertions.ensurePartyKeys(party, 'application', header.kid,
                                     clientId);
    const held = assertions.keysForParty(party, 'application', clientId);
    const keys = held.keys.filter(function (one: Json) {
      return !header.kid || one.kid === String(header.kid);
    });
    let claims: Json = null;
    for (let i = 0; i < keys.length && !claims; i += 1) {
      try {
        claims = await stsCrypto.verifyJwsAsync(token, keys[i].key, {
          algorithms: [String(header.alg)], issuer: clientId,
          audience: issuer, clockTolerance: 0 });
      } catch (e) {
        log.debug("Caught in SelfSignedSubject.verify(): " +
          ((e && (e as Error).message) || e));
      }
      if (claims && !await this.keyStands(keys[i], clientId)) {
        log.debug("Leaving SelfSignedSubject.verify(). The key.");
        return null;
      }
    }
    const nowS = Math.floor(this.deps.now() / 1000);
    const age = properties.SELF_SIGNED_AGE_S;
    const whole = !!claims && typeof claims.sub === 'string' &&
      /^urn:uuid:/i.test(claims.sub) && claims.aud === issuer &&
      Number.isFinite(claims.iat) && Number.isFinite(claims.exp) &&
      claims.iat <= nowS + 60 && claims.iat >= nowS - age &&
      claims.exp - claims.iat <= age;
    log.debug("Leaving SelfSignedSubject.verify(). " + whole);
    return whole ? claims : null;
  }

  // A registered key with a certificate is good only while that is.
  private async keyStands(entry: Json, clientId: string): Promise<boolean> {
    log.debug("Entering SelfSignedSubject.keyStands().");
    const jwk = entry.jwk;
    const source = 'the key "' + (entry.kid || '(no kid)') +
      '" registered for client "' + clientId + '"';
    let stands = true;
    if (jwk && Array.isArray(jwk.x5c) && jwk.x5c.length) {
      const chain = await this.deps.trust().signerChain('jose-signer', {
        certificate: jwk.x5c[0], chain: jwk.x5c.slice(1), key: jwk,
        source: source });
      stands = chain.ok === true;
    }
    if (stands && jwk) {
      const verdict = await this.deps.revocation()
        .registeredKeyVerdictFor(jwk, source);
      stands = !(verdict && verdict.refused);
    }
    log.debug("Leaving SelfSignedSubject.keyStands(). " + stands);
    return stands;
  }

  /**
   * What a scheduled run may be issued a Transaction Token for.
   *
   * @param asked - the `token`, the `clientId`, the `issuer`, the request's
   *   parsed `authorization_details`, and `permits(run)`, which asks the
   *   policies about a run and answers `{ refused, risk, principal,
   *   approvalKind }`
   * @returns a promise of the claims an access token of this run's has, or a
   *   refusal
   */
  async read(asked: Json): Promise<Json> {
    log.debug("Entering SelfSignedSubject.read().");
    const claims = await this.verify(asked.token, asked.clientId,
                                     asked.issuer);
    if (!claims) {
      log.debug("Leaving SelfSignedSubject.read(). Not verified.");
      return this.refuse('STS-AGENT-0658', UNVERIFIED);
    }
    // Where work began is this realm's to say, off a token it signed.
    if (claims.sts_origin !== undefined) {
      log.debug("Leaving SelfSignedSubject.read(). It names an originator.");
      return this.refuse('STS-AGENT-0662', ORIGIN);
    }
    const approvals = this.deps.approvals();
    const owner = this.deps.agents().agentForOauthClient(asked.clientId);
    const agentId = owner && owner.ok === true ? String(owner.agentId || '')
      : '';
    const hostId = String(this.deps.hosts().hostForClient(asked.clientId) ||
      '');
    const details = Array.isArray(asked.details) ? asked.details : [];
    const named = details.length === 1
      ? approvals.readTransaction(details[0]).transaction : null;
    let run: Json = null;
    let refused: Json = null;
    // The register files a person under their entry and is asked by username:
    // it cannot look a `urn:uuid:` subject up.
    const person = String(this.deps.nameFor(claims.sub) || '');
    if (agentId && hostId && named && person) {
      const standing = this.deps.standing();
      for (const id of standing.forPersonOnHost(person, hostId)) {
        const row = standing.get(id);
        // Which of the person's approvals is the one: that is a lookup, and
        // whether it covers the run is asked in `take()`.
        if (!run && !refused && row && this.sameAgent(row.agentId, agentId) &&
            row.operation === named.actions[0] &&
            row.resource === named.identifier) {
          const taken = await this.take(row, named, Object.assign({}, asked,
            { agentId: agentId, hostId: hostId }));
          run = taken && taken.ok === true ? taken : null;
          refused = taken && taken.ok !== true ? taken : null;
          if (refused) {
            // As at the other doors: a new kind of error or a HIGH risk
            // ends what let the run repeat.
            await standing.noteError(row.relationshipId, String(
              refused.refused ? refused.refused.code
                : errorCodes.codeOf(refused) || ''));
          }
        }
      }
    }
    if (!run) {
      log.debug("Leaving SelfSignedSubject.read(). Not covered.");
      return refused ? (refused.refused ? { ok: false,
        refused: refused.refused } : refused)
        : this.refuse('STS-AGENT-0659', UNCOVERED);
    }
    log.debug("Leaving SelfSignedSubject.read(). Covered.");
    return { ok: true, claims: { sub: claims.sub, sts_agent: agentId,
      client_id: asked.clientId, relationshipId: run.relationshipId,
      sessionId: run.sessionId, scope: run.scopes.join(' '),
      aud: run.audiences }, transactionId: named.transaction_id };
  }

  private sameAgent(one: string, other: string): boolean {
    log.debug("Entering SelfSignedSubject.sameAgent().");
    const party = this.deps.delegations().AgentDelegations.party;
    const a = party(one);
    const b = party(other);
    log.debug("Leaving SelfSignedSubject.sameAgent().");
    return !!a && !!b && a.kind === 'agent' && a.identity === b.identity;
  }

  // Finds the run this transaction already took, or takes one, which is the
  // last thing done. Null is a standing approval that does not cover it.
  private async take(row: Json, transaction: Json, asked: Json):
      Promise<Json> {
    log.debug("Entering SelfSignedSubject.take().");
    const approvals = this.deps.approvals();
    const run = { agentId: asked.agentId, relationshipId: row.relationshipId,
      sessionId: '', scopes: row.scopes, audiences: row.audiences,
      action: 'open-session', approval: null as Json };
    const opens = asked.permits(run);
    if (opens.refused) {
      log.debug("Leaving SelfSignedSubject.take(). No session.");
      return { ok: false, refused: opens.refused };
    }
    const session = this.deps.sessions().resolve({ agentId: asked.agentId,
      delegationId: row.relationshipId, audience: row.audiences[0],
      awaited: approvals.sessionOf(row.relationshipId,
        transaction.transaction_id) });
    if (session.ok !== true) {
      log.debug("Leaving SelfSignedSubject.take(). The session's store.");
      return session;
    }
    const sessionId = session.session.id;
    const out = { ok: true, relationshipId: row.relationshipId,
                  sessionId: sessionId, scopes: row.scopes,
                  audiences: row.audiences };
    const known = approvals.evidence({ agentId: asked.agentId,
      relationshipId: row.relationshipId, sessionId: sessionId,
      transactionId: transaction.transaction_id });
    if (known) {
      // The same id and other details is another transaction.
      const same = !!known.standingId &&
        this.canonical(known.transaction) === this.canonical(transaction);
      log.debug("Leaving SelfSignedSubject.take(). Already ran: " + same);
      return same ? out : null;
    }
    const issues = (): Json => asked.permits(Object.assign({}, run, {
      sessionId: sessionId, action: 'issue',
      approval: { operation: transaction.actions[0],
                  resource: transaction.identifier } }));
    const said = issues();
    if (said.refused) {
      log.debug("Leaving SelfSignedSubject.take(). Denied.");
      return { ok: false, refused: said.refused };
    }
    const request = {
      agentId: asked.agentId, relationshipId: row.relationshipId,
      sessionId: sessionId, audiences: row.audiences, scopes: row.scopes,
      transaction: transaction, approval: said.approvalKind,
      subject: said.principal, hostId: asked.hostId, risk: said.risk,
      refusal: (): Json => {
        const now = issues().refused;
        return now ? this.refuse(now.code, now.sentence) : null;
      }
    };
    // Asked first: a transaction that is not covered would be put to the
    // person by `settle()`. The one that covers it may be an older one of
    // the same delegation, given at another host.
    if (!await this.deps.standing().covering(request)) {
      log.debug("Leaving SelfSignedSubject.take(). Not covered.");
      return null;
    }
    const settled = await approvals.settle(request);
    log.debug("Leaving SelfSignedSubject.take(). " + settled.ok);
    return settled.ok === true ? out : settled;
  }

  // One text for one transaction, whatever order its members came in.
  private canonical(transaction: Json): string {
    log.debug("Entering SelfSignedSubject.canonical().");
    const t = transaction || {};
    const out = JSON.stringify([t.transaction_id, t.actions, t.identifier,
      Object.entries(t.details || {}).sort(function (x, y) {
        return x[0] < y[0] ? -1 : 1;
      }), t.payee, t.amount, t.currency]);
    log.debug("Leaving SelfSignedSubject.canonical().");
    return out;
  }
}

export = SelfSignedSubject;
