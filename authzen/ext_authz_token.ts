// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ext_authz_token.ts
//
// ---------------------------------------------------------------------------
// WHO A GATEWAY'S REQUEST IS FROM (#3257).
//
// The access token in the request says it, and nothing else does. A gateway
// that asks AuthZEN itself verifies the token and then names the subject. A
// gateway that asks by external authorization only hands the request over, so
// the token is verified here, as a resource server would: this realm's
// signature or its opaque record, an access token, not expired, from an
// issuer of the realm, addressed to the application the gateway stands for,
// and still standing (`common/token_standing.ts`).
//
// A TOKEN BOUND TO A KEY IS ONLY GOOD WITH THE KEY. A DPoP proof is held to
// the method and the URL of the request the gateway has, and a certificate
// binding to the certificate the gateway says its client showed. Where the
// gateway passes neither on, the token is refused.
//
// A PROOF IS NOT SPENT HERE. The server behind the gateway gets the same
// request, and checks the proof again. So this door remembers what it has
// seen apart from every other (`PROOF_SCOPE`): a proof is good once here, and
// is still good for the server.
//
// WHAT CANNOT BE READ IS SAID TO BE SO, and is a refusal of another kind: the
// gateway's client is told to try again, and not that its token is bad.
//
// WHOM THE QUESTION IS ABOUT (#3683). With an `act`, it is the agent that
// acts under the delegation the token was issued on: this realm's top-level
// `actor` claim, where the token carries one, and otherwise the current
// actor, the outermost `act.sub`. RFC 8693 section 4.1 lets a consumer
// consider "the token's top-level claims and the party identified as the
// current actor", and `actor` is a top-level claim. The two differ only
// where a gateway registered as an application stands in for the agent:
// the current actor is then the gateway's client, which holds no delegation,
// and the agent is `actor`. The gateway is still checked: the current actor
// has to be the client the token was issued to (`client_id`), and
// `agent_decision.ts` refuses a client that is neither the agent's own nor
// one the agent's application names in `oauthDownstreamDelegationActor`. A
// NESTED `act`
// IS NEVER READ: section 4.1 makes a prior actor informational only.
// Without an `act`, it is the agent the token names, the person, or the
// client.
//
// A library (rule 3). It registers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import AuthzenProperties = require('./properties');
import TokenParty = require('../common/token_party');
import TokenStanding = require('../common/token_standing');

type Json = any;

const { log } = helpers;

/** Who asks, or why nobody can be said to. */
interface Asker {
  // `token`: what was presented is refused. `none`: nothing was.
  // `unavailable`: it could not be established.
  refused?: 'none' | 'token' | 'unavailable';
  code?: string;
  why?: string;
  subject?: { type: string, id: string };
  // `context.sts_agent`, for an agent.
  agent?: Json;
  claims?: Json;
  // The approval behind the transaction the token names, and until when it
  // holds, in milliseconds.
  approval?: { id: string, goodUntil: number };
}

/** What the reader needs. */
interface TokenDeps {
  verify(token: string): Json;
  baseUrl(req: Json): string;
  currentRealm(): string;
  audienceNames(entry: Json, aud: Json): boolean;
  clientConfig(clientId: string): Json;
  oauth(): Json;
  mtls(): Json;
  thumbprint(pem: string): string;
  claim(options: Json): Promise<Json>;
  standing(claims: Json, realm: string): string;
  evidence(query: Json): Json;
}

const TRANSACTION = 'agent_transaction';

/**
 * Reads and judges the access token of a request a gateway asks about.
 */
class ExtAuthzToken {
  static readonly PROOF_SCOPE = 'ext-authz-proof';

  static readonly CODE_NONE = 'STS-AUTHZEN-0186';
  static readonly CODE_INVALID = 'STS-AUTHZEN-0187';
  static readonly CODE_AUDIENCE = 'STS-AUTHZEN-0188';
  static readonly CODE_STANDING = 'STS-AUTHZEN-0189';
  static readonly CODE_BINDING = 'STS-AUTHZEN-0190';
  static readonly CODE_UNREADABLE = 'STS-AUTHZEN-0191';
  static readonly CODE_UNVERIFIED = 'STS-AUTHZEN-0208';

  /**
   * Builds the reader over its dependencies.
   *
   * @param deps - what it reads by
   */
  constructor(private readonly deps: TokenDeps) {
    log.debug("Entering ExtAuthzToken.constructor().");
    log.debug("Leaving ExtAuthzToken.constructor().");
  }

  /**
   * The dependencies built from the real modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): TokenDeps {
    log.debug("Entering ExtAuthzToken.defaultDeps().");
    log.debug("Leaving ExtAuthzToken.defaultDeps().");
    return {
      verify: function (token: string): Json {
        return helpers.verifyOwnJws(token);
      },
      baseUrl: function (req: Json): string {
        return String(helpers.baseUrlOf(req) || '');
      },
      currentRealm: function (): string {
        return String(require('../common/realms').currentId());
      },
      audienceNames: function (entry: Json, aud: Json): boolean {
        return require('../common/applications')
          .audienceNamesEntry(entry, aud);
      },
      clientConfig: function (clientId: string): Json {
        return require('../common/applications').clientConfigOf(clientId);
      },
      oauth: function (): Json {
        return {
          jwt: require('../oauth-oidc/jwt_access_token'),
          opaque: require('../oauth-oidc/opaque_access_token'),
          dpop: require('../oauth-oidc/dpop'),
          sender: require('../oauth-oidc/sender_constraints')
        };
      },
      mtls: function (): Json {
        return require('../oauth-oidc/mtls');
      },
      thumbprint: function (pem: string): string {
        return String(require('../common/crypto')
          .certificateThumbprint(pem));
      },
      claim: function (options: Json): Promise<Json> {
        return require('../cluster/cluster_claims').claim(options);
      },
      standing: function (claims: Json, realm: string): string {
        return TokenStanding.refusal(claims, realm);
      },
      evidence: function (query: Json): Json {
        return require('../common/agent_approvals').evidence(query);
      }
    };
  }

  // One refusal.
  private static refuse(kind: 'none' | 'token' | 'unavailable', code: string,
                        why: string): Asker {
    log.debug("Entering ExtAuthzToken.refuse(). " + code);
    log.debug("Leaving ExtAuthzToken.refuse().");
    return { refused: kind, code: code, why: why };
  }

  /**
   * The token of a request, and how it was sent.
   *
   * @param headers - the request's headers, names in lower case
   * @returns the token, '' when there is none, and the scheme
   */
  static presented(headers: Record<string, string>):
      { token: string, scheme: string } {
    log.debug("Entering ExtAuthzToken.presented().");
    const found = /^(Bearer|DPoP) +([A-Za-z0-9\-._~+/]+=*) *$/i
      .exec(String(headers.authorization || ''));
    log.debug("Leaving ExtAuthzToken.presented(). " + !!found);
    return found ? { token: found[2], scheme: found[1].toLowerCase() }
      : { token: '', scheme: '' };
  }

  // The claims of a token of this realm, or null.
  // An unknown handle is counted for the gateway's address, as at every door.
  private claimsOf(token: string, req: Json, address: string):
      { claims: Json, opaque: boolean } {
    log.debug("Entering ExtAuthzToken.claimsOf().");
    let claims: Json = null;
    let opaque = false;
    if (token.indexOf('.') < 0) {
      const found = this.deps.oauth().opaque.resolve(token, req);
      claims = found && found.kind === 'active' ? found.claims : null;
      // Everybody behind a gateway has its address, so a miss is counted for
      // the address it says its client has as well, up to the gateway's own
      // limit. Nothing is refused for that but another miss, so a gateway
      // that says a wrong one locks nobody out.
      if (found && found.kind === 'unknown') {
        this.deps.oauth().opaque.noteMissFrom(address);
      }
      opaque = true;
    } else {
      try {
        claims = this.deps.verify(token);
      } catch (e) {
        log.debug("Caught in ExtAuthzToken.claimsOf(): " +
                  ((e && (e as Error).message) || e));
      }
    }
    log.debug("Leaving ExtAuthzToken.claimsOf(). " + !!claims);
    return { claims: claims, opaque: opaque };
  }

  /**
   * Judges the token of a request.
   *
   * @param req - the gateway's own request, for the realm's address
   * @param http - the request it asks about, its `scheme` and `host`
   * @param read - that request as `ExtAuthzRequest.read()` read it
   * @param certificate - the certificate the gateway's client showed, a PEM,
   *   or ''
   * @param application - the application's entry
   * @param address - the address the gateway says its client has, or ''
   * @returns who asks, or why that is refused
   */
  async read(req: Json, http: Json, read: Json, certificate: string,
             application: Json, address: string): Promise<Asker> {
    log.debug("Entering ExtAuthzToken.read().");
    const refuse = ExtAuthzToken.refuse;
    const { token, scheme } = ExtAuthzToken.presented(read.headers);
    if (!token) {
      log.debug("Leaving ExtAuthzToken.read(). None.");
      return refuse(read.headers.authorization === undefined ? 'none'
        : 'token', ExtAuthzToken.CODE_NONE, 'no bearer or DPoP token');
    }
    const { claims, opaque } = this.claimsOf(token, req, address);
    const jwt = this.deps.oauth().jwt;
    const now = Math.floor(Date.now() / 1000);
    let why = '';
    if (!claims) {
      why = 'not a live token of this realm';
    } else if (!opaque && !jwt.isAccessTokenType(jwt.typOf(token))) {
      why = 'not an access token';
    } else if (!(Number(claims.exp) > now) ||
               (claims.nbf !== undefined && !(Number(claims.nbf) <= now +
                 AuthzenProperties.SKEW_S))) {
      why = 'expired, or not good yet';
    } else if (!jwt.isHostedIssuer(claims.iss, this.deps.baseUrl(req))) {
      why = 'of an issuer that is not at this address';
    }
    if (why) {
      log.debug("Leaving ExtAuthzToken.read(). " + why);
      return refuse('token', ExtAuthzToken.CODE_INVALID, why);
    }
    if (!this.deps.audienceNames(application, claims.aud)) {
      log.debug("Leaving ExtAuthzToken.read(). Another audience.");
      return refuse('token', ExtAuthzToken.CODE_AUDIENCE,
                    'not addressed to the application');
    }
    // About somebody its issuer did not verify: in product, nobody asks.
    if (TokenStanding.unverifiedRefused(claims, this.deps.currentRealm())) {
      log.debug("Leaving ExtAuthzToken.read(). An unverified subject.");
      return refuse('token', ExtAuthzToken.CODE_UNVERIFIED,
                    'about somebody its issuer did not verify');
    }
    const standing = this.deps.standing(claims, this.deps.currentRealm());
    if (standing) {
      log.debug("Leaving ExtAuthzToken.read(). " + standing);
      return standing === 'unreadable'
        ? refuse('unavailable', ExtAuthzToken.CODE_UNREADABLE,
                 'whether the token stands could not be read')
        : refuse('token', ExtAuthzToken.CODE_STANDING,
                 'no longer standing (' + standing + ')');
    }
    const bound = await this.binding(http, read, claims, token, scheme,
                                     certificate);
    log.debug("Leaving ExtAuthzToken.read(). " + (bound || 'Read.'));
    return bound || this.approved(ExtAuthzToken.asker(claims));
  }

  // Holds a token to its key, and to what the realm asks of every token.
  private async binding(http: Json, read: Json, claims: Json, token: string,
      scheme: string, certificate: string): Promise<Asker | null> {
    log.debug("Entering ExtAuthzToken.binding().");
    const { dpop, sender } = this.deps.oauth();
    const mtls = this.deps.mtls();
    const refuse = function (why: string): Asker {
      log.debug("Entering refuse(). " + why);
      log.debug("Leaving refuse().");
      return ExtAuthzToken.refuse('token', ExtAuthzToken.CODE_BINDING, why);
    };
    const cnf = claims.cnf && typeof claims.cnf === 'object' ? claims.cnf
      : {};
    const jkt = String(dpop.jktOf(claims) || '');
    const thumbprint = String(mtls.boundThumbprintOf(claims) || '');
    const shown = certificate ? this.deps.thumbprint(certificate) : '';
    if (Object.keys(cnf).some(function (name) {
      return name !== 'jkt' && name !== 'x5t#S256';
    })) {
      log.debug("Leaving ExtAuthzToken.binding(). Another confirmation.");
      return refuse('bound in a way that is not known here');
    }
    if (thumbprint && thumbprint !== shown) {
      log.debug("Leaving ExtAuthzToken.binding(). Certificate.");
      return refuse('bound to a certificate the gateway did not pass on');
    }
    if ((scheme === 'dpop') !== !!jkt) {
      log.debug("Leaving ExtAuthzToken.binding(). Scheme.");
      return refuse('sent under the other scheme than it is bound by');
    }
    let proof: Json = null;
    if (jkt) {
      proof = dpop.verifyProof(read.headers.dpop, { htm: read.method,
        htu: String(http.scheme || '') + '://' + String(http.host || '') +
          read.path, accessToken: token, expectedJkt: jkt, peek: true });
      if (!proof.ok) {
        log.debug("Leaving ExtAuthzToken.binding(). The proof.");
        return refuse('a DPoP proof that is not good (' +
                      String(proof.errorCode || '') + ')');
      }
    }
    const clientId = String(claims.client_id || '');
    const config = this.deps.clientConfig(clientId) || {};
    const required = sender.accessTokenRefusal({
      where: 'the gateway',
      clientBound: sender.dpopBoundPublicClient(clientId,
        config.token_endpoint_auth_method),
      boundJkt: jkt, proofOk: !!proof, boundThumbprint: thumbprint,
      certificate: !!shown, certificateMatches: !!thumbprint,
      mtlsAvailable: true });
    if (required) {
      log.debug("Leaving ExtAuthzToken.binding(). Required.");
      return refuse('not bound to a key as the realm asks (' +
                    String(required.errorCode || '') + ')');
    }
    // Last, so that a proof that is refused for anything else is not used up.
    const spent = proof ? await this.deps.claim({
      scope: ExtAuthzToken.PROOF_SCOPE,
      value: jkt + ' ' + String(proof.claims.jti),
      ttlMs: (2 * Number(dpop.iatSkewSeconds()) +
              AuthzenProperties.EXT_AUTHZ_CLAIM_SLACK_S) * 1000 }) : null;
    log.debug("Leaving ExtAuthzToken.binding(). " + (!spent || spent.ok));
    return !spent || spent.ok === true ? null : (spent.reason === 'used'
      ? refuse('a DPoP proof that was used before')
      : ExtAuthzToken.refuse('unavailable', ExtAuthzToken.CODE_UNREADABLE,
          'whether the DPoP proof was used before could not be read'));
  }

  /**
   * Adds the scopes and audiences a person approved to the transaction a
   * token names. They are in the approval's hash, and the token writes them
   * another way. The transaction itself stays the token's, so the hash still
   * compares it. No approval adds nothing, and the decision then asks for one.
   *
   * @param asker - who asks
   * @returns the same, with the approval where there is one
   */
  approved(asker: Asker): Asker {
    log.debug("Entering ExtAuthzToken.approved().");
    const named = asker.agent;
    const found = named && named.transaction ? this.deps.evidence({
      agentId: asker.subject.id, relationshipId: named.delegation,
      sessionId: named.session,
      transactionId: named.transaction.transaction_id }) : null;
    if (found) {
      named.scopes = found.scopes;
      named.audiences = found.audiences;
      asker.approval = { id: String(found.approvalId),
                         goodUntil: Number(found.goodUntil) };
    }
    log.debug("Leaving ExtAuthzToken.approved(). " + !!found);
    return asker;
  }

  /**
   * Whom the question is about.
   *
   * @param claims - the token's claims, already judged
   * @returns the subject, and an agent's delegation, session and approved
   *   transaction
   */
  static asker(claims: Json): Asker {
    log.debug("Entering ExtAuthzToken.asker().");
    const act = claims.act;
    const current = act && typeof act === 'object' ? String(act.sub || '')
      : '';
    if (act !== undefined && !current) {
      log.debug("Leaving ExtAuthzToken.asker(). An act with nobody in it.");
      return ExtAuthzToken.refuse('token', ExtAuthzToken.CODE_INVALID,
                                  'an actor that is not named');
    }
    const actor = current ? ExtAuthzToken.decisionSubject(claims) : '';
    if (actor === null) {
      log.debug("Leaving ExtAuthzToken.asker(). Acted by another client.");
      return ExtAuthzToken.refuse('token', ExtAuthzToken.CODE_INVALID,
        'an agent that acts through a party that is not the token\'s ' +
        'client');
    }
    const agent = actor || String(claims.sts_agent || '') ||
      (claims.relationshipId ? String(claims.sub || '') : '');
    if (agent) {
      const named: Json = {};
      [['delegation', claims.relationshipId], ['session', claims.sessionId],
       ['client', claims.client_id]].forEach(function (one) {
        if (one[1]) {
          named[one[0]] = String(one[1]);
        }
      });
      const transaction = ExtAuthzToken.transactionOf(claims);
      if (transaction) {
        named.transaction = transaction;
      }
      log.debug("Leaving ExtAuthzToken.asker(). An agent.");
      return { subject: { type: 'agent', id: agent }, agent: named,
               claims: claims };
    }
    const party = TokenParty.of(claims);
    log.debug("Leaving ExtAuthzToken.asker(). " + party.kind);
    return party.kind && party.name ? { claims: claims, subject: {
      type: party.kind === 'person' ? 'user' : 'client', id: party.name } }
      : ExtAuthzToken.refuse('token', ExtAuthzToken.CODE_INVALID,
                             'about nobody of this realm');
  }

  /**
   * The agent an access decision about a token with an `act` is about
   * (#3683): its top-level `actor` claim where it names one, else the
   * current actor, the outermost `act.sub`. Where the two differ, the
   * current actor has to be the token's own client, by its client_id or its
   * `urn:sts:client:` form: a gateway registered as an application stands
   * in for the agent only as the client the token was issued to. Only the
   * outermost `act` is read (RFC 8693 section 4.1).
   *
   * @param claims - the token's claims, with an `act` naming a party
   * @returns the agent, or null where the current actor is another party
   */
  static decisionSubject(claims: Json): string | null {
    log.debug("Entering ExtAuthzToken.decisionSubject().");
    const current = String((claims.act && claims.act.sub) || '');
    const actor = typeof claims.actor === 'string' ? claims.actor.trim()
      : '';
    if (!actor || actor === current) {
      log.debug("Leaving ExtAuthzToken.decisionSubject(). The current " +
                "actor.");
      return current;
    }
    const client = String(claims.client_id || '');
    const presents = !!client &&
      (current === client || current === 'urn:sts:client:' + client);
    log.debug("Leaving ExtAuthzToken.decisionSubject(). " + presents);
    return presents ? actor : null;
  }

  /**
   * The one transaction a token was issued for.
   *
   * @param claims - the token's claims
   * @returns its `authorization_details` entry, or null when there is none or
   *   more than one
   */
  static transactionOf(claims: Json): Json {
    log.debug("Entering ExtAuthzToken.transactionOf().");
    const held = Array.isArray(claims.authorization_details)
      ? claims.authorization_details.filter(function (one: Json): boolean {
        return !!one && one.type === TRANSACTION;
      }) : [];
    log.debug("Leaving ExtAuthzToken.transactionOf(). " + held.length);
    return held.length === 1 ? held[0] : null;
  }
}

export = ExtAuthzToken;
