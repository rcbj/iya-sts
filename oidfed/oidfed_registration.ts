// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oidfed_registration.ts
//
// ===========================================================================
// A RELYING PARTY BECOMES A CLIENT THROUGH THE FEDERATION (OpenID Federation
// for OpenID Connect 1.1, section 12; #134, 2026-09-23).
//
// An OP in a federation registers clients it was never configured with,
// because a Trust Anchor it trusts vouches for them. Two ways:
//
//   AUTOMATIC (12.1)  the RP's first authentication request — at the
//                     authorization endpoint or the PAR endpoint — carries
//                     its Entity Identifier as client_id and proves it holds
//                     the RP's key: a SIGNED request object, or (PAR only) a
//                     private_key_jwt assertion. `wants()` says whether a
//                     request is one; `automatic()` resolves, verifies and
//                     registers, and the endpoint then carries on exactly as
//                     for any registered client.
//   EXPLICIT (12.2)   the RP POSTs its Entity Configuration (or a Trust Chain
//                     beginning with it) to /oidfed/register and is answered
//                     with a signed explicit-registration-response+jwt
//                     carrying the metadata it was registered with.
//
// rcbj's answer 5 on #132: BOTH MODES, AND ONLY THROUGH A CHAIN TO ONE OF THE
// REALM'S TRUST ANCHORS. That is how this sits beside product mode's refusal
// of an unknown client_id, and it is not an exception to it: the client is
// not unknown by the time any endpoint asks — it was registered, from
// metadata a Trust Anchor this realm's administrator configured vouches for,
// by a request proving possession of the key that metadata names. What
// product mode refuses is a client nobody registered; this one was
// registered, by the federation, for the life of its chain (12.3 —
// `applications.clientConfigOf()` answers "unknown" past it). No mode
// predicate: development and product do the same thing here, and a
// predicate that answered alike in both would be decoration.
//
// ---------------------------------------------------------------------------
// WHAT IS VERIFIED BEFORE ANYTHING IS WRITTEN.
//
//   * the RP's Trust Chain, to a configured anchor — walked (bounded, 18.1;
//     `trust_chain.ts`), or the one the request object's `trust_chain` header
//     presents, fully validated either way (12.1.1.1.2: "the OP MUST fully
//     verify the Trust Chain");
//   * its resolved `openid_relying_party` metadata, policy applied;
//   * the proof: the request object or assertion signed by a key of that
//     metadata (`jwks`, `jwks_uri`, or a `signed_jwks_uri` whose JWT verifies
//     against the RP's Federation Entity Keys as its superior attested
//     them), with `aud` this OP ALONE, `iss` (and `client_id`) the RP, no
//     `sub` on a request object (12.1.1.1: so it cannot be replayed as a
//     client assertion), a `jti` and an `exp`;
//   * then the metadata is held to every check an RFC 7591 registration is
//     (`oauth2.registerFederatedClient()`).
//
// A request object's `jti` is NOT spent here: the authorization endpoint's
// own JAR processing verifies the same object again, against the keys now
// registered, and spends it once there — so a replay is refused where every
// other replay is.
// ===========================================================================

import helpers = require('../common/helpers');
import realms = require('../common/realms');
import cacheRegistry = require('../common/cache_registry');
import loopSlices = require('../common/loop_slices');
import config = require('../common/config');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import InstanceSlot = require('../common/instance_slot');
import EntityStatement = require('./entity_statement');
import federationKeys = require('./federation_keys');
import HttpStatus = require('../common/http_status');

type Json = any;
type Req = any;

// Token endpoint methods that authenticate with a key the RP holds — the only
// kind Automatic Registration can use, since nothing was provisioned (12.1).
const ASYMMETRIC_METHODS = Object.freeze(['private_key_jwt',
  'self_signed_tls_client_auth', 'tls_client_auth']);
const SECRET_METHODS = Object.freeze(['client_secret_basic',
  'client_secret_post', 'client_secret_jwt']);
// Members of openid_relying_party metadata that are the FEDERATION's, not a
// client registration's, and are not stored on the client.
const FEDERATION_ONLY = Object.freeze(['client_registration_types',
  'signed_jwks_uri', 'organization_name', 'display_name', 'description',
  'keywords', 'information_uri', 'organization_uri']);
/**
 * The scheduler job that removes registrations that have ended.
 */
const EXPIRE_JOB = 'oidfed.registrations-expire';
// Ended registrations removed between two turns of the loop (#704).
import OidfedProperties = require('./properties');
const REMOVE_SLICE = OidfedProperties.REMOVE_SLICE;

// THE RELYING PARTIES THAT WERE REFUSED A MOMENT AGO, per realm, by client_id:
// until when, and the refusal itself where it is about the relying party and
// not about one request (its Trust Chain, walked for, did not resolve). Only
// one with an entry that nobody registered is held: such a client that goes on
// asking costs one resolution and one audit row in that time. A cache: per
// process, unpersisted, its expiry checked at the read.
const refusals = realms.map();
const refusalCount = cacheRegistry.register({
  name: 'oidfed.refusals',
  title: 'OpenID Federation relying parties refused',
  description: 'Relying parties whose automatic registration was refused a ' +
    'moment ago, so that one that keeps asking is not resolved and audited ' +
    'for each request.',
  owner: 'oidfed/oidfed_registration.ts',
  scope: 'realm',
  kind: 'cache',
  maxEntries: function (): number {
    return OidfedProperties.MAX_REFUSED;
  },
  bound: 'Enforced: ' + OidfedProperties.MAX_REFUSED + ' per realm, the ' +
    'oldest evicted first.',
  lifetime: function (): string {
    return (OidfedProperties.REFUSED_FOR_MS / 1000) + ' seconds.';
  },
  eject: cacheRegistry.realmMapEjector(realms, refusals,
    function (value: Json, key: unknown, now: number): boolean {
      return !value || Number(value.until) <= now;
    }),
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, refusals,
      function (value: Json, key: unknown): object {
        return { key: cacheRegistry.digestKey(key),
                 validUntil: Number(value && value.until) || 0 };
      });
  }
});

interface RegistrationDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  keys: typeof federationKeys;
  // Lazily: the entity, the authorization server, the application register,
  // the outbound requester, the audit log and the scheduler.
  oidfed: () => Json;
  oauth2: () => Json;
  applications: () => Json;
  fedHttp: () => Json;
  audit: () => Json;
  scheduler: () => Json;
  now: () => number;
}

interface Outcome {
  ok: boolean;
  code?: string;
  error?: string;
  description?: string;
  status?: number;
  [key: string]: Json;
}

/**
 * A relying party becoming a client through the federation (OpenID Federation
 * for OpenID Connect 1.1, section 12): automatic registration at the
 * authorization and PAR endpoints, and explicit registration.
 */
class OidfedRegistration {
  /**
   * See the module's `EXPIRE_JOB`.
   */
  static readonly EXPIRE_JOB = EXPIRE_JOB;

  /**
   * Builds an instance over what it depends on.
   *
   * @param deps - settings, the error-code table, the federation keys, the
   * lazily loaded entity, authorization server, application register, outbound
   * requester, audit log and scheduler, and a clock
   */
  constructor(private readonly deps: RegistrationDeps) {
    deps.log.debug("Entering OidfedRegistration.constructor().");
    deps.log.debug("Leaving OidfedRegistration.constructor().");
  }

  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): RegistrationDeps {
    helpers.log.debug("Entering OidfedRegistration.defaultDeps().");
    helpers.log.debug("Leaving OidfedRegistration.defaultDeps().");
    return {
      log: helpers.log, config: config, errorCodes: errorCodes,
      keys: federationKeys,
      oidfed: function (): Json {
        return require('./oidfed');
      },
      oauth2: function (): Json {
        return require('../oauth-oidc/oauth2');
      },
      applications: function (): Json {
        return require('../common/applications');
      },
      fedHttp: function (): Json {
        return require('../federation/federation_http');
      },
      audit: function (): Json {
        return require('../common/audit');
      },
      scheduler: function (): Json {
        return require('../cluster/scheduler');
      },
      now: function (): number {
        return Date.now();
      }
    };
  }

  private nowSec(): number {
    this.deps.log.debug("Entering OidfedRegistration.nowSec().");
    this.deps.log.debug("Leaving OidfedRegistration.nowSec().");
    return Math.floor(this.deps.now() / 1000);
  }

  private refuse(code: string, error: string, description: string,
                 status?: number): Outcome {
    this.deps.log.debug("Entering OidfedRegistration.refuse(). " + code);
    this.deps.log.debug("Leaving OidfedRegistration.refuse().");
    return { ok: false, code: code, error: error, description: description,
             status: status || HttpStatus.BAD_REQUEST };
  }

  private types(): string[] {
    this.deps.log.debug("Entering OidfedRegistration.types().");
    this.deps.log.debug("Leaving OidfedRegistration.types().");
    return this.deps.oidfed().registrationTypes();
  }

  // -------------------------------------------------------------------------
  // IS THIS A REQUEST TO REGISTER AUTOMATICALLY? (12.1.1.1.2: "the incoming
  // Client ID is a valid URL, and the OP does not have the Client ID
  // registered") — and the realm accepts automatic registration. A
  // registration that has ended is no registration (12.3), so the same
  // client registers again.
  //
  // AN ENTRY IS NOT A REGISTRATION (#3426). One nobody registered — a
  // withdrawn registration, or in development a client_id a request named —
  // registers when the request carries a proof to register with; without one
  // it is answered as any client with no registration is. An entry an
  // administrator, an LDAP client or the seeding registered is never this
  // client's to replace.
  // -------------------------------------------------------------------------
  /**
   * Answers whether a request is one to register automatically (12.1.1.1.2):
   * the client_id is a URL this OP has no live registration for, and the realm
   * accepts automatic registration. A client_id with an entry nobody
   * registered needs a proof in the request as well.
   *
   * @param req - the request
   * @param clientId - the request's client_id
   * @param proof - `request` or `clientAssertion`, as for `automatic()`
   * @returns true when it should register automatically
   */
  wants(req: Req, clientId: Json, proof?: Json): boolean {
    const { log, applications } = this.deps;
    log.debug("Entering OidfedRegistration.wants().");
    let out = false;
    if (typeof clientId === 'string' &&
        EntityStatement.isEntityId(clientId) &&
        this.types().indexOf('automatic') >= 0) {
      const standing = applications().federationStandingOf(clientId);
      out = standing === 'absent' || (standing === 'unregistered' &&
        !!(proof && (proof.request || proof.clientAssertion)));
    }
    log.debug("Leaving OidfedRegistration.wants(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE RP, RESOLVED: its Trust Chain to one of this realm's anchors — the
  // one presented (validated in full), or walked for — and its resolved
  // openid_relying_party metadata. `configuration` is an Explicit
  // Registration's body, which the walk starts from; `audience` the OP it
  // must name.
  // -------------------------------------------------------------------------
  /**
   * Resolves a relying party: its Trust Chain to one of this realm's anchors
   * (the one presented, validated in full, or walked for) and its resolved
   * `openid_relying_party` metadata.
   *
   * @param req - the request
   * @param clientId - the relying party's Entity Identifier
   * @param presented - a Trust Chain the request presented, if any
   * @param configuration - an Explicit Registration's Entity Configuration, the
   * walk's start
   * @param audience - the OP that configuration must name
   * @returns a promise of `{ ok, resolved, rp }`, or of a refusal
   */
  async resolveRp(req: Req, clientId: string, presented: Json,
                  configuration?: string, audience?: string): Promise<Outcome> {
    const { log, oidfed } = this.deps;
    log.debug("Entering OidfedRegistration.resolveRp(). " + clientId);
    const anchors = oidfed().anchors(req);
    const tc = oidfed().chainResolver(req, true);
    let resolved: Json;
    if (Array.isArray(presented)) {
      resolved = tc.validate(presented, anchors, { audience: audience });
      if (resolved.ok && resolved.subject !== clientId) {
        log.debug("Leaving OidfedRegistration.resolveRp(). Somebody " +
                  "else's chain.");
        return this.refuse('STS-OIDFED-0053', 'invalid_trust_chain', 'the ' +
                           'presented Trust Chain is about ' +
                           resolved.subject + ', not ' + clientId + '.');
      }
    } else {
      resolved = await tc.resolve(clientId, anchors,
        { configuration: configuration, audience: audience });
    }
    if (!resolved.ok) {
      // Connect 1.1's two trust errors: no chain reaches a Trust Anchor this
      // OP is configured with — `missing_trust_anchor` — or one that does is
      // not valid — `invalid_trust_chain`.
      const code = String(resolved.code || 'STS-OIDFED-0027');
      const noAnchor = code === 'STS-OIDFED-0022' ||
                       code === 'STS-OIDFED-0027' ||
                       code === 'STS-OIDFED-0028';
      log.debug("Leaving OidfedRegistration.resolveRp(). " + resolved.why);
      return this.refuse(code, noAnchor ? 'missing_trust_anchor'
                         : String(resolved.error || 'invalid_trust_chain'),
                         String(resolved.why));
    }
    const rp = (resolved.metadata || {}).openid_relying_party;
    if (!rp || typeof rp !== 'object') {
      log.debug("Leaving OidfedRegistration.resolveRp(). Not an RP.");
      return this.refuse('STS-OIDFED-0052', 'invalid_metadata', clientId +
                         ' resolves with no openid_relying_party metadata ' +
                         '(Connect 1.1, 5.1.1).');
    }
    log.debug("Leaving OidfedRegistration.resolveRp(). Through " +
              resolved.anchor);
    return { ok: true, resolved: resolved, rp: rp };
  }

  // -------------------------------------------------------------------------
  // THE RP'S KEYS FOR ITS PROTOCOL ROLE (5.2.1): `jwks` by value; or a
  // `signed_jwks_uri` whose jwk-set+jwt verifies against the RP's Federation
  // Entity Keys AS ITS SUPERIOR ATTESTED THEM (the Subordinate Statement's
  // `jwks`, chain[1]); or a `jwks_uri`, fetched when a key is needed as any
  // registered client's is. `{ ok, jwks }` or `{ ok, jwksUri }`.
  // -------------------------------------------------------------------------
  /**
   * Answers the relying party's keys for its protocol role (5.2.1): `jwks` by
   * value, a `signed_jwks_uri` verified against its Federation Entity Keys as
   * its superior attested them, or a `jwks_uri`.
   *
   * @param rp - the resolved metadata
   * @param resolved - the resolved chain
   * @param clientId - the relying party's Entity Identifier
   * @returns a promise of `{ ok, jwks }` or `{ ok, jwksUri }`, or of a refusal
   */
  async rpKeys(rp: Json, resolved: Json, clientId: string): Promise<Outcome> {
    const { log, fedHttp, config } = this.deps;
    log.debug("Entering OidfedRegistration.rpKeys().");
    if (rp.jwks) {
      const problem = EntityStatement.jwksProblem(rp.jwks);
      log.debug("Leaving OidfedRegistration.rpKeys(). jwks: " +
                (problem || 'fine'));
      return problem ? this.refuse('STS-OIDFED-0052', 'invalid_metadata',
                                   'openid_relying_party.jwks ' + problem +
                                   '.')
                     : { ok: true, jwks: rp.jwks };
    }
    if (rp.signed_jwks_uri) {
      if (!EntityStatement.isEndpointUrl(rp.signed_jwks_uri)) {
        log.debug("Leaving OidfedRegistration.rpKeys(). Not https.");
        return this.refuse('STS-OIDFED-0052', 'invalid_metadata',
                           'signed_jwks_uri is not an https URL (5.2.1).');
      }
      const got = await fedHttp().fetchPublished(rp.signed_jwks_uri, {
        accept: 'application/jwk-set+jwt',
        timeoutMs: Number(config.value('oidfed.fetchTimeoutMs')),
        maxBytes: Number(config.value('oidfed.fetchMaxBytes')) });
      const chain = resolved.chain || [];
      const federationJwks = (chain[1] || chain[0] || {}).jwks;
      const verified = got.ok && got.status === HttpStatus.OK
        ? EntityStatement.verify(String(got.body || '').trim(),
                                 federationJwks, EntityStatement.TYP.JWK_SET)
        : { ok: false, why: 'it answered ' + got.status + ' ' + got.why };
      if (!verified.ok || verified.claims.iss !== clientId ||
          !Array.isArray(verified.claims.keys)) {
        log.debug("Leaving OidfedRegistration.rpKeys(). signed_jwks_uri.");
        return this.refuse('STS-OIDFED-0052', 'invalid_metadata',
                           'the signed_jwks_uri did not yield a JWK Set ' +
                           'signed by ' + clientId + ': ' +
                           (verified.why || 'wrong issuer'));
      }
      const jwks = { keys: verified.claims.keys };
      const problem = EntityStatement.jwksProblem(jwks);
      log.debug("Leaving OidfedRegistration.rpKeys(). signed_jwks_uri: " +
                (problem || 'fine'));
      return problem ? this.refuse('STS-OIDFED-0052', 'invalid_metadata',
                                   'the signed JWK Set ' + problem + '.')
                     : { ok: true, jwks: jwks };
    }
    if (rp.jwks_uri && EntityStatement.isEndpointUrl(rp.jwks_uri)) {
      log.debug("Leaving OidfedRegistration.rpKeys(). jwks_uri.");
      return { ok: true, jwksUri: String(rp.jwks_uri) };
    }
    log.debug("Leaving OidfedRegistration.rpKeys(). None.");
    return this.refuse('STS-OIDFED-0052', 'invalid_metadata', clientId +
                       ' publishes no keys for its relying party role — no ' +
                       'jwks, signed_jwks_uri or jwks_uri — so it cannot ' +
                       'prove a request is its own (12.1).');
  }

  // The keys of `keys` a JWT may be verified with: a jwks as given, or a
  // jwks_uri fetched through the outbound policy.
  private async candidateKeys(keys: Json): Promise<Json[]> {
    const { log, fedHttp, config } = this.deps;
    log.debug("Entering OidfedRegistration.candidateKeys().");
    if (keys.jwks) {
      log.debug("Leaving OidfedRegistration.candidateKeys(). Given.");
      return keys.jwks.keys || [];
    }
    const got = await fedHttp().fetchPublished(keys.jwksUri, {
      accept: 'application/json',
      timeoutMs: Number(config.value('oidfed.fetchTimeoutMs')),
      maxBytes: Number(config.value('oidfed.fetchMaxBytes')) });
    let out: Json[] = [];
    try {
      out = got.ok ? (JSON.parse(got.body.toString('utf8')).keys || []) : [];
    } catch (e: any) {
      log.debug("Caught in OidfedRegistration.candidateKeys(): " +
                ((e && e.message) || e));
      out = [];
    }
    if (!Array.isArray(out) || out.length > OidfedProperties.MAX_JWKS_KEYS) {
      log.debug("Leaving OidfedRegistration.candidateKeys(). Not a JWK Set " +
                "of a size to try.");
      return [];
    }
    log.debug("Leaving OidfedRegistration.candidateKeys(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // WHAT A PROOF'S CLAIMS MUST SAY (12.1.1.1, 12.1.1.2), or '' when they say
  // it. A STATIC utility, because it is asked twice: by verifyProof() when a
  // relying party registers, and by `oauth-oidc/request_object.ts` on EVERY
  // later request object from a relying party registered automatically
  // (#187) — the section lists these claims for the request object itself,
  // not for the first one, and the OpenID conformance suite's joined-OP plan
  // sent a second request with no `jti`, no `exp`, a `sub` and more, each of
  // which was accepted because the client was already registered.
  // -------------------------------------------------------------------------
  /**
   * This OP's Entity Identifier, as a registration proof or request must
   * name it: only where it is one of this service's own names
   * (`helpers.ownAudiences()`), since an unpinned one is read off the
   * request's host; '' otherwise, which no `aud` names.
   *
   * @param req - the registration's request
   * @returns the Entity Identifier, or ''
   */
  private ownOpId(req: Req): string {
    const { log, oidfed } = this.deps;
    log.debug("Entering OidfedRegistration.ownOpId().");
    const id = String(oidfed().entityId(req) || '');
    const own = helpers.ownAudiences(req, [id]);
    const out = own.ok && own.audiences.length ? id : '';
    log.debug("Leaving OidfedRegistration.ownOpId(). " + (out ? 'Own.' :
              'Not an own name.'));
    return out;
  }

  /**
   * Checks the claims of a registration proof (12.1.1.1, 12.1.1.2): audienced
   * to this OP alone, issued by the relying party, with a `jti` and an `exp`; a
   * request object names the RP as client_id and carries no `sub`, an
   * assertion's `sub` is the RP.
   *
   * @param c - the proof's claims
   * @param kind - `request` or `assertion`
   * @param clientId - the relying party's Entity Identifier
   * @param opId - this OP's Entity Identifier
   * @param nowSec - the time now, in seconds
   * @param skewS - the leeway, in seconds
   * @returns the problem, or '' when there is none
   */
  static proofClaimsProblem(c: Json, kind: string, clientId: string,
                            opId: string, nowSec: number,
                            skewS: number): string {
    helpers.log.debug("Entering OidfedRegistration.proofClaimsProblem().");
    const claims = c || {};
    const aud = Array.isArray(claims.aud) && claims.aud.length === 1
      ? claims.aud[0] : claims.aud;
    let problem = '';
    if (aud !== opId) {
      problem = 'aud must be ' + opId + ' and nothing else';
    } else if (claims.iss !== clientId) {
      problem = 'iss must be ' + clientId;
    } else if (kind === 'request' && claims.client_id !== clientId) {
      problem = 'client_id must be ' + clientId;
    } else if (kind === 'request' && claims.sub !== undefined) {
      problem = 'a request object carries no sub (12.1.1.1)';
    } else if (kind === 'assertion' && claims.sub !== clientId) {
      problem = 'sub must be ' + clientId;
    } else if (typeof claims.jti !== 'string' || !claims.jti) {
      problem = 'it has no jti';
    } else if (!Number.isFinite(claims.exp) || claims.exp <= nowSec - skewS) {
      problem = 'it has no exp, or it has passed';
    }
    helpers.log.debug("Leaving OidfedRegistration.proofClaimsProblem(). " +
                      (problem || 'none'));
    return problem;
  }

  // -------------------------------------------------------------------------
  // THE PROOF (12.1.1.1, 12.1.1.2): a request object (`kind` 'request') or a
  // private_key_jwt client assertion (`kind` 'assertion') signed by one of
  // the RP's keys, audienced to THIS OP ALONE, issued by the RP, with a
  // `jti` and an `exp`. A request object names the RP as client_id and
  // carries no `sub`; an assertion's `sub` is the RP.
  // -------------------------------------------------------------------------
  /**
   * Verifies a registration proof, a request object or a `private_key_jwt`
   * assertion, against the relying party's keys, then its claims.
   *
   * @param jwt - the proof
   * @param kind - `request` or `assertion`
   * @param keys - the relying party's keys
   * @param clientId - the relying party's Entity Identifier
   * @param opId - this OP's Entity Identifier
   * @returns a promise of `{ ok, claims }`, or of a refusal
   */
  async verifyProof(jwt: string, kind: string, keys: Json, clientId: string,
                    opId: string): Promise<Outcome> {
    const { log, config } = this.deps;
    log.debug("Entering OidfedRegistration.verifyProof(). " + kind);
    const read = EntityStatement.decode(jwt);
    if (!read.ok) {
      log.debug("Leaving OidfedRegistration.verifyProof(). Unreadable.");
      return this.refuse('STS-OIDFED-0054', 'invalid_request', 'the ' + kind +
                         ' is not a signed JWT.');
    }
    const accepted = EntityStatement.acceptedAlgorithms();
    const alg = read.header.alg;
    if (accepted.indexOf(alg) < 0) {
      log.debug("Leaving OidfedRegistration.verifyProof(). Symmetric.");
      return this.refuse('STS-OIDFED-0054', 'invalid_request', 'the ' + kind +
                         ' must be signed with an asymmetric algorithm: ' +
                         'nothing was provisioned to share a secret (12.1).');
    }
    const candidates = (await this.candidateKeys(keys))
      .filter(function (k: Json): boolean {
        return !read.header.kid || k.kid === read.header.kid;
      });
    let verified = false;
    for (let i = 0; i < candidates.length && !verified; i++) {
      try {
        stsCrypto.verifyCompactJws(jwt, candidates[i],
                                   { algorithms: [alg] });
        verified = true;
      } catch (e: any) {
        log.debug("Caught in OidfedRegistration.verifyProof(): " +
                  ((e && e.message) || e));
      }
    }
    if (!verified) {
      log.debug("Leaving OidfedRegistration.verifyProof(). Not the RP's.");
      return this.refuse('STS-OIDFED-0054', 'invalid_request', 'the ' + kind +
                         ' is not signed by a key ' + clientId + ' publishes ' +
                         'for its relying party role (12.1.1.1.2).');
    }
    const c = read.claims;
    const problem = OidfedRegistration.proofClaimsProblem(c, kind, clientId,
      opId, this.nowSec(),
      Math.max(0, Number(config.value('oidfed.clockSkewS'))));
    if (problem) {
      log.debug("Leaving OidfedRegistration.verifyProof(). " + problem);
      return this.refuse('STS-OIDFED-0054', 'invalid_request', 'the ' + kind +
                         ': ' + problem + ' (12.1.1).');
    }
    log.debug("Leaving OidfedRegistration.verifyProof(). Verified.");
    return { ok: true, claims: c };
  }

  // The RP's resolved metadata as a registration: the federation-only members
  // taken off, the keys as resolved, and the token endpoint method checked —
  // automatic registration authenticates with a key or not at all (12.1).
  /**
   * Turns the relying party's resolved metadata into a registration: the
   * federation-only members removed, the keys as resolved, and the token
   * endpoint method checked.
   *
   * @param rp - the resolved metadata
   * @param keys - the resolved keys
   * @param type - `automatic` or `explicit`
   * @returns `{ ok, doc }`, the registration, or a refusal
   */
  registrationOf(rp: Json, keys: Json, type: string): Outcome {
    const { log } = this.deps;
    log.debug("Entering OidfedRegistration.registrationOf(). " + type);
    const doc: Json = {};
    Object.keys(rp).forEach(function (k: string): void {
      if (FEDERATION_ONLY.indexOf(k) < 0 && k.indexOf('#') < 0) {
        doc[k] = rp[k];
      }
    });
    delete doc.jwks;
    delete doc.jwks_uri;
    if (keys.jwks) {
      doc.jwks = keys.jwks;
    } else if (keys.jwksUri) {
      doc.jwks_uri = keys.jwksUri;
    }
    const method = doc.token_endpoint_auth_method;
    if (!method) {
      doc.token_endpoint_auth_method = 'private_key_jwt';
    } else if (type === 'automatic' &&
               ASYMMETRIC_METHODS.indexOf(String(method)) < 0) {
      log.debug("Leaving OidfedRegistration.registrationOf(). A secret.");
      return this.refuse('STS-OIDFED-0055', 'invalid_client_metadata',
                         'automatic registration provisions nothing, so the ' +
                         'relying party authenticates with its key: ' +
                         ASYMMETRIC_METHODS.join(', ') + ' — not ' + method +
                         ' (12.1, 12.1.4).');
    }
    log.debug("Leaving OidfedRegistration.registrationOf().");
    return { ok: true, doc: doc };
  }

  // When the registration ends (12.3): the chain's expiry, or
  // oidfed.registrationLifetimeS from now if that comes first.
  private expiryOf(resolved: Json): number {
    const { log, config } = this.deps;
    log.debug("Entering OidfedRegistration.expiryOf().");
    const cap = this.nowSec() + Math.max(60, Number(config.value(
      'oidfed.registrationLifetimeS')));
    log.debug("Leaving OidfedRegistration.expiryOf().");
    return Math.min(Number(resolved.exp), cap);
  }

  private audited(action: string, clientId: string, summary: string,
                  errorCode?: string): void {
    const { log } = this.deps;
    log.debug("Entering OidfedRegistration.audited(). " + action);
    try {
      this.deps.audit().record({
        category: 'application', action: action, actor: clientId,
        target: clientId, outcome: errorCode ? 'refused' : 'success',
        errorCode: errorCode || '', summary: summary });
    } catch (e: any) {
      log.debug("Caught in OidfedRegistration.audited(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving OidfedRegistration.audited().");
  }

  // A refusal of an automatic registration: its audit row, once in a while
  // for one relying party, and where `kept` is given, what the next request
  // is answered without resolving.
  private refused(clientId: string, summary: string, code: string,
                  kept?: Outcome): void {
    const { log } = this.deps;
    log.debug("Entering OidfedRegistration.refused(). " + code);
    if (this.deps.applications().federationStandingOf(clientId) !==
        'unregistered') {
      this.audited('oidfed.registration-refused', clientId, summary, code);
      log.debug("Leaving OidfedRegistration.refused(). Not held.");
      return;
    }
    const at = this.deps.now();
    const held: Json = refusals.get(clientId);
    const live = held && Number(held.until) > at;
    if (!live) {
      this.audited('oidfed.registration-refused', clientId, summary, code);
      cacheRegistry.makeRoom(refusals, OidfedProperties.MAX_REFUSED, {
        counter: refusalCount, expired: function (v: Json): boolean {
          return !v || Number(v.until) <= at;
        } });
    }
    if (!live || (kept && !held.outcome)) {
      refusals.set(clientId, {
        until: live ? held.until : at + OidfedProperties.REFUSED_FOR_MS,
        outcome: kept || null });
    }
    log.debug("Leaving OidfedRegistration.refused(). " +
              (live ? 'Counted.' : 'Recorded.'));
  }

  // -------------------------------------------------------------------------
  // AUTOMATIC REGISTRATION (12.1). `proof.request` a request object, or
  // `proof.clientAssertion` a private_key_jwt (PAR only). Resolves, verifies
  // the proof, and registers; `{ ok }` or a refusal the endpoint answers
  // without redirecting.
  // -------------------------------------------------------------------------
  /**
   * Registers a relying party automatically (12.1): resolves it, verifies the
   * proof and registers it.
   *
   * @param req - the request
   * @param clientId - the relying party's Entity Identifier
   * @param proof - `request` (a request object) or `clientAssertion` (a
   * `private_key_jwt`, PAR only)
   * @returns a promise of `{ ok }`, or of a refusal the endpoint answers
   * without redirecting
   */
  async automatic(req: Req, clientId: string, proof: Json): Promise<Outcome> {
    const { log, oauth2 } = this.deps;
    log.debug("Entering OidfedRegistration.automatic(). " + clientId);
    const p = proof || {};
    const jwt = p.request ? String(p.request) : String(p.clientAssertion || '');
    const kind = p.request ? 'request' : 'assertion';
    if (!jwt) {
      this.refused(clientId, 'automatic registration without a proof',
                   'STS-OIDFED-0054');
      log.debug("Leaving OidfedRegistration.automatic(). No proof.");
      return this.refuse('STS-OIDFED-0054', 'invalid_request', clientId +
                         ' is not registered here, and an automatic ' +
                         'registration proves the relying party holds its ' +
                         'key: a signed request object, or at the PAR ' +
                         'endpoint a private_key_jwt client assertion ' +
                         '(OpenID Federation for OpenID Connect 1.1, 12.1.1).');
    }
    const header = EntityStatement.decode(jwt).header || {};
    const presented = kind === 'request' && Array.isArray(header.trust_chain)
      ? header.trust_chain : null;
    const held: Json = presented ? null : refusals.get(clientId);
    if (held && held.outcome && Number(held.until) > this.deps.now()) {
      log.debug("Leaving OidfedRegistration.automatic(). Refused a moment " +
                "ago.");
      return held.outcome;
    }
    const rp = await this.resolveRp(req, clientId, presented);
    if (!rp.ok) {
      this.refused(clientId, String(rp.description), String(rp.code),
                   presented ? undefined : rp);
      log.debug("Leaving OidfedRegistration.automatic(). Not resolved.");
      return rp;
    }
    const keys = await this.rpKeys(rp.rp, rp.resolved, clientId);
    if (!keys.ok) {
      this.refused(clientId, String(keys.description), String(keys.code));
      log.debug("Leaving OidfedRegistration.automatic(). No keys.");
      return keys;
    }
    const opId = this.ownOpId(req);
    const checked = await this.verifyProof(jwt, kind, keys, clientId, opId);
    if (!checked.ok) {
      this.refused(clientId, String(checked.description),
                   String(checked.code));
      log.debug("Leaving OidfedRegistration.automatic(). The proof.");
      return checked;
    }
    const registration = this.registrationOf(rp.rp, keys, 'automatic');
    if (!registration.ok) {
      this.refused(clientId, String(registration.description),
                   String(registration.code));
      log.debug("Leaving OidfedRegistration.automatic(). The metadata.");
      return registration;
    }
    const expiresAt = this.expiryOf(rp.resolved);
    const stored = await oauth2().registerFederatedClient(req, clientId,
      registration.doc, { type: 'automatic', expiresAt: expiresAt,
                          trustAnchor: rp.resolved.anchor });
    if (!stored.ok) {
      this.refused(clientId, String(stored.description),
                   String(stored.code));
      log.debug("Leaving OidfedRegistration.automatic(). Refused.");
      return this.refuse(String(stored.code), String(stored.error),
                         String(stored.description),
                         Number(stored.status) || undefined);
    }
    refusals.delete(clientId);
    this.audited('oidfed.registered', clientId, clientId + ' registered ' +
                 'automatically through ' + rp.resolved.anchor + ' until ' +
                 new Date(expiresAt * 1000).toISOString());
    log.debug("Leaving OidfedRegistration.automatic(). Registered.");
    return { ok: true, expiresAt: expiresAt, anchor: rp.resolved.anchor };
  }

  // -------------------------------------------------------------------------
  // EXPLICIT REGISTRATION (12.2). `contentType` and the raw `body` of the
  // POST: an Entity Configuration (application/entity-statement+jwt), or a
  // Trust Chain beginning with it (application/trust-chain+json). Answers
  // `{ ok, jwt }` — the explicit-registration-response+jwt — or a refusal in
  // section 8.9's and RFC 7591's vocabulary.
  // -------------------------------------------------------------------------
  /**
   * Registers a relying party explicitly (12.2) from the body of a POST: an
   * Entity Configuration, or a Trust Chain beginning with one.
   *
   * @param req - the request
   * @param contentType - `application/entity-statement+jwt` or
   * `application/trust-chain+json`
   * @param body - the raw body
   * @returns a promise of `{ ok, jwt }` (the explicit registration response),
   * or of a refusal in section 8.9's and RFC 7591's vocabulary
   */
  async explicit(req: Req, contentType: string, body: string):
      Promise<Outcome> {
    const { log, oidfed, oauth2, keys } = this.deps;
    log.debug("Entering OidfedRegistration.explicit().");
    if (this.types().indexOf('explicit') < 0) {
      log.debug("Leaving OidfedRegistration.explicit(). Not offered.");
      return this.refuse('STS-OIDFED-0056', 'invalid_request', 'this realm ' +
                         'does not accept Explicit Registration ' +
                         '(oidfed.clientRegistrationTypes).',
                           HttpStatus.NOT_FOUND);
    }
    const type = String(contentType || '').split(';')[0].trim()
      .toLowerCase();
    let configuration = '';
    let chainBody: Json = null;
    if (type === 'application/entity-statement+jwt') {
      configuration = String(body || '').trim();
    } else if (type === 'application/trust-chain+json') {
      try {
        chainBody = JSON.parse(String(body || ''));
      } catch (e: any) {
        log.debug("Caught in OidfedRegistration.explicit(): " +
                  ((e && e.message) || e));
        chainBody = null;
      }
      if (!Array.isArray(chainBody) || typeof chainBody[0] !== 'string') {
        log.debug("Leaving OidfedRegistration.explicit(). Not a chain.");
        return this.refuse('STS-OIDFED-0056', 'invalid_request', 'an ' +
                           'application/trust-chain+json body is a JSON ' +
                           'array of Entity Statements (12.2.1).');
      }
      configuration = chainBody[0];
    } else {
      log.debug("Leaving OidfedRegistration.explicit(). Media type.");
      return this.refuse('STS-OIDFED-0056', 'invalid_request', 'an Explicit ' +
                         'Registration request is application/entity-' +
                         'statement+jwt or application/trust-chain+json ' +
                         '(12.2.1), not "' + type + '".');
    }
    const read = EntityStatement.decode(configuration);
    if (!read.ok || read.header.typ !== EntityStatement.TYP.ENTITY_STATEMENT ||
        read.claims.iss !== read.claims.sub ||
        !EntityStatement.isEntityId(read.claims.iss)) {
      log.debug("Leaving OidfedRegistration.explicit(). Not a " +
                "configuration.");
      return this.refuse('STS-OIDFED-0056', 'invalid_request', 'the request ' +
                         'is not the relying party\'s Entity Configuration ' +
                         '(12.2.1).');
    }
    const clientId = read.claims.iss;
    const opId = this.ownOpId(req);
    if (!Array.isArray(read.claims.authority_hints) ||
        !read.claims.metadata || !read.claims.metadata.openid_relying_party) {
      log.debug("Leaving OidfedRegistration.explicit(). Claims missing.");
      return this.refuse('STS-OIDFED-0056', 'invalid_request', 'an Explicit ' +
                         'Registration request carries authority_hints and ' +
                         'openid_relying_party metadata (12.2.1).');
    }
    // The chain: the body's; or the request's own configuration followed by
    // the superiors' statements of its trust_chain header (12.2.2 — the
    // header establishes the PATH, and what is registered is the request
    // itself, whose `aud` names this OP); or walked from its
    // authority_hints. Validated against the realm's anchors in each case,
    // with the configuration's `aud` held to this OP.
    let presented: Json = null;
    if (chainBody) {
      presented = chainBody;
    } else if (Array.isArray(read.header.trust_chain) &&
               read.header.trust_chain.length > 1) {
      presented = [configuration].concat(read.header.trust_chain.slice(1));
    }
    const rp = await this.resolveRp(req, clientId, presented,
      presented ? undefined : configuration, opId);
    if (!rp.ok) {
      this.audited('oidfed.registration-refused', clientId, String(
        rp.description), rp.code);
      log.debug("Leaving OidfedRegistration.explicit(). Not resolved.");
      return rp;
    }
    // The peer chain, when given, must begin at THIS OP and end at the same
    // anchor (12.2.2).
    if (Array.isArray(read.header.peer_trust_chain)) {
      const peer = oidfed().chainResolver(req, true).validate(
        read.header.peer_trust_chain, oidfed().anchors(req));
      if (!peer.ok || peer.subject !== opId ||
          peer.anchor !== rp.resolved.anchor) {
        log.debug("Leaving OidfedRegistration.explicit(). The peer chain.");
        return this.refuse('STS-OIDFED-0053', 'invalid_trust_chain', 'the ' +
                           'peer_trust_chain must begin at ' + opId + ' and ' +
                           'end at ' + rp.resolved.anchor + ' (12.2.2).');
      }
    }
    const rpKeys = await this.rpKeys(rp.rp, rp.resolved, clientId);
    if (!rpKeys.ok) {
      log.debug("Leaving OidfedRegistration.explicit(). No keys.");
      return rpKeys;
    }
    const registration = this.registrationOf(rp.rp, rpKeys, 'explicit');
    if (!registration.ok) {
      log.debug("Leaving OidfedRegistration.explicit(). The metadata.");
      return registration;
    }
    const expiresAt = this.expiryOf(rp.resolved);
    const secret = SECRET_METHODS.indexOf(String(
      registration.doc.token_endpoint_auth_method)) >= 0;
    const stored = await oauth2().registerFederatedClient(req, clientId,
      registration.doc, { type: 'explicit', expiresAt: expiresAt,
                          trustAnchor: rp.resolved.anchor },
      { secret: secret });
    if (!stored.ok) {
      this.audited('oidfed.registration-refused', clientId,
                   String(stored.description), stored.code);
      log.debug("Leaving OidfedRegistration.explicit(). Refused.");
      return this.refuse(String(stored.code), String(stored.error),
                         String(stored.description),
                         Number(stored.status) || undefined);
    }
    const signer = await keys.signer();
    if (!signer) {
      log.debug("Leaving OidfedRegistration.explicit(). No key.");
      return this.refuse('STS-OIDFED-0043', 'temporarily_unavailable',
                         'this realm holds no Federation Entity Key it can ' +
                         'sign with yet.', HttpStatus.SERVICE_UNAVAILABLE);
    }
    const registered: Json = {};
    Object.keys(stored.record).forEach(function (k: string): void {
      if (stored.record[k] !== undefined && stored.record[k] !== null) {
        registered[k] = stored.record[k];
      }
    });
    const chain = rp.resolved.chain;
    const response = EntityStatement.sign({
      iss: opId, sub: clientId, aud: clientId, iat: this.nowSec(),
      exp: expiresAt, trust_anchor: rp.resolved.anchor,
      authority_hints: [chain.length > 1 ? chain[1].iss : clientId],
      jwks: read.claims.jwks,
      metadata: { openid_relying_party: registered }
    }, EntityStatement.TYP.EXPLICIT_REGISTRATION_RESPONSE, signer);
    this.audited('oidfed.registered', clientId, clientId + ' registered ' +
                 'explicitly through ' + rp.resolved.anchor + ' until ' +
                 new Date(expiresAt * 1000).toISOString());
    log.debug("Leaving OidfedRegistration.explicit(). Registered.");
    return { ok: true, jwt: response, clientId: clientId };
  }

  // -------------------------------------------------------------------------
  // THE REGISTRATIONS THAT HAVE ENDED, REMOVED (12.3). Housekeeping, not
  // correctness: `clientConfigOf()` already answers an ended one as unknown.
  // A cluster job per realm (`oidfed.registrations-expire`).
  // -------------------------------------------------------------------------
  /**
   * Removes each federated registration that has ended (12.3); housekeeping,
   * since an ended one is already answered as unknown.
   *
   * Each removal is a directory write, so the ended ones are removed a few
   * at a time, a turn of the event loop between (#704,
   * `common/loop_slices.js`).
   *
   * @returns a promise of `{ removed }`
   */
  async expireRegistrations(): Promise<Json> {
    const { log, applications } = this.deps;
    log.debug("Entering OidfedRegistration.expireRegistrations().");
    let removed = 0;
    const ended = applications().federatedRegistrations().filter(
      function (r: Json): boolean {
        return !!r.expired;
      });
    await loopSlices.eachInSlices(ended, function (r: Json): void {
      const gone = applications().deleteApplication(r.identifier,
                                                    { actor: 'oidfed' });
      if (gone && gone.ok) {
        removed += 1;
      }
    }, REMOVE_SLICE);
    log.debug("Leaving OidfedRegistration.expireRegistrations(). " +
              removed);
    return { removed: removed };
  }

  /**
   * Registers the `oidfed.registrations-expire` scheduler job, a cluster job
   * per realm every hour.
   */
  scheduleJobs(): void {
    const { log, scheduler } = this.deps;
    const self = this;
    log.debug("Entering OidfedRegistration.scheduleJobs().");
    const s = scheduler();
    if (s.job(EXPIRE_JOB)) {
      log.debug("Leaving OidfedRegistration.scheduleJobs(). Registered.");
      return;
    }
    s.register({
      id: EXPIRE_JOB,
      title: 'OpenID Federation registrations that ended',
      describe: 'Removes each client registered through an OpenID ' +
                'Federation Trust Chain whose registration has ended ' +
                '(12.3). Every endpoint already answers such a client as ' +
                'unknown; this only stops the entry lingering.',
      owner: 'oidfed/oidfed_registration.ts',
      kind: 'cluster', scope: 'realm', everyMs: function (): number {
        return 3600000;
      },
      manual: true,
      run: function (): Promise<Json> {
        return self.expireRegistrations();
      }
    });
    log.debug("Leaving OidfedRegistration.scheduleJobs(). On the scheduler.");
  }
}

const slot = new InstanceSlot<OidfedRegistration>(
  'oidfed/oidfed_registration',
  () => new OidfedRegistration(OidfedRegistration.defaultDeps()),
  function (instance: OidfedRegistration): void {
    instance.scheduleJobs();
  },
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * A relying party becoming a client through the federation: automatic and
 * explicit registration, and the removal of registrations that have ended.
 * @namespace
 */
export = {
  OidfedRegistration: OidfedRegistration,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: OidfedRegistration): void =>
    slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  EXPIRE_JOB: EXPIRE_JOB,
  wants: slot.forward('wants'),
  automatic: slot.forward('automatic'),
  explicit: slot.forward('explicit'),
  resolveRp: slot.forward('resolveRp'),
  rpKeys: slot.forward('rpKeys'),
  verifyProof: slot.forward('verifyProof'),
  expireRegistrations: slot.forward('expireRegistrations')
};
