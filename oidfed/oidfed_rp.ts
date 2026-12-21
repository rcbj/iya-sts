// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oidfed_rp.ts
//
// ===========================================================================
// THIS SERVICE AS A FEDERATED RELYING PARTY (OpenID Federation for OpenID
// Connect 1.1, sections 5.1.1 and 12.1; #134, 2026-09-23).
//
// A `federation/` relationship of protocol `oidc` normally configures its OP
// by hand: the endpoints, a key (`fedJwks` / `fedJwksUri`), a client_id and
// perhaps a secret. With `fedTrustAnchor` set it configures TWO THINGS
// instead — the OP's Entity Identifier (`fedPeer`) and one of this realm's
// Trust Anchors — and everything else is DISCOVERED: the OP is resolved
// through its Trust Chain to that anchor, and its endpoints and keys are the
// `openid_provider` metadata the chain vouches for, policy applied. The
// relationship's KEY is still what trust rests on; it is the anchor's key
// now, configured on `/admin/oidfed`, and the OP's own keys are believed
// because a statement signed by it says so (`federation/CLAUDE.md`).
//
// This service then registers AUTOMATICALLY (12.1): its client_id is its
// own Entity Identifier, the authorization request is a request object
// signed by the realm's ES256 protocol key, and the token request is a
// private_key_jwt made with the same key — which the realm's Entity
// Configuration publishes BY VALUE in its `openid_relying_party` metadata,
// so an OP needs no second fetch to find it. Nothing is provisioned, so
// there is no secret to keep. An OP that offers only explicit registration
// is refused by name: sending an Entity Configuration to it would need an
// address this service dials that no administrator typed, and that is an
// argument this module does not make.
//
// WHAT IS DIALLED, AND WHY IT IS STILL THE ADMINISTRATOR'S: the walk to the
// anchor (`trust_chain.ts`'s bounds, `fetchPublished()`), then the OP's
// token endpoint and — where it publishes no `jwks` — its `jwks_uri`, both
// through `federation_http.fetchJson()` under the relationship's existing
// attributes `fedTokenUrl` and `fedJwksUri`. Those two now hold a value a
// verified chain to a configured anchor put there rather than one typed by
// hand; the list of attributes that may be dialled is unchanged.
// ===========================================================================

import stsCrypto = require('../common/crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import EntityStatement = require('./entity_statement');
import HttpStatus = require('../common/http_status');

type Json = any;
type Req = any;

// The algorithm the RP signs with: ES256, which every OpenID Federation
// implementation verifies (Connect 1.1 lists no mandatory one; the realm's
// federation key's default is the same, for the same reason).
/**
 * The algorithm the relying party signs with: ES256.
 */
const RP_ALG = 'ES256';

interface RpDeps {
  log: typeof helpers.log;
  baseUrlOf: (req: Req) => string;
  signingKeys: () => Json[];
  publishedKidFor: (kid: string) => string;
  signJwtAsAsync: (payload: Json, alg: string, secret: Json,
                   opts: Json) => Promise<string>;
  // Lazily: the entity, the relationship register and the federation SP.
  oidfed: () => Json;
  federation: () => Json;
  federationSp: () => Json;
  fedHttp: () => Json;
  now: () => number;
}

interface Outcome {
  ok: boolean;
  code?: string;
  why?: string;
  [key: string]: Json;
}

/**
 * This service as a federated OpenID Connect relying party (OpenID Federation
 * for OpenID Connect 1.1): an `oidc` federation relationship whose OP is
 * resolved through its Trust Chain to a configured Trust Anchor.
 */
class OidfedRp {
  /**
   * See the module's `RP_ALG`.
   */
  static readonly RP_ALG = RP_ALG;

  /**
   * Builds an instance over what it depends on.
   *
   * @param deps - the realm's keys and signer, the lazily loaded entity,
   * relationship register, federation SP and outbound HTTP, and a clock
   */
  constructor(private readonly deps: RpDeps) {
    deps.log.debug("Entering OidfedRp.constructor().");
    deps.log.debug("Leaving OidfedRp.constructor().");
  }

  /**
   * Answers the real modules the composition root passes to the constructor.
   *
   * @returns the dependencies of a default instance
   */
  static defaultDeps(): RpDeps {
    helpers.log.debug("Entering OidfedRp.defaultDeps().");
    helpers.log.debug("Leaving OidfedRp.defaultDeps().");
    return {
      log: helpers.log, baseUrlOf: helpers.baseUrlOf,
      signingKeys: function (): Json[] {
        return helpers.stsKeysFor().extraKeys || [];
      },
      publishedKidFor: helpers.publishedKidFor,
      signJwtAsAsync: helpers.signJwtAsAsync,
      oidfed: function (): Json {
        return require('./oidfed');
      },
      federation: function (): Json {
        return require('../federation/federation');
      },
      federationSp: function (): Json {
        return require('../federation/federation_sp');
      },
      fedHttp: function (): Json {
        return require('../federation/federation_http');
      },
      now: function (): number {
        return Date.now();
      }
    };
  }

  private refuse(code: string, why: string): Outcome {
    this.deps.log.debug("Entering OidfedRp.refuse(). " + code);
    this.deps.log.debug("Leaving OidfedRp.refuse().");
    return { ok: false, code: code, why: why };
  }

  // Is this relationship one whose OP is found through a Trust Chain?
  /**
   * Answers whether a relationship's OP is found through a Trust Chain: an
   * `oidc` service-provider relationship with `fedTrustAnchor` set.
   *
   * @param record - the federation relationship
   * @returns true when it is federated
   */
  isFederated(record: Json): boolean {
    this.deps.log.debug("Entering OidfedRp.isFederated().");
    this.deps.log.debug("Leaving OidfedRp.isFederated().");
    return !!record && record.fedRole === 'service-provider' &&
           record.fedProtocol === 'oidc' &&
           !!String(record.fedTrustAnchor || '').trim();
  }

  // The realm's ES256 protocol key, as the JWK the RP metadata publishes.
  /**
   * Answers the realm's ES256 protocol key as the JWK the relying party
   * metadata publishes.
   *
   * @returns the public JWK
   */
  publicJwk(): Json {
    const { log, signingKeys, publishedKidFor } = this.deps;
    log.debug("Entering OidfedRp.publicJwk().");
    const found = signingKeys().filter(function (k: Json): boolean {
      return k.alg === RP_ALG;
    })[0];
    if (!found) {
      log.debug("Leaving OidfedRp.publicJwk(). No ES256 key.");
      return null;
    }
    const jwk = Object.assign({}, found.publicJwk, {
      kid: publishedKidFor(found.publicJwk.kid), alg: RP_ALG, use: 'sig' });
    log.debug("Leaving OidfedRp.publicJwk(). " + jwk.kid);
    return jwk;
  }

  // -------------------------------------------------------------------------
  // THE REALM'S openid_relying_party METADATA (Connect 1.1, 5.1.1), for its
  // Entity Configuration — or null where no enabled relationship trusts an
  // OP through the federation, since an entity type nothing uses would only
  // invite registrations that lead nowhere. Its redirect_uris are the
  // assertion consumer service of every such relationship.
  //
  // ITS `scope` IS WHAT THOSE RELATIONSHIPS ASK FOR (#2169): every word of
  // each one's `fedScope`, once — which its authorization request sends as
  // it is, since a FAPI profile (which would add `openid`) never applies to
  // a relationship with a Trust Anchor. An OP registers this metadata
  // automatically, and RFC 7591 section 2's `scope` is the client's
  // declaration: an OP that issues a client only what it declared (this
  // service's own in product, `openid` alone for a client that declares
  // none, #1589) refused `profile` and `email` to a realm that never said
  // it would ask for them. Absent where no relationship names a scope, as
  // before.
  // -------------------------------------------------------------------------
  /**
   * Builds the realm's `openid_relying_party` metadata for its Entity
   * Configuration, its `redirect_uris` the assertion consumer service of every
   * relationship that trusts an OP through the federation, and its `scope`
   * every scope those relationships ask for.
   *
   * @param req - the request, for the realm's base URL
   * @returns the metadata, or null where no enabled relationship needs it
   */
  relyingPartyMetadata(req: Req): Json {
    const { log, federation, federationSp, baseUrlOf } = this.deps;
    const self = this;
    log.debug("Entering OidfedRp.relyingPartyMetadata().");
    const base = baseUrlOf(req);
    const records = (federation().list() || []).filter(function (r: Json) {
      return self.isFederated(r) && federation().isEnabled(r);
    });
    const jwk = this.publicJwk();
    if (!records.length || !jwk) {
      log.debug("Leaving OidfedRp.relyingPartyMetadata(). None.");
      return null;
    }
    const sp = federationSp();
    const scopes: string[] = [];
    records.forEach(function (r: Json): void {
      String(r.fedScope || '').split(/\s+/)
        .forEach(function (word: string): void {
          if (word && scopes.indexOf(word) < 0) {
            scopes.push(word);
          }
        });
    });
    const out: Json = {
      redirect_uris: records.map(function (r: Json): string {
        return sp.acsUrl(base, r);
      }),
      response_types: ['code'],
      grant_types: ['authorization_code'],
      application_type: 'web',
      token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_signing_alg: RP_ALG,
      request_object_signing_alg: RP_ALG,
      client_registration_types: ['automatic'],
      jwks: { keys: [jwk] }
    };
    if (scopes.length) {
      out.scope = scopes.join(' ');
    }
    log.debug("Leaving OidfedRp.relyingPartyMetadata(). " + records.length +
              " relationship(s).");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE RELATIONSHIP AS IT IS USED: the OP resolved through its Trust Chain
  // to `fedTrustAnchor`, and its endpoints, keys and this realm's client_id
  // put where the rest of `federation_sp.ts` reads them. `{ ok, record,
  // anchor }` or a refusal naming what failed.
  // -------------------------------------------------------------------------
  /**
   * Resolves a relationship's OP through its Trust Chain to `fedTrustAnchor`
   * and puts its endpoints, keys and this realm's client_id where
   * `federation_sp.ts` reads them.
   *
   * @param req - the request
   * @param record - the federation relationship
   * @returns a promise of `{ ok, record, anchor }`, or of a refusal naming what
   * failed
   */
  async effectiveRecord(req: Req, record: Json): Promise<Outcome> {
    const { log, oidfed, fedHttp } = this.deps;
    log.debug("Entering OidfedRp.effectiveRecord(). " + record.fedId);
    const peer = String(record.fedPeer || '');
    const anchor = String(record.fedTrustAnchor || '');
    const got = await oidfed().resolve(req, peer, [anchor], true);
    if (!got.ok) {
      log.debug("Leaving OidfedRp.effectiveRecord(). Not resolved.");
      return this.refuse('STS-FED-0148', peer + ' could not be resolved ' +
                         'to the Trust Anchor ' + anchor + ': ' + got.why);
    }
    const op = (got.resolved.metadata || {}).openid_provider;
    let problem = '';
    // AN ABSENT `issuer` IS THE ENTITY IDENTIFIER (#933). Connect 1.1 section
    // 5.1.2 says the issuer in openid_provider metadata MUST match the
    // Entity Identifier, so that is the one value it can have, and the
    // resolved metadata determines it whether or not it is written out. The
    // OpenID Foundation's suite publishes its OP that way, and its own
    // relying party fills `issuer` in from the Entity Configuration's `iss`.
    // Refusing it left every happy-path module of the relying-party plan
    // WAITING until it timed out. An issuer that IS present and names
    // anybody else is still refused, and the ID Token's `iss` is still held
    // to the Entity Identifier, so nothing is believed that was not before.
    const issuer = (op && (op.issuer === undefined || op.issuer === null))
      ? peer : (op ? op.issuer : undefined);
    if (!op) {
      problem = 'it resolves with no openid_provider metadata';
    } else if (issuer !== peer) {
      problem = 'its issuer is ' + issuer + ', not its Entity ' +
                'Identifier (Connect 1.1, 5.1.2)';
    } else if (!EntityStatement.isEndpointUrl(op.authorization_endpoint) ||
               !EntityStatement.isEndpointUrl(op.token_endpoint)) {
      problem = 'it publishes no https authorization_endpoint and ' +
                'token_endpoint';
    } else if (!Array.isArray(op.client_registration_types_supported) ||
               op.client_registration_types_supported
                 .indexOf('automatic') < 0) {
      problem = 'it does not offer automatic registration, which is the ' +
                'only kind this service makes as a relying party';
    } else if (!op.jwks && !op.signed_jwks_uri && !op.jwks_uri) {
      problem = 'it publishes no keys for its OpenID Provider role';
    }
    if (problem) {
      log.debug("Leaving OidfedRp.effectiveRecord(). " + problem);
      return this.refuse('STS-FED-0149', peer + ' cannot be used as an ' +
                         'OpenID Provider here: ' + problem + '.');
    }
    let jwks = op.jwks ? JSON.stringify(op.jwks) : '';
    if (!jwks && op.signed_jwks_uri) {
      const signed = await fedHttp().fetchPublished(op.signed_jwks_uri,
        { accept: 'application/jwk-set+jwt' });
      const chain = got.resolved.chain || [];
      const verified = signed.ok && signed.status === HttpStatus.OK
        ? EntityStatement.verify(String(signed.body || '').trim(),
            (chain[0] || {}).jwks, EntityStatement.TYP.JWK_SET)
        : { ok: false, why: 'it answered ' + signed.status };
      if (!verified.ok || verified.claims.iss !== peer) {
        log.debug("Leaving OidfedRp.effectiveRecord(). signed_jwks_uri.");
        return this.refuse('STS-FED-0149', 'the signed_jwks_uri of ' + peer +
                           ' did not yield a JWK Set it signed: ' +
                           (verified.why || 'wrong issuer'));
      }
      jwks = JSON.stringify({ keys: verified.claims.keys || [] });
    }
    const ourId = oidfed().entityId(req);
    const effective = Object.assign({}, record, {
      fedSsoUrl: String(op.authorization_endpoint),
      fedTokenUrl: String(op.token_endpoint),
      fedUserinfoUrl: String(record.fedUserinfoUrl || op.userinfo_endpoint ||
                             ''),
      fedJwks: jwks,
      fedJwksUri: jwks ? '' : String(op.jwks_uri),
      fedClientId: ourId,
      fedClientSecret: '',
      fedResponseType: 'code',
      fedTokenAuth: 'private_key_jwt',
      fedOpIssuer: String(issuer)
    });
    log.debug("Leaving OidfedRp.effectiveRecord(). Through " + anchor);
    return { ok: true, record: effective, anchor: anchor };
  }

  // -------------------------------------------------------------------------
  // THE AUTHORIZATION REQUEST AS A SIGNED REQUEST OBJECT (12.1.1.1): every
  // parameter inside it, `aud` the OP's Entity Identifier alone, `iss` and
  // `client_id` this realm's, no `sub`, a `jti` and an `exp`. The outer
  // query repeats what OpenID Connect requires there. No `trust_chain`
  // header: the OP resolves this realm through its own Entity Configuration,
  // and a URL carrying a whole chain is longer than many servers accept.
  // -------------------------------------------------------------------------
  /**
   * Builds the authorization request as a signed Request Object (12.1.1.1),
   * with the outer query OpenID Connect requires.
   *
   * @param effective - `effectiveRecord()`'s record
   * @param params - the authorization request's parameters
   * @returns a promise of the URL to send the browser to
   */
  async authorizationRequestUrl(effective: Json, params: URLSearchParams):
      Promise<string> {
    const { log, now, signJwtAsAsync } = this.deps;
    log.debug("Entering OidfedRp.authorizationRequestUrl().");
    const iat = Math.floor(now() / 1000);
    const claims: Json = { iss: effective.fedClientId, aud:
                           effective.fedOpIssuer, jti:
                           stsCrypto.randomUuid(), iat: iat,
                           exp: iat + 300 };
    params.forEach(function (value: string, name: string): void {
      claims[name] = value;
    });
    // certificate-header: none — a request object is verified against the
    // key the RP's metadata publishes, through the Trust Chain; no
    // certificate path is part of that.
    const request = await signJwtAsAsync(claims, RP_ALG, null,
      { header: { typ: 'oauth-authz-req+jwt' } });
    const outer = new URLSearchParams();
    ['client_id', 'response_type', 'scope'].forEach(function (n: string) {
      if (params.get(n)) {
        outer.set(n, String(params.get(n)));
      }
    });
    outer.set('request', request);
    const at = String(effective.fedSsoUrl);
    log.debug("Leaving OidfedRp.authorizationRequestUrl().");
    return at + (at.indexOf('?') === -1 ? '?' : '&') + outer.toString();
  }

  // The private_key_jwt for the token request (RFC 7523): `iss` and `sub`
  // this realm's client_id, `aud` THE OP'S TOKEN ENDPOINT URL, a single
  // string, never the Entity Identifier the request object is addressed to.
  // OpenID Federation 1.0 section 12.1.1.2 holds a client assertion to the
  // Entity Identifier only at the PUSHED AUTHORIZATION REQUEST endpoint,
  // which this relying party does not use; of the token endpoint it says
  // nothing (12.1.5 leaves other endpoints to other specifications), so
  // OpenID Connect Core section 9 governs: the audience "SHOULD be the URL
  // of the Authorization Server's Token Endpoint", which RFC 7523 section 3
  // allows too. Addressed to the Entity Identifier, every happy-path module
  // of the OpenID Foundation's joined-rp plans failed with
  // "ValidateClientAssertionClaims: aud mismatch": at its token endpoint the
  // suite (v5.3.1, OpenIDFederationClientTest.tokenResponse) accepts the
  // token endpoint URL, never the OP's Entity Identifier. Only this federated
  // path changes; a FAPI or plain OpenID Connect relationship signs its own
  // assertion in `federation/fapi_client.ts`.
  /**
   * Signs the `private_key_jwt` for the token request (RFC 7523, Connect
   * Core 9): `iss` and `sub` this realm's client_id, `aud` the OP's token
   * endpoint URL.
   *
   * @param effective - `effectiveRecord()`'s record
   * @returns a promise of the assertion
   */
  async clientAssertion(effective: Json): Promise<string> {
    const { log, now, signJwtAsAsync } = this.deps;
    log.debug("Entering OidfedRp.clientAssertion().");
    const iat = Math.floor(now() / 1000);
    log.debug("Leaving OidfedRp.clientAssertion().");
    // certificate-header: none — verified against the key the RP metadata
    // publishes, as the request object is.
    return signJwtAsAsync({ iss: effective.fedClientId,
                            sub: effective.fedClientId,
                            aud: String(effective.fedTokenUrl || ''),
                            jti: stsCrypto.randomUuid(), iat: iat,
                            exp: iat + 300 }, RP_ALG, null, {});
  }
}

const slot = new InstanceSlot<OidfedRp>(
  'oidfed/oidfed_rp',
  () => new OidfedRp(OidfedRp.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * This service as a federated relying party: an OpenID Connect federation
 * relationship configured by the OP's Entity Identifier and a Trust Anchor,
 * everything else discovered through the Trust Chain.
 * @namespace
 */
export = {
  OidfedRp: OidfedRp,
  /**
   * Installs the instance the composition root built and runs its
   * wire step; a second install is refused.
   */
  installInstance: (instance: OidfedRp): void => slot.install(instance),
  /**
   * Says where the instance in use came from: `root`, `default` or
   * `none`.
   */
  instanceOrigin: (): string => slot.origin(),
  RP_ALG: RP_ALG,
  isFederated: slot.forward('isFederated'),
  publicJwk: slot.forward('publicJwk'),
  relyingPartyMetadata: slot.forward('relyingPartyMetadata'),
  effectiveRecord: slot.forward('effectiveRecord'),
  authorizationRequestUrl: slot.forward('authorizationRequestUrl'),
  clientAssertion: slot.forward('clientAssertion')
};
