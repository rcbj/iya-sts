// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_tokens.ts
//
// ---------------------------------------------------------------------------
// THE FIVE ACCESS TOKEN FORMATS OF RFC 9767 SECTION 5.3, BEHIND ONE MINT AND
// ONE VERIFY.
//
// GNAP core leaves the access token opaque to the client (RFC 9635 section
// 3.2.1) and RFC 9767 registers five formats an AS and RS may agree on:
// `jwt-signed`, `jwt-encrypted`, `macaroon`, `biscuit` and `zcap`. Every one
// of them carries the same TOKEN MODEL (RFC 9767 section 2.1 — issuer,
// audience, key binding, flags, access rights, time window, identifier,
// resource owner, client instance, label), so every one of them is minted from
// the same object and verified back into it. That is the contract
// `gnap_access.ts`'s `validateModel()` checks and the format modules keep;
// this file is the dispatcher and the home of the two JWT formats, which REUSE
// the service's JOSE module rather than a second one:
//
//   * `jwt-signed` is signed through `helpers.signJwt()` — the one signer that
//     records every token in `admin_stats.js`'s registry — so a GNAP JWT shows
//     on /admin/tokens beside every other token this realm issued and a revoke
//     there is seen by `stats.isRevoked()`.
//   * `jwt-encrypted` is that same signed JWT, NESTED (RFC 7519 section 11.2)
//     inside a JWE from `common/crypto.js`'s `encryptJweCompact()`. To WHOM it
//     is encrypted is the one decision here: to the resource server's own
//     registered public key (`gnapJweKey` on its application entry) when the
//     token is for exactly one RS that has one — which is what makes the
//     format worth having, since then only that RS can read it — and otherwise
//     to a key derived from THIS realm's own secret, which means only this AS
//     can open it and an RS reads it through introspection (RFC 9767 section
//     3.3).
//
// Configured claims (#1250) ride on these two JWT formats only. `claimsOf()`
// reads `configuredJwtClaims('gnap_access_token')` — the rows, not the groups
// claim, the roles claim or the ticked catalogue — and assigns the protocol
// claims over them. A read that throws is STS-GNAP-0908 and the token is
// still minted. `modelOfClaims()` does not read the extras back.
// situation, subject, actor, relationshipId and sessionId (#3028)
// are the same: a JWT claim only when each is a non-empty string,
// and a token that lacks them still verifies. sessionId is not sid.
//
// ---------------------------------------------------------------------------
// WHERE EACH FORMAT'S KEY COMES FROM — AND WHY NONE OF THEM IS A NEW KEY
// STORE.
//
// A signing key nobody vouched for is a key somebody has to rotate by hand,
// and a second place this service keeps private keys is a second answer to
// "where are the keys" (common/CLAUDE.md, rule 3w). So every format uses
// material the realm's key set ALREADY holds, sealed and persisted by
// `keystore.js`:
//
//   jwt-signed     the realm's RS256 signing key (`STS`), published at
//                  /oauth2/jwks.
//   jwt-encrypted  the realm's 64-byte refresh-token secret, through HKDF with
//                  a GNAP-only info string — domain separation, so a GNAP JWE
//                  key and a refresh-token key are never the same bytes.
//   macaroon       the same secret, HKDF'd per RESOURCE SERVER, because a
//                  macaroon is verified with its ROOT KEY and handing every RS
//                  one key would let any of them mint for all of them. The
//                  per-RS key is what the RS's application entry carries
//                  (sealed) as `gnapMacaroonKey`.
//
//   Both secret-derived keys are verified under EVERY generation of the
//   secret a signing rotation still keeps, current first, and minted under
//   the current one only (#2212, `realmDerivedAll()` below); a resource
//   server's `gnapMacaroonKey` is rewritten at the first macaroon minted for
//   it after a rotation.
//   biscuit, zcap  the realm's Ed25519 key from `allSigningKeys()` — selected
//                  by CURVE, because a realm holds an Ed448 EdDSA key beside it
//                  and biscuit is Ed25519-only. A zcap token is signed with it
//                  under `eddsa-jcs-2022` (the default) and
//                  `Ed25519Signature2020`, and with the realm's ML-DSA-44 or
//                  SLH-DSA-SHA2-128s key — two of the twelve post-quantum keys
//                  it already holds — under the two post-quantum suites
//                  `gnap.zcapCryptosuite` offers (#43).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `GnapTokens` takes `helpers`, the service's signing identity (`STS`),
// `common/crypto.js`, the error-code table, the settings, the token registry
// and the four GNAP token libraries through its constructor. The module still
// exports its old names as FACADES forwarding to the instance the composition
// root builds (#50, R2), for the unconverted modules that require it. A
// process that loads this module without the root builds a default instance
// when the module loads.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import config = require('../common/config');
import stats = require('../common/admin_stats');
import macaroon = require('./token_macaroon');
import biscuit = require('./token_biscuit');
import zcap = require('./token_zcap');
import access = require('./gnap_access');
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');

interface GnapTokensDeps {
  // `helpers` itself: its members are read at call time, as they were.
  helpers: any;
  STS: { certPem: string; kid: string };
  stsCrypto: any;
  errorCodes: { mark<T>(target: T, code: string): T;
                tag(code: string): string };
  config: { value(key: string): unknown };
  stats: { isRevoked(jti: string): boolean;
           configuredJwtClaims?(id: string,
                                context: any): Record<string, any> };
  macaroon: any;
  biscuit: any;
  zcap: any;
  access: any;
  // The realm's access-token status list (#432), loaded LAZILY: it brings
  // the cluster claims and the status-list codec, which a process that only
  // verifies GNAP tokens (an in-process format test) never needs.
  loadStatusList(): any;
  // The resource server module (`gnap_rs.ts`), loaded LAZILY (#2212): it
  // requires this module, and only a macaroon minted for a resource server
  // needs it, to bring that server's stored root key up to date.
  loadResourceServers(): any;
}

// What a refused verification answers.
interface Refusal {
  ok: false;
  errorCode: string;
  why: string;
}

const FORMATS = ['jwt-signed', 'jwt-encrypted', 'macaroon', 'biscuit', 'zcap'];

// The HKDF info strings of the two realm-derived keys. Never changed: a token
// issued under either is verified by re-deriving with the same string.
const JWE_INFO = 'iya-sts gnap jwt-encrypted A256GCM v1';
const MACAROON_INFO = 'iya-sts gnap macaroon root v1|';

// TWO MARKERS, and only one of them is the type (#157). The PAYLOAD's `typ`,
// `GNAP`, is the private claim every token this service signs carries for the
// token registry (`admin_stats.js` counts by it, as it does `Bearer`, `ID` and
// `Refresh`) and no resource server should read it. The protected HEADER's
// `typ` is what RFC 8725 section 3.11 means by explicit typing: every JWT this
// realm signs is signed with the same key, so the header is what keeps a GNAP
// access token from being accepted as an ID Token, an RFC 9068 access token or
// a logout token, and the reverse. RFC 9767 registers no media type for a JWT
// access token, so `gnap-at+jwt` is a PRIVATE one, built the way RFC 9068
// built `at+jwt`, and `docs/v1.3.x/gnap.md` says it is unregistered. Until #157
// the header said `JWT`, the docs said it said `GNAP`, and verification read
// the payload.
const JWT_TYP = 'GNAP';
const JWT_HEADER_TYP = 'gnap-at+jwt';
const JWT_HEADER_MEDIA_TYPE = 'application/gnap-at+jwt';

// The algorithms a JWT format token is VERIFIED under (#2694): every
// asymmetric JWS algorithm, because `gnap.accessTokenSigningAlg` may name
// any of them and a token signed before it changed must still verify. Only
// this realm's own keys are tried (`helpers.verifyOwnJws()`), so the list
// admits no key anybody else holds. It was RS256 alone, which refused the
// realm's own token under `keys.pqcOnly`.
const JWT_VERIFY_ALGS: string[] = algorithmRegistry.asymmetricJoseNames();

/**
 * The five access token formats of RFC 9767 section 5.3 behind one mint and one
 * verify, every one carrying the same token model.
 *
 * The dispatcher, and the home of the two JWT formats, which use the service's
 * own JOSE module.
 */
class GnapTokens {
  /**
   * The five formats: `jwt-signed`, `jwt-encrypted`, `macaroon`, `biscuit` and
   * `zcap`.
   */
  static readonly FORMATS = FORMATS;
  /**
   * The private `typ` claim in a GNAP JWT access token's PAYLOAD, `GNAP`: the
   * token registry's marker, not the token's type.
   */
  static readonly JWT_TYP = JWT_TYP;
  /**
   * The `typ` in a GNAP JWT access token's protected HEADER, `gnap-at+jwt`
   * (RFC 8725 section 3.11; private, since RFC 9767 registers none).
   */
  static readonly JWT_HEADER_TYP = JWT_HEADER_TYP;

  // RFC 7515 section 4.1.9: a `typ` is compared case-insensitively and
  // `application/` may be omitted, so `GNAP-AT+JWT` and
  // `application/gnap-at+jwt` are this type and `JWT` is not.
  /**
   * Tells whether a protected header's `typ` is a GNAP JWT access token's.
   *
   * @param typ - the header value
   * @returns true for `gnap-at+jwt` or `application/gnap-at+jwt`
   */
  static isHeaderType(typ: unknown): boolean {
    helpers.log.debug("Entering GnapTokens.isHeaderType().");
    const text = String(typ || '').trim().toLowerCase();
    helpers.log.debug("Leaving GnapTokens.isHeaderType().");
    return text === JWT_HEADER_TYP || text === JWT_HEADER_MEDIA_TYPE;
  }

  /**
   * Builds the dispatcher from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: GnapTokensDeps) {
    deps.helpers.log.debug("Entering GnapTokens.constructor().");
    deps.helpers.log.debug("Leaving GnapTokens.constructor().");
  }

  // The logger, read off `helpers` at each use. Read at the top of every
  // method, so no Entering/Leaving pair — the hot-path exception, stated as
  // it requires.
  private get log() {
    return this.deps.helpers.log;
  }

  private refusal(code: string, why: string): Refusal {
    const { log } = this;
    const { errorCodes } = this.deps;
    log.debug("Entering GnapTokens.refusal().");
    const out: Refusal = { ok: false, errorCode: code, why: why };
    log.debug("Leaving GnapTokens.refusal().");
    return errorCodes.mark(out, code);
  }

  // HKDF over the realm secret. `info` is the domain separator and is never
  // shared with another feature.
  private realmDerived(info: string, length: number): Buffer {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapTokens.realmDerived().");
    const secret = helpers.refreshTokenKeysFor().secret;
    log.debug("Leaving GnapTokens.realmDerived().");
    return this.deps.stsCrypto.hkdf('sha256', secret, Buffer.alloc(0), info,
                                    length || 32);
  }

  // -------------------------------------------------------------------------
  // EVERY GENERATION OF A DERIVED KEY THAT STILL VERIFIES (#2212). The realm
  // secret both derived keys come from is the refresh-token secret, and
  // `signing.rotate` replaces it (`helpers.rotateRefreshTokenKeys()`). Until
  // #2212 only the CURRENT secret was read, so every macaroon and every
  // `dir` jwt-encrypted token issued before a rotation was refused at it
  // (STS-GNAP-0314, STS-GNAP-0341).
  //
  // WHY THE RETIRED SECRETS, AND NOT A GNAP SECRET OF ITS OWN. The rotation
  // already keeps the secret it replaced, sealed and persisted in the realm
  // key set, as `generations.retiredRefresh`, until its grace has passed,
  // and `signing.retire` drops it then; `retiredRefreshTokenKeysFor()` is
  // the read refresh tokens already use. So every token a rotation must not
  // strand is covered by trying the current secret and then those, which is
  // what biscuit and zcap already do with the Ed25519 generations. A
  // dedicated secret would be a new key to generate, seal, persist, place
  // in a cell tier and rotate on a job of its own, to do what this list
  // already does — and the tokens issued before the upgrade are under the
  // refresh-token secret, so it would still have to be read. What GNAP owes
  // the retention is only its LENGTH: `refreshGraceMs()` in
  // `common/signing_rotation.ts` counts `gnap.accessTokenLifetimeS` (and any
  // client's own `gnapAccessTokenLifetimeS`) since #2212, and no GNAP token
  // outlives that lifetime, nor its grant. An emergency rotation keeps
  // nothing (grace 0), so after one every macaroon and `dir` token is
  // refused, which is what an emergency is for.
  //
  // New tokens use the current secret only; the derivation itself is
  // unchanged, so a token issued before the upgrade verifies as it did.
  // -------------------------------------------------------------------------
  private realmDerivedAll(info: string, length: number): Buffer[] {
    const { log } = this;
    const { helpers, stsCrypto } = this.deps;
    log.debug("Entering GnapTokens.realmDerivedAll().");
    const secrets = [helpers.refreshTokenKeysFor().secret];
    const retired = typeof helpers.retiredRefreshTokenKeysFor === 'function'
      ? helpers.retiredRefreshTokenKeysFor() : [];
    retired.forEach(function (one: any): void {
      if (one && one.secret) {
        secrets.push(one.secret);
      }
    });
    const out = secrets.map(function (secret: any): Buffer {
      return stsCrypto.hkdf('sha256', secret, Buffer.alloc(0), info,
                            length || 32);
    });
    log.debug("Leaving GnapTokens.realmDerivedAll(). " + out.length + ".");
    return out;
  }

  private jweSecret(): Buffer {
    const { log } = this;
    log.debug("Entering GnapTokens.jweSecret().");
    log.debug("Leaving GnapTokens.jweSecret().");
    return this.realmDerived(JWE_INFO, 32);
  }

  // The `dir` key of every live generation, current first (#2212).
  private jweSecrets(): Buffer[] {
    const { log } = this;
    log.debug("Entering GnapTokens.jweSecrets().");
    log.debug("Leaving GnapTokens.jweSecrets().");
    return this.realmDerivedAll(JWE_INFO, 32);
  }

  // The macaroon root key a resource server verifies with. `rsIdentity` is the
  // RS application's identifier; '' is the key for tokens with no RS audience,
  // which only this AS (introspection) can verify.
  /**
   * Returns the macaroon root key a resource server verifies with; '' is the
   * key for tokens with no resource server audience, which only this AS can
   * verify.
   *
   * @param rsIdentity - the resource server application's identifier
   * @returns the root key
   */
  macaroonKeyFor(rsIdentity?: unknown): Buffer {
    const { log } = this;
    log.debug("Entering GnapTokens.macaroonKeyFor().");
    log.debug("Leaving GnapTokens.macaroonKeyFor().");
    return this.realmDerived(MACAROON_INFO + String(rsIdentity || ''), 32);
  }

  /**
   * Returns the macaroon root key of every generation of the realm secret
   * that still verifies, current first (#2212), so a macaroon minted before
   * a signing rotation verifies until its secret's grace has passed.
   *
   * @param rsIdentity - the resource server application's identifier
   * @returns the root keys, current first
   */
  macaroonKeysFor(rsIdentity?: unknown): Buffer[] {
    const { log } = this;
    log.debug("Entering GnapTokens.macaroonKeysFor().");
    log.debug("Leaving GnapTokens.macaroonKeysFor().");
    return this.realmDerivedAll(MACAROON_INFO + String(rsIdentity || ''), 32);
  }

  /**
   * Returns the realm's current Ed25519 signing key, which biscuit and zcap
   * tokens are signed with.
   *
   * @returns `{ privateKey, publicKey, publicJwk }`
   * @throws Error when the realm holds no Ed25519 signing key
   */
  ed25519Keys() {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapTokens.ed25519Keys().");
    // The curve keys alone (2026-09-28): the full list makes the realm's
    // post-quantum keys on this thread the first time, for a lookup that
    // can only ever find a curve key — helpers.js's keyListFor().
    const found = helpers.curveSigningKeys().filter(function (one) {
      return one.alg === 'EdDSA' &&
             (one.publicJwk.crv || 'Ed25519') === 'Ed25519';
    })[0];
    if (!found) {
      log.debug("Leaving GnapTokens.ed25519Keys(). None.");
      throw new Error('this realm holds no Ed25519 signing key, which ' +
                      'biscuit and zcap tokens are signed with. That is a ' +
                      'defect in the realm key set.');
    }
    log.debug("Leaving GnapTokens.ed25519Keys().");
    return { privateKey: found.privateKey,
             publicKey: this.deps.stsCrypto.publicKeyOf(found.privateKey),
             publicJwk: found.publicJwk };
  }

  // EVERY GENERATION OF THE ED25519 KEY THAT STILL VERIFIES (#49 P5, D6):
  // the current one first, then the realm unit's next key and its retired
  // keys within their grace. The key is the realm's `jose:EdDSA:Ed25519`
  // unit, so the signing rotation already rotates it; what a rotation needs
  // here is only that a biscuit or a capability signed before it still
  // verifies. Public halves only.
  /**
   * Returns every generation of the Ed25519 key that still verifies, current
   * first, so a token signed before a rotation still verifies. Public halves
   * only.
   *
   * @returns the generations' public keys and JWKs
   */
  ed25519Generations(): Array<{ publicKey: any; publicJwk: any }> {
    const { log } = this;
    const { helpers, stsCrypto } = this.deps;
    log.debug("Entering GnapTokens.ed25519Generations().");
    const current = this.ed25519Keys();
    const out = [{ publicKey: current.publicKey,
                   publicJwk: current.publicJwk }];
    const now = Date.now();
    helpers.standbyOf(helpers.stsKeysFor(), 'jose:EdDSA:Ed25519')
      .forEach(function (one: any): void {
        if (!one.publicJwk ||
            (one.role === 'retired' && Number(one.retiredUntil) > 0 &&
             Number(one.retiredUntil) <= now)) {
          return;
        }
        out.push({ publicKey: stsCrypto.publicKeyFromJwk(one.publicJwk),
                   publicJwk: one.publicJwk });
      });
    log.debug("Leaving GnapTokens.ed25519Generations(). " + out.length + ".");
    return out;
  }

  // The proof suite a zcap token is signed and verified with in this realm
  // (#43, `gnap/token_zcap.ts`'s header).
  /**
   * Returns the proof suite zcap tokens are signed and verified with in this
   * realm.
   *
   * @returns the cryptosuite's name
   */
  zcapCryptosuite(): string {
    const { log } = this;
    const { config, zcap } = this.deps;
    log.debug("Entering GnapTokens.zcapCryptosuite().");
    const value = String(config.value('gnap.zcapCryptosuite') ||
                         zcap.DEFAULT_CRYPTOSUITE);
    log.debug("Leaving GnapTokens.zcapCryptosuite(). " + value);
    return value;
  }

  // -------------------------------------------------------------------------
  // THE ZCAP KEYS, for the suite this realm is set to. The controller
  // document lives at the realm's own URL, so the controller is built from
  // the base the caller hands in. `others` are the other live generations of
  // the key, which the published document lists.
  //
  // The two Ed25519 suites use the realm's Ed25519 unit, as biscuits do. The
  // post-quantum ones use the realm's `jose:ML-DSA-44` or
  // `jose:SLH-DSA-SHA2-128s` unit — keys the realm already makes, publishes
  // in its JWKS and rotates (#42), brought into being on libuv's thread pool by
  // `allSigningKeysAsync()` on first use, which is why this is asynchronous.
  // -------------------------------------------------------------------------
  /**
   * Returns the zcap keys for the realm's cryptosuite, with the controller
   * built from the given base and the key's other live generations.
   *
   * Asynchronous because a post-quantum key may first be made in the worker
   * pool.
   *
   * @param base - the realm's base URL the controller document lives under
   * @returns the keys, the controller and the other generations
   */
  async zcapKeys(base?: string): Promise<any> {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapTokens.zcapKeys().");
    const cryptosuite = this.zcapCryptosuite();
    const controller = String(base || '') + '/gnap/zcap/controller';
    const pqAlg = cryptosuite === 'mldsa44-jcs-2024' ? 'ML-DSA-44'
      : (cryptosuite === 'slhdsa128-jcs-2024' ? 'SLH-DSA-SHA2-128s' : '');
    if (!pqAlg) {
      const keys = this.ed25519Keys();
      const others = this.ed25519Generations().slice(1)
        .map(function (one: any): any {
          return { publicKey: one.publicKey, publicJwk: one.publicJwk,
                   keyId: controller + '#' + one.publicJwk.kid };
        });
      log.debug("Leaving GnapTokens.zcapKeys(). " + cryptosuite);
      return { cryptosuite: cryptosuite, privateKey: keys.privateKey,
               publicKey: keys.publicKey, publicJwk: keys.publicJwk,
               controller: controller,
               keyId: controller + '#' + keys.publicJwk.kid, others: others };
    }
    const all = await helpers.allSigningKeysAsync();
    const found = all.filter(function (one: any): boolean {
      return one.alg === pqAlg;
    })[0];
    if (!found) {
      log.debug("Leaving GnapTokens.zcapKeys(). No " + pqAlg + " key.");
      throw new Error('this realm holds no ' + pqAlg + ' signing key, ' +
                      'which ' + cryptosuite + ' zcap tokens are signed ' +
                      'with. That is a defect in the realm key set.');
    }
    const now = Date.now();
    const others = helpers.standbyOf(helpers.stsKeysFor(), 'jose:' + pqAlg)
      .filter(function (one: any): boolean {
        return !!one.publicJwk &&
               !(one.role === 'retired' && Number(one.retiredUntil) > 0 &&
                 Number(one.retiredUntil) <= now);
      })
      .map(function (one: any): any {
        return { publicJwk: one.publicJwk,
                 keyId: controller + '#' + one.publicJwk.kid };
      });
    log.debug("Leaving GnapTokens.zcapKeys(). " + cryptosuite);
    return { cryptosuite: cryptosuite, privateKey: found.privateKey,
             publicJwk: found.publicJwk, controller: controller,
             keyId: controller + '#' + found.publicJwk.kid, others: others };
  }

  // -------------------------------------------------------------------------
  // THE JWT CLAIMS FOR THE MODEL (RFC 9767 section 2.1's JWT mappings).
  //
  // Configured rows (#1250) are read here and assigned UNDER the protocol
  // claims, so a name the token already sets wins. Only the two JWT formats
  // call this. A read that throws is logged and the token is still minted.
  // -------------------------------------------------------------------------
  private configuredClaims(model: any, claimContext: any): Record<string, any> {
    const { log } = this;
    const { errorCodes, stats } = this.deps;
    log.debug("Entering GnapTokens.configuredClaims().");
    const read = stats.configuredJwtClaims;
    if (typeof read !== 'function') {
      log.debug("Leaving GnapTokens.configuredClaims(). None configured.");
      return {};
    }
    const application = (claimContext && (claimContext.application ||
      claimContext.client_id)) || model.instanceId || '';
    const username = claimContext && claimContext.username != null
      ? claimContext.username : '';
    let custom: Record<string, any> = {};
    try {
      custom = read.call(stats, 'gnap_access_token', {
        application: application, client_id: application,
        username: username }) || {};
    } catch (e) {
      log.debug("Caught in GnapTokens.configuredClaims(): " +
                ((e && e.message) || e));
      // The grant still completes. A claim set that cannot be read must not
      // stop a token whose protocol claims a resource server can verify.
      log.error(errorCodes.tag('STS-GNAP-0908') +
                'gnap: the custom claims configured for an access-token ' +
                'JWT could not be read, so the token is minted without ' +
                'them: ' + ((e && e.message) || e));
      custom = {};
    }
    log.debug("Leaving GnapTokens.configuredClaims().");
    return custom && typeof custom === 'object' ? custom : {};
  }

  // validateModel() rebuilds the section 2.1 model and drops a member
  // it does not name. The situation fields and sessionId are not that
  // model. Mint puts them back onto the validated model, and claimsOf
  // copies them onto the JWT, each only when it is a non-empty string.
  // A whitespace-only string counts. An object, '', null, a number and
  // a missing field are left off, and '' is not written. Verification
  // does not read them back. sessionId is not sid.
  private keepAgentClaims(source: any, target: any): void {
    const { log } = this;
    log.debug("Entering GnapTokens.keepAgentClaims().");
    if (source && typeof source === 'object' && target) {
      const names = ['situation', 'subject', 'actor',
        'relationshipId', 'sessionId', 'sts_agent'];
      for (let i = 0; i < names.length; i++) {
        const name = names[i];
        const value = source[name];
        if (typeof value === 'string' && value) {
          target[name] = value;
        }
      }
    }
    log.debug("Leaving GnapTokens.keepAgentClaims().");
  }

  private claimsOf(model: any, statusRef?: any,
                   claimContext?: any): Record<string, any> {
    const { log } = this;
    log.debug("Entering GnapTokens.claimsOf().");
    const protocol: Record<string, any> = {
      typ: JWT_TYP,
      iss: model.iss,
      jti: model.jti,
      // A time the model does not carry is OMITTED rather than written as
      // null: jsonwebtoken refuses a non-numeric nbf, and a minimal bearer
      // model has none.
      iat: model.iat === null ? undefined : model.iat,
      nbf: model.nbf === null ? undefined : model.nbf,
      exp: model.exp === null ? undefined : model.exp,
      client_id: model.instanceId,
      access: model.access,
      flags: model.flags && model.flags.length ? model.flags : undefined,
      label: model.label || undefined,
      // draft-ietf-oauth-status-list section 6.1 (#432): the token's place
      // in the realm's ONE access-token status list, which it shares with
      // OAuth's RFC 9068 tokens (rcbj's decision 4) — how a resource server
      // that verifies this JWT on its own sees it revoked (RFC 9767 section
      // 6.3). Not part of the section 2.1 model: `modelOfClaims()` does not
      // read it back, and introspection answers from the record.
      status: statusRef ? { status_list: { idx: statusRef.idx,
                                           uri: statusRef.uri } }
                        : undefined
    };
    // On the protocol object, before the merge below, so a configured row
    // of the same name cannot replace what the model says (#1250).
    if (model.sub) {
      protocol.sub = model.sub;
    }
    if (model.aud && model.aud.length) {
      protocol.aud = model.aud.length === 1 ? model.aud[0] : model.aud;
    }
    if (model.cnf) {
      protocol.cnf = model.cnf;
    }
    // RFC 8693 section 4.1's `act`, as the model holds it (#432): the
    // resource server that derived this token, nesting each earlier one.
    if (model.act) {
      protocol.act = model.act;
    }
    // The grant a right's `limits` (in `access`, as the model holds them)
    // are counted against (#432 phase 5) — the name introspection answers
    // it under too.
    if (model.grant) {
      protocol.grant_id = model.grant;
    }
    // The projection's situation (#3028), copied the way `act` is.
    // Each claim is set only when the value is a non-empty string.
    // A whitespace-only string is present. An object, '', null, a
    // number and a missing field are omitted, and '' is not written.
    // `subject` does not replace `sub`, and `client_id` stays the
    // instance. `sessionId` is the execution session, not `sid`.
    // A configured row cannot replace them.
    this.keepAgentClaims(model, protocol);
    if (protocol.relationshipId) {
      const above = require('../oauth-oidc/agent_act_chain')
        .ancestors(protocol.relationshipId);
      protocol.relationshipAncestors = above.length ? above : undefined;
    }
    // Protocol claims win by being assigned second (#1250). An undefined
    // protocol member is then deleted, which does not remove a configured
    // claim of a different name.
    const claims = Object.assign({},
      this.configuredClaims(model, claimContext), protocol);
    Object.keys(claims).forEach(function (name) {
      if (claims[name] === undefined) {
        delete claims[name];
      }
    });
    log.debug("Leaving GnapTokens.claimsOf().");
    return claims;
  }

  private modelOfClaims(claims: any) {
    const { log } = this;
    log.debug("Entering GnapTokens.modelOfClaims().");
    // Custom claims (#1250) are not read back. The model is the protocol's,
    // and a resource server that wants the extras reads the JWT.
    // The situation fields and sessionId (#3028) are not read back,
    // and their absence is not a refusal.
    log.debug("Leaving GnapTokens.modelOfClaims().");
    return {
      jti: claims.jti || null,
      iss: claims.iss || null,
      sub: claims.sub || null,
      aud: claims.aud === undefined ? [] :
           (Array.isArray(claims.aud) ? claims.aud : [claims.aud]),
      instanceId: claims.client_id || null,
      access: Array.isArray(claims.access) ? claims.access : [],
      flags: Array.isArray(claims.flags) ? claims.flags : [],
      cnf: claims.cnf || null,
      iat: claims.iat || null,
      nbf: claims.nbf || null,
      exp: claims.exp || null,
      label: claims.label || null,
      act: claims.act === undefined ? null : claims.act,
      grant: claims.grant_id === undefined ? null : claims.grant_id
    };
  }

  // The checks every format's verify() makes, applied to a JWT model —
  // through `gnap_access.checkPresentation()`, the SAME function the three
  // capability formats call, so a jwt-signed token and a biscuit are refused
  // for the same reasons under the same codes rather than by two
  // implementations that agree until one of them changes.
  /**
   * Applies to a JWT's model the checks every format's `verify()` makes,
   * through `gnap_access.checkPresentation()`.
   *
   * @param model - the token model read from the JWT
   * @param context - the presentation context
   * @returns the check's verdict
   */
  checkModel(model: any, context?: any): any {
    const { log } = this;
    const { access } = this.deps;
    log.debug("Entering GnapTokens.checkModel().");
    const failed = access.checkPresentation(model, context || {});
    if (failed && failed.ok === false) {
      log.debug("Leaving GnapTokens.checkModel(). Refused " +
                failed.errorCode + ".");
      return failed;
    }
    log.debug("Leaving GnapTokens.checkModel().");
    return { ok: true, model: model };
  }

  // -------------------------------------------------------------------------
  // MINT. `ctx.base` is the realm base URL (the ZCAP controller), `ctx.rs`
  // the single resource server the token is for, if exactly one: `{ identity,
  // jweKey }`.
  // -------------------------------------------------------------------------
  // The three library formats REFUSE by returning `{ ok: false }` where the
  // JWT formats throw. Both callers (issuance and rotation) catch a throw, log
  // it under their own code and carry on, so a returned refusal is turned into
  // one here — otherwise a refused mint reached `store.putToken()` with an
  // undefined value and the client was handed a token object with no value in
  // it.
  private mintedOrThrow(format: string, minted: any): any {
    const { log } = this;
    log.debug("Entering GnapTokens.mintedOrThrow().");
    if (!minted || minted.ok === false || typeof minted.value !== 'string' ||
        !minted.value) {
      log.debug("Leaving GnapTokens.mintedOrThrow(). Refused.");
      throw new Error('the ' + format + ' library refused to mint: ' +
                      String((minted && minted.why) ||
                             'no value was produced'));
    }
    log.debug("Leaving GnapTokens.mintedOrThrow().");
    return minted;
  }

  /**
   * Mints an access token in the named format from a token model.
   *
   * @param format - one of `FORMATS`
   * @param model - the token model, validated first
   * @param ctx - the mint's context (keys, audience, base)
   * @returns `{ value, format, jti }`
   * @throws Error when the model is invalid, the format is unknown or its
   *   library refuses to mint
   */
  async mint(format: string, model: any, ctx?: any): Promise<any> {
    const { log } = this;
    const { helpers, stsCrypto, errorCodes, config, macaroon, biscuit, zcap,
            access } = this.deps;
    log.debug("Entering GnapTokens.mint(). format=" + format);
    const context = ctx || {};
    if (format === 'jwt-signed' || format === 'jwt-encrypted') {
      // THE MODEL IS VALIDATED HERE FOR THE JWT FORMATS, as each library
      // format validates it in its own mint(). Until 2026-09-12 a JWT was
      // signed from whatever it was handed — a model whose exp preceded its
      // iat included.
      const valid = access.validateModel(model);
      if (!valid.ok) {
        log.debug("Leaving GnapTokens.mint(). Model invalid.");
        const refused: any =
          new Error('the token model is not valid: ' + valid.why);
        refused.errorCode = valid.errorCode;
        throw errorCodes.mark(refused, valid.errorCode);
      }
      // THE STATUS-LIST INDEX (#432), claimed across the cluster before the
      // JWS is signed, for as long as the token lives. A token that cannot
      // be given one is not minted (the allocator's STS-OAUTH-0816 / 0817,
      // and the caller's own code): a JWT that a resource server could never
      // see revoked is the hole this list closes. `context.base` is the
      // realm's base, the ZCAP controller's too.
      const statusRef = await this.deps.loadStatusList().allocate({
        jti: valid.model.jti, kind: 'gnap', base: context.base || '',
        expiresAt: valid.model.exp ? Number(valid.model.exp) * 1000 : 0 });
      // `gnap.accessTokenCertificateHeader` decides the `x5c` / `x5u`, on the
      // JWS in both JWT formats — never on the JWE around jwt-encrypted, which
      // is encrypted to a resource server's key or to a secret. Off the
      // event loop for a realm key in the HSM (#1955 P8 follow-up); a
      // software key signs in place, as `signJwt()` does.
      // THE ALGORITHM IS `gnap.accessTokenSigningAlg`'s (#2694). `default`
      // names none, which is the call this was before: the realm's default
      // algorithm, off the event loop for an HSM key. A post-quantum choice
      // is signed by `signJwtAsync()`, which makes the realm's post-quantum
      // key on libuv's thread pool; any other by `signJwtOffLoop()`.
      const alg = this.jwtSigningAlg();
      // The use case is named at each call below, where
      // tests/jose_certificate_header.js reads it.
      const signOptions: any = { header: { typ: JWT_HEADER_TYP } };
      if (alg) {
        signOptions.algorithm = alg;
      }
      const recorded = { grant: 'gnap', setId: context.setId || null,
                         sessionId: context.sessionId || null };
      // The validated model has no situation fields. Put the present
      // strings back so claimsOf can place them on this JWT.
      this.keepAgentClaims(model, valid.model);
      const claims = this.claimsOf(valid.model, statusRef, context);
      const signed = alg && stsCrypto.isPqJwsAlg(alg)
        ? await helpers.signJwtAsync(claims, recorded, Object.assign(
          { certificateHeader: 'gnap-access-token' }, signOptions))
        : await helpers.signJwtOffLoop(claims, recorded, Object.assign(
          { certificateHeader: 'gnap-access-token' }, signOptions));
      if (typeof signed !== 'string' || signed.split('.').length !== 3) {
        log.debug("Leaving GnapTokens.mint(). The signer produced no JWS.");
        throw new Error('the ' + format + ' access token could not be ' +
                        'signed.');
      }
      if (format === 'jwt-signed') {
        log.debug("Leaving GnapTokens.mint(). jwt-signed.");
        return { value: signed, format: format, jti: model.jti,
                 statusIdx: statusRef.idx };
      }
      const rsKey = context.rs && context.rs.jweKey ?
        context.rs.jweKey : null;
      let options;
      if (rsKey) {
        const alg = rsKey.alg ||
                    (rsKey.kty === 'EC' ? 'ECDH-ES+A256KW' : 'RSA-OAEP-256');
        options = { alg: alg,
                    enc: String(config.value('gnap.jweEnc') || 'A256GCM'),
                    jwk: rsKey,
                    cty: 'JWT', typ: 'JWT' };
      } else {
        options = { alg: 'dir', enc: 'A256GCM', secret: this.jweSecret(),
                    cty: 'JWT', typ: 'JWT' };
      }
      const value = stsCrypto.encryptJweCompact(signed, options);
      log.debug("Leaving GnapTokens.mint(). jwt-encrypted to " +
                (rsKey ? 'the resource ' + 'server' : 'this ' + 'AS') + ".");
      return { value: value, format: format, jti: model.jti,
               statusIdx: statusRef.idx,
               encryptedTo: rsKey ? 'resource-server' :
                 'authorization-server' };
    }
    if (format === 'macaroon') {
      const minted = await macaroon.mint(model, {
        rootKey: this.macaroonKeyFor(context.rs ? context.rs.identity : ''),
        location: model.iss });
      const out = this.mintedOrThrow(format, minted);
      // THE RESOURCE SERVER'S ENTRY BROUGHT UP TO DATE (#2212), at the
      // first macaroon minted for it under a new secret: from then on its
      // entry carries the key that macaroon was minted under, and before
      // then no macaroon under that key exists. An RS verifying locally
      // learns the new key where it learned the first — its own entry —
      // and keeps the one it held for the macaroons issued before.
      if (context.rs && context.rs.identity) {
        this.refreshResourceServerKey(String(context.rs.identity));
      }
      log.debug("Leaving GnapTokens.mint(). macaroon.");
      return out;
    }
    if (format === 'biscuit') {
      const keys = this.ed25519Keys();
      const minted = await biscuit.mint(model,
                                        { privateKey: keys.privateKey,
                                          publicKey: keys.publicKey });
      log.debug("Leaving GnapTokens.mint(). biscuit.");
      return this.mintedOrThrow(format, minted);
    }
    if (format === 'zcap') {
      const minted = await zcap.mint(model,
                                     await this.zcapKeys(context.base));
      log.debug("Leaving GnapTokens.mint(). zcap.");
      return this.mintedOrThrow(format, minted);
    }
    log.debug("Leaving GnapTokens.mint(). Unknown format.");
    throw new Error('there is no access token format called "' + format +
                    '".');
  }

  // A `dir` jwt-encrypted token opened under the first generation of the
  // realm secret it decrypts under (#2212), current first. A wrong key fails
  // A256GCM's tag, so trying the next one cannot accept a forgery. Throws the
  // current key's error when none opens it, which the caller turns into
  // STS-GNAP-0341.
  private openDir(value: unknown): any {
    const { log } = this;
    const { stsCrypto } = this.deps;
    log.debug("Entering GnapTokens.openDir().");
    const secrets = this.jweSecrets();
    let first: any = null;
    for (let i = 0; i < secrets.length; i++) {
      try {
        const opened = stsCrypto.decryptJweCompact(value,
                                                   { secret: secrets[i],
                                                     allowedAlg: ['dir'],
                                                     allowedEnc:
                                                       ['A256GCM'] });
        log.debug("Leaving GnapTokens.openDir(). Generation " + i + ".");
        return opened;
      } catch (e) {
        log.debug("Caught in GnapTokens.openDir(): " +
                  ((e && e.message) || e));
        // Not this generation's; the next one is tried, and the first
        // error is the one reported when none opens it.
        first = first || e;
      }
    }
    log.debug("Leaving GnapTokens.openDir(). No generation opens it.");
    throw first || new Error('no realm secret is held to open it.');
  }

  // The resource server's stored root key made the current one (#2212).
  // Best effort: a failure is logged by `gnap_rs.ts` under STS-GNAP-0655 and
  // never refuses the token, which verifies at this AS either way.
  private refreshResourceServerKey(identifier: string): void {
    const { log } = this;
    const { errorCodes } = this.deps;
    log.debug("Entering GnapTokens.refreshResourceServerKey().");
    try {
      this.deps.loadResourceServers().ensureMacaroonKeyOf(identifier);
    } catch (e) {
      log.debug("Caught in GnapTokens.refreshResourceServerKey(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-GNAP-0655') + 'gnap: the macaroon root ' +
               'key of "' + identifier + '" could not be brought up to ' +
               'date: ' + ((e && e.message) || e));
    }
    log.debug("Leaving GnapTokens.refreshResourceServerKey().");
  }

  // Which format a presented value is, read off its shape. For a resource
  // server handed a value and no format — as a real RS that accepts several
  // formats is (`gnap_rs.ts`'s `authenticate()`).
  /**
   * Reads which format a presented value is from its shape, for a resource
   * server handed a value and no format.
   *
   * @param value - the presented token value
   * @returns the format's name
   */
  formatOf(value: unknown): string {
    const { log } = this;
    log.debug("Entering GnapTokens.formatOf().");
    const text = String(value || '');
    const dots = text.split('.').length - 1;
    if (dots === 2) {
      log.debug("Leaving GnapTokens.formatOf().");
      return 'jwt-signed';
    }
    if (dots === 4) {
      log.debug("Leaving GnapTokens.formatOf().");
      return 'jwt-encrypted';
    }
    if (/^eyJAY29udGV4d|^eyJpZCI6|^eyJ/.test(text)) {
      try {
        const json = JSON.parse(Buffer.from(text, 'base64url')
                                      .toString('utf8'));
        if (json && json.parentCapability) {
          log.debug("Leaving GnapTokens.formatOf().");
          return 'zcap';
        }
      } catch (e) {
        log.debug("Caught in GnapTokens.formatOf(): " +
                  ((e && e.message) || e));
        // Not base64url JSON; fall through to the binary formats.
        log.debug("formatOf(): not a ZCAP: " + e.message);
      }
    }
    const bytes = Buffer.from(text, 'base64url');
    if (bytes.length && bytes[0] === 0x02) {
      log.debug("Leaving GnapTokens.formatOf().");
      // libmacaroons v2 binary starts with the version byte 2.
      return 'macaroon';
    }
    log.debug("Leaving GnapTokens.formatOf().");
    return 'biscuit';
  }

  // -------------------------------------------------------------------------
  // VERIFY a value as a self-contained token. `ctx` is the format modules'
  // context (`now`, `audience`, `presentedKey`, `requiredAccess`) plus `base`,
  // `rsIdentity`, and `rsPrivateJwk` for a jwt-encrypted token to an RS key.
  // -------------------------------------------------------------------------
  /**
   * Verifies a value as a self-contained token of the named format.
   *
   * @param format - one of `FORMATS`
   * @param value - the token value
   * @param ctx - the format modules' context (`now`, `audience`,
   *   `presentedKey`, `requiredAccess`) plus `base`, `rsIdentity` and
   *   `rsPrivateJwk`
   * @returns the format's verdict: the model, or a refusal
   */
  async verify(format: string, value: any, ctx?: any): Promise<any> {
    const { log } = this;
    const { stsCrypto, macaroon, biscuit, zcap } = this.deps;
    log.debug("Entering GnapTokens.verify(). format=" + format);
    const context = ctx || {};
    if (format === 'jwt-signed' || format === 'jwt-encrypted') {
      let jws = value;
      if (format === 'jwt-encrypted') {
        try {
          const header = JSON.parse(Buffer.from(String(value).split('.')[0],
                                                'base64url')
                                          .toString('utf8'));
          const opened = header.alg === 'dir'
            ? this.openDir(value)
            : (context.rsPrivateKey
              ? stsCrypto.decryptJweCompact(value,
                                            { privateKey:
                                                context.rsPrivateKey })
              : null);
          if (!opened) {
            log.debug("Leaving GnapTokens.verify(). Encrypted to a resource " +
                      "server key this AS does not hold.");
            return this.refusal('STS-GNAP-0340', 'the access token is ' +
                                'encrypted to a resource server\'s key; ' +
                                'only that resource server can read it.');
          }
          jws = opened.plaintext.toString('utf8');
        } catch (e) {
          log.debug("Caught in GnapTokens.verify(): " +
                    ((e && e.message) || e));
          log.debug("Leaving GnapTokens.verify(). JWE does not open: " +
                    e.message);
          return this.refusal('STS-GNAP-0341', 'the encrypted access token ' +
                              'does not decrypt: ' + e.message);
        }
      }
      let claims;
      try {
        // Any asymmetric algorithm this realm signs with (#2694): a token
        // is verified by the alg it names, against this realm's own keys
        // only, so a token signed before `gnap.accessTokenSigningAlg`
        // changed still verifies after.
        claims = helpers.verifyOwnJws(jws,
                                     { algorithms: JWT_VERIFY_ALGS,
                                       clockTolerance: 0 });
      } catch (e) {
        log.debug("Caught in GnapTokens.verify(): " +
                  ((e && e.message) || e));
        // Expiry is refused below with the model's own sentence, so an
        // expired signature error is re-read without the time check.
        if (e && e.name === 'TokenExpiredError') {
          try {
            claims = helpers.verifyOwnCompactJws(jws,
                                                { algorithms: JWT_VERIFY_ALGS })
                              .claims;
          } catch (e2) {
            log.debug("Caught in GnapTokens.verify(): " +
                      ((e2 && e2.message) || e2));
            log.debug("Leaving GnapTokens.verify(). Signature refused: " +
                      e2.message);
            return this.refusal('STS-GNAP-0342', 'the access token ' +
                                'signature does not verify: ' + e2.message);
          }
        } else if (e && e.name === 'NotBeforeError') {
          claims = helpers.verifyOwnCompactJws(jws,
                                              { algorithms: JWT_VERIFY_ALGS })
                            .claims;
        } else {
          log.debug("Leaving GnapTokens.verify(). Signature refused: " +
                    (e && e.message));
          return this.refusal('STS-GNAP-0342', 'the access token ' +
                              'signature does not verify: ' +
                              (e && e.message));
        }
      }
      // The HEADER is the type (#157), read from the JWS the signature
      // above has already verified, so it is integrity-protected. The
      // payload's private marker is held as well: a JWT this realm signed
      // with the header and some other claim set is not one this module
      // minted.
      const header = helpers.peekJoseHeader(jws) || {};
      if (!GnapTokens.isHeaderType(header.typ)) {
        log.debug("Leaving GnapTokens.verify(). Header typ " +
                  (header.typ || '(none)') + ".");
        return this.refusal('STS-GNAP-0343',
                            'the JWT is not a GNAP access token: its ' +
                            'header typ is ' + (header.typ ? '"' +
                            header.typ + '"' : 'absent') + ', and a GNAP ' +
                            'access token\'s is "' + JWT_HEADER_TYP + '".');
      }
      if (claims.typ !== JWT_TYP) {
        log.debug("Leaving GnapTokens.verify(). Not a GNAP JWT.");
        return this.refusal('STS-GNAP-0343',
                            'the JWT is not a GNAP access token (payload ' +
                            'typ ' + claims.typ + ').');
      }
      const checked = this.checkModel(this.modelOfClaims(claims), context);
      log.debug("Leaving GnapTokens.verify(). jwt ok=" + checked.ok);
      return checked;
    }
    // Against every live generation of the realm secret (#2212), current
    // first. Only a broken HMAC chain (STS-GNAP-0314) moves on to the next
    // key: any other refusal was reached under the key that minted the
    // macaroon, so it is the answer. None verifying answers the current
    // key's refusal, which is the one every caller already reads.
    if (format === 'macaroon') {
      const roots = this.macaroonKeysFor(context.rsIdentity || '');
      let first: any = null;
      for (let i = 0; i < roots.length; i++) {
        const out = await macaroon.verify(value,
                                          { rootKey: roots[i],
                                            location: null }, context);
        if (out.ok || out.errorCode !== 'STS-GNAP-0314') {
          log.debug("Leaving GnapTokens.verify(). macaroon ok=" + out.ok +
                    ", generation " + i + ".");
          return out;
        }
        first = first || out;
      }
      log.debug("Leaving GnapTokens.verify(). macaroon refused.");
      return first;
    }
    // Against EVERY live generation of the Ed25519 key (#49 P5): the first
    // that verifies answers, and the current key's answer is the one given
    // when none does — the refusal every caller already reads.
    if (format === 'biscuit') {
      const generations = this.ed25519Generations();
      let first: any = null;
      for (let i = 0; i < generations.length; i++) {
        const key = { publicKey: generations[i].publicKey };
        const out = await biscuit.verify(value, key, context);
        if (out.ok) {
          log.debug("Leaving GnapTokens.verify(). biscuit ok, generation " +
                    i + ".");
          return out;
        }
        first = first || out;
      }
      log.debug("Leaving GnapTokens.verify(). biscuit refused.");
      return first;
    }
    if (format === 'zcap') {
      const current = await this.zcapKeys(context.base);
      const generations = [current].concat(current.others.map(
        function (one: any): any {
          return { cryptosuite: current.cryptosuite,
                   publicKey: one.publicKey, publicJwk: one.publicJwk,
                   keyId: one.keyId, controller: current.controller };
        }));
      let first: any = null;
      for (let i = 0; i < generations.length; i++) {
        const out = await zcap.verify(value, generations[i], context);
        if (out.ok) {
          log.debug("Leaving GnapTokens.verify(). zcap ok, generation " + i +
                    ".");
          return out;
        }
        first = first || out;
      }
      log.debug("Leaving GnapTokens.verify(). zcap refused.");
      return first;
    }
    log.debug("Leaving GnapTokens.verify(). Unknown format.");
    return this.refusal('STS-GNAP-0344',
                        'there is no access token format called "' + format +
                        '".');
  }

  // THE ALGORITHM OF THE TWO JWT FORMATS (#2694): '' for `default`, which
  // names none and so signs with the realm's default as it always did;
  // otherwise the setting through the access token's rule
  // (`helpers.usableSigningAlg()`): a choice the realm may not sign with — a
  // post-quantum one while keys.postQuantumSigning is off — is the realm's
  // default instead, said once (STS-KEYS-0178).
  /**
   * The algorithm the JWT formats are signed with, or '' for the realm's
   * default.
   *
   * @returns the algorithm, or ''
   */
  jwtSigningAlg(): string {
    const { log } = this;
    const { config, helpers } = this.deps;
    log.debug("Entering GnapTokens.jwtSigningAlg().");
    const set = String(config.value('gnap.accessTokenSigningAlg') ||
                       'default');
    const alg = set === 'default' ? '' : helpers.usableSigningAlg(set);
    log.debug("Leaving GnapTokens.jwtSigningAlg(). " + (alg || 'default'));
    return alg;
  }

  // The alg a JWT format token is signed with NOW, named: the setting's, or
  // the realm's default where it says `default`.
  private jwtAlgNamed(): string {
    const { log } = this;
    const { stsCrypto } = this.deps;
    log.debug("Entering GnapTokens.jwtAlgNamed().");
    const alg = this.jwtSigningAlg() ||
                stsCrypto.signaturePolicy.defaultJoseAlg();
    log.debug("Leaving GnapTokens.jwtAlgNamed(). " + alg);
    return alg;
  }

  // THE JWT FORMATS' ENTRY IN `GET /gnap/keys`, for the key that signs
  // them NOW (#2694). Until then it said `alg: RS256` and the realm RSA
  // key's kid whatever signed — wrong under `keys.pqcOnly`, and wrong for
  // any other choice. The signer is the one `helpers.signJwt*()` picks for
  // that algorithm and the `gnap-access-token` use case: a pinned key, a
  // signer-group key, or the realm's per-algorithm key.
  private jwtMaterial(base: string, alg: string, signer: any): any {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapTokens.jwtMaterial(). " + alg);
    log.debug("Leaving GnapTokens.jwtMaterial().");
    // The kid a jwt-signed token's header carries, which `keys.kidFormat`
    // decides (common/jose_kid.js) — the one this document names has to be
    // it.
    return { jwks_uri: helpers.rebaseTo(base, 'oauth-oidc') + '/oauth2/jwks',
             alg: alg,
             kid: signer.kid ? helpers.publishedKidFor(signer.kid) : '',
             typ: JWT_HEADER_TYP,
             // Where a revoked JWT shows (#432): the realm's access-token
             // status list, named in each token's `status.status_list`.
             status_list_aggregation_endpoint:
               this.deps.loadStatusList().aggregationUri(base) };
  }

  /**
   * `publicMaterial()`, with the JWT formats' post-quantum signer made off
   * the event loop where the realm has not made it yet: what
   * `GET /gnap/keys` answers.
   *
   * @param base - the realm's base URL
   * @returns a promise of the public verification material
   */
  async publicMaterialAsync(base: string): Promise<any> {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapTokens.publicMaterialAsync().");
    const alg = this.jwtAlgNamed();
    const signer = await helpers.signingKeyForAsync(alg, 'gnap-access-token');
    log.debug("Leaving GnapTokens.publicMaterialAsync(). " + alg);
    return this.material(base, this.jwtMaterial(base, alg, signer));
  }

  // What `GET /gnap/keys` publishes: the material an RS needs to verify the
  // self-contained formats without calling this AS. The macaroon root key is
  // NOT here — it is a secret, and per resource server.
  /**
   * Returns what `GET /gnap/keys` publishes: the material a resource server
   * needs to verify the self-contained formats. The macaroon root key is secret
   * and is not in it.
   *
   * @param base - the realm's base URL
   * @returns the public verification material
   */
  publicMaterial(base: string) {
    const { log } = this;
    const { helpers, stsCrypto } = this.deps;
    log.debug("Entering GnapTokens.publicMaterial().");
    // The console's reading, on the request thread, which must never make
    // the realm's post-quantum keys: the first one made makes all eleven,
    // SLH-DSA among them, for seconds (`helpers.curveSigningKeys()`'s
    // note). So a post-quantum signer is named only once the realm holds
    // its post-quantum keys, and until then the entry carries no kid; the
    // first token signed, or `GET /gnap/keys` (`publicMaterialAsync()`,
    // which makes them off the event loop), makes them.
    const alg = this.jwtAlgNamed();
    const made = ((helpers.stsKeysFor() || {}).pqKeys || []).length > 0;
    const signer = stsCrypto.isPqJwsAlg(alg) && !made
      ? { kid: '' } : helpers.signingKeyFor(alg, 'gnap-access-token');
    log.debug("Leaving GnapTokens.publicMaterial().");
    return this.material(base, this.jwtMaterial(base, alg, signer));
  }

  // The rest of the document, beside the JWT formats' entry.
  private material(base: string, jwt: any): any {
    const { log } = this;
    const { helpers } = this.deps;
    log.debug("Entering GnapTokens.material().");
    const keys = this.ed25519Keys();
    const raw = Buffer.from(keys.publicJwk.x, 'base64url');
    log.debug("Leaving GnapTokens.material().");
    return {
      jwt: jwt,
      biscuit: { algorithm: 'ed25519',
                 root_public_key: 'ed25519/' + raw.toString('hex'),
                 // The revoked biscuits' identifiers (#432). Non-standard,
                 // as `root_public_keys` below is.
                 revocation_endpoint: helpers.rebaseTo(base, 'gnap') +
                                      '/gnap/biscuit/revocations',
                 jwk: keys.publicJwk,
                 // Every key a biscuit this realm minted may be signed with
                 // (#49 P5): the current one first, then its next key and the
                 // retired ones still verifying. Non-standard; a verifier
                 // that knows only `root_public_key` sees the current one.
                 root_public_keys: this.ed25519Generations()
                   .map(function (one: any): string {
                     return 'ed25519/' + Buffer.from(one.publicJwk.x,
                                                     'base64url')
                       .toString('hex');
                   }) },
      // `cryptosuite` is the one proof suite this realm signs and accepts
      // zcap tokens with (#43); the controller document publishes the key
      // in the form that suite names.
      zcap: { controller: helpers.rebaseTo(base, 'gnap') +
                          '/gnap/zcap/controller',
              cryptosuite: this.zcapCryptosuite() },
      macaroon: { root_key: 'per resource server; carried (sealed) on the ' +
                  'resource server\'s application entry as ' +
                  'gnapMacaroonKey' },
      'jwt-encrypted': { authorization_server: 'dir/A256GCM under a ' +
                                               'realm-derived key ' +
                                               '(introspect)',
                         resource_server: 'the resource server\'s ' +
                                          'registered gnapJweKey' }
    };
  }

  /**
   * Describes every format for the console.
   *
   * @returns each format's description
   */
  describe() {
    const { log } = this;
    const { macaroon, biscuit, zcap } = this.deps;
    log.debug("Entering GnapTokens.describe().");
    log.debug("Leaving GnapTokens.describe().");
    return {
      jwt: { signs: this.jwtAlgNamed() + ' with the realm signing key ' +
                    '(gnap.accessTokenSigningAlg)',
             encrypts: 'dir+A256GCM ' +
             '(realm-derived) or RSA-OAEP-256 / ECDH-ES+A256KW to the ' +
             'resource server\'s gnapJweKey' },
      macaroon: macaroon.describe(),
      biscuit: biscuit.describe(),
      zcap: zcap.describe()
    };
  }

  /**
   * Says whether an access token's identifier is recorded as revoked.
   *
   * @param jti - the token identifier
   * @returns true when revoked
   */
  isRevokedJti(jti: string): boolean {
    const { log } = this;
    const { stats } = this.deps;
    log.debug("Entering GnapTokens.isRevokedJti().");
    log.debug("Leaving GnapTokens.isRevokedJti().");
    return stats.isRevoked(jti);
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before.
  /**
   * Returns the real modules the instance was built from before the composition
   * root (#50, R2) passed them.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GnapTokensDeps {
    helpers.log.debug("Entering GnapTokens.defaultDeps().");
    helpers.log.debug("Leaving GnapTokens.defaultDeps().");
    return {
      helpers: helpers,
      STS: helpers.STS,
      stsCrypto: stsCrypto,
      errorCodes: errorCodes,
      config: config,
      stats: stats,
      macaroon: macaroon,
      biscuit: biscuit,
      zcap: zcap,
      access: access,
      loadStatusList: function loadStatusList(): any {
        helpers.log.debug("Entering loadStatusList().");
        helpers.log.debug("Leaving loadStatusList().");
        return require('../oauth-oidc/access_token_status');
      },
      loadResourceServers: function loadResourceServers(): any {
        helpers.log.debug("Entering loadResourceServers().");
        helpers.log.debug("Leaving loadResourceServers().");
        return require('./gnap_rs');
      }
    };
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` (see `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<GnapTokens>(
  'gnap/gnap_tokens',
  () => new GnapTokens(GnapTokens.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The five GNAP access token formats of RFC 9767 section 5.3, behind one mint
 * and one verify.
 *
 * @namespace
 */
export = {
  GnapTokens: GnapTokens,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: GnapTokens): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  FORMATS: GnapTokens.FORMATS,
  JWT_TYP: GnapTokens.JWT_TYP,
  JWT_HEADER_TYP: GnapTokens.JWT_HEADER_TYP,
  isHeaderType: GnapTokens.isHeaderType,
  mint: slot.forward('mint'),
  verify: slot.forward('verify'),
  formatOf: slot.forward('formatOf'),
  checkModel: slot.forward('checkModel'),
  macaroonKeyFor: slot.forward('macaroonKeyFor'),
  macaroonKeysFor: slot.forward('macaroonKeysFor'),
  zcapKeys: slot.forward('zcapKeys'),
  ed25519Keys: slot.forward('ed25519Keys'),
  publicMaterial: slot.forward('publicMaterial'),
  publicMaterialAsync: slot.forward('publicMaterialAsync'),
  jwtSigningAlg: slot.forward('jwtSigningAlg'),
  describe: slot.forward('describe'),
  isRevokedJti: slot.forward('isRevokedJti')
};
