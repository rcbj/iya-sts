// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: token_macaroon.ts
//
// ===========================================================================
// THE `macaroon` GNAP TOKEN FORMAT (RFC 9767 SECTION 5.3.2), ON libmacaroons'
// V2 BINARY SERIALISATION (2026-09-12).
//
// A route-free library: it registers nothing and requires `common/helpers.js`,
// `common/error_codes.js`, `common/crypto.js` and `gnap/gnap_access.ts`, none
// of which requires anything back.
//
// **IT COMPUTES NO CRYPTOGRAPHY (#453, rcbj's decision of 2026-10-05).**
// `common/crypto.js` mints, imports, verifies and attenuates
// (`macaroonMint()`, `macaroonImport()`, `macaroonVerify()`,
// `macaroonAttenuate()`), decides the root key's minimum size
// (`MACAROON_MIN_ROOT_KEY_BYTES`) and hands back a macaroon as plain data.
// **Since ASVS 5.0.0 11.2.1 (2026-12-01) it does so on node's OpenSSL**,
// not in the npm `macaroon` package (sjcl's JavaScript HMAC), which the
// service no longer ships; the algorithm is libmacaroons' unchanged, so
// every macaroon minted before verifies after (`tests/macaroon_openssl.js`).
// What stays here is the caveat grammar, the access model and the v2
// serialiser (below) — nothing here computes the HMAC.
//
// ---------------------------------------------------------------------------
// WHAT A MACAROON IS, AND THE ONE THING IT BUYS GNAP.
//
// A macaroon is an identifier and a list of CAVEATS chained under HMAC-SHA256:
// the signature after each caveat is the HMAC of that caveat keyed by the
// signature before it, and the first key is derived from a ROOT KEY only the
// authorization server holds. Anybody holding a macaroon can append a caveat
// and compute the next signature; nobody can REMOVE one, because that means
// running the HMAC backwards. RFC 9767 section 2.2 names that property — "the
// RS [can] derive sub-tokens without having to call the AS" — and it is the
// whole reason this format is in the registry beside JWT: `attenuate()` below
// is a resource server narrowing a token it was handed, offline.
//
// THE COST IS THE OTHER HALF OF THE SAME SENTENCE: a macaroon is verified with
// the ROOT KEY, symmetric, so the verifier is the AS or somebody the AS shares
// that key with. There is no public verification material to publish and
// `describe()` says so.
//
// ---------------------------------------------------------------------------
// THE CAVEAT GRAMMAR. Nothing standardises what a first-party caveat SAYS —
// the macaroon paper leaves it to the target service — so this file defines
// it, and defines it strictly: A CAVEAT THAT DOES NOT PARSE MAKES VERIFICATION
// FAIL. A verifier that skipped caveats it did not understand would turn every
// attenuation somebody else wrote in a slightly different spelling into no
// attenuation at all, which is the failure a caveat exists to prevent.
//
//   identifier   gnap:v1:<jti>
//
//   gnap:iss=<absolute URI>                 the issuing grant endpoint
//   gnap:iat=<integer seconds>
//   gnap:sub=<string>                       optional
//   gnap:client=<instance identifier>
//   gnap:bearer                             exactly one of these two …
//   gnap:cnf=jkt:<b64url SHA-256>           … the key binding, spelt by
//   gnap:cnf=x5t:<b64url SHA-256>             `gnap_access.cnfToString()`
//   gnap:cnf=kid:<key reference>
//   gnap:flags=<flag>[,<flag>]              optional; bearer, durable
//   gnap:label=<string>                     optional
//   gnap:exp<<integer seconds>              valid while now < value
//   gnap:nbf>=<integer seconds>             optional; valid while now >= value
//   gnap:aud=<id>[ <id>]*                   optional; single spaces
//   gnap:grant=<string>                     optional; the grant a right's
//                                           limits are counted against
//   gnap:act=<b64url JSON object>           optional; the actor chain
//   gnap:access=<b64url JSON array>         RFC 9635 section 8 rights
//
// `gnap:act=` (#432) is RFC 8693 section 4.1's `act` — `{ sub, act? }`, the
// resource server that DERIVED this token (RFC 9767 section 4) outermost —
// as the JWT formats carry it. It is a caveat because a caveat is how a
// macaroon says anything, and it is an AUTHORITY caveat and never an
// attenuating one: anybody can append a caveat, so a chain read from the
// attenuation section would be a chain any holder wrote, naming whoever it
// liked. Only the authorization server, which holds the root key, writes the
// section before the boundary, so only there is the chain its statement.
//
// `gnap:grant=` (#432 phase 5) names the grant a resource server keeps a
// right's running totals against (the limits themselves are in each right
// of `gnap:access=`), an AUTHORITY caveat for `gnap:act=`'s reason: a grant a
// holder could append would be a fresh budget for the asking.
//
// A string value is one or more characters with no control character. An
// integer is decimal with no sign and no leading zero. `gnap:aud=` and
// `gnap:access=` must be non-empty.
//
// ---------------------------------------------------------------------------
// THE AUTHORITY SECTION AND THE ATTENUATION SECTION — WHY THE ORDER IS PART OF
// THE GRAMMAR.
//
// Anybody holding a macaroon can append ANY caveat, not only narrowing ones.
// `gnap:sub=alice` appended to a token that had no subject is a caveat the
// HMAC chain accepts perfectly, and a verifier that read "the sub caveat"
// would then hand a resource server a subject the AS never asserted. A token
// model read out of caveats must know WHICH caveats the AS wrote.
//
// So the AS writes its caveats in a fixed order and ALWAYS ends with exactly
// one `gnap:access=`, and that caveat is the boundary:
//
//   * THE AUTHORITY SECTION is everything up to and including the first
//     `gnap:access=`. It must hold iss, iat, client, exp and a binding exactly
//     once, and sub, nbf, aud, flags and label at most once. The model is read
//     from here and nowhere else.
//   * THE ATTENUATION SECTION is everything after it, and may hold ONLY the
//     four caveats that can only narrow: `gnap:exp<`, `gnap:nbf>=`,
//     `gnap:aud=` and `gnap:access=`, any number of each. A singular caveat
//     here — a second subject, a binding added to a bearer token, a flag — is
//     refused, because it could only be somebody trying to change a claim.
//
// Verification then enforces EVERY caveat: the earliest exp, the latest nbf,
// every aud list must name the verifying RS, and every access list must cover
// the request's requirement. The model returned is the AUTHORITY's, so a round
// trip is exact; `attenuated: true` beside it says the effective token is
// narrower than the model reads.
//
// ---------------------------------------------------------------------------
// THE ORDER OF VERIFICATION: THE HMAC CHAIN FIRST, THE GRAMMAR SECOND.
//
// A checker run for each caveat WHILE the chain is walked (the npm package's
// shape, which this service used until 2026-12-01) would report "unknown
// caveat" for a token whose real problem is that it was forged.
// `crypto.macaroonVerify()` walks the whole chain and compares the signature
// first; the grammar runs here once the chain has verified. A tampered token
// is reported as tampered.
//
// ---------------------------------------------------------------------------
// THE SERIALISER IS HERE, AND IT WAS FIRST A LIBRARY DEFECT RATHER THAN A
// PREFERENCE.
//
// `macaroon@3.0.4`'s `ByteBuffer._grow()` compares against `this._capacity`,
// which nothing ever sets, so EVERY append doubles the buffer. Its
// `exportBinary()` starts at 200 bytes and makes three appends per caveat, so
// a macaroon of five caveats asks for a buffer of gigabytes and fails with
// "Array buffer allocation failed" — and this format's authority section is
// up to twelve caveats. `encodeBinaryV2()` below writes the same bytes from
// the macaroon's plain data (the v2 layout is five field types and a
// varint). The READER is `common/crypto.js`'s `macaroonDecodeV2()` since
// 2026-12-01, because the chain is computed there over the bytes.
// `tests/gnap_token_formats.js` compares this encoder with the package's
// byte for byte on a macaroon small enough for the package's, and
// `tests/macaroon_openssl.js` reads every encoding both ways.
//
// THIRD-PARTY CAVEATS ARE REFUSED before the chain is walked. They need a
// discharge macaroon from another service, this format carries none, and
// `common/crypto.js` implements neither discharges nor their binding (its
// `macaroonVerify()` answers false for one), so the refusal here is the one
// that names the cause.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `TokenMacaroon` takes the logger, the error-code table, the access
// model (`gnap_access`) and `common/crypto.js` (which computes the chain,
// #453) through its constructor.
// The module still exports its old names as FACADES forwarding to the instance
// the composition root builds (#50, R2), for the unconverted modules and the
// tests that require it. A process that loads this module without the root
// builds a default instance when the module loads.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import stsCrypto = require('../common/crypto');
import InstanceSlot = require('../common/instance_slot');
import errorCodes = require('../common/error_codes');
import gnapAccess = require('./gnap_access');

interface TokenMacaroonDeps {
  log: {
    debug(message: string): void;
    warn(message: string): void;
  };
  errorCodes: { tag(code: string): string };
  // `gnap_access`: the model, its refusals and its presentation checks.
  access: any;
  // `common/crypto.js`: the chain, on node's OpenSSL (ASVS 11.2.1).
  stsCrypto: {
    macaroonRootKeyUsable(rootKey: unknown): boolean;
    macaroonImplementation(): { name: string; version: string;
                                license: string };
    macaroonMint(rootKey: Uint8Array, identifier: string, location: string,
                 caveats: string[]): any;
    macaroonImport(bytes: Uint8Array): any;
    macaroonVerify(bytes: Uint8Array, rootKey: Uint8Array): boolean;
    macaroonAttenuate(bytes: Uint8Array, caveats: string[]): any;
  };
}

// A caveat, read.
interface Caveat {
  kind: string;
  value: any;
}

const FORMAT = 'macaroon';
const IDENTIFIER_PREFIX = 'gnap:v1:';
// Decided by `common/crypto.js` (#453); read here for the refusals' text and
// `describe()`.
const MIN_ROOT_KEY_BYTES = stsCrypto.MACAROON_MIN_ROOT_KEY_BYTES;

const INTEGER = '(0|[1-9][0-9]{0,15})';
const STRING = '([^\\x00-\\x1f\\x7f]+)';
const CAVEATS = [
  { kind: 'iss', re: new RegExp('^gnap:iss=' + STRING + '$') },
  { kind: 'iat', re: new RegExp('^gnap:iat=' + INTEGER + '$') },
  { kind: 'sub', re: new RegExp('^gnap:sub=' + STRING + '$') },
  { kind: 'client', re: new RegExp('^gnap:client=' + STRING + '$') },
  { kind: 'bearer', re: /^gnap:bearer$/ },
  { kind: 'cnf', re: new RegExp('^gnap:cnf=' + STRING + '$') },
  { kind: 'flags', re: /^gnap:flags=([a-z]+(?:,[a-z]+)*)$/ },
  { kind: 'label', re: new RegExp('^gnap:label=' + STRING + '$') },
  { kind: 'exp', re: new RegExp('^gnap:exp<' + INTEGER + '$') },
  { kind: 'nbf', re: new RegExp('^gnap:nbf>=' + INTEGER + '$') },
  { kind: 'aud', re: /^gnap:aud=([^\s]+(?: [^\s]+)*)$/ },
  { kind: 'grant', re: new RegExp('^gnap:grant=' + STRING + '$') },
  { kind: 'act', re: /^gnap:act=([A-Za-z0-9_-]+)$/ },
  { kind: 'access', re: /^gnap:access=([A-Za-z0-9_-]+)$/ }
];

// The four caveats an attenuation may add, because each can only narrow.
const ATTENUATING = ['exp', 'nbf', 'aud', 'access'];
// Exactly once in the authority section.
const REQUIRED_ONCE = ['iss', 'iat', 'client', 'exp'];
// At most once in the authority section.
const OPTIONAL_ONCE = ['sub', 'nbf', 'aud', 'flags', 'label', 'grant',
                       'act'];

const VALUE_RE = /^[A-Za-z0-9_-]+$/;

// libmacaroons v2 binary: version byte 2; [location] identifier EOS; per
// caveat [location] identifier [vid] EOS; EOS; signature. A field is its type
// byte, a uvarint length and the bytes; EOS is the type byte 0 alone.
const FIELD_EOS = 0;
const FIELD_LOCATION = 1;
import GnapProperties = require('./properties');
const FIELD_IDENTIFIER = GnapProperties.FIELD_IDENTIFIER;
const FIELD_VID = GnapProperties.FIELD_VID;
const FIELD_SIGNATURE = GnapProperties.FIELD_SIGNATURE;

/**
 * The `macaroon` GNAP token format (RFC 9767 section 5.3.2), on libmacaroons'
 * v2 binary serialisation: an identifier and caveats chained under HMAC-SHA256.
 *
 * A route-free library. Anybody holding a macaroon can attenuate it without a
 * key.
 */
class TokenMacaroon {
  /**
   * The format's name, `macaroon`.
   */
  static readonly FORMAT = FORMAT;
  /**
   * The prefix of every macaroon identifier this service mints, `gnap:v1:`.
   */
  static readonly IDENTIFIER_PREFIX = IDENTIFIER_PREFIX;
  /**
   * The caveat kinds that may appear at most once in the authority section.
   */
  static readonly OPTIONAL_ONCE = OPTIONAL_ONCE;

  /**
   * Builds the format from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: TokenMacaroonDeps) {
    deps.log.debug("Entering TokenMacaroon.constructor().");
    deps.log.debug("Leaving TokenMacaroon.constructor().");
  }

  private refusal(code: string, why: string): any {
    const { log, access } = this.deps;
    log.debug("Entering TokenMacaroon.refusal().");
    log.debug("Leaving TokenMacaroon.refusal().");
    return access.refusal(code, why);
  }

  /**
   * Encodes a macaroon in libmacaroons' v2 binary serialisation.
   *
   * @param mac - the macaroon: `{ location, identifier, caveats, signature }`,
   *   as `common/crypto.js` hands one back (a library macaroon's getters read
   *   the same)
   * @returns the serialised bytes
   */
  encodeBinaryV2(mac: any): Buffer {
    const { log } = this.deps;
    log.debug("Entering TokenMacaroon.encodeBinaryV2().");
    const parts = [Buffer.from([2])];
    function uvarint(n) {
      log.debug("Entering uvarint().");
      const out = [];
      let x = n;
      while (x >= 0x80) {
        out.push((x & 0x7f) | 0x80);
        x = Math.floor(x / 128);
      }
      out.push(x);
      log.debug("Leaving uvarint().");
      return Buffer.from(out);
    }

    function field(type: number, data?: any) {
      log.debug("Entering field().");
      parts.push(Buffer.from([type]));
      if (type !== FIELD_EOS) {
        const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') :
                      Buffer.from(data);
        parts.push(uvarint(bytes.length), bytes);
      }
      log.debug("Leaving field().");
    }
    if (mac.location) {
      field(FIELD_LOCATION, mac.location);
    }
    field(FIELD_IDENTIFIER, mac.identifier);
    field(FIELD_EOS);
    mac.caveats.forEach(function (cav) {
      if (cav.location) {
        field(FIELD_LOCATION, cav.location);
      }
      field(FIELD_IDENTIFIER, cav.identifier);
      if (cav.vid) {
        field(FIELD_VID, cav.vid);
      }
      field(FIELD_EOS);
    });
    field(FIELD_EOS);
    field(FIELD_SIGNATURE, mac.signature);
    const out = Buffer.concat(parts);
    log.debug("Leaving TokenMacaroon.encodeBinaryV2(). " + out.length +
              " byte(s).");
    return out;
  }

  private b64uJson(value: unknown): string {
    const { log } = this.deps;
    log.debug("Entering TokenMacaroon.b64uJson().");
    log.debug("Leaving TokenMacaroon.b64uJson().");
    return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
  }

  // Strict base64url: the alphabet, no padding, and a round trip to the same
  // text — Buffer's decoder is lenient and would accept a value with junk in
  // it.
  private b64uBytes(text: unknown): Buffer | null {
    const { log } = this.deps;
    log.debug("Entering TokenMacaroon.b64uBytes().");
    if (typeof text !== 'string' || !VALUE_RE.test(text)) {
      log.debug("Leaving TokenMacaroon.b64uBytes().");
      return null;
    }
    const bytes = Buffer.from(text, 'base64url');
    log.debug("Leaving TokenMacaroon.b64uBytes().");
    return bytes.toString('base64url') === text ? bytes : null;
  }

  // -------------------------------------------------------------------------
  // One caveat to `{ kind, value }`, or null when it is outside the grammar.
  // -------------------------------------------------------------------------
  /**
   * Parses one caveat into `{ kind, value }`.
   *
   * @param text - the caveat
   * @returns the parsed caveat, or null when it is outside the grammar
   */
  parseCaveat(text: string): Caveat | null {
    const { log, access } = this.deps;
    log.debug("Entering TokenMacaroon.parseCaveat().");
    for (let i = 0; i < CAVEATS.length; i++) {
      const m = CAVEATS[i].re.exec(text);
      if (!m) {
        continue;
      }
      const kind = CAVEATS[i].kind;
      let value: any = m[1];
      switch (kind) {
        case 'iat':
        case 'exp':
        case 'nbf':
          value = Number(value);
          if (!Number.isSafeInteger(value)) {
            log.debug("Leaving TokenMacaroon.parseCaveat(). Integer out of " +
                      "range.");
            return null;
          }
          break;
        case 'bearer':
          value = true;
          break;
        case 'cnf':
          value = access.cnfFromString(value);
          if (!value) {
            log.debug("Leaving TokenMacaroon.parseCaveat(). Malformed " +
                      "confirmation.");
            return null;
          }
          break;
        case 'flags':
        case 'aud':
          value = value.split(kind === 'flags' ? ',' : ' ');
          break;
        case 'act': {
          const bytes = this.b64uBytes(value);
          let parsed;
          try {
            parsed = bytes ? JSON.parse(bytes.toString('utf8')) : null;
          } catch (e) {
            log.debug("Caught in TokenMacaroon.parseCaveat(): " +
                      ((e && e.message) || e));
            // Not JSON; null is the refusal, and the caller names the caveat.
            parsed = null;
          }
          const chain = parsed === null ? null : access.actorChain(parsed);
          if (!chain || !chain.length) {
            log.debug("Leaving TokenMacaroon.parseCaveat(). The actor chain " +
                      "is not a chain.");
            return null;
          }
          value = access.nestActors(chain);
          break;
        }
        case 'access': {
          const bytes = this.b64uBytes(value);
          let parsed;
          try {
            parsed = bytes ? JSON.parse(bytes.toString('utf8')) : null;
          } catch (e) {
            log.debug("Caught in TokenMacaroon.parseCaveat(): " +
                      ((e && e.message) || e));
            // Not JSON; null is the refusal, and the caller names the caveat.
            parsed = null;
          }
          const normal = access.normalise(parsed);
          if (!normal.ok) {
            log.debug("Leaving TokenMacaroon.parseCaveat(). Access is not a " +
                      "valid access array.");
            return null;
          }
          value = normal.access;
          break;
        }
      }
      log.debug("Leaving TokenMacaroon.parseCaveat(). kind=" + kind);
      return { kind: kind, value: value };
    }
    log.debug("Leaving TokenMacaroon.parseCaveat(). Outside the grammar.");
    return null;
  }

  // -------------------------------------------------------------------------
  // The caveats a model is written as, in the authority order the header
  // gives. Returns `{ ok:true, caveats }` or a refusal when a value cannot be
  // spelt in the grammar (whitespace inside an audience, say).
  // -------------------------------------------------------------------------
  /**
   * Returns the caveats a token model is written as, in the authority order.
   *
   * @param model - the token model
   * @returns `{ ok: true, caveats }`, or a refusal when a value cannot be spelt
   *   in the grammar
   */
  caveatsFor(model: any): any {
    const { log, access } = this.deps;
    log.debug("Entering TokenMacaroon.caveatsFor().");
    const out = [];
    out.push('gnap:iss=' + model.iss);
    out.push('gnap:iat=' + model.iat);
    if (model.sub !== null) {
      out.push('gnap:sub=' + model.sub);
    }
    out.push('gnap:client=' + model.instanceId);
    out.push(model.cnf ? 'gnap:cnf=' + access.cnfToString(model.cnf) :
             'gnap:bearer');
    if (model.flags.length) {
      out.push('gnap:flags=' + model.flags.join(','));
    }
    if (model.label !== null) {
      out.push('gnap:label=' + model.label);
    }
    out.push('gnap:exp<' + model.exp);
    if (model.nbf !== null) {
      out.push('gnap:nbf>=' + model.nbf);
    }
    if (model.aud.length) {
      out.push('gnap:aud=' + model.aud.join(' '));
    }
    if (model.grant) {
      out.push('gnap:grant=' + model.grant);
    }
    if (model.act) {
      out.push('gnap:act=' + this.b64uJson(model.act));
    }
    out.push('gnap:access=' + this.b64uJson(model.access));
    // The caveats must READ BACK as the model that was meant — through the
    // same reader verify() uses. Merely parsing is not enough: an audience of
    // "https://rs one" writes a caveat that parses perfectly, as TWO
    // audiences. This catches every value the model allows and the grammar
    // cannot carry, rather than listing them twice.
    const read = this.readCaveats(out, model.jti);
    if (!read.ok ||
        access.canonicalJson(read.model) !== access.canonicalJson(model)) {
      log.debug("Leaving TokenMacaroon.caveatsFor(). Not expressible.");
      return this.refusal('STS-GNAP-0310', 'the token model cannot be ' +
                          'written as macaroon caveats that read back as ' +
                          'the same model (an audience with whitespace in ' +
                          'it, a label with a control character, for ' +
                          'example).');
    }
    log.debug("Leaving TokenMacaroon.caveatsFor(). " + out.length +
              " caveat(s).");
    return { ok: true, caveats: out };
  }

  private rootKeyOf(keys: any): Uint8Array | null {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering TokenMacaroon.rootKeyOf().");
    const key = keys && keys.rootKey;
    if (!stsCrypto.macaroonRootKeyUsable(key)) {
      log.debug("Leaving TokenMacaroon.rootKeyOf().");
      return null;
    }
    log.debug("Leaving TokenMacaroon.rootKeyOf().");
    return key;
  }

  // -------------------------------------------------------------------------
  // mint(model, keys): keys = { rootKey: Buffer of 32+ bytes, location }.
  // -------------------------------------------------------------------------
  /**
   * Mints a macaroon carrying a token model.
   *
   * @param model - the token model `gnap_access` validates
   * @param keys - `{ rootKey, location }`: a root key of at least 32 bytes
   * @returns `{ value, format, jti }`, or a refusal
   */
  async mint(model: any, keys: any): Promise<any> {
    const { log, errorCodes, access, stsCrypto } = this.deps;
    log.debug("Entering TokenMacaroon.mint().");
    const valid = access.validateModel(model);
    if (!valid.ok) {
      log.debug("Leaving TokenMacaroon.mint(). Model invalid.");
      return valid;
    }
    const rootKey = this.rootKeyOf(keys);
    if (!rootKey) {
      log.debug("Leaving TokenMacaroon.mint(). Root key unusable.");
      return this.refusal('STS-GNAP-0310',
                          'a macaroon root key must be at least ' +
                          MIN_ROOT_KEY_BYTES +
                          ' bytes.');
    }
    const written = this.caveatsFor(valid.model);
    if (!written.ok) {
      log.debug("Leaving TokenMacaroon.mint(). Not expressible.");
      return written;
    }
    let value;
    try {
      const mac = stsCrypto.macaroonMint(
          rootKey, IDENTIFIER_PREFIX + valid.model.jti,
          typeof keys.location === 'string' ? keys.location : valid.model.iss,
          written.caveats);
      value = this.encodeBinaryV2(mac).toString('base64url');
    } catch (e) {
      log.debug("Caught in TokenMacaroon.mint(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-GNAP-0310') + 'macaroon minting failed ' +
               'in common/crypto.js: ' + e.message);
      log.debug("Leaving TokenMacaroon.mint(). Chain failure.");
      return this.refusal('STS-GNAP-0310',
                          'the macaroon could not be minted: ' +
                          e.message);
    }
    log.debug("Leaving TokenMacaroon.mint(). jti=" + valid.model.jti);
    return { value: value, format: FORMAT, jti: valid.model.jti };
  }

  // Import without verifying; shared by verify() and attenuate(). The bytes
  // go back with the macaroon, for `crypto.js` to verify or attenuate.
  private importValue(value: unknown): any {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering TokenMacaroon.importValue().");
    const bytes = this.b64uBytes(value);
    if (!bytes) {
      log.debug("Leaving TokenMacaroon.importValue(). Not base64url.");
      return this.refusal('STS-GNAP-0311',
                          'the token value is not unpadded base64url.');
    }
    let mac;
    try {
      mac = stsCrypto.macaroonImport(new Uint8Array(bytes));
    } catch (e) {
      log.debug("Caught in TokenMacaroon.importValue(): " +
                ((e && e.message) || e));
      // The reader's own sentence is the useful part of the refusal.
      log.debug("Leaving TokenMacaroon.importValue(). Import failed: " +
                e.message);
      return this.refusal('STS-GNAP-0311', 'the token value is not a ' +
                          'libmacaroons v2 binary macaroon: ' +
                          e.message);
    }
    if (mac.caveats.some(function (c) {
      return c.vid !== undefined;
    })) {
      log.debug("Leaving TokenMacaroon.importValue(). Third-party caveat.");
      return this.refusal('STS-GNAP-0313', 'the macaroon carries a ' +
                          'third-party caveat, which needs a discharge ' +
                          'macaroon this token format does not carry.');
    }
    log.debug("Leaving TokenMacaroon.importValue(). Imported.");
    return { ok: true, mac: mac, bytes: new Uint8Array(bytes) };
  }

  private decodeUtf8(bytes: Uint8Array): string | null {
    const { log } = this.deps;
    log.debug("Entering TokenMacaroon.decodeUtf8().");
    try {
      log.debug("Leaving TokenMacaroon.decodeUtf8().");
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (e) {
      log.debug("Caught in TokenMacaroon.decodeUtf8(): " +
                ((e && e.message) || e));
      log.debug("Leaving TokenMacaroon.decodeUtf8().");
      // Not UTF-8, so not a caveat in this grammar; null is the refusal.
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // The caveat list to a model and its attenuations. Returns
  // `{ ok:true, model, audience:[lists], access:[lists], exp, nbf,
  // attenuated }` or a refusal.
  // -------------------------------------------------------------------------
  private readCaveats(conditions: (string | null)[], jti: string): any {
    const { log, access } = this.deps;
    log.debug("Entering TokenMacaroon.readCaveats(). count=" +
              conditions.length);
    const authority: Record<string, any> = {};
    const lists = { audience: [], access: [], exps: [], nbfs: [] };
    let boundary = -1;
    for (let i = 0; i < conditions.length; i++) {
      const text = conditions[i];
      const parsed = text === null ? null : this.parseCaveat(text);
      if (!parsed) {
        log.debug("Leaving TokenMacaroon.readCaveats(). Caveat " + i +
                  " outside the grammar.");
        return this.refusal('STS-GNAP-0315', 'macaroon caveat ' + i + ' is ' +
                            'not in this service\'s caveat grammar, and an ' +
                            'unknown caveat is never skipped.');
      }
      const inAuthority = boundary < 0;
      if (!inAuthority && ATTENUATING.indexOf(parsed.kind) < 0) {
        log.debug("Leaving TokenMacaroon.readCaveats(). Singular caveat in " +
                  "attenuation section.");
        return this.refusal('STS-GNAP-0316',
                            'macaroon caveat ' + i + ' (gnap:' + parsed.kind +
                            ') follows the authority section, where only ' +
                            'exp, nbf, aud and access may be added.');
      }
      if (inAuthority) {
        const kind = parsed.kind === 'bearer' ? 'cnf' : parsed.kind;
        if (authority[kind] !== undefined) {
          log.debug("Leaving TokenMacaroon.readCaveats(). Repeated " +
                    "authority caveat.");
          return this.refusal('STS-GNAP-0316', 'the macaroon\'s authority ' +
                              'section repeats gnap:' + kind + '.');
        }
        authority[kind] = parsed.kind === 'bearer' ? null : parsed.value;
        if (parsed.kind === 'access') {
          boundary = i;
        }
      }
      switch (parsed.kind) {
        case 'aud':
          lists.audience.push(parsed.value);
          break;
        case 'access':
          lists.access.push(parsed.value);
          break;
        case 'exp':
          lists.exps.push(parsed.value);
          break;
        case 'nbf':
          lists.nbfs.push(parsed.value);
          break;
      }
    }
    const missing = REQUIRED_ONCE.concat(['cnf', 'access']).filter(
        function (k) {
      return authority[k] === undefined;
    });
    if (missing.length) {
      log.debug("Leaving TokenMacaroon.readCaveats(). Missing " +
                missing.join(','));
      return this.refusal('STS-GNAP-0316', 'the macaroon\'s authority ' +
                          'section lacks gnap:' +
                          missing.join(', gnap:') + '.');
    }
    const model = {
      jti: jti,
      iss: authority.iss,
      sub: authority.sub === undefined ? null : authority.sub,
      aud: authority.aud === undefined ? [] : authority.aud,
      instanceId: authority.client,
      access: authority.access,
      flags: authority.flags === undefined ? [] : authority.flags,
      cnf: authority.cnf,
      iat: authority.iat,
      nbf: authority.nbf === undefined ? null : authority.nbf,
      exp: authority.exp,
      label: authority.label === undefined ? null : authority.label,
      act: authority.act === undefined ? null : authority.act,
      grant: authority.grant === undefined ? null : authority.grant
    };
    const valid = access.validateModel(model);
    if (!valid.ok) {
      log.debug("Leaving TokenMacaroon.readCaveats(). Authority section is " +
                "not a valid model.");
      return this.refusal('STS-GNAP-0316', 'the macaroon\'s authority ' +
                          'section is not a valid token model: ' + valid.why);
    }
    log.debug("Leaving TokenMacaroon.readCaveats(). Model read.");
    return {
      ok: true,
      model: valid.model,
      audience: lists.audience,
      access: lists.access,
      exp: Math.min.apply(null, lists.exps),
      nbf: lists.nbfs.length ? Math.max.apply(null, lists.nbfs) : null,
      attenuated: boundary < conditions.length - 1
    };
  }

  // -------------------------------------------------------------------------
  // verify(value, keys, context) -> { ok:true, model, attenuated } | refusal.
  // keys = { rootKey }. OPTIONAL_ONCE is enforced by readCaveats()'s repeat
  // check, which covers every authority kind.
  // -------------------------------------------------------------------------
  /**
   * Verifies a macaroon under its root key and checks it against the
   * presentation context.
   *
   * @param value - the presented token value
   * @param keys - `{ rootKey }`
   * @param context - the presentation to check the token against
   * @returns `{ ok: true, model, attenuated }`, or a refusal
   */
  async verify(value: unknown, keys: any, context?: any): Promise<any> {
    const { log, access, stsCrypto } = this.deps;
    log.debug("Entering TokenMacaroon.verify().");
    const rootKey = this.rootKeyOf(keys);
    if (!rootKey) {
      log.debug("Leaving TokenMacaroon.verify(). Root key unusable.");
      return this.refusal('STS-GNAP-0310',
                          'a macaroon root key must be at least ' +
                          MIN_ROOT_KEY_BYTES +
                          ' bytes.');
    }
    const imported = this.importValue(value);
    if (!imported.ok) {
      log.debug("Leaving TokenMacaroon.verify(). Import refused.");
      return imported;
    }
    const mac = imported.mac;
    const identifier = this.decodeUtf8(mac.identifier);
    if (identifier === null || identifier.indexOf(IDENTIFIER_PREFIX) !== 0 ||
        identifier.length === IDENTIFIER_PREFIX.length) {
      log.debug("Leaving TokenMacaroon.verify(). Identifier is not gnap:v1.");
      return this.refusal('STS-GNAP-0312',
                          'the macaroon identifier is not "' +
                          IDENTIFIER_PREFIX + '<jti>", so this is not a ' +
                          'GNAP macaroon this service minted.');
    }
    // Every caveat is accepted while the chain is walked: the grammar runs
    // after the signature is known to be good (see the header). Why the
    // chain failed is in `crypto.js`'s debug log.
    if (!stsCrypto.macaroonVerify(imported.bytes, rootKey)) {
      log.debug("Leaving TokenMacaroon.verify(). HMAC chain failed.");
      return this.refusal('STS-GNAP-0314', 'the macaroon\'s HMAC chain ' +
                          'does not verify under this authorization ' +
                          'server\'s root key — it was altered, a caveat ' +
                          'was removed, or another key minted it.');
    }
    const conditions = mac.caveats.map((c) => {
      return this.decodeUtf8(c.identifier);
    });
    const read = this.readCaveats(conditions,
                                  identifier.slice(IDENTIFIER_PREFIX.length));
    if (!read.ok) {
      log.debug("Leaving TokenMacaroon.verify(). Caveats refused.");
      return read;
    }
    const failed = access.checkPresentation(read.model, context, {
      exp: read.exp, nbf: read.nbf, audience: read.audience,
      access: read.access
    });
    if (failed) {
      log.debug("Leaving TokenMacaroon.verify(). Presentation refused.");
      return failed;
    }
    log.debug("Leaving TokenMacaroon.verify(). Verified jti=" +
              read.model.jti);
    return { ok: true, model: read.model, attenuated: read.attenuated };
  }

  // -------------------------------------------------------------------------
  // attenuate(value, caveats): what a resource server does to derive a
  // narrower token without calling the AS (RFC 9767 section 2.2). Each entry
  // is `{ exp }`, `{ nbf }`, `{ aud: [ids] }`, `{ access: [rights] }`, or a
  // caveat string in the grammar of one of those four. Needs no key — that is
  // the point of the format. Returns `{ ok:true, value, format }` or a
  // refusal.
  // -------------------------------------------------------------------------
  /**
   * Appends caveats to a macaroon, deriving a narrower token without calling
   * the AS (RFC 9767 section 2.2). Needs no key.
   *
   * @param value - the macaroon to attenuate
   * @param caveats - each `{ exp }`, `{ nbf }`, `{ aud }`, `{ access }`, or a
   *   caveat string in one of those grammars
   * @returns `{ ok: true, value, format }`, or a refusal
   */
  async attenuate(value: unknown, caveats: any[]): Promise<any> {
    const { log, errorCodes, stsCrypto } = this.deps;
    log.debug("Entering TokenMacaroon.attenuate().");
    if (!Array.isArray(caveats) || caveats.length === 0) {
      log.debug("Leaving TokenMacaroon.attenuate(). No caveats.");
      return this.refusal('STS-GNAP-0317', 'an attenuation is a non-empty ' +
                          'array of caveats.');
    }
    const texts = [];
    for (let i = 0; i < caveats.length; i++) {
      const c = caveats[i];
      let text = null;
      if (typeof c === 'string') {
        text = c;
      } else if (c && typeof c === 'object' && Object.keys(c).length === 1) {
        if (c.exp !== undefined) {
          text = 'gnap:exp<' + c.exp;
        } else if (c.nbf !== undefined) {
          text = 'gnap:nbf>=' + c.nbf;
        } else if (Array.isArray(c.aud)) {
          text = 'gnap:aud=' + c.aud.join(' ');
        } else if (c.access !== undefined) {
          text = 'gnap:access=' + this.b64uJson(c.access);
        }
      }
      const parsed = text === null ? null : this.parseCaveat(text);
      if (!parsed || ATTENUATING.indexOf(parsed.kind) < 0) {
        log.debug("Leaving TokenMacaroon.attenuate(). Caveat " + i +
                  " is not an attenuation.");
        return this.refusal('STS-GNAP-0317', 'attenuation ' + i + ' is not ' +
                            'an exp, nbf, aud or access caveat in this ' +
                            'service\'s grammar.');
      }
      texts.push(text);
    }
    const imported = this.importValue(value);
    if (!imported.ok) {
      log.debug("Leaving TokenMacaroon.attenuate(). Import refused.");
      return imported;
    }
    let out;
    try {
      const mac = stsCrypto.macaroonAttenuate(imported.bytes, texts);
      out = this.encodeBinaryV2(mac).toString('base64url');
    } catch (e) {
      log.debug("Caught in TokenMacaroon.attenuate(): " +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-GNAP-0317') + 'macaroon attenuation ' +
               'failed in common/crypto.js: ' +
               e.message);
      log.debug("Leaving TokenMacaroon.attenuate(). Chain failure.");
      return this.refusal('STS-GNAP-0317', 'the macaroon could not be ' +
                          'attenuated: ' + e.message);
    }
    log.debug("Leaving TokenMacaroon.attenuate(). Added " + texts.length +
              " caveat(s).");
    return { ok: true, value: out, format: FORMAT };
  }

  /**
   * Describes the format for the console: its library, algorithms and the
   * fields it carries.
   *
   * @returns the format's description
   */
  describe() {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering TokenMacaroon.describe().");
    const out = {
      name: FORMAT,
      // The chain is node's OpenSSL since ASVS 5.0.0 11.2.1 (2026-12-01),
      // not the npm `macaroon` package, which the service no longer ships.
      libraries: [stsCrypto.macaroonImplementation()],
      algorithms: [
        ['Caveat chain MAC', ['HMAC-SHA256']],
        ['Root key derivation', ['HMAC-SHA256 keyed with ' +
                                 '"macaroons-key-generator"']],
        ['Root key', ['symmetric, ' + MIN_ROOT_KEY_BYTES + '+ bytes, held ' +
            'by the AS']],
        ['Serialisation', ['libmacaroons v2 binary, unpadded base64url']],
        ['Third-party caveats', ['refused']]
      ],
      carries: ['jti', 'iss', 'sub', 'aud', 'instanceId', 'access', 'flags',
                'cnf',
                'iat', 'nbf', 'exp', 'label', 'act', 'grant'],
      cannot: []
    };
    log.debug("Leaving TokenMacaroon.describe().");
    return out;
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before.
  /**
   * Returns the real modules the instance was built from before the composition
   * root (#50, R2) passed them.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): TokenMacaroonDeps {
    helpers.log.debug("Entering TokenMacaroon.defaultDeps().");
    helpers.log.debug("Leaving TokenMacaroon.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      access: gnapAccess,
      stsCrypto: stsCrypto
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
const slot = new InstanceSlot<TokenMacaroon>(
  'gnap/token_macaroon',
  () => new TokenMacaroon(TokenMacaroon.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The `macaroon` GNAP token format (RFC 9767 section 5.3.2).
 *
 * A route-free library: mint, verify, attenuate and describe.
 *
 * @namespace
 */
export = {
  TokenMacaroon: TokenMacaroon,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: TokenMacaroon): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  FORMAT: TokenMacaroon.FORMAT,
  IDENTIFIER_PREFIX: TokenMacaroon.IDENTIFIER_PREFIX,
  mint: slot.forward('mint'),
  verify: slot.forward('verify'),
  attenuate: slot.forward('attenuate'),
  describe: slot.forward('describe'),
  parseCaveat: slot.forward('parseCaveat'),
  caveatsFor: slot.forward('caveatsFor'),
  encodeBinaryV2: slot.forward('encodeBinaryV2'),
  OPTIONAL_ONCE: TokenMacaroon.OPTIONAL_ONCE
};
