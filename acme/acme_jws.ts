// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: acme_jws.ts
//
// ---------------------------------------------------------------------------
// WHAT AN ACME REQUEST IS ON THE WIRE, READ STRICTLY (RFC 8555 SECTION 6).
//
// Every POST to an ACME resource is a FLATTENED JWS JSON object (RFC 7515
// section 7.2.2) carrying a protected header with `alg`, `nonce`, `url` and
// exactly one of `jwk` or `kid`. This module is everything about that envelope
// that can be decided without a store: the media type, the three members, the
// strict base64url, the header's shape, the account key's shape, the
// signature, the Replay-Nonce, the External Account Binding (section 7.3.4),
// the payload schemas of each resource (the model's since #1579), the
// contact URIs, and RFC 9773's certificate identifier.
//
// **A LIBRARY (rule 3).** It registers no route and holds no state, so an
// in-process test can require it and `acme/acme.ts` can be the only file that
// knows a request exists. It requires `common/crypto.js` for every signature
// and MAC it checks — the one place this service verifies anything (rule 3r)
// — and never hand-rolls one: `verifyFlattened()` rebuilds the compact form
// and hands it to `verifyCompactJws()` with the one algorithm the header
// named, which is RFC 8725 section 3.1's rule that the verifier and not the
// token chooses.
//
// **EVERY PARSE IS INSIDE A TRY AND ANSWERS A REFUSAL, NEVER A THROW.** A JWS
// is attacker-controlled bytes all the way down — base64 inside JSON inside
// base64 inside JSON — and a parse error that escaped would be a 500 with a
// stack trace where RFC 8555 section 6.7 wants a problem document.
//
// A refusal here is `{ ok: false, type, status, code, detail }`: the ACME
// error type (section 6.7, without its URN prefix), the HTTP status, the STS
// error code the route marks on the response, and a sentence for `detail`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `AcmeJws` takes the modules it uses through its constructor
// (`AcmeJwsDeps`). Since #50's R2 the composition root builds the instance
// (`AcmeJws.defaultDeps()`) and installs it; the module's old export names are
// FACADES that forward to it, for the JavaScript callers, and a process without
// the root builds a default when the module finishes loading. `AcmeJws` is
// exported beside them for the composition root.
// ---------------------------------------------------------------------------

import net = require('net');
import asn1js = require('asn1js');
import pkijs = require('pkijs');
import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
const { log } = helpers;
import stsCrypto = require('../common/crypto');
// acme.minAccountRsaBits (#3486). A leaf over the settings; required here
// so both doors of an account key read the same floor.
import config = require('../common/config');
// Reads the code `common/crypto.js` marks on a refusal, to tell a key the
// realm does not accept from a signature that does not verify (#2542).
import errorCodes = require('../common/error_codes');
// The secrets every node shares (2026-09-14, #46). A LIBRARY; see
// nonceSecret().
import clusterSecrets = require('../cluster/cluster_secrets');
// Which cell this process serves (#98): a Replay-Nonce is bound to it. A leaf.
import cells = require('../common/cells');
import validation = require('../common/validation');
import InstanceSlot = require('../common/instance_slot');
// THE REQUEST SHAPES AND THE REGISTERS ARE THE MODEL'S (#1579):
// `models/enrollment/acme.tsp`. A leaf.
import EnrollmentModel = require('../common/enrollment_model');
// The post-quantum JOSE names an account key may use (#2685). A leaf.
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');

// The media type RFC 8555 section 6.2 requires of every POST body.
/**
 * The media type RFC 8555 section 6.2 requires of every POST body:
 * `application/jose+json`.
 */
const MEDIA_TYPE = 'application/jose+json';

// What every error type is prefixed with (section 6.7).
/**
 * The prefix of every ACME error type (section 6.7).
 */
const ERROR_PREFIX = 'urn:ietf:params:acme:error:';

// ---------------------------------------------------------------------------
// THE SIGNATURE ALGORITHMS AN ACCOUNT KEY MAY USE, AND THE MACS AN EXTERNAL
// ACCOUNT BINDING MAY BE MADE WITH: the model's `account-algorithms` and
// `eab-algorithms` registers (#1579), whose comments say why each is in and
// what is left out. A request with another is answered
// `badSignatureAlgorithm` with the list in `algorithms`, in the model's
// order, as section 6.2 asks.
// ---------------------------------------------------------------------------
/**
 * The signature algorithms an account key may use: the asymmetric ones with an
 * RFC 7638 thumbprint, since an account is its key's thumbprint.
 */
const ACCOUNT_ALGS = EnrollmentModel.names('acme', 'account-algorithms');

// ---------------------------------------------------------------------------
// POST-QUANTUM ACCOUNT KEYS (#2685): every post-quantum JOSE algorithm —
// ML-DSA (RFC 9964), SLH-DSA and the seven composites of
// draft-ietf-jose-pq-composite-sigs — while `keys.postQuantumSigning` is on,
// and none while it is off, where this realm accepts no post-quantum
// signature anywhere. They come from the algorithm registry rather than the
// model's register, which holds the classical list, because the registry is
// where a post-quantum JOSE name is defined and the two must not drift.
//
// The refusal this replaces said an AKP key has no RFC 7638 thumbprint. It
// has one: RFC 9964 section 3 names `alg`, `kty` and `pub` as its required
// members, and `common/crypto.js`'s THUMBPRINT_MEMBERS takes them (DPoP has
// bound post-quantum keys by it since #150). `alg` being one of them is what
// makes the account a key FOR ONE ALGORITHM: the same bytes under another
// `alg` are another thumbprint, so another account.
//
// The check runs in place, as every account signature does: an ML-DSA or
// composite verification is a fraction of a millisecond and an SLH-DSA-128s
// one a few, the cost of the RSA-4096 check this surface already makes.
// ---------------------------------------------------------------------------
/**
 * The signature algorithms an account key may use now: the model's register,
 * then every post-quantum JOSE algorithm while `keys.postQuantumSigning` is
 * on.
 *
 * @returns the algorithm names, in that order
 */
function accountAlgorithms(): string[] {
  log.debug("Entering accountAlgorithms().");
  const postQuantum = stsCrypto.signaturePolicy.postQuantumOn()
    ? algorithmRegistry.postQuantumJoseNames() : [];
  log.debug("Leaving accountAlgorithms(). " + postQuantum.length +
            ' post-quantum.');
  return ACCOUNT_ALGS.concat(postQuantum);
}

/**
 * The MACs an External Account Binding may be made with.
 */
const EAB_ALGS = EnrollmentModel.names('acme', 'eab-algorithms');

// The absolute floor of an RSA account key. RFC 8555 names no floor; 2048 is
// the floor every public CA applies and the one the CA/Browser Forum
// requires of a subscriber key. acme.minAccountRsaBits may only raise it
// (#3486): product's default is 3072, and naming 2048 restores this floor.
/**
 * The smallest RSA account key accepted, in bits. acme.minAccountRsaBits
 * may only raise it.
 */
import AcmeProperties = require('./properties');
const MIN_RSA_BITS = AcmeProperties.MIN_RSA_BITS;

// Protected-header members this service refuses rather than ignores. `crit`
// would require understanding an extension it has not been told about (RFC
// 7515 section 4.1.11); `b64` changes what the signature covers (RFC 7797);
// `jku`, `x5u` and `x5c` point at a key somewhere other than `jwk` or `kid`,
// and section 6.2 allows exactly those two.
const REFUSED_HEADER_MEMBERS = ['crit', 'b64', 'jku', 'x5u', 'x5c'];

// Private members a JWK must never carry into a header (RFC 7518 section 6).
// `priv` is an AKP key's private member (RFC 9964 section 3, #2685).
const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k',
                             'priv'];

// The curve each ECDSA algorithm is pinned to (RFC 7518 section 3.4).
const EC_CURVE_FOR = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };

// The revocation reasons a SUBSCRIBER may give (RFC 5280 section 5.3.1 codes):
// the model's `revocation-reasons` register (#1579), which says why each of
// the others is refused.
/**
 * The RFC 5280 revocation reasons a subscriber may give, by code.
 */
const REVOCATION_REASONS = EnrollmentModel.map('acme', 'revocation-reasons',
                                               true);

const B64URL = /^[A-Za-z0-9_-]*$/;

// What `AcmeJws` needs from the rest of the service: the modules this file
// used to reach for itself, passed in so that the composition root can build
// one and a test can build one with stubs.
interface AcmeJwsDeps {
  net: typeof net;
  asn1js: typeof asn1js;
  pkijs: typeof pkijs;
  log: typeof log;
  stsCrypto: typeof stsCrypto;
  clusterSecrets: typeof clusterSecrets;
  validation: typeof validation;
  cells: typeof cells;
}

/**
 * What an ACME request is on the wire, read strictly (RFC 8555 section 6): the
 * flattened JWS, its header and key, the signature, the Replay-Nonce, the
 * External Account Binding, the payload schemas, contacts and RFC 9773's
 * certificate identifier.
 *
 * A library holding no state. Every parse answers a refusal rather than
 * throwing; every signature and MAC is checked by `common/crypto.js` with the
 * one algorithm the header named.
 */
class AcmeJws {
  /**
   * Creates the reader.
   *
   * @param deps - net, asn1js, pkijs, the logger,
   * `common/crypto.js`, the cluster secrets and validation
   */
  constructor(private readonly deps: AcmeJwsDeps) {
    deps.log.debug("Entering AcmeJws.constructor().");
    deps.log.debug("Leaving AcmeJws.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the dependencies
   */
  static defaultDeps(): AcmeJwsDeps {
    log.debug("Entering AcmeJws.defaultDeps().");
    log.debug("Leaving AcmeJws.defaultDeps().");
    return {
      net: net,
      asn1js: asn1js,
      pkijs: pkijs,
      log: log,
      stsCrypto: stsCrypto,
      clusterSecrets: clusterSecrets,
      validation: validation,
      cells: cells
    };
  }

  // What loading this module did with its instance before R2, run once
  // for whichever instance is installed (#50, R2) — which the root does as
  // it loads the stack, so still AT REQUIRE TIME:
  //
  // AT REQUIRE TIME, and that is the whole of what makes the Replay-Nonce
  // paragraph below true. A lazy first call would put the secret into the
  // environment of whichever process answered the first ACME request — and
  // `request_pool.js` forks its workers EAGERLY, before the listener binds,
  // so by then every worker would already hold an environment without it and
  // each would generate a secret of its own: a nonce issued by one worker
  // refused as forged by the next, in exactly the `dispatch` mode the
  // self-describing nonce exists for.
  /**
   * Makes the Replay-Nonce secret at load, before request workers fork, so
   * every process shares it.
   *
   * @param instance - the instance installed
   */
  static wire(instance: AcmeJws): void {
    log.debug("Entering AcmeJws.wire().");
    instance.nonceSecret();
    log.debug("Leaving AcmeJws.wire().");
  }

  // ---------------------------------------------------------------------------
  // REFUSALS.
  // ---------------------------------------------------------------------------
  /**
   * Builds an ACME refusal.
   *
   * @param type - the ACME error type, without its prefix
   * @param status - the HTTP status
   * @param code - the error code
   * @param detail - the problem's detail
   * @param extra - further members, such as `algorithms`
   * @returns `{ ok: false, type, status, code, detail, ... }`
   */
  refusal(type, status, code, detail, extra?) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.refusal(). type=" + type + " code=" + code);
    log.debug("Leaving AcmeJws.refusal().");
    return Object.assign({ ok: false, type: type, status: status, code: code,
                           detail: String(detail) }, extra || {});
  }

  // The first issue zod reported, as a sentence.
  /**
   * Turns the first issue zod reported into a sentence.
   *
   * @param error - zod's error
   * @param what - what was being read
   * @returns the sentence
   */
  zodSentence(error, what) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.zodSentence().");
    const issue = ((error && error.issues) || [])[0];
    if (!issue) {
      log.debug("Leaving AcmeJws.zodSentence(). No issue.");
      return 'the ' + what + ' did not validate.';
    }
    const where = (issue.path || []).length ? issue.path.join('.') : what;
    log.debug("Leaving AcmeJws.zodSentence().");
    return 'the ' + what + ' member "' + where + '" is not acceptable: ' +
           String(issue.message).slice(0, 200) + '.';
  }

  // ---------------------------------------------------------------------------
  // THE MEDIA TYPE. Parameters are compared away (a `charset` on a JSON type is
  // meaningless but harmless); the type itself must be exactly this one.
  // ---------------------------------------------------------------------------
  /**
   * Tells whether a Content-Type is `application/jose+json`, parameters
   * ignored.
   *
   * @param contentType - the header's value
   * @returns true when it is
   */
  isJoseJson(contentType) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.isJoseJson().");
    const type = String(contentType || '').split(';')[0].trim().toLowerCase();
    log.debug("Leaving AcmeJws.isJoseJson(). type=" + type);
    return type === MEDIA_TYPE;
  }

  // ---------------------------------------------------------------------------
  // STRICT BASE64URL (RFC 7515 section 2: no padding, no whitespace, the
  // URL-safe alphabet). Canonical as well as well-formed: the decoded bytes
  // must encode back to exactly what was sent, so two spellings of one value
  // cannot both be accepted — which matters for a nonce, whose spelling is its
  // identity.
  // ---------------------------------------------------------------------------
  /**
   * Decodes strict, canonical base64url: the URL-safe alphabet, no padding, and
   * bytes that encode back to exactly what was sent.
   *
   * @param text - the text
   * @param allowEmpty - true to accept the empty string
   * @returns the bytes, or null when not strict base64url
   */
  decodeB64url(text, allowEmpty) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.decodeB64url().");
    const value = String(text == null ? '' : text);
    if (!value.length) {
      log.debug("Leaving AcmeJws.decodeB64url(). Empty.");
      return allowEmpty ? Buffer.alloc(0) : null;
    }
    if (!B64URL.test(value) || value.length % 4 === 1) {
      log.debug("Leaving AcmeJws.decodeB64url(). Not the alphabet.");
      return null;
    }
    const bytes = Buffer.from(value, 'base64url');
    if (bytes.toString('base64url') !== value) {
      log.debug("Leaving AcmeJws.decodeB64url(). Not canonical.");
      return null;
    }
    log.debug("Leaving AcmeJws.decodeB64url().");
    return bytes;
  }

  /**
   * Encodes bytes as base64url.
   *
   * @param bytes - the bytes
   * @returns the text
   */
  b64u(bytes) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.b64u().");
    log.debug("Leaving AcmeJws.b64u().");
    return Buffer.from(bytes).toString('base64url');
  }

  // JSON out of attacker bytes: parsed in a try, walked for polluting keys and
  // depth by `common/validation.js`, and required to be an OBJECT.
  /**
   * Parses attacker bytes as a JSON object, walked for polluting keys and
   * depth.
   *
   * @param bytes - the bytes
   * @param what - what is being read, for the message
   * @returns `{ ok, value }` or `{ ok: false, detail }`
   */
  readJsonObject(bytes, what) {
    const { log, validation } = this.deps;
    log.debug("Entering AcmeJws.readJsonObject(). what=" + what);
    let value = null;
    try {
      value = JSON.parse(Buffer.from(bytes).toString('utf8'));
    } catch (e) {
      log.debug("Caught in AcmeJws.readJsonObject(): " +
                ((e && e.message) || e));
      log.debug("Leaving AcmeJws.readJsonObject(). Not JSON.");
      return { ok: false, detail: 'the ' + what + ' is not JSON.' };
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      log.debug("Leaving AcmeJws.readJsonObject(). Not an object.");
      return { ok: false, detail: 'the ' + what + ' is not a JSON object.' };
    }
    const walked = validation.checkDocument(value, what, { maxDepth: 8,
                                                           maxKeys: 1024 });
    if (!walked.ok) {
      log.debug("Leaving AcmeJws.readJsonObject(). The document was refused.");
      return { ok: false, detail: String(walked.detail || walked.code) };
    }
    log.debug("Leaving AcmeJws.readJsonObject().");
    return { ok: true, value: value };
  }

  /**
   * Checks a parsed value is a flattened JWS JSON object of exactly
   * `protected`, `payload` and `signature`, each strict base64url.
   *
   * @param value - the parsed value
   * @param what - what it is, for the message
   * @returns the three members encoded and decoded, or a refusal
   */
  parseFlattenedObject(value, what) {
    const { log, validation } = this.deps;
    log.debug("Entering AcmeJws.parseFlattenedObject(). what=" + what);
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      log.debug("Leaving AcmeJws.parseFlattenedObject(). Not an object.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0012',
                          'The ' + what + ' is not a flattened JWS JSON ' +
                          'object (RFC 7515 section 7.2.2).');
    }
    const walked = validation.checkDocument(value, what, { maxDepth: 4,
                                                           maxKeys: 16 });
    if (!walked.ok) {
      log.debug("Leaving AcmeJws.parseFlattenedObject(). Refused by the " +
                "walker.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0012',
                          'The ' + what + ' was ' +
                          'refused: ' + String(walked.detail || walked.code));
    }
    const parsed = FLATTENED.safeParse(value);
    if (!parsed.success) {
      log.debug("Leaving AcmeJws.parseFlattenedObject(). Refused by the " +
                "schema.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0012',
                          'The ' + what + ' must carry exactly "protected", ' +
                          '"payload" and "signature" (RFC 8555 section 6.2 ' +
                          'allows no unprotected header): ' +
                          this.zodSentence(parsed.error, what));
    }
    const header = this.decodeB64url(parsed.data.protected, false);
    const payload = this.decodeB64url(parsed.data.payload, true);
    const signature = this.decodeB64url(parsed.data.signature, false);
    if (!header || !payload || !signature) {
      log.debug("Leaving AcmeJws.parseFlattenedObject(). Not strict " +
                "base64url.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0013',
                          'A member of the ' +
                          what +
                          ' is not strict base64url: the URL-safe alphabet, ' +
                          'no padding and no whitespace (RFC 7515 section 2).');
    }
    log.debug("Leaving AcmeJws.parseFlattenedObject().");
    return { ok: true, protectedB64: parsed.data.protected,
             payloadB64: parsed.data.payload,
             signatureB64: parsed.data.signature,
             headerBytes: header, payloadBytes: payload };
  }

  // The body of a POST, which arrives as the TEXT the parser in common/app.js
  // left on `req.body`.
  /**
   * Parses the text of an ACME POST body as a flattened JWS.
   *
   * @param text - the body
   * @returns as `parseFlattenedObject()`
   */
  parseBody(text) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.parseBody().");
    const read = this.readJsonObject(Buffer.from(String(text == null ? '' :
                                                        text),
                                                 'utf8'), 'request body');
    if (!read.ok) {
      log.debug("Leaving AcmeJws.parseBody(). Unreadable.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0012',
                          'The request body is ' +
                          'not a flattened JWS JSON object: ' + read.detail);
    }
    log.debug("Leaving AcmeJws.parseBody().");
    return this.parseFlattenedObject(read.value, 'request body');
  }

  /**
   * Parses and checks a JWS's protected header: `alg`, `nonce`, `url` and
   * exactly one of `jwk` and `kid`, refusing the members that point at another
   * key.
   *
   * @param parts - what `parseFlattenedObject()` returned
   * @returns `{ ok, header }` or a refusal
   */
  parseProtectedHeader(parts) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.parseProtectedHeader().");
    const read = this.readJsonObject(parts.headerBytes, 'protected header');
    if (!read.ok) {
      log.debug("Leaving AcmeJws.parseProtectedHeader(). Unreadable.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0014',
                          'The JWS protected ' +
                          'header is unreadable: ' + read.detail);
    }
    const refused = REFUSED_HEADER_MEMBERS.filter(function (name) {
      return Object.prototype.hasOwnProperty.call(read.value, name);
    });
    if (refused.length) {
      log.debug("Leaving AcmeJws.parseProtectedHeader(). A refused member.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0014',
                          'The protected header carries "' + refused[0] +
                          '". An ACME request names its key with "jwk" or ' +
                          '"kid" and nothing else (RFC 8555 section 6.2), ' +
                          'and this server understands no critical extension.');
    }
    const parsed = HEADER.safeParse(read.value);
    if (!parsed.success) {
      log.debug("Leaving AcmeJws.parseProtectedHeader(). Refused by the " +
                "schema.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0014',
                          'The JWS protected ' +
                          'header is not acceptable: ' +
                          this.zodSentence(parsed.error, 'protected header'));
    }
    log.debug("Leaving AcmeJws.parseProtectedHeader().");
    return { ok: true, header: parsed.data };
  }

  /**
   * Checks an algorithm is one an account key may use; `badSignatureAlgorithm`
   * otherwise.
   *
   * @param alg - the header's `alg`
   * @returns `{ ok }` or a refusal listing the algorithms
   */
  checkAlgorithm(alg) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.checkAlgorithm(). alg=" + alg);
    const accepted = accountAlgorithms();
    if (accepted.indexOf(String(alg)) < 0) {
      log.debug("Leaving AcmeJws.checkAlgorithm(). Unsupported.");
      return this.refusal('badSignatureAlgorithm', HttpStatus.BAD_REQUEST,
                          'STS-ACME-0015',
                          'The JWS ' +
                          'is signed with "' + String(alg).slice(0, 32) +
                          '", which ' +
                          'this server does not accept for an account key. ' +
                          'It accepts ' + accepted.join(', ') + '.',
                          { algorithms: accepted });
    }
    log.debug("Leaving AcmeJws.checkAlgorithm().");
    return { ok: true };
  }

  /**
   * The RSA floor an account key is held to: `acme.minAccountRsaBits`, and
   * never under `MIN_RSA_BITS`.
   *
   * @returns the floor, in bits
   */
  accountRsaFloor() {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.accountRsaFloor().");
    const asked = Math.floor(Number(
      config.value('acme.minAccountRsaBits')) || 0);
    const floor = Math.max(MIN_RSA_BITS, asked);
    log.debug("Leaving AcmeJws.accountRsaFloor(). " + floor);
    return floor;
  }

  // ---------------------------------------------------------------------------
  // AN ACCOUNT KEY (a `jwk` header). Checked for shape, for private members,
  // for agreement with `alg`, and loaded — node refuses an EC point that is not
  // on its curve — before its thumbprint is taken. What is kept is the PUBLIC
  // JWK rebuilt from the required members only, so nothing a client added to
  // its key is ever stored.
  // ---------------------------------------------------------------------------
  /**
   * Checks an account key: its shape, no private members, agreement with `alg`,
   * a loadable key and an RFC 7638 thumbprint.
   *
   * @param jwk - the header's `jwk`
   * @param alg - the header's `alg`
   * @returns `{ ok, jwk, thumbprint, key }`, the JWK rebuilt from its required
   * public members, or a refusal
   */
  checkAccountKey(jwk, alg) {
    const { log, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering AcmeJws.checkAccountKey(). alg=" + alg);
    if (!jwk || typeof jwk !== 'object') {
      log.debug("Leaving AcmeJws.checkAccountKey(). No key.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0021',
                          'The "jwk" header is ' +
                          'not a JSON Web Key.');
    }
    const privateMember = PRIVATE_JWK_MEMBERS.filter(function (name) {
      return Object.prototype.hasOwnProperty.call(jwk, name);
    })[0];
    if (privateMember) {
      log.debug("Leaving AcmeJws.checkAccountKey(). A private member.");
      return this.refusal('badPublicKey', HttpStatus.BAD_REQUEST,
                          'STS-ACME-0021',
                          'The "jwk" header ' +
                          'carries the private member "' + privateMember +
                          '". An account key is sent as its PUBLIC half only.');
    }
    let publicJwk = null;
    const kty = String(jwk.kty || '');
    const stringOk = function (value) {
      return typeof value === 'string' && value.length > 0 &&
             value.length <= 4096 && !!self.decodeB64url(value, false);
    };
    if (kty === 'RSA' && /^(RS|PS)\d{3}$/.test(alg) && stringOk(jwk.n) &&
        stringOk(jwk.e)) {
      publicJwk = { kty: 'RSA', n: jwk.n, e: jwk.e };
    } else if (kty === 'EC' && EC_CURVE_FOR[alg] &&
               jwk.crv === EC_CURVE_FOR[alg] && stringOk(jwk.x) &&
               stringOk(jwk.y)) {
      publicJwk = { kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y };
    } else if (kty === 'OKP' && alg === 'EdDSA' && jwk.crv === 'Ed25519' &&
               stringOk(jwk.x)) {
      publicJwk = { kty: 'OKP', crv: 'Ed25519', x: jwk.x };
    } else if (kty === 'AKP' && jwk.alg === alg &&
               accountAlgorithms().indexOf(String(alg)) >= 0 &&
               ACCOUNT_ALGS.indexOf(String(alg)) < 0 &&
               typeof jwk.pub === 'string' && jwk.pub.length > 0 &&
               jwk.pub.length <= 4096) {
      // An AKP key (#2685): its own `alg` must be the header's, since the
      // thumbprint and so the account name both. The `pub` is held to its
      // algorithm's length below, where the other types are loaded.
      publicJwk = { kty: 'AKP', alg: String(jwk.alg), pub: jwk.pub };
    }
    if (!publicJwk) {
      log.debug("Leaving AcmeJws.checkAccountKey(). The key does not fit the " +
                "alg.");
      return this.refusal('badPublicKey', HttpStatus.BAD_REQUEST,
                          'STS-ACME-0021',
                          'The "jwk" header ' +
                          'is not a ' + String(alg).slice(0, 32) +
                          ' public key: an RS or PS algorithm takes an RSA ' +
                          'key, ES256/ES384/ES512 an EC key on ' +
                          'P-256/P-384/P-521, EdDSA an Ed25519 key, and a ' +
                          'post-quantum algorithm an AKP key naming it.');
    }
    if (kty === 'AKP') {
      // Node has no KeyObject for an AKP key; its check is crypto.js's.
      const problem = stsCrypto.akpPublicKeyProblem(publicJwk);
      if (problem) {
        log.debug("Leaving AcmeJws.checkAccountKey(). " + problem);
        return this.refusal('badPublicKey', HttpStatus.BAD_REQUEST,
                            'STS-ACME-0021',
                            'The "jwk" header is ' + problem + '.');
      }
    }
    let key = null;
    try {
      key = kty === 'AKP' ? publicJwk : stsCrypto.publicKeyFromJwk(publicJwk);
    } catch (e) {
      log.debug("Caught in AcmeJws.checkAccountKey(): " +
                ((e && e.message) || e));
      key = null;
    }
    if (!key) {
      log.debug("Leaving AcmeJws.checkAccountKey(). The key does not load.");
      return this.refusal('badPublicKey', HttpStatus.BAD_REQUEST,
                          'STS-ACME-0021',
                          'The "jwk" header ' +
                          'does not describe a usable public key.');
    }
    if (kty === 'RSA') {
      const bits = Number((key.asymmetricKeyDetails || {}).modulusLength || 0);
      const floor = this.accountRsaFloor();
      if (bits < floor) {
        log.debug("Leaving AcmeJws.checkAccountKey(). RSA too small.");
        return this.refusal('badPublicKey', HttpStatus.BAD_REQUEST,
                            'STS-ACME-0021',
                            'The RSA account key is ' + bits +
                            ' bits; this server requires at ' +
                            'least ' + floor + '.');
      }
    }
    let thumbprint = '';
    try {
      thumbprint = stsCrypto.jwkThumbprint(publicJwk);
    } catch (e) {
      log.debug("Caught in AcmeJws.checkAccountKey(): " +
                ((e && e.message) || e));
      thumbprint = '';
    }
    if (!thumbprint) {
      log.debug("Leaving AcmeJws.checkAccountKey(). No thumbprint.");
      return this.refusal('badPublicKey', HttpStatus.BAD_REQUEST,
                          'STS-ACME-0021', 'No RFC 7638 ' +
                          'thumbprint can be taken of the "jwk" header.');
    }
    log.debug("Leaving AcmeJws.checkAccountKey().");
    return { ok: true, jwk: publicJwk, thumbprint: thumbprint, key: key };
  }

  // Whether a stored account key can have signed with `alg` at all — a `kid`
  // request names the key by account, and the header's `alg` must still fit it.
  /**
   * Tells whether a stored account key can have signed with an algorithm.
   *
   * @param alg - the header's `alg`
   * @param jwk - the account's key
   * @returns true when it fits
   */
  algorithmFitsKey(alg, jwk) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.algorithmFitsKey().");
    const kty = String((jwk && jwk.kty) || '');
    let fits = false;
    switch (kty) {
      case 'RSA':
        fits = /^(RS|PS)\d{3}$/.test(alg);
        break;
      case 'EC':
        fits = EC_CURVE_FOR[alg] === jwk.crv;
        break;
      case 'OKP':
        fits = alg === 'EdDSA';
        break;
      case 'AKP':
        // Its own alg and nothing else, and only while the realm accepts it:
        // an account opened with an ML-DSA key cannot sign once
        // keys.postQuantumSigning is turned off (#2685).
        fits = alg === jwk.alg && accountAlgorithms().indexOf(String(alg)) >= 0;
        break;
    }
    log.debug("Leaving AcmeJws.algorithmFitsKey(). fits=" + fits);
    return fits;
  }

  // ---------------------------------------------------------------------------
  // THE SIGNATURE. The flattened members are put back into compact form — the
  // signing input of a flattened JWS is exactly `protected.payload` — and
  // verified by `common/crypto.js` with the one algorithm the header named. An
  // empty payload is POST-as-GET (section 6.3) and verifies like any other.
  // ---------------------------------------------------------------------------
  /**
   * Verifies a flattened JWS's signature with the one algorithm the header
   * named; an empty payload (POST-as-GET) verifies like any other.
   *
   * @param parts - what `parseFlattenedObject()` returned
   * @param key - the public key
   * @param alg - the algorithm
   * @returns `{ ok }` or a refusal
   */
  verifyFlattened(parts, key, alg) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering AcmeJws.verifyFlattened(). alg=" + alg);
    const compact = parts.protectedB64 + '.' + parts.payloadB64 + '.' +
                    parts.signatureB64;
    try {
      // BOTH DOORS (#3486). checkAccountKey holds a new account to
      // acme.minAccountRsaBits; this holds a signature with a stored key
      // to the same floor. rsaFloorBits is that number. It is not
      // rfcRsaFloor, which means 2048.
      const floor = this.accountRsaFloor();
      stsCrypto.verifyCompactJws(compact, key, {
        algorithms: [String(alg)],
        emptyPayload: true,
        rsaFloorBits: floor,
        rsaFloorName: 'acme.minAccountRsaBits'
      });
    } catch (e) {
      log.debug("Caught in AcmeJws.verifyFlattened(): " +
                ((e && e.message) || e));
      // A KEY THE REALM DOES NOT ACCEPT IS NOT A BAD SIGNATURE (#2542).
      // crypto.js refuses an RSA key under acme.minAccountRsaBits before
      // any cryptography (STS-KEYS-0274) and a key of the wrong kind for
      // the alg (STS-KEYS-0272); RFC 8555 section 6.7's badPublicKey is
      // that case, and "does not verify" sent certbot's and lego's users
      // looking for a broken signature. The sentence names
      // acme.minAccountRsaBits, and carries nothing of the request.
      const code = errorCodes.codeOf(e);
      if (code === 'STS-KEYS-0274' || code === 'STS-KEYS-0272' ||
          code === 'STS-KEYS-0295') {
        log.debug("Leaving AcmeJws.verifyFlattened(). A key the realm does " +
                  "not accept.");
        return this.refusal('badPublicKey', HttpStatus.BAD_REQUEST,
                            'STS-ACME-0102',
                            'The account key is not one this server ' +
                            'accepts: ' + String((e && e.message) || '')
                              .replace(/^this JWS cannot be verified with /,
                                       '').slice(0, 300));
      }
      log.debug("Leaving AcmeJws.verifyFlattened(). It does not verify.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0024',
                          'The JWS signature ' +
                          'does not verify with the account key.');
    }
    log.debug("Leaving AcmeJws.verifyFlattened().");
    return { ok: true };
  }

  // The payload: `null` for POST-as-GET, an object otherwise.
  /**
   * Reads a JWS's payload.
   *
   * @param parts - what `parseFlattenedObject()` returned
   * @returns `{ ok, value }`, null for POST-as-GET and an object otherwise, or
   * a refusal
   */
  readPayload(parts) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.readPayload().");
    if (!parts.payloadB64.length) {
      log.debug("Leaving AcmeJws.readPayload(). POST-as-GET.");
      return { ok: true, value: null };
    }
    const read = this.readJsonObject(parts.payloadBytes, 'payload');
    if (!read.ok) {
      log.debug("Leaving AcmeJws.readPayload(). Unreadable.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0025',
                          'The JWS payload is unreadable: ' + read.detail);
    }
    log.debug("Leaving AcmeJws.readPayload().");
    return { ok: true, value: read.value };
  }

  // A payload against one resource's schema.
  /**
   * Checks a payload against one resource's schema.
   *
   * @param value - the payload
   * @param schema - one of the exported schemas
   * @param what - the resource, for the message
   * @returns `{ ok, value }` or a refusal
   */
  checkPayload(value, schema, what) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.checkPayload(). what=" + what);
    const parsed = schema.safeParse(value);
    if (!parsed.success) {
      log.debug("Leaving AcmeJws.checkPayload(). Refused.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0025',
                          'The ' + what + ' ' +
                          'payload is not acceptable: ' +
                          this.zodSentence(parsed.error, what));
    }
    log.debug("Leaving AcmeJws.checkPayload().");
    return { ok: true, value: parsed.data };
  }

  // **THE CLUSTER'S SINCE 2026-09-14 (#46).** Per run and per container, every
  // other container refused this one's nonces as forged and a client
  // alternating between them looped on `badNonce`. `cluster/cluster_secrets.ts`
  // now owns the value — the store's, sealed, where one can be shared; this
  // environment variable, per run, where none can — and keeps the environment
  // channel below working, which is why `NONCE_SECRET_VAR` is still named here.
  /**
   * Returns the secret every process shares for Replay-Nonce MACs.
   *
   * @returns the secret
   */
  nonceSecret() {
    const { log, clusterSecrets } = this.deps;
    log.debug("Entering AcmeJws.nonceSecret().");
    const held = clusterSecrets.text('acme-nonce');
    log.debug("Leaving AcmeJws.nonceSecret().");
    return held;
  }

  /**
   * Computes a nonce's MAC over the realm, its expiry and its random part.
   *
   * @param realmId - the realm
   * @param expiresS - the expiry, in seconds
   * @param random - the random bytes
   * @returns the 16-byte MAC
   */
  nonceMac(realmId, expiresS, random, secret?) {
    const { log, stsCrypto, cells } = this.deps;
    log.debug("Entering AcmeJws.nonceMac().");
    // **BOUND TO THE CELL THAT ISSUED IT (#98), IN A SERVICE DEPLOYED AS
    // CELLS.** The secret is the global tier's, so every cell would verify
    // every other cell's nonce — while the spent set is each cell's own
    // (`acme.usedNonces`, and the claim beside it), so one nonce could be
    // spent once PER CELL. Folding the cell into the MAC makes a nonce valid
    // only where it was issued, which is what `persistence/tiers.js` says a
    // nonce this service issued is. A request relayed to the cell that owns
    // its account (`Acme.placeRequest()`) is then answered `badNonce` there
    // with a Replay-Nonce of that cell, carried back through the relay; the
    // client retries with it (RFC 8555 section 6.5), and the retry is placed
    // on the same cell and accepted. One extra round trip each time a client
    // moves between cells — never for a client that stays on one. A
    // single-cell service folds in nothing, so its nonces are unchanged.
    const scope = String(realmId || '') +
                  (cells.isMulti() ? '\ncell:' + cells.id() : '');
    const mac = stsCrypto.deriveSharedCredential(secret || this.nonceSecret(),
                                                 'acme-nonce',
                                                 scope,
                                                 String(expiresS),
                                                 this.b64u(random));
    log.debug("Leaving AcmeJws.nonceMac().");
    return Buffer.from(mac, 'base64url').subarray(0, 16);
  }

  /**
   * Mints a self-describing Replay-Nonce: a version, an expiry, sixteen random
   * bytes and a MAC, checkable by any process with no lookup.
   *
   * @param realmId - the realm it is issued in
   * @param lifetimeS - how long it lives, in seconds; 300 when absent
   * @returns the nonce
   */
  mintNonce(realmId, lifetimeS) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering AcmeJws.mintNonce().");
    const expiresS = Math.floor(Date.now() / 1000) +
                     Math.max(1, Number(lifetimeS) || 300);
    const random = stsCrypto.randomBytes(16);
    const head = Buffer.alloc(5);
    head.writeUInt8(NONCE_VERSION, 0);
    head.writeUInt32BE(expiresS >>> 0, 1);
    const nonce = this.b64u(Buffer.concat([head, random,
                                           this.nonceMac(realmId, expiresS,
                                               random)]));
    log.debug("Leaving AcmeJws.mintNonce().");
    return nonce;
  }

  // -> { ok, id, expiresS }
  //  | { ok: false, reason: 'malformed' | 'forged' | 'expired' }
  /**
   * Checks a Replay-Nonce was issued here, for this realm, and has not expired.
   * Single use is the store's.
   *
   * @param nonce - the header's `nonce`
   * @param realmId - the realm
   * @returns `{ ok, id, expiresS }`, or `{ ok: false, reason }` with
   * `malformed`, `forged` or `expired`
   */
  checkNonce(nonce, realmId) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering AcmeJws.checkNonce().");
    const bytes = this.decodeB64url(nonce, false);
    if (!bytes || bytes.length !== 37 || bytes.readUInt8(0) !== NONCE_VERSION) {
      log.debug("Leaving AcmeJws.checkNonce(). Malformed.");
      return { ok: false, reason: 'malformed' };
    }
    const expiresS = bytes.readUInt32BE(1);
    const random = bytes.subarray(5, 21);
    const presented = bytes.subarray(21, 37);
    // UNDER ANY VALUE A VERIFIER ACCEPTS (#2220): a nonce minted just
    // before a rotation is still good after it.
    const { clusterSecrets } = this.deps;
    const secrets = typeof clusterSecrets.texts === 'function'
      ? clusterSecrets.texts('acme-nonce') : [this.nonceSecret()];
    const self = this;
    const matches = secrets.some(function (secret) {
      return stsCrypto.bytesEqualConstantTime(presented,
        self.nonceMac(realmId, expiresS, random, secret));
    });
    if (!matches) {
      log.debug("Leaving AcmeJws.checkNonce(). Not one this service issued " +
                "here.");
      return { ok: false, reason: 'forged' };
    }
    if (expiresS <= Math.floor(Date.now() / 1000)) {
      log.debug("Leaving AcmeJws.checkNonce(). Expired.");
      return { ok: false, reason: 'expired', expiresS: expiresS };
    }
    log.debug("Leaving AcmeJws.checkNonce().");
    return { ok: true, id: this.b64u(random), expiresS: expiresS };
  }

  /**
   * Checks everything about an External Account Binding but its MAC: the
   * flattened JWS, a MAC algorithm, the `kid`, the `url`, and a payload that is
   * the account's own key.
   *
   * @param eab - the `externalAccountBinding` member
   * @param expectedUrl - the newAccount URL
   * @param accountThumbprint - the outer JWS key's thumbprint
   * @returns `{ ok, kid, alg, parts }` or a refusal
   */
  parseEab(eab, expectedUrl, accountThumbprint) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.parseEab().");
    const parts = this.parseFlattenedObject(eab, 'externalAccountBinding');
    if (!parts.ok) {
      log.debug("Leaving AcmeJws.parseEab(). Not a flattened JWS.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0032',
                          parts.detail);
    }
    const read = this.readJsonObject(parts.headerBytes,
                                     'externalAccountBinding protected header');
    if (!read.ok) {
      log.debug("Leaving AcmeJws.parseEab(). The header is unreadable.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0032',
                          'The ' +
                          'externalAccountBinding header is unreadable: ' +
                          read.detail);
    }
    const header = EAB_HEADER.safeParse(read.value);
    if (!header.success) {
      log.debug("Leaving AcmeJws.parseEab(). The header is not acceptable.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0032',
                          'The ' +
                          'externalAccountBinding protected header must be ' +
                          'exactly "alg", "kid" and "url" — no nonce (RFC ' +
                          '8555 section 7.3.4): ' +
                          this.zodSentence(header.error, 'EAB header'));
    }
    if (EAB_ALGS.indexOf(header.data.alg) < 0) {
      log.debug("Leaving AcmeJws.parseEab(). Not a MAC.");
      return this.refusal('badSignatureAlgorithm', HttpStatus.BAD_REQUEST,
                          'STS-ACME-0032', 'An ' +
                          'external account binding is MACed with ' +
                          EAB_ALGS.join(', ') + ', and this one names "' +
                          header.data.alg + '".',
                          { algorithms: EAB_ALGS.slice() });
    }
    if (header.data.url !== expectedUrl) {
      log.debug("Leaving AcmeJws.parseEab(). The url differs.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0032',
                          'The ' +
                          'externalAccountBinding "url" must be the ' +
                          'newAccount URL ' +
                          'the outer JWS was sent to.');
    }
    const keyRead = this.readJsonObject(parts.payloadBytes,
                                        'externalAccountBinding payload');
    let bound = '';
    if (keyRead.ok) {
      // An AKP key names its own algorithm (#2685).
      const alg = keyRead.value.kty === 'AKP' ? String(keyRead.value.alg || '')
        : keyRead.value.kty === 'RSA' ? 'RS256'
        : (keyRead.value.kty === 'OKP' ? 'EdDSA'
          : ({ 'P-256': 'ES256', 'P-384': 'ES384', 'P-521': 'ES512' })[
              keyRead.value.crv] || 'ES256');
      const key = this.checkAccountKey(keyRead.value, alg);
      bound = key.ok ? key.thumbprint : '';
    }
    if (!bound || bound !== accountThumbprint) {
      log.debug("Leaving AcmeJws.parseEab(). It binds a different key.");
      return this.refusal('malformed', HttpStatus.BAD_REQUEST, 'STS-ACME-0032',
                          'The ' +
                          'externalAccountBinding payload must be the ' +
                          'account\'s own public key, the same one the outer ' +
                          'JWS carries in "jwk".');
    }
    log.debug("Leaving AcmeJws.parseEab().");
    return { ok: true, kid: header.data.kid, alg: header.data.alg,
             parts: parts };
  }

  /**
   * Verifies an External Account Binding's MAC with the EAB key.
   *
   * @param parsed - what `parseEab()` returned
   * @param hmacKey - the EAB MAC key
   * @returns true when it verifies
   */
  verifyEabMac(parsed, hmacKey) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering AcmeJws.verifyEabMac().");
    const compact = parsed.parts.protectedB64 + '.' + parsed.parts.payloadB64 +
                    '.' + parsed.parts.signatureB64;
    let verified = false;
    try {
      stsCrypto.verifyCompactJws(compact, Buffer.from(hmacKey),
                                 { algorithms: [parsed.alg] });
      verified = true;
    } catch (e) {
      log.debug("Caught in AcmeJws.verifyEabMac(): " + ((e && e.message) || e));
      verified = false;
    }
    log.debug("Leaving AcmeJws.verifyEabMac(). verified=" + verified);
    return verified;
  }

  // ---------------------------------------------------------------------------
  // CONTACTS (section 7.3). `mailto:` is the only scheme this server supports,
  // as section 7.3 lets it choose, and a mailto URI carrying header fields or
  // more than one address is refused — RFC 8555 section 7.3 says so of
  // `hfields` and a list of recipients is not "a contact".
  // ---------------------------------------------------------------------------
  /**
   * Checks an account's contacts: `mailto:` URIs of one address each, without
   * header fields.
   *
   * @param list - the contact URIs
   * @returns `{ ok, contacts }` or a refusal
   */
  checkContacts(list) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.checkContacts().");
    const values = list || [];
    for (let i = 0; i < values.length; i++) {
      const one = String(values[i]);
      if (!/^mailto:/i.test(one)) {
        log.debug("Leaving AcmeJws.checkContacts(). Unsupported scheme.");
        return this.refusal('unsupportedContact', HttpStatus.BAD_REQUEST,
                            'STS-ACME-0037',
                            'Contact "' +
                            one.slice(0, 80) +
                            '" is not a mailto: URI, the only ' +
                            'contact scheme this server supports.');
      }
      const address = one.slice(7);
      if (!/^[A-Za-z0-9.!#$%&'*+/=^_`{|}~-]{1,64}@[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/
        .test(address) || address.length > 254) {
        log.debug("Leaving AcmeJws.checkContacts(). Invalid address.");
        return this.refusal('invalidContact', HttpStatus.BAD_REQUEST,
                            'STS-ACME-0037',
                            'Contact "' +
                            one.slice(0, 80) +
                            '" is not one mailto: address with ' +
                            'no header fields.');
      }
    }
    log.debug("Leaving AcmeJws.checkContacts().");
    return { ok: true, contacts: values.map(String) };
  }

  // ---------------------------------------------------------------------------
  // RFC 9773's CERTIFICATE IDENTIFIER: base64url of the Authority Key
  // Identifier's keyIdentifier, a dot, base64url of the serial number's DER
  // INTEGER content (with its leading zero octet when the high bit is set).
  // ---------------------------------------------------------------------------
  /**
   * Returns a serial number's DER INTEGER content, with a leading zero octet
   * when the high bit is set.
   *
   * @param serialHex - the serial in hex
   * @returns the bytes
   */
  serialContentBytes(serialHex) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.serialContentBytes().");
    let hex = String(serialHex || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase()
      .replace(/^(00)+(?=.)/, '');
    if (hex.length % 2) {
      hex = '0' + hex;
    }
    let bytes = Buffer.from(hex, 'hex');
    if (bytes.length && (bytes[0] & 0x80)) {
      bytes = Buffer.concat([Buffer.from([0]), bytes]);
    }
    log.debug("Leaving AcmeJws.serialContentBytes().");
    return bytes;
  }

  /**
   * Builds RFC 9773's certificate identifier: the Authority Key Identifier and
   * the serial, each base64url, joined by a dot.
   *
   * @param akiBytes - the AKI keyIdentifier
   * @param serialHex - the serial in hex
   * @returns the certID
   */
  certIdOf(akiBytes, serialHex) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.certIdOf().");
    log.debug("Leaving AcmeJws.certIdOf().");
    return this.b64u(akiBytes) + '.' +
           this.b64u(this.serialContentBytes(serialHex));
  }

  /**
   * Parses an RFC 9773 certificate identifier.
   *
   * @param text - the certID
   * @returns `{ aki, serialHex, certId }`, or null when malformed
   */
  parseCertId(text) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.parseCertId().");
    const value = String(text || '');
    const pieces = value.split('.');
    if (pieces.length !== 2 || value.length > 512) {
      log.debug("Leaving AcmeJws.parseCertId(). Not two parts.");
      return null;
    }
    const aki = this.decodeB64url(pieces[0], false);
    const serial = this.decodeB64url(pieces[1], false);
    if (!aki || !serial) {
      log.debug("Leaving AcmeJws.parseCertId(). Not base64url.");
      return null;
    }
    log.debug("Leaving AcmeJws.parseCertId().");
    return { aki: aki, serialHex: serial.toString('hex').replace(/^(00)+(?=.)/,
                                                                  ''),
             certId: value };
  }

  // ---------------------------------------------------------------------------
  // WHAT A CERTIFICATE SAYS, read with pkijs: the serial, the AKI
  // keyIdentifier, the SubjectPublicKeyInfo DER and the validity. For
  // revokeCert (whose
  // `certificate` member is attacker bytes) and for the renewal index.
  // ---------------------------------------------------------------------------
  /**
   * Copies bytes into an ArrayBuffer, for asn1js.
   *
   * @param bytes - the bytes
   * @returns the ArrayBuffer
   */
  asArrayBuffer(bytes) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.asArrayBuffer().");
    const buf = Buffer.from(bytes);
    log.debug("Leaving AcmeJws.asArrayBuffer().");
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  }

  /**
   * Reads what a certificate says: serial, AKI keyIdentifier,
   * SubjectPublicKeyInfo and validity.
   *
   * @param der - the certificate's DER, attacker bytes on revokeCert
   * @returns `{ der, serialHex, aki, spkiDer, notBefore, notAfter }`, or null
   * when it is not one certificate
   */
  certificateFacts(der) {
    const { log, asn1js, pkijs } = this.deps;
    log.debug("Entering AcmeJws.certificateFacts().");
    const bytes = Buffer.from(der || []);
    if (!bytes.length) {
      log.debug("Leaving AcmeJws.certificateFacts(). Empty.");
      return null;
    }
    try {
      const parsed = asn1js.fromBER(this.asArrayBuffer(bytes));
      if (parsed.offset === -1 || parsed.offset !== bytes.length) {
        throw new Error('not one complete DER value');
      }
      const cert = new pkijs.Certificate({ schema: parsed.result });
      const serial = Buffer.from(cert.serialNumber.valueBlock.valueHexView);
      let aki = null;
      (cert.extensions || []).forEach(function (extension) {
        if (extension.extnID === '2.5.29.35' && extension.parsedValue &&
            extension.parsedValue.keyIdentifier) {
          aki = Buffer.from(extension.parsedValue.keyIdentifier.valueBlock
                            .valueHexView);
        }
      });
      const spki = Buffer.from(cert.subjectPublicKeyInfo.toSchema()
                               .toBER(false));
      log.debug("Leaving AcmeJws.certificateFacts().");
      return {
        der: bytes,
        serialHex: serial.toString('hex').replace(/^(00)+(?=.)/, ''),
        aki: aki,
        spkiDer: spki,
        notBefore: cert.notBefore.value.toISOString(),
        notAfter: cert.notAfter.value.toISOString()
      };
    } catch (e) {
      log.debug("Caught in AcmeJws.certificateFacts(): " +
                ((e && e.message) || e));
      log.debug("Leaving AcmeJws.certificateFacts(). Unreadable.");
      return null;
    }
  }

  // The DER of a PEM certificate (the first one in it).
  /**
   * Returns the DER of the first certificate in a PEM text.
   *
   * @param pem - the PEM text
   * @returns the DER, or null
   */
  pemToDer(pem) {
    const { log } = this.deps;
    log.debug("Entering AcmeJws.pemToDer().");
    const match = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/
      .exec(String(pem || ''));
    log.debug("Leaving AcmeJws.pemToDer().");
    return match ? Buffer.from(match[1].replace(/\s+/g, ''), 'base64') : null;
  }

  // A JWK's SubjectPublicKeyInfo DER, for "is this the certificate's own key".
  /**
   * Returns a JWK's SubjectPublicKeyInfo DER.
   *
   * @param jwk - the public key
   * @returns the DER, or null when the key does not load
   */
  spkiOfJwk(jwk) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering AcmeJws.spkiOfJwk().");
    try {
      if (jwk && jwk.kty === 'AKP') {
        // A post-quantum certificate's own key (#2685): its RFC 9881, FIPS 205
        // or RFC 10073 SubjectPublicKeyInfo is the X.509 spelling of the
        // JOSE name around the same `pub` bytes, which is what lets a
        // revoke-cert signed by the certificate's key match it.
        const x509 = String(algorithmRegistry.spelling(String(jwk.alg),
                                                       'x509') || '');
        const pem = String(stsCrypto.pqcX509PublicPem(x509,
          Buffer.from(String(jwk.pub), 'base64url')));
        const body = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
        log.debug("Leaving AcmeJws.spkiOfJwk(). An AKP key.");
        return Buffer.from(body, 'base64');
      }
      const der = stsCrypto.spkiDerOf(stsCrypto.publicKeyFromJwk(jwk));
      log.debug("Leaving AcmeJws.spkiOfJwk().");
      return der;
    } catch (e) {
      log.debug("Caught in AcmeJws.spkiOfJwk(): " + ((e && e.message) || e));
      log.debug("Leaving AcmeJws.spkiOfJwk(). Unusable.");
      return null;
    }
  }

  // ---------------------------------------------------------------------------
  // IDENTIFIER VALUES (section 7.1.4 and the three documents that add types).
  // Returns the value normalised, or '' when it is not a value of that type.
  // ---------------------------------------------------------------------------
  /**
   * Normalises an order identifier of a type: `dns`, `ip` (RFC 8738), `email`
   * (RFC 8823) or `permanent-identifier`.
   *
   * @param type - the identifier's type
   * @param value - its value
   * @returns the normalised value, or '' when it is not a value of that type
   */
  normalIdentifier(type, value) {
    const { log, net } = this.deps;
    log.debug("Entering AcmeJws.normalIdentifier(). type=" + type);
    const text = String(value || '');
    let out = '';
    switch (type) {
      case 'dns': {
        const lower = text.toLowerCase();
        const ok = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
          .test(lower) && lower.length <= 253 && !net.isIP(lower);
        out = ok ? lower : '';
        break;
      }
      case 'ip':
        // RFC 8738 section 3: an IPv4 dotted quad or an RFC 5952 IPv6 text
        // form.
        out = net.isIP(text) ? text.toLowerCase() : '';
        break;
      case 'email':
        // RFC 8823 section 3.1: an addr-spec, no display name.
        out = /^[A-Za-z0-9.!#$%&'*+/=^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$/
          .test(text) ? text : '';
        break;
      case 'permanent-identifier':
        out = text.length <= 256 && !/[\u0000-\u001f\u007f]/.test(text) ? text
                                                                         : '';
        break;
    }
    log.debug("Leaving AcmeJws.normalIdentifier().");
    return out;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module finishes loading (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<AcmeJws>(
  'acme/acme_jws',
  () => new AcmeJws(AcmeJws.defaultDeps()),
  AcmeJws.wire,
  log);

// ---------------------------------------------------------------------------
// THE DOCUMENTS AN ACME REQUEST CARRIES ARE THE MODEL'S (#1579):
// `models/enrollment/acme.tsp`'s `@body` models — the flattened JWS JSON
// object (exactly three members: section 6.2 allows no unprotected header and
// no general serialization), the protected header (loose, because RFC 7515
// ignores an unknown member unless `crit` names it, and `crit` is refused by
// name above), the External Account Binding's header (exactly `alg`, `kid`
// and `url`, no nonce) and each resource's payload. Each validator is built
// from the model by `common/enrollment_model.ts` with the bounds in the order
// the hand-written schemas had them, which is what a refusal's `detail`
// quotes; `tests/enrollment_model_wire.js` holds every refusal to it.
// ---------------------------------------------------------------------------
const FLATTENED = EnrollmentModel.body('acme', 'flattened');

const HEADER = EnrollmentModel.body('acme', 'protected-header');

/**
 * The payload schema of each resource, from the model.
 */
const SCHEMAS = {
  NEW_ACCOUNT: EnrollmentModel.body('acme', 'new-account'),
  ACCOUNT_UPDATE: EnrollmentModel.body('acme', 'account-update'),
  NEW_ORDER: EnrollmentModel.body('acme', 'new-order'),
  FINALIZE: EnrollmentModel.body('acme', 'finalize'),
  REVOKE: EnrollmentModel.body('acme', 'revoke'),
  AUTHZ_UPDATE: EnrollmentModel.body('acme', 'authz-update'),
  KEY_CHANGE_INNER: EnrollmentModel.body('acme', 'key-change-inner'),
  CHALLENGE_RESPONSE: EnrollmentModel.body('acme', 'challenge-response')
};

// ---------------------------------------------------------------------------
// THE REPLAY-NONCE (section 6.5), AND WHY IT CARRIES ITS OWN PROOF.
//
// A nonce this service handed out has to be accepted by whichever process
// answers the next request — the front process, or any of the request workers
// `common/request_pool.js` forks — and a nonce written to a replicated store
// arrives at another process half a second to a second LATER, which is longer
// than a client waits. So the nonce is SELF-DESCRIBING: a version byte, an
// expiry, sixteen random bytes and a MAC over all three and the realm, under a
// secret every process shares. Any process can check that it issued one, when
// it expires and for which realm, with no lookup at all.
//
// The secret travels the way `ssf/ssf_receivers.ts` sends its own: put into the
// environment before any worker forks, so a forked worker inherits it. Where
// the store cannot share it (memory, ldif) it is per run and never written
// down, so a nonce from before a restart fails its MAC — and a client told
// `badNonce` retries with the fresh one on the same response (section 6.5), so
// a restart costs one retry. Where the store can share it, it is kept there,
// sealed (`nonceSecret()` below).
//
// **SINGLE USE is the other half and is a store** (`acme_store.ts`): the
// random part is recorded on first use and a second presentation is refused.
// That store converges across processes rather than synchronising, which is
// the DPoP `jti` set's trade (persistence/CLAUDE.md), and what a replay inside
// that window can achieve is bounded by every resource's own state — an order
// finalizes once, a certificate revokes once, an EAB key binds once. Since
// 2026-09-14 the spend is also claimed atomically (`spendNonceOnce()`).
// ---------------------------------------------------------------------------
const NONCE_VERSION = 1;
/**
 * The environment variable the Replay-Nonce secret reaches forked workers
 * through.
 */
const NONCE_SECRET_VAR = 'STS_ACME_NONCE_SECRET';

// The secret is made AT REQUIRE TIME — see `AcmeJws.wire()`.

// ---------------------------------------------------------------------------
// THE EXTERNAL ACCOUNT BINDING (section 7.3.4). A flattened JWS whose protected
// header is `{ alg: <a MAC>, kid: <the EAB key id>, url: <the newAccount URL>
// }` with NO nonce, whose payload is the account's own public JWK, MACed with
// the key the CA handed out. `parseEab()` decides everything but the MAC, so
// the route can look the key up by `kid`; `verifyEabMac()` is the MAC, in
// constant time inside `common/crypto.js`.
// ---------------------------------------------------------------------------
const EAB_HEADER = EnrollmentModel.body('acme', 'eab-header');

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The ACME request envelope, read strictly: flattened JWS, Replay-Nonce,
 * External Account Binding and the payload schemas.
 *
 * Exports the class, the constants, the schemas and facades forwarding to the
 * instance the composition root built.
 *
 * @namespace
 */
export = {
  AcmeJws: AcmeJws,
  installInstance: (instance: AcmeJws): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  MEDIA_TYPE: MEDIA_TYPE,
  ERROR_PREFIX: ERROR_PREFIX,
  ACCOUNT_ALGS: ACCOUNT_ALGS,
  EAB_ALGS: EAB_ALGS,
  MIN_RSA_BITS: MIN_RSA_BITS,
  REVOCATION_REASONS: REVOCATION_REASONS,
  NONCE_SECRET_VAR: NONCE_SECRET_VAR,
  schemas: SCHEMAS,
  refusal: slot.forward('refusal'),
  isJoseJson: slot.forward('isJoseJson'),
  decodeB64url: slot.forward('decodeB64url'),
  b64u: slot.forward('b64u'),
  parseBody: slot.forward('parseBody'),
  parseFlattenedObject: slot.forward('parseFlattenedObject'),
  parseProtectedHeader: slot.forward('parseProtectedHeader'),
  checkAlgorithm: slot.forward('checkAlgorithm'),
  checkAccountKey: slot.forward('checkAccountKey'),
  algorithmFitsKey: slot.forward('algorithmFitsKey'),
  verifyFlattened: slot.forward('verifyFlattened'),
  readPayload: slot.forward('readPayload'),
  checkPayload: slot.forward('checkPayload'),
  mintNonce: slot.forward('mintNonce'),
  checkNonce: slot.forward('checkNonce'),
  parseEab: slot.forward('parseEab'),
  verifyEabMac: slot.forward('verifyEabMac'),
  checkContacts: slot.forward('checkContacts'),
  certIdOf: slot.forward('certIdOf'),
  parseCertId: slot.forward('parseCertId'),
  serialContentBytes: slot.forward('serialContentBytes'),
  certificateFacts: slot.forward('certificateFacts'),
  pemToDer: slot.forward('pemToDer'),
  spkiOfJwk: slot.forward('spkiOfJwk'),
  normalIdentifier: slot.forward('normalIdentifier')
};
