// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_proof.ts
//
// ---------------------------------------------------------------------------
// DID THIS REQUEST PROVE POSSESSION OF THIS KEY — THE ONE QUESTION EVERY GNAP
// ENDPOINT ASKS, ANSWERED FOR ALL FOUR PROOFING METHODS IN ONE PLACE.
//
// RFC 9635 section 7.3 defines four methods and section 10.16 registers them:
// HTTP Message Signatures (`httpsig`), mutual TLS (`mtls`), a detached JWS in a
// header (`jwsd`) and an attached JWS as the body (`jws`). The same four are
// used by a client at the grant endpoint (a non-authorized signed request), at
// the continuation and management URIs (a bound token request), by a resource
// server calling introspection or registration (RFC 9767 section 3.2), and by a
// client presenting a token (`gnap_rs.ts`). So one verifier, handed a key DESCRIPTOR from
// `gnap_keys.ts`, and every one of those callers gets the same answer.
//
// **THIS IS NOT PERMISSIVE IN ANY MODE, AND THAT IS THE SAME ARGUMENT THIS
// SERVICE ALREADY MAKES THREE TIMES.** `/authn/spnego` verifies a real
// Kerberos key, `/authn/totp` a real TOTP code, `/authn/backup-code` a real
// recovery code — each because there is nothing left of the specification once
// the comparison goes (root CLAUDE.md, *Things this service deliberately does
// not do*). A GNAP key proof is the fourth. A grant endpoint that accepted an
// unsigned request would issue a token BOUND to a key nobody proved they held,
// and every later step — continuation, rotation, the RS — would be checking a
// binding to nothing. What stays permissive is what the AS decides ABOUT a
// proved key it has never seen, and that is `gnap_grants.ts`'s, mode-gated.
//
// ---------------------------------------------------------------------------
// WHAT EACH METHOD MUST COVER (section 7.3: "all relevant portions of the
// request ... the URI being called, the HTTP method being used, any relevant
// HTTP headers and values, and the HTTP message content itself").
//
//   httpsig  `@method`, `@target-uri`; `content-digest` when there is content
//            (and the digest is RECOMPUTED over the bytes, section 7.3.1);
//            `authorization` when a token is bound; tag `gnap`; `created`
//            within `gnap.signatureMaxAgeS`; a `nonce`, when present, unique;
//            no `alg` parameter; keyid = the JWK's kid.
//   mtls     the TLS client certificate IS the key; the connection covers the
//            message (section 7.3.2). Revocation is consulted, and a chain is
//            built or not by the trust model — MUTUAL TLS, TWO TRUST MODELS,
//            below.
//   jwsd     typ `gnap-binding-jwsd`, alg = the key's, kid = the JWK's, `htm`,
//            `uri`, `created`; `ath` when bound; payload = SHA-256 of content.
//   jws      the same header with typ `gnap-binding-jws`; the payload IS the
//            request content, which is why the body is read through here.
//
// ---------------------------------------------------------------------------
// MUTUAL TLS, TWO TRUST MODELS (#107, 2026-09-23).
//
// RFC 9635 section 7.3.2: "The verifier compares the TLS client certificate
// presented during MTLS negotiation to the expected key of the signer ... in
// many instances, the verifier will not do a full certificate chain validation
// ... trust ... could be ... a static registration or trust-on-first-use."
// Section 11.4 names the other model and what it buys: "An AS using PKI to
// validate the MTLS connection would need to ensure that the presented
// certificate was issued by a trusted certificate authority", and "PKI-based
// certificates would allow a key to be revoked and rotated through management
// at the certificate authority without requiring additional registration or
// management at the AS." Both are compliant, so both are here, as
// `gnap.mtlsTrust` — and an application's `gnapMtlsTrust`, which may only
// make it stricter (`common/applications.js`'s `gnapMtlsTrustFor()` combines
// them, and is the one place that does):
//
//   pinned  the certificate the key names — by `x5t#S256`, or the same public
//           key as a JWK proved over mutual TLS. No chain. A self-signed
//           certificate is the ordinary case. Development's `auto`.
//   pki     `mtls.peerVerified()` must say VERIFIED — a chain to the client
//           truststore, `pki.revocationCheck`, and the gate that stops a
//           certificate this service issued for something else being an
//           identity (STS-GNAP-0287) — and the certificate must be BOUND to
//           the client's application entry (`certificateBinding()`, below,
//           called by `gnap_grants.ts` once it knows the entry). Product's
//           `auto`.
//
// **REVOCATION IS CONSULTED IN BOTH MODELS, AND WAS IN NEITHER.** Until #107
// this verifier read neither `mtls.peerVerified()` nor the request's
// revocation verdict, so a certificate this realm had revoked went on proving
// a GNAP key — where RFC 8705's `self_signed_tls_client_auth` in
// `oauth-oidc/client_auth.js` already refused it. The verdict
// (`req.certificateRevocation`, computed by `common/app.js` before any route)
// looks an UNVERIFIED certificate up in this service's own register too, and
// dials nothing for one, so a pinned self-signed certificate nobody issued is
// unaffected and a pinned certificate this realm issued and revoked is
// refused, with the verdict's own code (STS-PKI-0118 revoked, 0119 unknown
// under hard-fail, and #174's three).
//
// **THE BINDING IS RFC 8705'S, READ AGAIN FOR A GNAP CLIENT.** Section 11.3
// makes the verifier "ensure that the key used to sign the request is the key
// the client is identified by"; under a PKI the client is identified by its
// application entry, and a certificate is that entry's when this realm issued
// it TO the entry (its `urn:sts:application:` name, and the entry's record
// still lists it — `mtls.issuedIdentityOf()`, shared with `client_auth.js`),
// or when it carries the ONE subject parameter the entry registers for RFC
// 8705 (`oauthTlsClientAuthSubjectDn` or an `oauthTlsClientAuthSan*`
// attribute, compared by `common/certificate_subject.js`). One attribute set,
// not a GNAP twin: an application that speaks both protocols registers its
// certificate's subject once. A certificate this realm issued to somebody ELSE
// binds to nobody here whatever subject the entry registered (RFC 8705 section
// 7.4's argument).
//
// **POST-QUANTUM**: nothing here signs or verifies a signature of its own. The
// chain is node's TLS stack and the revocation walk's, and a certificate with
// a key node's TLS does not negotiate never arrives here at all.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// ONE READING OF SECTION 7.3.3 THAT HAD TO BE CHOSEN.
//
// The text says the JWS payload "is the base64url encoding (without padding) of
// the SHA-256 digest of the bytes of the content", and its example shows the
// compact serialisation's MIDDLE segment equal to that base64url value — which
// is what you get if the payload BYTES are the raw digest, not the base64url
// string (that would be encoded a second time). Implementations exist that do
// each. A verifier that accepted only one would refuse the other half of the
// ecosystem over an ambiguity that has nothing to do with security — both bind
// exactly the same digest. So both are accepted, and a middle segment left
// EMPTY (a true RFC 7515 Appendix F detached payload) is reconstructed each
// way.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `GnapProof` takes the settings reader, the logger, the base-URL and
// clock readers, the service's crypto module, the certificate authority, the
// error-code table, `mtls.js` and `gnap_store` through its constructor,
// and every helper is one of its private methods. The module still exports the
// old names as FACADES forwarding to the instance the composition root builds
// (#50, R2), for `gnap_grants`, `gnap_rs`, `ssf/ssf_cluster.ts` and the tests,
// which require it by those names. A process that loads this module without
// the root builds a default instance when the module loads.
// ---------------------------------------------------------------------------

import config = require('../common/config');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import stsCrypto = require('../common/crypto');
import errorCodes = require('../common/error_codes');
import mtls = require('../oauth-oidc/mtls');
import applications = require('../common/applications');
import certificateSubject = require('../common/certificate_subject');
import revocationStatus = require('../common/revocation_status');
import pki = require('../common/pki');
import sf = require('../common/structured_fields');
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');
import store = require('./gnap_store');

// A result in the one shape every GNAP library returns: `ok`, and either the
// refusal's members or the answer's.
interface Result {
  ok: boolean;
  [member: string]: any;
}

interface GnapProofDeps {
  config: { value(key: string): any };
  log: {
    debug(message: string): void;
    warn(message: string): void;
  };
  baseUrlOf(req: any): string;
  nowSec(): number;
  stsCrypto: typeof stsCrypto;
  errorCodes: {
    mark<T>(res: T, code: string): T;
    codeOf(res: unknown): string;
  };
  mtls: typeof mtls;
  pki: { certificateFromDer(der: any): any };
  store: typeof store;
  // The trust model in force (#107): `gnapMtlsTrustFor()` only.
  applications: {
    gnapMtlsTrustFor(fields: any): { trust: string; realm: string;
                                     entry: string };
  };
  certificateSubject: typeof certificateSubject;
  revocationStatus: { codeOf(verdict: any): string };
}

/**
 * Answers whether a request proved possession of a key — the question every
 * GNAP endpoint asks — for all four proofing methods of RFC 9635 section 7.3:
 * `httpsig`, `mtls`, `jwsd` and `jws`.
 *
 * Not permissive in any mode.
 */
class GnapProof {
  /**
   * Builds the verifier from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: GnapProofDeps) {
    deps.log.debug("Entering GnapProof.constructor().");
    deps.log.debug("Leaving GnapProof.constructor().");
  }

  private refusal(code: string, why: string,
                  gnapError?: string): Result {
    const { log, errorCodes } = this.deps;
    log.debug("Entering GnapProof.refusal().");
    const out = { ok: false, errorCode: code, why: why,
                  gnapError: gnapError || 'invalid_client' };
    log.debug("Leaving GnapProof.refusal().");
    return errorCodes.mark(out, code);
  }

  private maxAgeS() {
    const { config, log } = this.deps;
    log.debug("Entering GnapProof.maxAgeS().");
    const value = Number(config.value('gnap.signatureMaxAgeS'));
    log.debug("Leaving GnapProof.maxAgeS().");
    return Number.isFinite(value) && value > 0 ? value : 300;
  }

  private b64u(buffer) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.b64u().");
    log.debug("Leaving GnapProof.b64u().");
    return Buffer.from(buffer).toString('base64url');
  }

  private sha256(bytes) {
    const { stsCrypto, log } = this.deps;
    log.debug("Entering GnapProof.sha256().");
    log.debug("Leaving GnapProof.sha256().");
    return stsCrypto.digest('sha256', bytes);
  }

  // The access token hash of sections 7.3.3/7.3.4: base64url SHA-256 of the
  // ASCII token value — the same computation as DPoP's `ath` (RFC 9449).
  /**
   * Returns the access token hash of sections 7.3.3 and 7.3.4: base64url
   * SHA-256 of the token value, as DPoP's `ath`.
   *
   * @param token - the access token value
   * @returns the hash
   */
  athOf(token) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.athOf().");
    log.debug("Leaving GnapProof.athOf().");
    return this.b64u(this.sha256(Buffer.from(String(token), 'ascii')));
  }

  // The absolute URI the client addressed. `baseUrlOf()` carries scheme, host
  // and the realm prefix the front middleware stripped; `req.url` is the rest.
  // A signature over any other spelling of the URI fails, which is correct: the
  // client signed the URI the AS gave it, and section 3.1 says to use it
  // exactly.
  /**
   * Returns the absolute URI the client addressed, with the realm prefix the
   * front middleware stripped put back.
   *
   * @param req - the request
   * @returns the URI
   */
  targetUriOf(req) {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering GnapProof.targetUriOf().");
    log.debug("Leaving GnapProof.targetUriOf().");
    return baseUrlOf(req) + (req.url || '');
  }

  // The GNAP token in `Authorization`, when the request carries one.
  /**
   * Returns the GNAP token in the `Authorization` header.
   *
   * @param req - the request
   * @returns the token value, or null when there is none
   */
  presentedToken(req) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.presentedToken().");
    const header = String((req.headers && req.headers.authorization) || '');
    const match = header.match(/^GNAP\s+([A-Za-z0-9\-._~+/]+=*)\s*$/);
    log.debug("Leaving GnapProof.presentedToken().");
    return match ? match[1] : null;
  }

  // ---------------------------------------------------------------------------
  // THE REQUEST CONTENT, READ ONCE, BEFORE ANYTHING IS VERIFIED.
  //
  // A grant request carries the very key it must be verified with, so the body
  // has to be READ before the proof can be CHECKED — for `jws` that means
  // decoding a payload whose signature has not been checked yet. That is safe
  // for one reason, and `verifyRequest()` keeps it true: nothing read here is
  // acted on until the proof over it has verified against the key it names.
  // ---------------------------------------------------------------------------
  /**
   * Reads the request content once, before anything is verified: raw bytes, and
   * the JSON or the JWS it carries.
   *
   * Nothing read here is acted on until the proof over it has verified.
   *
   * @param req - the request
   * @returns `{ ok: true, hadContent, raw, json, jose }`, or a refusal
   */
  readBody(req) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.readBody().");
    const raw = Buffer.isBuffer(req.rawBody) ? req.rawBody
      : Buffer.from(typeof req.body === 'string' ? req.body : '', 'utf8');
    const hadContent = raw.length > 0;
    if (!hadContent) {
      log.debug("Leaving GnapProof.readBody(). No content.");
      return { ok: true, hadContent: false, raw: raw, json: null, jose: null };
    }
    const type = String(req.headers['content-type'] || '').toLowerCase();
    const text = raw.toString('utf8');
    if (type.indexOf('application/jose') === 0 ||
        /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(text.trim())) {
      const parts = text.trim().split('.');
      let json;
      try {
        const payload = Buffer.from(parts[1], 'base64url').toString('utf8');
        json = JSON.parse(payload);
        // A ROTATION wraps the old-key JWS as the payload of the new-key one
        // (section 7.3.4.1), so the payload may itself be a compact JWS. Its
        // content is the innermost payload.
        if (typeof json === 'string' && json.split('.').length === 3) {
          json = JSON.parse(Buffer.from(json.split('.')[1], 'base64url')
                                  .toString('utf8'));
        }
      } catch (e) {
        log.debug("Caught in GnapProof.readBody(): " + ((e && e.message) || e));
        const inner = Buffer.from(parts[1] || '', 'base64url').toString('utf8');
        if (inner.split('.').length === 3) {
          try {
            json = JSON.parse(Buffer.from(inner.split('.')[1], 'base64url')
                                    .toString('utf8'));
          } catch (e2) {
            log.debug("Caught in GnapProof.readBody(): " +
                      ((e2 && e2.message) || e2));
            // Neither layer is JSON; refused below with one sentence.
            json = undefined;
          }
        }
        if (json === undefined) {
          log.debug("Leaving GnapProof.readBody(). An attached JWS whose " +
                    "payload is not JSON.");
          return this.refusal('STS-GNAP-0260',
                              'the request content is a JWS whose payload is ' +
                              'not a JSON object (RFC 9635 ' +
                              'section 7.3.4).', 'invalid_request');
        }
      }
      log.debug("Leaving GnapProof.readBody(). Attached JWS.");
      return { ok: true, hadContent: true, raw: raw, json: json,
               jose: text.trim() };
    }
    try {
      const json = JSON.parse(text);
      log.debug("Leaving GnapProof.readBody(). JSON.");
      return { ok: true, hadContent: true, raw: raw, json: json, jose: null };
    } catch (e) {
      log.debug("Caught in GnapProof.readBody(): " + ((e && e.message) || e));
      log.debug("Leaving GnapProof.readBody(). Not JSON: " + e.message);
      return this.refusal('STS-GNAP-0261',
                          'the request content is not JSON (RFC 9635 section ' +
                          '2 requires a JSON object with Content-Type ' +
                          'application/json).',
                          'invalid_request');
    }
  }

  // ---------------------------------------------------------------------------
  // A JWS SIGNATURE OVER AN ARBITRARY SIGNING INPUT — `jwsd` and `jws`, whose
  // payload is a digest of the body rather than JSON.
  //
  // Until #178 this was a check of its own, on node's primitives, written when
  // `verifyCompactJws()` was the only door into `common/crypto.js` and insisted
  // on a JSON payload. `jwsSignatureValid()` (#202) is that check over octets
  // the caller names, and since #178 it is the only one: rcbj's rule is that
  // every cryptographic operation goes through `crypto.js`. The answer is the
  // same for every algorithm a GNAP key can carry, with two differences, both
  // of them the service-wide rules this file did not apply: an HMAC secret
  // shorter than its hash is refused (RFC 7518 section 3.2), and an RSA key
  // goes through the forgeable-exponent and ROCA checks.
  // ---------------------------------------------------------------------------
  /**
   * Verifies a JWS signature over an arbitrary signing input, for a detached
   * JWS whose payload is a digest.
   *
   * @param alg - the JWS algorithm
   * @param descriptor - the key's descriptor
   * @param signingInput - the signing input
   * @param signature - the signature
   * @returns true when it verifies
   */
  verifyJwsBytes(alg, descriptor, signingInput, signature) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering GnapProof.verifyJwsBytes(). alg=" + alg);
    const spec = stsCrypto.JWS_ALGS[alg];
    if (!spec || alg === 'none') {
      log.debug("Leaving GnapProof.verifyJwsBytes(). Unknown algorithm.");
      return false;
    }
    const key = spec.family === 'hmac' ? descriptor.secret
                                       : descriptor.publicKey;
    if (!key) {
      log.debug("Leaving GnapProof.verifyJwsBytes(). No " +
                (spec.family === 'hmac' ? "shared secret." : "public key."));
      return false;
    }
    try {
      const ok = stsCrypto.jwsSignatureValid(alg, key,
                                             Buffer.from(signingInput,
                                                         'ascii'),
                                             signature);
      log.debug("Leaving GnapProof.verifyJwsBytes(). " + alg + " " + ok);
      return ok;
    } catch (e) {
      log.debug("Caught in GnapProof.verifyJwsBytes(): " +
                ((e && e.message) || e));
      // A key that does not fit the algorithm, or a signature of the wrong
      // length, throws. That is a verification failure like any other; the
      // message is the useful detail.
      log.debug("Leaving GnapProof.verifyJwsBytes(). Threw: " + e.message);
      return false;
    }
  }


  // The algorithm a descriptor's JWS proofs must use: the JWK's alg (section
  // 7.3.3: "If the key is presented as a JWK, this MUST be equal to the alg
  // parameter of the key"), the registered one for a shared secret, and the
  // type-derived one for a certificate.
  private expectedJwsAlg(descriptor) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.expectedJwsAlg().");
    log.debug("Leaving GnapProof.expectedJwsAlg().");
    return descriptor.alg || null;
  }

  // ---------------------------------------------------------------------------
  // ONE JWS LAYER, CHECKED AGAINST THE REQUEST. Shared by jwsd and jws, and by
  // both layers of a rotation.
  // ---------------------------------------------------------------------------
  private checkJwsLayer(compact, descriptor, ctx, allowedTypes, payloadCheck) {
    const { log, nowSec, store } = this.deps;
    log.debug("Entering GnapProof.checkJwsLayer(). types=" +
              allowedTypes.join(','));
    const parts = String(compact || '').split('.');
    if (parts.length !== 3) {
      log.debug("Leaving GnapProof.checkJwsLayer(). Not a compact JWS.");
      return this.refusal('STS-GNAP-0262',
                          'the key proof is not a compact JWS (RFC 7515).');
    }
    let header;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    } catch (e) {
      log.debug("Caught in GnapProof.checkJwsLayer(): " +
                ((e && e.message) || e));
      log.debug("Leaving GnapProof.checkJwsLayer(). Header is not JSON: " +
                e.message);
      return this.refusal('STS-GNAP-0262',
                          'the key proof\'s JOSE header is not JSON.');
    }
    if (!header || typeof header !== 'object' || Array.isArray(header)) {
      log.debug("Leaving GnapProof.checkJwsLayer(). Header is no object.");
      return this.refusal('STS-GNAP-0262',
                          'the key proof\'s JOSE header is not a JSON object.');
    }
    // `crit` (RFC 7515 section 4.1.11): this layer verifies through
    // `jwsSignatureValid()`, which is handed no header, so the extension
    // refusal every other JWS door makes in `common/crypto.js` is asked
    // here, of the header this layer read.
    const critProblem = this.deps.stsCrypto.joseCritProblem(header);
    if (critProblem) {
      log.debug("Leaving GnapProof.checkJwsLayer(). crit: " + critProblem);
      return this.refusal('STS-KEYS-0271',
                          'the key proof cannot be accepted: ' + critProblem +
                          '.');
    }
    if (allowedTypes.indexOf(header.typ) < 0) {
      log.debug("Leaving GnapProof.checkJwsLayer(). typ " + header.typ);
      return this.refusal('STS-GNAP-0263',
                          'the key proof\'s typ is "' + header.typ + '"; ' +
                          'this request needs ' +
                          allowedTypes.join(' or ') + ' (RFC 9635 section ' +
                          '7.3).');
    }
    const expected = this.expectedJwsAlg(descriptor);
    if (!header.alg || header.alg === 'none' || header.alg !== expected) {
      log.debug("Leaving GnapProof.checkJwsLayer(). alg " + header.alg +
                " expected " + expected);
      return this.refusal('STS-GNAP-0264',
                          'the key proof\'s alg must be the key\'s own ("' +
                          expected + '") and never "none" (RFC 9635 section ' +
                          '7.3.3).');
    }
    // The realm's JOSE accept policy, asked here so a refusal carries its own
    // code (keys.postQuantumSigning off is STS-KEYS-0157) rather than the
    // "does not verify" `verifyJwsBytes()` makes of anything that throws
    // (#2709). The same question `jwsSignatureValid()` asks again below.
    const unaccepted = this.deps.stsCrypto.signaturePolicy
      .acceptCause('jose', header.alg);
    if (unaccepted) {
      log.debug("Leaving GnapProof.checkJwsLayer(). Not accepted: " +
                unaccepted.code);
      return this.refusal(unaccepted.code,
                          'the key proof cannot be accepted: ' +
                          unaccepted.message);
    }
    if (descriptor.format === 'jwk' && header.kid !== descriptor.jwk.kid) {
      log.debug("Leaving GnapProof.checkJwsLayer(). kid mismatch.");
      return this.refusal('STS-GNAP-0265',
                          'the key proof\'s kid does not name the presented ' +
                          'JWK (RFC 9635 section 7.3.3).');
    }
    if (header.htm !== ctx.method) {
      log.debug("Leaving GnapProof.checkJwsLayer(). htm mismatch.");
      return this.refusal('STS-GNAP-0266',
                          'the key proof\'s htm is "' + header.htm + '" and ' +
                          'the request method is ' + ctx.method + '.');
    }
    if (header.uri !== ctx.targetUri) {
      log.debug("Leaving GnapProof.checkJwsLayer(). uri mismatch: " +
                header.uri + " vs " + ctx.targetUri);
      return this.refusal('STS-GNAP-0267',
                          'the key proof\'s uri is not the URI this request ' +
                          'was sent to (' + ctx.targetUri + ').');
    }
    const now = nowSec();
    if (!Number.isInteger(header.created) ||
        Math.abs(now - header.created) > this.maxAgeS()) {
      log.debug("Leaving GnapProof.checkJwsLayer(). created out of window.");
      return this.refusal('STS-GNAP-0268', 'the key proof\'s created time is ' +
                          'missing or more than ' +
                          this.maxAgeS() + ' seconds from now.');
    }
    if (ctx.accessToken) {
      if (header.ath !== this.athOf(ctx.accessToken)) {
        log.debug("Leaving GnapProof.checkJwsLayer(). ath mismatch.");
        return this.refusal('STS-GNAP-0269',
                            'the key proof does not carry the hash of the ' +
                            'presented access token in "ath" (RFC 9635 ' +
                            'section 7.3.3).');
      }
    }
    const signature = Buffer.from(parts[2], 'base64url');
    const payloads = payloadCheck(parts[1]);
    if (!payloads.ok) {
      log.debug("Leaving GnapProof.checkJwsLayer(). Payload does not match " +
                "the request.");
      return payloads;
    }
    const verified = payloads.candidates.some((middle) => {
      return this.verifyJwsBytes(header.alg, descriptor, parts[0] + '.' +
                                 middle,
                                 signature);
    });
    if (!verified) {
      log.debug("Leaving GnapProof.checkJwsLayer(). Signature does not " +
                "verify.");
      return this.refusal('STS-GNAP-0270',
                          'the key proof\'s signature does not verify ' +
                          'against the presented key.');
    }
    // REMEMBERED BY WHICH SIGNATURE IT IS, never by how it was written:
    // `parts[2]` respelled, or an ECDSA s negated, is the same proof
    // (`common/crypto.js`'s `jwsSignatureName()`).
    const replayKey = 'jws|' + this.deps.stsCrypto.jwsSignatureName(
      header.alg, signature);
    const once = store.rememberOutcome(replayKey, this.maxAgeS() * 2);
    if (once === 'full') {
      log.debug("Leaving GnapProof.checkJwsLayer(). The history is full.");
      return this.refusal('STS-GNAP-0718',
                          'this server cannot remember another key proof ' +
                          'right now: its replay history is full of live ' +
                          'ones. Retry shortly.', 'invalid_request');
    }
    if (once !== 'new') {
      log.debug("Leaving GnapProof.checkJwsLayer(). Replay.");
      return this.refusal('STS-GNAP-0271',
                          'this key proof has already been used.');
    }
    this.noteReplayKey(ctx, replayKey);
    log.debug("Leaving GnapProof.checkJwsLayer().");
    return { ok: true, header: header, payload: parts[1] };
  }

  // What the middle segment of a detached JWS may be, given the content.
  private detachedPayloadCheck(raw, hadContent) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.detachedPayloadCheck().");
    log.debug("Leaving GnapProof.detachedPayloadCheck().");
    return (middle) => {
      if (!hadContent) {
        if (middle !== '') {
          return this.refusal('STS-GNAP-0272',
                              'a request with no content is signed over an ' +
                              'empty payload (RFC 9635 section 7.3.3).');
        }
        return { ok: true, candidates: [''] };
      }
      const digest = this.sha256(raw);
      const once = this.b64u(digest);
      const twice = this.b64u(Buffer.from(once, 'ascii'));
      if (middle === '') {
        return { ok: true, candidates: [once, twice] };
      }
      if (middle !== once && middle !== twice) {
        return this.refusal('STS-GNAP-0273',
                            'the detached JWS does not carry the SHA-256 ' +
                            'digest of this request\'s content (RFC 9635 ' +
                            'section 7.3.3).');
      }
      return { ok: true, candidates: [middle] };
    };
  }

  // ---------------------------------------------------------------------------
  // HTTP MESSAGE SIGNATURES (section 7.3.1).
  // ---------------------------------------------------------------------------
  private httpsigAlgorithm(descriptor) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.httpsigAlgorithm().");
    if (descriptor.proof && descriptor.proof.params &&
        descriptor.proof.params.alg) {
      log.debug("Leaving GnapProof.httpsigAlgorithm().");
      return descriptor.proof.params.alg;
    }
    if (descriptor.secret) {
      log.debug("Leaving GnapProof.httpsigAlgorithm().");
      return descriptor.alg === 'HS256' || !descriptor.alg ? 'hmac-sha256' :
             descriptor.alg;
    }
    log.debug("Leaving GnapProof.httpsigAlgorithm().");
    return descriptor.alg;
  }

  // Whether a verified signature covered a component. `crypto.verifyHttpMessage()` reports
  // covered components as their SERIALISED identifiers (RFC 9421 section 2:
  // `"signature";key="old-key"`), so the comparison is on that spelling —
  // parsed back through the structured-field parser rather than matched as
  // text, because parameter order and quoting are the serialiser's to choose.
  private componentNamed(components, name, key) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.componentNamed().");
    log.debug("Leaving GnapProof.componentNamed().");
    return (components || []).some((serialised) => {
      let item;
      try {
        item = typeof serialised === 'string' ? sf.parseItem(serialised) :
               serialised;
      } catch (e) {
        log.debug("Caught in a callback in componentNamed(): " +
                  ((e && e.message) || e));
        // Not a component identifier this parser reads; it covers nothing asked
        // about.
        return false;
      }
      if (!item || item.value !== name) {
        return false;
      }
      if (key === undefined) {
        return true;
      }
      return sf.paramValue(item.params, 'key') === key;
    });
  }

  private verifyHttpsig(req, descriptor, ctx) {
    const { log, nowSec, errorCodes, stsCrypto, store } = this.deps;
    log.debug("Entering GnapProof.verifyHttpsig().");
    const message = { method: ctx.method, targetUri: ctx.targetUri,
                      headers: req.headers };
    if (ctx.hadContent) {
      const accepted = [(descriptor.proof.params &&
                         descriptor.proof.params.contentDigestAlg) ||
                         'sha-256'];
      const digest = stsCrypto.verifyContentDigest(req.headers['content-digest'],
                                                 ctx.raw,
                                                 { accepted: accepted });
      if (!digest.ok) {
        log.debug("Leaving GnapProof.verifyHttpsig(). Content-Digest refused.");
        return this.refusal(errorCodes.codeOf(digest) || 'STS-GNAP-0274',
                            'the Content-Digest does not match the request ' +
                            'content: ' + digest.why);
      }
    }
    const required = ['@method', '@target-uri'];
    if (ctx.hadContent) {
      required.push('content-digest');
    }
    if (ctx.accessToken) {
      required.push('authorization');
    }
    const result = stsCrypto.verifyHttpMessage(message, {
      keyFor: (parsed) => {
        log.debug("Entering keyFor().");
        if (parsed.params.tag !== (ctx.tag || 'gnap')) {
          log.debug("Leaving keyFor().");
          return null;
        }
        if (descriptor.format === 'jwk' &&
            parsed.params.keyid !== descriptor.jwk.kid) {
          log.debug("Leaving keyFor().");
          return null;
        }
        log.debug("Leaving keyFor().");
        return { key: descriptor.secret || descriptor.publicKey,
                 algorithm: this.httpsigAlgorithm(descriptor) };
      },
      now: nowSec(),
      maxAgeS: this.maxAgeS(),
      requireComponents: required,
      requireTag: ctx.tag || 'gnap',
      requireCreated: true,
      // RFC 9635 section 7.3.1: "The verifier MUST examine all included
      // signatures until it finds (at least) one that is acceptable" — and a
      // key rotation carries two, only one of which is for this key.
      require: 'any',
      forbidAlgParam: true
    });
    if (!result.ok) {
      log.debug("Leaving GnapProof.verifyHttpsig(). " + result.why);
      return this.refusal(errorCodes.codeOf(result) || 'STS-GNAP-0275',
                          'the HTTP message signature does not verify: ' +
                          result.why);
    }
    const chosen = result.verified[0];
    const once = chosen.params.nonce
      ? store.rememberOutcome('httpsig|' + descriptor.identity + '|' +
                              chosen.params.nonce, this.maxAgeS() * 2)
      : 'new';
    if (once === 'full') {
      log.debug("Leaving GnapProof.verifyHttpsig(). The history is full.");
      return this.refusal('STS-GNAP-0718',
                          'this server cannot remember another signature ' +
                          'nonce right now: its replay history is full of ' +
                          'live ones. Retry shortly.', 'invalid_request');
    }
    if (once !== 'new') {
      log.debug("Leaving GnapProof.verifyHttpsig(). Nonce replay.");
      return this.refusal('STS-GNAP-0276',
                          'the signature nonce has already been used (RFC ' +
                          '9635 section 7.3.1).');
    }
    if (chosen.params.nonce) {
      this.noteReplayKey(ctx, 'httpsig|' + descriptor.identity + '|' +
                         chosen.params.nonce);
    }
    log.debug("Leaving GnapProof.verifyHttpsig(). label=" + chosen.label);
    return { ok: true, verified: result.verified };
  }

  // The SubjectPublicKeyInfo DER of a public AKP JWK (RFC 9964), or null when
  // its algorithm has no X.509 spelling or its bytes make no key. Built by
  // common/crypto.js from the registry's X.509 name for the JOSE one, as
  // acme/acme_jws.ts's spkiOfJwk() builds it.
  private akpSpki(jwk): Buffer | null {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering GnapProof.akpSpki().");
    try {
      const x509 = String(algorithmRegistry.spelling(String(jwk.alg),
                                                     'x509') || '');
      if (!x509) {
        log.debug("Leaving GnapProof.akpSpki(). No X.509 spelling.");
        return null;
      }
      const der = stsCrypto.spkiFromPublicKeyPem(
        String(stsCrypto.pqcX509PublicPem(x509,
          Buffer.from(String(jwk.pub), 'base64url'))));
      log.debug("Leaving GnapProof.akpSpki().");
      return der ? Buffer.from(der) : null;
    } catch (e) {
      log.debug("Caught in GnapProof.akpSpki(): " + ((e && e.message) || e));
      log.debug("Leaving GnapProof.akpSpki(). Unusable.");
      return null;
    }
  }

  // ---------------------------------------------------------------------------
  // MUTUAL TLS (section 7.3.2) — see MUTUAL TLS, TWO TRUST MODELS, above.
  // `trust` is the model in force for this caller: `pki` or `pinned`, or
  // null for the realm's own (a caller that has not named an entry).
  // ---------------------------------------------------------------------------
  private verifyMtls(req, descriptor, trust) {
    const { log, stsCrypto, pki, mtls, applications,
            revocationStatus } = this.deps;
    log.debug("Entering GnapProof.verifyMtls().");
    const certificate = mtls.peerCertificate(req);
    if (!certificate) {
      log.debug("Leaving GnapProof.verifyMtls(). No client certificate.");
      return this.refusal('STS-GNAP-0277',
                          'the key is proved by mutual TLS and this ' +
                          'connection presented no client certificate (RFC ' +
                          '9635 section 7.3.2).');
    }
    // REVOCATION, IN BOTH MODELS. The verdict's own code, as RFC 8705's two
    // methods mark it: whoever revoked the certificate withdrew the key.
    const revocation = req && req.certificateRevocation;
    if (revocation && revocation.refused) {
      log.debug("Leaving GnapProof.verifyMtls(). Refused on revocation.");
      return this.refusal(revocationStatus.codeOf(revocation),
                          'the TLS client certificate that proves this key ' +
                          'was refused on revocation (pki.revocationCheck ' +
                          'is ' + revocation.policy + '): ' + revocation.why);
    }
    const model = trust || applications.gnapMtlsTrustFor(null).trust;
    if (model === 'pki') {
      const peer = mtls.peerVerified(req);
      if (!peer.verified) {
        log.debug("Leaving GnapProof.verifyMtls(). The chain is refused: " +
                  (peer.error || ''));
        return this.refusal('STS-GNAP-0287',
                            'this key is proved by mutual TLS under a PKI ' +
                            '(gnap.mtlsTrust is pki; RFC 9635 section ' +
                            '11.4), and the TLS client certificate is not ' +
                            'one a trusted authority vouches for' +
                            (peer.error ? ' (' + peer.error + ')' : '') +
                            ': ' + peer.why);
      }
    }
    // A PINNED KEY IS STILL A CERTIFICATE (#1360): under paranoid PKI mode it is
    // within its validity and may sign, whichever way it was named below.
    if (model !== 'pki') {
      const held = require('../common/certificate_trust').assessSync(
        'tls-client-self-signed',
        { leaf: Buffer.from(certificate.raw), pinned: true });
      if (!held.ok) {
        log.debug("Leaving GnapProof.verifyMtls(). Paranoid: " + held.code);
        return this.refusal(held.code, 'the TLS client certificate that ' +
                            'proves this key is refused: ' + held.why);
      }
    }
    const thumbprint = stsCrypto.certificateThumbprint(certificate.raw);
    if (descriptor.format === 'cert' || descriptor.format === 'cert#S256') {
      if (thumbprint !== descriptor.thumbprint) {
        log.debug("Leaving GnapProof.verifyMtls(). Thumbprint mismatch.");
        return this.refusal('STS-GNAP-0278',
                            'the TLS client certificate is not the ' +
                            'certificate the key names.');
      }
      log.debug("Leaving GnapProof.verifyMtls(). Certificate matches.");
      return { ok: true, thumbprint: thumbprint, trust: model };
    }
    if (descriptor.format === 'jwk' && descriptor.jwk &&
        descriptor.jwk.kty === 'AKP') {
      // A POST-QUANTUM JWK proved over MTLS (#2709): its SubjectPublicKeyInfo
      // is the X.509 spelling of its JOSE name around the same `pub` bytes
      // (RFC 9881, FIPS 205, RFC 10073), and the certificate's is read as the
      // bytes its issuer signed, because node cannot load most of these keys.
      const expected = this.akpSpki(descriptor.publicKey);
      let presented: Buffer | null = null;
      try {
        presented = stsCrypto.certificateSpkiDer(
          Buffer.from(certificate.raw).toString('base64'));
      } catch (e) {
        log.debug("Caught in GnapProof.verifyMtls(): " +
                  ((e && e.message) || e));
        // Not a certificate this reads; it carries no key to match.
        presented = null;
      }
      if (expected && presented &&
          Buffer.compare(Buffer.from(presented), expected) === 0) {
        log.debug("Leaving GnapProof.verifyMtls(). AKP JWK matches the " +
                  "certificate's key.");
        return { ok: true, thumbprint: thumbprint, trust: model };
      }
    } else if (descriptor.publicKey) {
      // A JWK proved over MTLS: the same PUBLIC KEY, compared as
      // SubjectPublicKeyInfo. The certificate is read by `pki.js` and both
      // keys exported by `crypto.js` (#178): nothing here touches a key.
      const read = pki.certificateFromDer(certificate.raw);
      const presented = read ? stsCrypto.spkiDerOf(read.x509.publicKey)
                             : null;
      const expected = stsCrypto.spkiDerOf(descriptor.publicKey);
      if (presented && Buffer.compare(presented, expected) === 0) {
        log.debug("Leaving GnapProof.verifyMtls(). JWK matches the " +
                  "certificate's key.");
        return { ok: true, thumbprint: thumbprint, trust: model };
      }
    }
    log.debug("Leaving GnapProof.verifyMtls(). Key does not match.");
    return this.refusal('STS-GNAP-0278',
                        'the TLS client certificate does not carry the ' +
                        'presented key.');
  }

  // ---------------------------------------------------------------------------
  // IS THIS CONNECTION'S CERTIFICATE BOUND TO THIS APPLICATION ENTRY (#107) —
  // the PKI model's second half, asked by `gnap_grants.ts` once it knows the
  // entry and after `verifyRequest()` has proved the key. `app` is an
  // `applications.get()` view, or null for a key no entry holds. Answers
  // `{ ok, mapping }` — `issued` or `subject` — or a refusal.
  // ---------------------------------------------------------------------------
  /**
   * Says whether this connection's client certificate is bound to an
   * application entry (#107), once `verifyRequest()` has proved the key.
   *
   * @param req - the request
   * @param app - the application entry's view, or null
   * @returns `{ ok: true, mapping }` — `issued` or `subject` — or a refusal
   */
  certificateBinding(req, app) {
    const { log, mtls, certificateSubject } = this.deps;
    log.debug("Entering GnapProof.certificateBinding().");
    const certificate = mtls.peerCertificate(req);
    if (!certificate) {
      log.debug("Leaving GnapProof.certificateBinding(). No certificate.");
      return this.refusal('STS-GNAP-0277',
                          'the key is proved by mutual TLS and this ' +
                          'connection presented no client certificate (RFC ' +
                          '9635 section 7.3.2).');
    }
    const identifier = app ? String(app.identifier) : '';
    const issued = mtls.issuedIdentityOf(req);
    const identity: any = issued.identity || {};
    if (identity.issuedHere && identity.accepted) {
      if (identity.kind !== 'application' || identity.username !== identifier) {
        log.debug("Leaving GnapProof.certificateBinding(). Somebody else's.");
        return this.refusal('STS-GNAP-0291',
                            'the TLS client certificate was issued by this ' +
                            'realm to the ' + identity.kind + ' "' +
                            identity.username + '", and a certificate this ' +
                            'service issued as somebody\'s identity proves ' +
                            'that holder and nobody else' +
                            (identifier ? ' — not the application "' +
                                          identifier + '"' : '') +
                            ' (RFC 9635 section 11.3).');
      }
      if (!issued.held) {
        log.debug("Leaving GnapProof.certificateBinding(). Not held.");
        return this.refusal('STS-GNAP-0292',
                            'the TLS client certificate was issued to "' +
                            identifier + '" (serial ' + identity.serialHex +
                            '), and its record no longer lists it — it was ' +
                            'taken off or replaced.');
      }
      log.debug("Leaving GnapProof.certificateBinding(). Issued here.");
      return { ok: true, mapping: 'issued', serialHex: identity.serialHex };
    }
    // THE ENTRY'S RFC 8705 SUBJECT PARAMETER, keyed by member name for
    // `registeredOf()`.
    const fields = (app && app.fields) || {};
    const byMember = {};
    Object.keys(certificateSubject.MEMBERS).forEach(function (member) {
      const value = fields[certificateSubject.MEMBERS[member].attribute];
      byMember[member] = Array.isArray(value) ? value[0] : value;
    });
    const subjects = certificateSubject.registeredOf(byMember);
    if (subjects.members.length > 1) {
      log.debug("Leaving GnapProof.certificateBinding(). Two parameters.");
      return this.refusal('STS-GNAP-0289',
                          'the application "' + identifier + '" registers ' +
                          subjects.members.length + ' certificate subject ' +
                          'parameters (' + subjects.members.join(', ') +
                          ') where it uses exactly one (RFC 8705 section ' +
                          '2.1.2), so there is no single subject to expect.');
    }
    if (!subjects.member) {
      log.debug("Leaving GnapProof.certificateBinding(). Nothing registered.");
      return this.refusal('STS-GNAP-0288',
                          'the TLS client certificate verified and was not ' +
                          'issued by this realm to ' +
                          (identifier ? 'the application "' + identifier +
                                        '"'
                                      : 'any application entry') +
                          ', and ' + (identifier ? 'it registers no'
                                                 : 'no entry holds this ' +
                                                   'key or registers a') +
                          ' certificate subject to bind it by — ' +
                          'oauthTlsClientAuthSubjectDn or one of the ' +
                          'oauthTlsClientAuthSan* attributes (gnap.mtlsTrust ' +
                          'is pki; RFC 9635 section 11.4).');
    }
    const matched = certificateSubject.matches(subjects.member,
                                               subjects.value,
                                               certificate.raw);
    if (!matched.ok) {
      log.debug("Leaving GnapProof.certificateBinding(). No match.");
      return this.refusal('STS-GNAP-0290',
                          'the application "' + identifier + '" registers ' +
                          subjects.member + ' "' + subjects.value + '", and ' +
                          'the TLS client certificate carries ' +
                          (matched.presented.length
                            ? certificateSubject.MEMBERS[subjects.member]
                                .label + ' ' + matched.presented.map(
                                  function (one) {
                                    return '"' + one + '"';
                                  }).join(', ')
                            : 'no ' + certificateSubject.MEMBERS[
                                subjects.member].label) + '.');
    }
    log.debug("Leaving GnapProof.certificateBinding(). Subject matches.");
    return { ok: true, mapping: 'subject', member: subjects.member };
  }

  // ---------------------------------------------------------------------------
  // THE ENTRY POINT.
  //
  // `options.accessToken` — the token this request is bound to, if any.
  // `options.rotation` — the new key's descriptor for a key rotation (section
  // 6.1.1); both keys are proved, in the order and with the coverage section
  // 7.3 requires.
  // `options.mtlsTrust` — `pki` or `pinned`, the model in force for the
  // caller's application entry (#107); the realm's own when absent.
  // ---------------------------------------------------------------------------
  /**
   * Verifies a request's proof of possession of a key, synchronously.
   *
   * The replay cache is consulted in this process; the keys it remembered are
   * returned for `spendProof()`.
   *
   * @param req - the request
   * @param body - what `readBody()` read
   * @param descriptor - the key's descriptor
   * @param options - `accessToken` the request is bound to, `rotation` (the new
   *   key's descriptor, both keys proved) and `mtlsTrust` (`pki` or `pinned`)
   * @returns the outcome with its `method`, or a refusal
   */
  verifyRequest(req, body, descriptor, options) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.verifyRequest(). method=" +
              (descriptor && descriptor.proof &&
              descriptor.proof.method));
    const opts = options || {};
    if (!descriptor || !descriptor.ok) {
      log.debug("Leaving GnapProof.verifyRequest(). No key.");
      return this.refusal('STS-GNAP-0279',
                          'no key to verify this request with.');
    }
    const ctx = { method: req.method, targetUri: this.targetUriOf(req),
                  accessToken: opts.accessToken || null,
                  hadContent: body.hadContent, raw: body.raw,
                  // What the replay cache remembered for this request, so that
                  // verifyRequestOnce() can spend the same keys across the
                  // cluster. Shared by reference with a rotation's second ctx.
                  replayKeys: [] };
    const method = descriptor.proof.method;
    if (descriptor.format === 'cert#S256' && method !== 'mtls') {
      log.debug("Leaving GnapProof.verifyRequest(). Thumbprint-only key with " +
                "a signature method.");
      return this.refusal('STS-GNAP-0280',
                          'a "cert#S256" key carries no public key and can ' +
                          'only be proved by mutual TLS (RFC 9635 section ' +
                          '7.1).');
    }
    const rotation = opts.rotation || null;
    if (rotation &&
        !require('./gnap_keys').sameProof(rotation.proof, descriptor.proof)) {
      log.debug("Leaving GnapProof.verifyRequest(). Rotation changes the " +
                "proofing method.");
      return this.refusal('STS-GNAP-0281',
                          'a key rotation must keep the proofing method and ' +
                          'its parameters (RFC 9635 section ' +
                          '6.1.1).', 'invalid_rotation');
    }
    let outcome;
    switch (method) {
      case 'mtls':
        if (rotation) {
          log.debug("Leaving GnapProof.verifyRequest(). MTLS cannot rotate.");
          return this.refusal('STS-GNAP-0282',
                              'key rotation is not defined for mutual TLS (RFC ' +
                              '9635 section ' +
                              '7.3.2.1).', 'key_rotation_not_supported');
        }
        outcome = this.verifyMtls(req, descriptor, opts.mtlsTrust || null);
        break;
      case 'httpsig':
        outcome = rotation
          ? this.verifyHttpsigRotation(req, descriptor, rotation, ctx)
          : this.verifyHttpsig(req, descriptor, ctx);
        break;
      case 'jwsd':
        outcome = rotation
          ? this.verifyJwsdRotation(req, descriptor, rotation, ctx)
          : this.verifyJwsd(req, descriptor, ctx);
        break;
      case 'jws':
        outcome = rotation
          ? this.verifyJwsRotation(req, body, descriptor, rotation, ctx)
          : this.verifyJws(req, body, descriptor, ctx);
        break;
      default:
        outcome = this.refusal('STS-GNAP-0283', 'the proofing method "' +
          method +
                               '" is not implemented.');
        break;
    }
    if (!outcome.ok && rotation) {
      outcome.gnapError = outcome.gnapError === 'key_rotation_not_supported'
        ? outcome.gnapError : 'invalid_rotation';
    }
    log.debug("Leaving GnapProof.verifyRequest(). ok=" + outcome.ok);
    return Object.assign(outcome, { method: method,
                                    replayKeys: ctx.replayKeys });
  }

  // ---------------------------------------------------------------------------
  // THE REPLAY CACHE ACROSS THE CLUSTER (2026-09-14, #46).
  //
  // `store.remember()` is synchronous and is where a replay is refused first —
  // inside `checkJwsLayer()` and `verifyHttpsig()`, several calls deep in a
  // verification that is synchronous from its five callers down. Its map is
  // replicated, not shared, so a proof accepted on one node was accepted again
  // on another inside the replication window: exactly the replay section
  // 7.3.1's "MUST determine that the nonce value is unique" is there to stop.
  //
  // A database answer cannot be had inside a synchronous function, and making
  // the whole verification asynchronous would put an await between every layer
  // of a rotation's two signatures for no reason. So the keys the cache
  // remembered are COLLECTED on the verification's context (`noteReplayKey()`),
  // returned on its outcome, and SPENT AT THE ASYNC BOUNDARY:
  // `verifyRequestOnce()` is `verifyRequest()` followed by one cluster claim
  // per key, and every caller that acts on a verified request calls it instead,
  // before it acts. The in-memory check therefore stays first and unchanged,
  // and a proof this process had never seen is refused as a replay when another
  // node has already accepted it. A claim lives for the window the cache
  // remembers a key (twice `gnap.signatureMaxAgeS`), plus the store's skew.
  //
  // `presentation()` in gnap_rs.ts keeps the synchronous call, because
  // ssf/ssf_auth.ts calls it synchronously; its asynchronous caller spends the
  // keys it returns (see there).
  // ---------------------------------------------------------------------------
  private noteReplayKey(ctx, key) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.noteReplayKey().");
    if (ctx && Array.isArray(ctx.replayKeys)) {
      ctx.replayKeys.push(key);
    }
    log.debug("Leaving GnapProof.noteReplayKey().");
  }

  /**
   * Spends a verified proof's replay keys across the cluster, so a proof
   * another node already accepted is refused as a replay.
   *
   * @param verified - `verifyRequest()`'s outcome
   * @returns `{ ok: true }`, or a refusal
   */
  async spendProof(verified) {
    const { log, store } = this.deps;
    log.debug("Entering GnapProof.spendProof().");
    const replayKeys = (verified && verified.replayKeys) || [];
    for (const key of replayKeys) {
      const spent = await store.spend('proof', key, this.maxAgeS() * 2,
                                      'STS-GNAP-0715');
      if (!spent.ok && spent.reason === 'used') {
        log.debug("Leaving GnapProof.spendProof(). Replayed on another node.");
        return this.refusal('STS-GNAP-0715',
                            'this key proof has already been used (RFC 9635 ' +
                            'section 7.3.1).');
      }
      if (!spent.ok) {
        log.debug("Leaving GnapProof.spendProof(). The claim store could not " +
                  "be asked.");
        return this.refusal('STS-GNAP-0716',
                            'this authorization server could not confirm the ' +
                            'key proof is unused; retry with a fresh ' +
                            'signature.');
      }
    }
    log.debug("Leaving GnapProof.spendProof(). " + replayKeys.length +
              " key(s) spent.");
    return { ok: true };
  }

  /**
   * Verifies a request's proof and then spends it across the cluster: what
   * every caller that acts on a verified request calls.
   *
   * @param req - the request
   * @param body - what `readBody()` read
   * @param descriptor - the key's descriptor
   * @param options - as `verifyRequest()` takes them
   * @returns the verified outcome, or a refusal
   */
  async verifyRequestOnce(req, body, descriptor, options) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.verifyRequestOnce().");
    const verified = this.verifyRequest(req, body, descriptor, options);
    if (!verified.ok) {
      log.debug("Leaving GnapProof.verifyRequestOnce(). Refused locally.");
      return verified;
    }
    const spent = await this.spendProof(verified);
    if (!spent.ok) {
      log.debug("Leaving GnapProof.verifyRequestOnce(). Refused at the spend.");
      return Object.assign(spent, { method: verified.method });
    }
    log.debug("Leaving GnapProof.verifyRequestOnce().");
    return verified;
  }

  private verifyJwsd(req, descriptor, ctx) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.verifyJwsd().");
    const header = req.headers['detached-jws'];
    if (!header) {
      log.debug("Leaving GnapProof.verifyJwsd().");
      return this.refusal('STS-GNAP-0284',
                          'the key is proved by a detached JWS and the ' +
                          'request has no Detached-JWS header (RFC 9635 ' +
                          'section 7.3.3).');
    }
    log.debug("Leaving GnapProof.verifyJwsd().");
    return this.checkJwsLayer(header, descriptor, ctx, ['gnap-binding-jwsd'],
                              this.detachedPayloadCheck(ctx.raw,
                              ctx.hadContent));
  }

  private verifyJws(req, body, descriptor, ctx) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.verifyJws().");
    if (!ctx.hadContent) {
      // Section 7.3.4: with no content the attached method signs an empty
      // payload and sends it in Detached-JWS — the section names no typ for
      // that case, so either binding type is accepted.
      const header = req.headers['detached-jws'];
      if (!header) {
        log.debug("Leaving GnapProof.verifyJws().");
        return this.refusal('STS-GNAP-0284',
                            'a request with no content proved by "jws" ' +
                            'carries its signature in the Detached-JWS ' +
                            'header (RFC 9635 section 7.3.4).');
      }
      log.debug("Leaving GnapProof.verifyJws().");
      return this.checkJwsLayer(header, descriptor, ctx,
                                ['gnap-binding-jws', 'gnap-binding-jwsd'],
                                this.detachedPayloadCheck(ctx.raw, false));
    }
    if (!body.jose) {
      log.debug("Leaving GnapProof.verifyJws().");
      return this.refusal('STS-GNAP-0285',
                          'the key is proved by an attached JWS and the ' +
                          'request content is not one (RFC 9635 section ' +
                          '7.3.4).');
    }
    log.debug("Leaving GnapProof.verifyJws().");
    return this.checkJwsLayer(body.jose, descriptor, ctx, ['gnap-binding-jws'],
                              (middle) => {
      return { ok: true, candidates: [middle] };
    });
  }

  // Section 7.3.1.1: the old key signs normally (tag gnap), the new key signs a
  // second time (tag gnap-rotate) covering the first signature and its input.
  private verifyHttpsigRotation(req, oldKey, newKey, ctx) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.verifyHttpsigRotation().");
    const first = this.verifyHttpsig(req, oldKey, ctx);
    if (!first.ok) {
      log.debug("Leaving GnapProof.verifyHttpsigRotation(). Old key refused.");
      return first;
    }
    const oldLabels = first.verified.map((one) => {
      return one.label;
    });
    const second = this.verifyHttpsig(req, newKey,
                                      Object.assign({}, ctx,
                                      { tag: 'gnap-rotate' }));
    if (!second.ok) {
      log.debug("Leaving GnapProof.verifyHttpsigRotation(). New key refused.");
      return second;
    }
    const covers = second.verified.some((one) => {
      return oldLabels.some((label) => {
        return this.componentNamed(one.components, 'signature', label) &&
          this.componentNamed(one.components, 'signature-input', label);
      });
    });
    if (!covers) {
      log.debug("Leaving GnapProof.verifyHttpsigRotation(). New signature " +
                "does not cover the old one.");
      return this.refusal('STS-GNAP-0286',
                          'the new key\'s signature must cover the old ' +
                          'key\'s "signature" and "signature-input" (RFC ' +
                          '9635 section 7.3.1.1).');
    }
    log.debug("Leaving GnapProof.verifyHttpsigRotation().");
    return { ok: true };
  }

  // Section 7.3.3.1: the new key signs a JWS whose payload is the old key's JWS
  // (typ gnap-binding-rotation-jwsd), which signs the content digest.
  private verifyJwsdRotation(req, oldKey, newKey, ctx) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.verifyJwsdRotation().");
    const outer = req.headers['detached-jws'];
    if (!outer) {
      log.debug("Leaving GnapProof.verifyJwsdRotation(). No header.");
      return this.refusal('STS-GNAP-0284',
                          'a detached-JWS key rotation carries its proof in ' +
                          'the Detached-JWS header (RFC 9635 section ' +
                          '7.3.3.1).');
    }
    let inner = null;
    const checkedOuter = this.checkJwsLayer(outer, newKey, ctx,
                                            ['gnap-binding-jwsd'],
                                            (middle) => {
      inner = Buffer.from(middle, 'base64url').toString('ascii');
      return { ok: true, candidates: [middle] };
    });
    if (!checkedOuter.ok) {
      log.debug("Leaving GnapProof.verifyJwsdRotation(). Outer layer refused.");
      return checkedOuter;
    }
    const checkedInner = this.checkJwsLayer(inner, oldKey, ctx,
                                            ['gnap-binding-rotation-jwsd'],
                                            this.detachedPayloadCheck(ctx.raw,
                                                            ctx.hadContent));
    log.debug("Leaving GnapProof.verifyJwsdRotation(). inner ok=" +
              checkedInner.ok);
    return checkedInner.ok ? { ok: true } : checkedInner;
  }

  // Section 7.3.4.1: the same nesting, attached.
  private verifyJwsRotation(req, body, oldKey, newKey, ctx) {
    const { log } = this.deps;
    log.debug("Entering GnapProof.verifyJwsRotation().");
    if (!body.jose) {
      log.debug("Leaving GnapProof.verifyJwsRotation(). Content is not a JWS.");
      return this.refusal('STS-GNAP-0285',
                          'an attached-JWS key rotation sends a JWS as the ' +
                          'content (RFC 9635 section 7.3.4.1).');
    }
    let inner = null;
    const checkedOuter = this.checkJwsLayer(body.jose, newKey, ctx,
                                            ['gnap-binding-jws'], (middle) => {
      inner = Buffer.from(middle, 'base64url').toString('utf8');
      return { ok: true, candidates: [middle] };
    });
    if (!checkedOuter.ok) {
      log.debug("Leaving GnapProof.verifyJwsRotation(). Outer layer refused.");
      return checkedOuter;
    }
    if (inner && inner.charAt(0) === '"') {
      // A payload that is the JSON STRING of the inner JWS rather than its bare
      // characters — both spellings of "the value of the JWS object is taken as
      // the payload" exist, and they carry the same signature.
      try {
        inner = JSON.parse(inner);
      } catch (e) {
        log.debug("Caught in GnapProof.verifyJwsRotation(): " +
                  ((e && e.message) || e));
        // Left as it was; the inner check below refuses it with a sentence.
        log.debug("verifyJwsRotation(): inner payload is not a JSON string: " +
                  e.message);
      }
    }
    const checkedInner = this.checkJwsLayer(inner, oldKey, ctx,
                                            ['gnap-binding-rotation-jws'],
                                            (middle) => {
      return { ok: true, candidates: [middle] };
    });
    log.debug("Leaving GnapProof.verifyJwsRotation(). inner ok=" +
              checkedInner.ok);
    return checkedInner.ok ? { ok: true } : checkedInner;
  }

  // What the composition root passes (#50, R2): the real modules, as the
  // module built its own instance from before. `helpers` supplies the logger
  // and the base-URL and clock readers, as it did for this module before.
  /**
   * Returns the real modules the instance was built from before the composition
   * root (#50, R2) passed them.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): GnapProofDeps {
    helpers.log.debug("Entering GnapProof.defaultDeps().");
    helpers.log.debug("Leaving GnapProof.defaultDeps().");
    return {
      config: config,
      log: helpers.log,
      baseUrlOf: helpers.baseUrlOf,
      nowSec: helpers.nowSec,
      stsCrypto: stsCrypto,
      errorCodes: errorCodes,
      mtls: mtls,
      pki: pki,
      store: store,
      applications: applications,
      certificateSubject: certificateSubject,
      revocationStatus: revocationStatus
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
const slot = new InstanceSlot<GnapProof>(
  'gnap/gnap_proof',
  () => new GnapProof(GnapProof.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Did this request prove possession of this key: the one question every GNAP
 * endpoint asks, for all four proofing methods.
 *
 * @namespace
 */
export = {
  GnapProof: GnapProof,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: GnapProof): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  readBody: slot.forward('readBody'),
  verifyRequest: slot.forward('verifyRequest'),
  verifyRequestOnce: slot.forward('verifyRequestOnce'),
  spendProof: slot.forward('spendProof'),
  presentedToken: slot.forward('presentedToken'),
  targetUriOf: slot.forward('targetUriOf'),
  athOf: slot.forward('athOf'),
  verifyJwsBytes: slot.forward('verifyJwsBytes'),
  certificateBinding: slot.forward('certificateBinding')
};
