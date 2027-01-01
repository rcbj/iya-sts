// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: signature_policy.ts
//
// ===========================================================================
// WHICH ALGORITHM A REALM MAY SIGN WITH OR ACCEPT, ASKED IN ONE PLACE (#1368).
//
// Until this file the same question had three answers. `crypto.js` refused a
// post-quantum JWS in `prepareVerification()` and nowhere else, so a GNAP `jws`
// proof and an HTTP message signature were never asked. `helpers.js` applied
// `keys.signingAlgorithms` and `keys.eddsaSigning` in `signJwtAs()` and not in
// `signJwt()`. Each publisher narrowed its own list. A gate kept beside each
// door is a gate one door forgets, so every door now asks this class, and each
// surface has one chokepoint in `crypto.js` or `helpers.js`.
//
// A LIBRARY (rule 3), and it reads only `config`, `error_codes`, `mode` and
// the registry, so `crypto.js` may require it and no cycle can form (`mode.js`
// requires only `config` and `error_codes` at load). It needs no `realms`:
// `config.value()` already answers for the ambient realm.
//
// ---------------------------------------------------------------------------
// WHAT THE FAMILY SWITCHES COVER, AND WHAT THEY DO NOT.
//
// `keys.postQuantumSigning` governs JOSE and the HTTP signatures that use a
// JWS name, in both directions, and the signing of a hybrid COSE_Sign1
// (#2635), which is also made only where `cose.algorithms` names it. `keys.eddsaSigning` governs JOSE signing only:
// it was never about what this realm accepts (#1292). **Neither touches COSE
// passkeys, XML signatures, TLS or certificate algorithms**, as their rows say:
// a realm with post-quantum signing off and a post-quantum CA must still be
// able to check its own certificates.
//
// `verifyCoseSignature()` is deliberately not a chokepoint: passkeys and
// attestation statements go through it, and WebAuthn keeps its own two lists.
// `coseSign1Sign()` and `coseSign1Verify()` are, for mdoc and the CWTs.
//
// ---------------------------------------------------------------------------
// THE LISTS (phase 4). A surface has an ordered `sign` list and an `accept`
// set, each a setting holding registry row ids. **EMPTY MEANS TODAY**: every
// algorithm the surface otherwise has, in the order it uses now, and each use
// case's own default. Only a configured list's order is a preference. A
// specification's default beats it: RS256 for an ID Token whose client named
// nothing (OpenID Connect Dynamic Client Registration), PS256 or ES256 for
// FAPI.
//
// `keys.pqcOnly` narrows every sign list to its post-quantum rows, or to all of
// the surface's where the list names none, the rule `webauthn.pqcOnly` has. It
// leaves `accept` alone, and it does not touch X.509, whose CA algorithms are
// `pki.*` settings a running hierarchy depends on, or DKIM, which has no
// post-quantum algorithm. **RS256 stays for ID Tokens**, because OpenID Connect
// Discovery requires it in `id_token_signing_alg_values_supported` (rcbj's
// decision on #1368).
//
// **`signJws()` IS NOT A CHOKEPOINT, ON PURPOSE.** The DID, status-list and
// trust-list signers sign with keys their own documents publish, and a refusal
// that low would move what they do by default. A signer asks where it CHOOSES
// its algorithm: `signJwt()`, `signJwtAs()`, `usableSigningAlg()`.
//
// A REFUSAL'S CODE IS MARKED ON THE ERROR AND NEVER PUT IN ITS MESSAGE, because
// callers copy the message into an `error_description` (`error_codes.js`).
// ===========================================================================

import bunyan = require('bunyan');
import config = require('./config');
import mode = require('./mode');
import algorithmRegistry = require('./crypto_impl/algorithm_registry');
import asyncHooks = require('async_hooks');

const log = bunyan.createLogger({
  name: 'signature_policy',
  level: config.value('global.logLevel')
});

type Surface = 'jose' | 'httpsig' | 'cose' | 'xml' | 'di' | 'x509';
type Direction = 'sign' | 'accept';

// Why an algorithm may not be used, or null where it may.
interface Cause {
  code: string;
  message: string;
}

// What a signature is for, where that changes the answer. `chosenBy`
// (#2686) names the setting an administrator chose the algorithm in, where
// that is not the surface's own list: a status-list CWT is signed in
// `oid4vci.credentialSigningAlgorithm`, the credentials' algorithm.
interface SignContext {
  idToken?: boolean;
  chosenBy?: string;
}

// The setting holding each surface's list, and its code when it refuses.
const LISTS: Record<string, any> = {
  jose: { sign: 'keys.signingAlgorithms', signCode: 'STS-KEYS-0166',
          accept: 'keys.acceptedSigningAlgorithms',
          acceptCode: 'STS-KEYS-0179' },
  httpsig: { accept: 'oauth2.httpSignatureAcceptedAlgorithms',
             acceptCode: 'STS-KEYS-0180' },
  cose: { sign: 'cose.algorithms', signCode: 'STS-KEYS-0186',
          accept: 'cose.acceptedAlgorithms', acceptCode: 'STS-KEYS-0181' },
  xml: { sign: 'saml.signatureAlgorithms', signCode: 'STS-KEYS-0187',
         accept: 'saml.acceptedSignatureAlgorithms',
         acceptCode: 'STS-KEYS-0182' },
  di: { sign: 'vc.cryptosuites', signCode: 'STS-KEYS-0188',
        accept: 'vc.acceptedCryptosuites', acceptCode: 'STS-KEYS-0184' },
  x509: { accept: 'pki.acceptedSignatureAlgorithms',
          acceptCode: 'STS-KEYS-0185' }
};

// The surfaces `keys.pqcOnly` narrows.
const PQC_ONLY_SURFACES = ['jose', 'cose', 'xml', 'di'];

// ---------------------------------------------------------------------------
// THE XML SURFACES, EACH CONFIGURED ON ITS OWN (#2696, rcbj's decision 6 of
// 2026-12-12). WS-Trust, SAML 2.0, SAML 1.1 and WS-Federation sign, verify,
// encrypt and decrypt XML through the same functions in `crypto.js`, and
// until #2696 one setting chose the signature for all four. A composite —
// ML-DSA-65-ES384 or ML-DSA-87-ES384 signing, a composite ML-KEM encrypting —
// is ENABLED PER SURFACE, never by one switch for every XML surface: only
// where `<surface>.xmlComposites` lists it is it signed with, accepted,
// encrypted to or decrypted from, and `<surface>.signatureAlgorithm` (empty:
// `saml.signatureAlgorithm`, as before) is where a surface chooses its
// signature.
//
// WHICH SURFACE A CALL IS ON IS AMBIENT, as the realm is: each surface's
// routes run inside `xmlSurfaceHandler()`, so a SAML 2.0 assertion signed for
// a WS-Trust RSTR, a WS-Federation sign-in response or a SAML 2.0 response is
// signed under the surface that asked, through the same builder. Code outside
// those routes — a federation relationship, the console, a scheduler job —
// is on no XML surface, and no composite is enabled there. The four
// identifiers are this service's own and provisional
// (`algorithm_registry.js`, PROVISIONAL_XML).
// ---------------------------------------------------------------------------
const XML_SURFACES: Record<string, string> = {
  wstrust: 'WS-Trust',
  saml2: 'SAML 2.0',
  saml11: 'SAML 1.1',
  wsfed: 'WS-Federation'
};
const xmlSurfaceStore = new asyncHooks.AsyncLocalStorage<string>();

// The XML DigestMethods by label, as `acceptXmlDigestCause()` is asked: built
// once at load from the registry, a leaf, and never written after.
const XML_DIGESTS_BY_LABEL: Record<string, any> = {};
(function indexXmlDigests(): void {
  log.debug("Entering indexXmlDigests().");
  const digests = algorithmRegistry.xmlDigestMethods();
  Object.keys(digests).forEach(function (uri: string) {
    XML_DIGESTS_BY_LABEL[String(digests[uri].label)] = digests[uri];
  });
  log.debug("Leaving indexXmlDigests().");
})();

// A setting that names the one algorithm a use case signs with, and the list it
// must be within. A value outside it is refused at the write; one that reached
// the store anyway is replaced where it is read (`usableSigningAlg()`).
const CHOSEN: Record<string, { surface: string }> = {
  'oauth2.accessTokenSigningAlg': { surface: 'jose' },
  'oauth2.signedMetadataAlgorithm': { surface: 'jose' },
  'oauth2.httpSignatureResponseAlg': { surface: 'jose' },
  'wstrust.jwtAlgorithm': { surface: 'jose' },
  'ssf.signingAlgorithm': { surface: 'jose' },
  'oidfed.signingAlg': { surface: 'jose' },
  'oid4vci.credentialSigningAlgorithm': { surface: 'jose' },
  'oid4vp.requestObjectSigningAlgorithm': { surface: 'jose' },
  'oid4vp.x509SigningAlgorithm': { surface: 'jose' },
  'gnap.zcapCryptosuite': { surface: 'di' }
};

class SignaturePolicy {
  // -------------------------------------------------------------------------
  // THE ANSWERS BELOW ARE A HOT PATH, asked for every signature made or
  // checked, so they carry no Entering/Leaving pair, which would drown the log.
  // -------------------------------------------------------------------------
  // A csv setting's value as a list. It may be a string where it came from the
  // environment.
  private static parsed(raw: unknown): string[] {
    return (Array.isArray(raw) ? raw : String(raw || '').split(','))
      .map(function (one: unknown) {
        return String(one).trim();
      })
      .filter(function (one: string) {
        return one.length > 0;
      });
  }

  /**
   * `keys.signingAlgorithms` as a list, RS256 always in it, in the order
   * configured. OpenID Connect Discovery requires RS256.
   *
   * @returns the list, or null where it is empty: every algorithm the realm
   *   otherwise has
   */
  static joseSignList(): string[] | null {
    const list = SignaturePolicy.parsed(
      config.value('keys.signingAlgorithms'));
    if (!list.length) {
      return null;
    }
    if (list.indexOf('RS256') < 0) {
      list.push('RS256');
    }
    return list;
  }

  // -------------------------------------------------------------------------
  // ES256K IN PRODUCT, UNLESS LISTED (#1533, ASVS 5.0.0 11.6.1; #1577). The
  // secp256k1 curve is outside the approved ones, so with no
  // `keys.signingAlgorithms` list product mode neither signs with ES256K nor
  // offers it nor publishes a key for it. An operator who LISTS it is choosing
  // it, and is obeyed. Until #1577 the rule sat only in
  // `helpers.signingAlgListed()`, which nothing but tests called, so product
  // still advertised, published and signed with it. These two answers are the
  // one predicate: `signCause()` below asks it, so every signer, `effective()`,
  // `defaultJoseAlg()` and `narrowOwnMembers()` follow, and the helpers that
  // narrow lists and the JWK Set ask `unapprovedCurve()` through
  // `signingAlgListed()`.
  // -------------------------------------------------------------------------
  /**
   * @returns whether ES256K is left out for want of a list: product mode
   *   (`mode.omitsUnapprovedSigningCurves()`) and no `keys.signingAlgorithms`
   */
  static omitsUnapprovedCurves(): boolean {
    return !SignaturePolicy.joseSignList() &&
      mode.omitsUnapprovedSigningCurves();
  }

  /**
   * @param alg - a JOSE algorithm name
   * @returns whether that algorithm is on an unapproved curve the ambient
   *   realm leaves out (`omitsUnapprovedCurves()`)
   */
  static unapprovedCurve(alg: string): boolean {
    return String(alg) === 'ES256K' && SignaturePolicy.omitsUnapprovedCurves();
  }

  /**
   * @returns whether the ambient realm signs, publishes and verifies the
   *   post-quantum JOSE algorithms (`keys.postQuantumSigning`, on by default)
   */
  static postQuantumOn(): boolean {
    return config.value('keys.postQuantumSigning') !== false;
  }

  /**
   * @returns whether the ambient realm signs with EdDSA and publishes its OKP
   *   signing keys (`keys.eddsaSigning`, off by default)
   */
  static eddsaOn(): boolean {
    return config.value('keys.eddsaSigning') === true;
  }

  /** @returns whether the ambient realm signs only post-quantum */
  static pqcOnly(): boolean {
    return config.value('keys.pqcOnly') === true;
  }

  // The row a surface's name means. Ed25519 and Ed448 have no JOSE spelling
  // here but are what a caller may name for an OKP signature, and a setting's
  // list names a row by its id.
  private static rowOf(surface: Surface, name: string): any {
    return algorithmRegistry.bySpelling(surface, name) ||
      algorithmRegistry.byId(name);
  }

  // The surface's configured sign list as row ids, or null. Under
  // `keys.pqcOnly` a list naming nothing post-quantum is not a list: every
  // post-quantum row is (webauthn.pqcOnly's rule).
  private static signIds(surface: Surface): string[] | null {
    const lists = LISTS[surface];
    if (!lists || !lists.sign) {
      return null;
    }
    const list = surface === 'jose' ? SignaturePolicy.joseSignList()
      : SignaturePolicy.parsed(config.value(lists.sign));
    if (!list || !list.length) {
      return null;
    }
    if (SignaturePolicy.pqcOnly() &&
        PQC_ONLY_SURFACES.indexOf(surface) >= 0 &&
        !list.some(function (id: string) {
          const row = algorithmRegistry.byId(id);
          return row && row.pqc !== null;
        })) {
      return null;
    }
    return list;
  }

  /**
   * Says whether the surface's configured sign list NAMES an algorithm
   * (#2686): what an offer of a post-quantum algorithm waits for. An empty
   * list names nothing, whatever it signs with.
   *
   * @param surface - the surface
   * @param alg - the surface's name for it, or its row id
   * @returns true where the list names it
   */
  static signListNames(surface: Surface, alg: string): boolean {
    log.debug("Entering SignaturePolicy.signListNames(). " + surface + " " +
              alg);
    const lists = LISTS[surface];
    const row = SignaturePolicy.rowOf(surface, String(alg));
    const list = lists && lists.sign
      ? SignaturePolicy.parsed(config.value(lists.sign)) : [];
    const out = !!list && list.indexOf(row ? row.id : String(alg)) >= 0;
    log.debug("Leaving SignaturePolicy.signListNames(). " + out);
    return out;
  }

  /**
   * Why the ambient realm may not sign with an algorithm.
   *
   * @param surface - the surface
   * @param alg - the surface's name for it, or its row id
   * @param context - `idToken`, for RS256's place under `keys.pqcOnly`
   * @returns the cause, or null where it may. `none` and a name no row has are
   *   null: not a signature here, or the engine's own refusal to make
   */
  static signCause(surface: Surface, alg: string,
                   context?: SignContext): Cause | null {
    const name = String(alg);
    if (name === 'none') {
      return null;
    }
    const row = SignaturePolicy.rowOf(surface, name);
    // A COMPOSITE XML SIGNATURE (#2696) is its surface's choice and no other
    // list's: the realm-wide lists never name one.
    if (surface === 'xml' && row && row.pqc === 'composite') {
      return SignaturePolicy.xmlCompositeCause(row.id);
    }
    if (surface === 'httpsig') {
      return row && row.pqc !== null && !SignaturePolicy.postQuantumOn()
        ? { code: 'STS-KEYS-0177',
            message: 'this realm does not sign with ' + name +
              ': keys.postQuantumSigning is off.' }
        : null;
    }
    const lists = LISTS[surface];
    const ids = SignaturePolicy.signIds(surface);
    if (ids && ids.indexOf(row ? row.id : name) < 0) {
      return { code: lists.signCode,
               message: 'this realm does not sign with ' + name + ': ' +
                 lists.sign + ' does not list it.' };
    }
    // A HYBRID COSE SIGNATURE IS AN ADMINISTRATOR'S CHOICE (#2635). Its COSE
    // identifier is draft-ietf-jose-pq-composite-sigs-07's provisional one
    // (`algorithm_registry.js`, PROVISIONAL_COSE), which IANA may yet give
    // another number, so an empty `cose.algorithms` — "what each use case
    // does today" — never signs with one: only a list that NAMES it does.
    // And `keys.postQuantumSigning` off refuses it whatever the list says, as
    // JOSE refuses every post-quantum row below. The same code as an
    // unlisted algorithm for the first: the list is what would admit it.
    if (surface === 'cose' && row && row.pqc === 'composite') {
      if (!SignaturePolicy.postQuantumOn()) {
        return { code: 'STS-KEYS-0282',
                 message: 'this realm does not sign with ' + name +
                   ': keys.postQuantumSigning is off.' };
      }
      // OR WHERE ANOTHER SETTING AN ADMINISTRATOR SET CHOSE IT (#2686): a
      // status-list CWT is signed with the key and algorithm of the
      // credentials it describes (draft-ietf-oauth-status-list section
      // 11.3), so a realm whose `oid4vci.credentialSigningAlgorithm` is a
      // composite has chosen it there, and asking for it again here would
      // leave the CWT unsigned under an empty list that means "what each
      // use case does today". A list that NAMES other algorithms still
      // refuses it, above.
      if (!ids && !(context && context.chosenBy)) {
        return { code: lists.signCode,
                 message: 'this realm does not sign with ' + name + ': its ' +
                   'COSE identifier is provisional, so it is signed with ' +
                   'only where ' + lists.sign + ' lists it.' };
      }
    }
    // A PAIRING-BASED SUITE (bbs-2023) is an administrator's choice (#3753).
    // An empty list means what each use case does today, and that no longer
    // includes a pairing-based suite: only a list that names it signs with
    // one. The same code as an unlisted algorithm.
    if (row && row.family === 'bbs' && lists && lists.sign) {
      const named = SignaturePolicy.parsed(config.value(lists.sign))
        .indexOf(row.id) >= 0;
      if (!named) {
        return { code: lists.signCode,
                 message: 'this realm does not sign with ' + name +
                   ': a pairing-based suite is used only where ' +
                   lists.sign + ' lists it.' };
      }
    }
    // The same code as an unlisted algorithm: the list is what would admit it.
    if (surface === 'jose' && SignaturePolicy.unapprovedCurve(name)) {
      return { code: lists.signCode,
               message: 'this realm does not sign with ' + name + ': ' +
                 'secp256k1 is not an approved curve, and in product mode ' +
                 'it is used only where ' + lists.sign + ' lists it.' };
    }
    if (row && row.pqc === null && SignaturePolicy.pqcOnly() &&
        PQC_ONLY_SURFACES.indexOf(surface) >= 0 &&
        !(context && context.idToken && row.id === 'RS256')) {
      return { code: 'STS-KEYS-0191',
               message: 'this realm does not sign with ' + name +
                 ': keys.pqcOnly is on.' };
    }
    if (surface === 'jose' && row) {
      if (row.family === 'okp' && !SignaturePolicy.eddsaOn()) {
        return { code: 'STS-KEYS-0165',
                 message: 'this realm does not sign with ' + name +
                   ': keys.eddsaSigning is off, so it publishes no EdDSA ' +
                   'key to verify the signature with.' };
      }
      if (row.pqc !== null && !SignaturePolicy.postQuantumOn()) {
        return { code: 'STS-KEYS-0158',
                 message: 'this realm does not sign with ' + name +
                   ': keys.postQuantumSigning is off, so it publishes no ' +
                   'post-quantum key to verify the signature with.' };
      }
    }
    return null;
  }

  /**
   * The XML surfaces, by the prefix of each one's settings, with the name a
   * page shows (#2696).
   *
   * @returns `{ wstrust, saml2, saml11, wsfed }` to their names
   */
  static xmlSurfaces(): Record<string, string> {
    return Object.assign({}, XML_SURFACES);
  }

  /**
   * Runs a function on an XML surface (#2696): every signature, verification,
   * encryption and decryption inside it, awaited ones included, is that
   * surface's.
   *
   * @param surface - `wstrust`, `saml2`, `saml11` or `wsfed`
   * @param fn - what to run
   * @returns what it returns
   */
  static withXmlSurface<T>(surface: string, fn: () => T): T {
    log.debug("Entering SignaturePolicy.withXmlSurface(). " + surface);
    if (!XML_SURFACES[String(surface)]) {
      log.debug("Leaving SignaturePolicy.withXmlSurface(). Not one.");
      // error-code: none — a programming error; the four are fixed
      throw new Error('"' + surface + '" is not an XML surface; they are ' +
                      Object.keys(XML_SURFACES).join(', ') + '.');
    }
    log.debug("Leaving SignaturePolicy.withXmlSurface().");
    return xmlSurfaceStore.run(String(surface), fn);
  }

  /**
   * An express middleware that puts every request under its paths on an XML
   * surface (#2696). A surface registers it ahead of its own routes, so it
   * covers them and nothing registered before them.
   *
   * @param surface - the surface
   * @returns the middleware
   */
  static xmlSurfaceMiddleware(surface: string):
    (req: any, res: any, next: () => void) => void {
    log.debug("Entering SignaturePolicy.xmlSurfaceMiddleware(). " + surface);
    if (!XML_SURFACES[String(surface)]) {
      log.debug("Leaving SignaturePolicy.xmlSurfaceMiddleware(). Not one.");
      // error-code: none — a programming error; the four are fixed
      throw new Error('"' + surface + '" is not an XML surface.');
    }
    log.debug("Leaving SignaturePolicy.xmlSurfaceMiddleware().");
    // A HOT PATH, on every request to the surface: no Entering/Leaving pair.
    return function onXmlSurface(req: any, res: any,
                                 next: () => void): void {
      xmlSurfaceStore.run(String(surface), next);
    };
  }

  /**
   * @returns the XML surface the current call is on, or '' outside every one
   */
  static xmlSurface(): string {
    return xmlSurfaceStore.getStore() || '';
  }

  /**
   * The composites an XML surface enables (#2696): `<surface>.xmlComposites`,
   * each a name `algorithm_registry.js`'s PROVISIONAL_XML gives an
   * identifier.
   *
   * @param surface - the surface; the ambient one when absent
   * @returns the names it lists, none outside every surface
   */
  static xmlComposites(surface?: string): string[] {
    const which = String(surface || SignaturePolicy.xmlSurface());
    if (!XML_SURFACES[which]) {
      return [];
    }
    const known = algorithmRegistry.provisionalXmlIds().ids;
    return SignaturePolicy.parsed(config.value(which + '.xmlComposites'))
      .filter(function (name: string) {
        return Object.prototype.hasOwnProperty.call(known, name);
      });
  }

  /**
   * Why the ambient XML surface may not sign, accept, encrypt to or decrypt
   * from a composite (#2696).
   *
   * @param name - the composite's name: `ML-DSA-65-ES384`, `ML-DSA-87-ES384`,
   *   `ml-kem-768-x25519`, `ml-kem-768-p256` or `ml-kem-1024-p384`
   * @returns the cause, or null where its surface lists it
   */
  static xmlCompositeCause(name: string): Cause | null {
    const surface = SignaturePolicy.xmlSurface();
    if (!surface) {
      return { code: 'STS-KEYS-0296',
               message: name + ' is a composite whose XML identifier is ' +
                 'provisional, and it is enabled per XML surface ' +
                 '(wstrust, saml2, saml11 or wsfed .xmlComposites); this is ' +
                 'none of them.' };
    }
    if (SignaturePolicy.xmlComposites(surface).indexOf(String(name)) < 0) {
      return { code: 'STS-KEYS-0296',
               message: name + ' is a composite whose XML identifier is ' +
                 'provisional, and ' + XML_SURFACES[surface] + ' does not ' +
                 'use it: ' + surface + '.xmlComposites does not list it.' };
    }
    return null;
  }

  /**
   * Why the ambient realm may not accept a signature in an algorithm. Asked
   * before any key operation.
   *
   * @param surface - the surface
   * @param alg - the surface's name for it
   * @returns the cause, or null where it may
   */
  static acceptCause(surface: Surface, alg: string): Cause | null {
    const name = String(alg);
    const row = algorithmRegistry.bySpelling(surface, name);
    if (!row) {
      return null;
    }
    if (surface === 'xml' && row.pqc === 'composite') {
      return SignaturePolicy.xmlCompositeCause(row.id);
    }
    if ((surface === 'jose' || surface === 'httpsig') && row.pqc !== null &&
        !SignaturePolicy.postQuantumOn()) {
      return surface === 'jose'
        ? { code: 'STS-KEYS-0157',
            message: 'this JWS is signed with "' + name + '", a post-quantum ' +
              'algorithm this realm does not accept ' +
              '(keys.postQuantumSigning is off).' }
        : { code: 'STS-KEYS-0176',
            message: 'The signature algorithm ' + name + ' is post-quantum, ' +
              'and this realm does not accept one ' +
              '(keys.postQuantumSigning is off).' };
    }
    const lists = LISTS[surface];
    const accepted = SignaturePolicy.parsed(config.value(lists.accept));
    if (accepted.length && accepted.indexOf(row.id) < 0) {
      return { code: lists.acceptCode,
               message: 'this signature is in ' + row.id + ', which ' +
                 lists.accept + ' does not list.' };
    }
    if (SignaturePolicy.refusesUnapprovedCurve(surface, row.id, accepted)) {
      return { code: lists.acceptCode,
               message: 'this signature is in ' + row.id + ': secp256k1 is ' +
                 'not an approved curve, and in product mode a signature on ' +
                 'it is accepted only where ' + lists.accept + ' lists it.' };
    }
    if (SignaturePolicy.refusesWeak(row, row.id, accepted)) {
      return { code: 'STS-KEYS-0275',
               message: 'this signature is in ' + row.id + ', a weak ' +
                 'algorithm, and in product mode a weak algorithm is ' +
                 'accepted only where ' + lists.accept + ' lists it.' };
    }
    // bbs-2023 is accepted only where the list names it (#3753), including
    // when the list is empty.
    if (row.family === 'bbs' && lists && lists.accept &&
        accepted.indexOf(row.id) < 0) {
      return { code: lists.acceptCode,
               message: 'this signature is in ' + row.id +
                 ', a pairing-based suite, which ' + lists.accept +
                 ' accepts only where it lists it.' };
    }
    return null;
  }

  // -------------------------------------------------------------------------
  // A WEAK ROW IS ACCEPTED IN PRODUCT ONLY WHERE A LIST NAMES IT (#2584, ASVS
  // 5.0.0 11.4.1, 11.4.3, 11.6.1). `weak` is SHA-1, RIPEMD-160, SHA-224 and
  // SHA3-224 today. RIPEMD-160's 160 bits are SHA-1's, so product refuses it
  // wherever it refuses SHA-1, and the two 224-bit hashes (#3037) give 112
  // bits of collision resistance where ASVS 11.4.3 asks a signature's hash
  // for at least 256 bits of output, so they take the same rule. SHA-1
  // keeps its own settings (`saml.allowSha1Signatures`, which product
  // ignores), so a SHA-1 row is left to them and not admitted by a list:
  // naming it in one never let product accept it, and still does not. With
  // an accept list the list decides first, as for every row; with
  // none, development accepts a weak row as it always did and product
  // refuses it. A row admitted by name in product is still `weak` to its
  // caller, and `crypto.js` warns of it (STS-KEYS-0276).
  // -------------------------------------------------------------------------
  /**
   * @param row - the registry row, or the digest's row
   * @param id - the name the accept list would carry for it
   * @param accepted - the surface's accept list, parsed
   * @returns whether a weak row is refused for being weak
   */
  static refusesWeak(row: any, id: string, accepted: string[]): boolean {
    if (!row || row.weak !== true || row.sha1 === true ||
        accepted.indexOf(id) >= 0) {
      return false;
    }
    return !mode.usesBrokenAlgorithms();
  }

  // -------------------------------------------------------------------------
  // ES256K IS ACCEPTED IN PRODUCT ONLY WHERE A LIST NAMES IT (ASVS 5.0.0
  // 11.6.1), the verifying half of `unapprovedCurve()`. With an accept list
  // the list decides, as for every other row. Without one, product refuses
  // it, unless `keys.signingAlgorithms` lists it for JOSE: a realm that signs
  // with it has to accept its own tokens.
  // -------------------------------------------------------------------------
  /**
   * @param surface - the surface
   * @param id - the row id
   * @param accepted - the surface's accept list, parsed
   * @returns whether a signature in that row is refused for its curve
   */
  static refusesUnapprovedCurve(surface: Surface, id: string,
                                accepted: string[]): boolean {
    if (id !== 'ES256K' || accepted.length ||
        !mode.omitsUnapprovedSigningCurves()) {
      return false;
    }
    const signing = surface === 'jose' ? SignaturePolicy.joseSignList()
      : null;
    return !(signing && signing.indexOf('ES256K') >= 0);
  }

  /**
   * Why the ambient realm may not accept an X.509 signature, from what the
   * certificate says. RSASSA-PSS's OID names no hash, so any row it may mean
   * counts unless the caller knows the hash.
   *
   * @param oid - the signature algorithm's object identifier
   * @param hash - the node digest name, where the parameters gave one
   * @returns the cause, or null where it may
   */
  static acceptX509Cause(oid: string, hash?: string): Cause | null {
    const accepted = SignaturePolicy.parsed(
      config.value(LISTS.x509.accept));
    if (!accepted.length) {
      return null;
    }
    const rows = algorithmRegistry.byOid(oid).filter(function (row: any) {
      return !hash || !row.hash || row.hash === hash;
    });
    if (rows.some(function (row: any) {
      return accepted.indexOf(row.id) >= 0;
    })) {
      return null;
    }
    return { code: LISTS.x509.acceptCode,
             message: 'its signature algorithm ' + String(oid) +
               ' is not one pki.acceptedSignatureAlgorithms lists' };
  }

  /**
   * Why the ambient realm may not accept an XML DigestMethod.
   *
   * @param label - the digest's label, as `SHA-256`
   * @returns the cause, or null where it may
   */
  static acceptXmlDigestCause(label: string): Cause | null {
    const accepted = SignaturePolicy.parsed(
      config.value('saml.acceptedDigestAlgorithms'));
    if (accepted.length && accepted.indexOf(String(label)) < 0) {
      return { code: 'STS-KEYS-0183',
               message: 'the DigestMethod ' + String(label) + ' is not one ' +
                 'saml.acceptedDigestAlgorithms lists' };
    }
    if (SignaturePolicy.refusesWeak(XML_DIGESTS_BY_LABEL[String(label)],
                                    String(label), accepted)) {
      return { code: 'STS-KEYS-0275',
               message: 'the DigestMethod ' + String(label) + ' is weak, ' +
                 'and in product mode a weak digest is accepted only where ' +
                 'saml.acceptedDigestAlgorithms lists it' };
    }
    return null;
  }

  /**
   * The algorithm a JOSE signature uses where nothing names one: the first
   * usable element of a configured list, else RS256, else, under
   * `keys.pqcOnly`, the first post-quantum one. A specification's own default
   * is its caller's to apply first.
   *
   * @returns the JOSE name
   */
  static defaultJoseAlg(): string {
    const ids = SignaturePolicy.signIds('jose');
    const usable = (ids || ['RS256'].concat(algorithmRegistry.joseNames()))
      .filter(function (alg: string) {
        const row = algorithmRegistry.bySpelling('jose', alg);
        return row && row.family !== 'hmac' &&
          SignaturePolicy.signCause('jose', alg) === null;
      });
    return usable.length ? usable[0] : 'RS256';
  }

  /**
   * The algorithm a setting's choice signs with under `keys.pqcOnly`: its own,
   * unless that flag is what refuses it. Narrower than `usableSigningAlg()`,
   * for a setting whose other refusals are documented as the operator's to
   * avoid (`oid4vci.credentialSigningAlgorithm`).
   *
   * @param alg - the algorithm a setting names
   * @returns the algorithm to sign with
   */
  static underPqcOnly(alg: string): string {
    const cause = SignaturePolicy.signCause('jose', alg);
    return cause && cause.code === 'STS-KEYS-0191'
      ? SignaturePolicy.defaultJoseAlg() : alg;
  }

  /**
   * The row `saml.signatureAlgorithm`'s short name means: the fragment of its
   * URI, which is how every one of them is spelled.
   *
   * @param name - the short name, as `rsa-sha256`
   * @returns the row, or null
   */
  static xmlRowNamed(name: string): any {
    return algorithmRegistry.on('xml').filter(function (row: any) {
      return String(row.xml).split('#')[1] === String(name);
    })[0] || null;
  }

  /**
   * The algorithms the ambient realm may use on a surface. An empty setting
   * means today's order, not preference order: post-quantum signing is on by
   * default, so preference order would move every default signature to ML-DSA.
   *
   * @param surface - the surface
   * @param direction - `sign` or `accept`
   * @returns the surface's names, in order
   */
  static effective(surface: Surface, direction: Direction): string[] {
    log.debug("Entering SignaturePolicy.effective(). " + surface + " " +
              direction);
    const spell = function (id: string): string {
      const row = algorithmRegistry.byId(id);
      return row && row[surface] !== null ? String(row[surface]) : id;
    };
    let today: string[];
    if (surface === 'jose') {
      today = algorithmRegistry.joseNames();
    } else if (surface === 'httpsig') {
      today = algorithmRegistry.recorded('httpsig')
        .concat(algorithmRegistry.joseNames());
    } else {
      today = algorithmRegistry.recorded(surface).map(String);
    }
    const ids = direction === 'sign' ? SignaturePolicy.signIds(surface) : null;
    const out = (ids ? ids.map(spell) : today).filter(function (alg: string) {
      return (direction === 'sign'
        ? SignaturePolicy.signCause(surface, alg)
        : SignaturePolicy.acceptCause(surface, alg)) === null;
    });
    log.debug("Leaving SignaturePolicy.effective(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // WHAT IS PUBLISHED (phase 5). Every list a document carries narrows here, so
  // what a realm says it does cannot differ from what the gates above do.
  // **WITH NOTHING CONFIGURED THESE RETURN THE DOCUMENT UNTOUCHED**, which is
  // what keeps the certified discovery output byte for byte what it was;
  // `tests/signature_policy_metadata.js` holds that against output captured
  // before this code existed.
  // -------------------------------------------------------------------------
  /**
   * @returns whether anything but the family switches narrows a JOSE list
   */
  private static joseNarrowed(): boolean {
    return SignaturePolicy.pqcOnly() || !!SignaturePolicy.signIds('jose') ||
      SignaturePolicy.omitsUnapprovedCurves();
  }

  /**
   * Narrows, in place, the top-level members that say what this realm SIGNS,
   * into a configured list's order. `id_token_signing_alg_values_supported`
   * keeps RS256 under `keys.pqcOnly`, which OpenID Connect Discovery requires.
   *
   * @param doc - the metadata document
   * @param members - the names of the members that list what it signs
   * @returns the same document
   */
  static narrowOwnMembers(doc: any, members: string[]): any {
    log.debug("Entering SignaturePolicy.narrowOwnMembers().");
    if (!doc || typeof doc !== 'object' || !SignaturePolicy.joseNarrowed()) {
      log.debug("Leaving SignaturePolicy.narrowOwnMembers(). Unchanged.");
      return doc;
    }
    const ids = SignaturePolicy.signIds('jose');
    members.forEach(function (name: string) {
      if (!Array.isArray(doc[name])) {
        return;
      }
      const context = { idToken:
        name === 'id_token_signing_alg_values_supported' };
      const kept = doc[name].filter(function (alg: string) {
        return SignaturePolicy.signCause('jose', alg, context) === null;
      });
      doc[name] = ids ? kept.slice().sort(function (a: string, b: string) {
        const rank = function (one: string): number {
          const at = ids.indexOf(one);
          return at < 0 ? ids.length : at;
        };
        return rank(a) - rank(b);
      }) : kept;
    });
    log.debug("Leaving SignaturePolicy.narrowOwnMembers().");
    return doc;
  }

  /**
   * Narrows, in place and at any depth, the lists that say what this realm
   * ACCEPTS to the accept lists. A number in a list is a COSE identifier
   * (OpenID4VP's `mso_mdoc`). Members in `except`, which list what it signs,
   * are the caller's.
   *
   * @param doc - the metadata document
   * @param except - member names to leave alone
   * @returns the same document
   */
  static narrowAcceptedLists(doc: any, except: string[]): any {
    log.debug("Entering SignaturePolicy.narrowAcceptedLists().");
    const jose = SignaturePolicy.parsed(config.value(LISTS.jose.accept));
    const cose = SignaturePolicy.parsed(config.value(LISTS.cose.accept));
    // Product narrows with no list too: ES256K comes out of what it accepts
    // (`refusesUnapprovedCurve()`).
    if (!doc || typeof doc !== 'object' ||
        (!jose.length && !cose.length &&
         !mode.omitsUnapprovedSigningCurves())) {
      log.debug("Leaving SignaturePolicy.narrowAcceptedLists(). Unchanged.");
      return doc;
    }
    const member = /(?:^|_)alg_values(?:_supported)?$/;
    const walk = function (node: any): void {
      if (!node || typeof node !== 'object') {
        return;
      }
      Object.keys(node).forEach(function (name: string) {
        const value = node[name];
        if (Array.isArray(value) && member.test(name) &&
            except.indexOf(name) < 0 && !/encryption/.test(name)) {
          node[name] = value.filter(function (alg: unknown) {
            return alg === 'none' ||
              SignaturePolicy.acceptCause(
                typeof alg === 'number' ? 'cose' : 'jose', String(alg)) === null;
          });
        } else if (value && typeof value === 'object') {
          walk(value);
        }
      });
    };
    walk(doc);
    log.debug("Leaving SignaturePolicy.narrowAcceptedLists().");
    return doc;
  }

  /**
   * Whether a JWK Set still publishes a signing key under `keys.pqcOnly`: the
   * post-quantum ones, and the RSA key RS256 ID Tokens verify with.
   *
   * @param jwk - the key
   * @returns true when it stays
   */
  static publishedUnderPqcOnly(jwk: any): boolean {
    return !SignaturePolicy.pqcOnly() || !jwk || jwk.use === 'enc' ||
      jwk.kty === 'AKP' || jwk.kty === 'RSA';
  }

  /**
   * What the SAML V2.0 Metadata Profile for Algorithm Support publishes. Its
   * section 2.4 is "an entity's capability to VERIFY digests and signatures",
   * each kind "listed in order of preference", so this is the accept list and
   * NOT what this realm signs with: a peer picks the first it supports to send
   * here. Preference order, strongest first. Never a weak method, and never an
   * HMAC, which is a Kerberos session key's and no certificate's. Never weak
   * in EITHER mode, and not even where an accept list names it: naming one
   * is an operator's escape for a partner that already signs with it, not
   * an invitation to others (so SHA-224 and SHA3-224 left the list with
   * #3037, in development too, where they still verify).
   *
   * @param digests - every digest method's URI to its row
   * @returns `{ signing, digests }`, URIs
   */
  static xmlAlgorithmSupport(digests: Record<string, any>): any {
    log.debug("Entering SignaturePolicy.xmlAlgorithmSupport().");
    const signing = algorithmRegistry.on('xml').filter(function (row: any) {
      return !row.weak && row.family !== 'hmac' &&
        SignaturePolicy.acceptCause('xml', row.xml) === null;
    }).map(function (row: any) {
      return row.xml;
    });
    const rank = ['SHA-512', 'SHA-384', 'SHA-256', 'SHA3-512', 'SHA3-384',
                  'SHA3-256', 'SHA-224', 'SHA3-224'];
    const usable = Object.keys(digests).filter(function (uri: string) {
      return !digests[uri].weak &&
        SignaturePolicy.acceptXmlDigestCause(digests[uri].label) === null;
    }).sort(function (a: string, b: string) {
      return rank.indexOf(digests[a].label) - rank.indexOf(digests[b].label);
    });
    log.debug("Leaving SignaturePolicy.xmlAlgorithmSupport().");
    return { signing: signing, digests: usable };
  }

  /**
   * Every surface's rows and each row's state, in preference order: what the
   * console draws and `/crypto/metadata` publishes.
   *
   * @returns surface to `{ signList, acceptList, rows }`
   */
  static describe(): any {
    log.debug("Entering SignaturePolicy.describe().");
    const out: any = { pqcOnly: SignaturePolicy.pqcOnly(), surfaces: {} };
    Object.keys(LISTS).forEach(function (surface: string) {
      const lists = LISTS[surface];
      const name = surface as Surface;
      out.surfaces[surface] = {
        signSetting: lists.sign || '',
        acceptSetting: lists.accept || '',
        rows: algorithmRegistry.on(surface).map(function (row: any) {
          const spelled = String(row[surface]);
          const refused = lists.sign
            ? SignaturePolicy.signCause(name, spelled) : null;
          const unaccepted = surface === 'x509'
            ? (row.oid && SignaturePolicy.acceptX509Cause(row.oid, row.hash)) ||
              null
            : SignaturePolicy.acceptCause(name, spelled);
          return {
            id: row.id, spelling: spelled, pqc: row.pqc || '', weak: row.weak,
            signs: !!lists.sign && refused === null,
            signRefusal: refused ? refused.message : '',
            accepts: unaccepted === null,
            acceptRefusal: unaccepted ? unaccepted.message : ''
          };
        })
      };
    });
    log.debug("Leaving SignaturePolicy.describe().");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE WRITE RULE, asked of every door that writes a setting.
  // -------------------------------------------------------------------------
  private static problem(code: string, message: string): any {
    log.debug("Entering SignaturePolicy.problem(). " + code);
    log.debug("Leaving SignaturePolicy.problem().");
    return { code: code, problem: message };
  }

  /**
   * The rule the lists hold at every write. A list names nothing twice; a
   * realm accepts what it signs, so it cannot refuse its own tokens; a setting
   * choosing one algorithm chooses within its list; and `keys.pqcOnly` needs
   * post-quantum signing on.
   *
   * @param key - the setting being written
   * @param value - its value, parsed
   * @param inRealm - whether the write lands in a realm's overrides
   * @param beside - a companion setting's value as this write leaves it
   * @returns `{ problem, code }`, or null
   */
  static writeRule(key: string, value: unknown, inRealm?: boolean,
                   beside?: (other: string) => unknown): any {
    log.debug("Entering SignaturePolicy.writeRule(). " + key);
    const other = function (name: string): unknown {
      log.debug("Entering other(). " + name);
      log.debug("Leaving other().");
      return beside ? beside(name) : config.value(name);
    };
    const surfaces = Object.keys(LISTS);
    for (let i = 0; i < surfaces.length; i++) {
      const lists = LISTS[surfaces[i]];
      const isSign = key === lists.sign;
      const isAccept = key === lists.accept;
      if (!isSign && !isAccept) {
        continue;
      }
      const list = SignaturePolicy.parsed(value);
      if (new Set(list).size !== list.length) {
        log.debug("Leaving SignaturePolicy.writeRule(). A duplicate.");
        return SignaturePolicy.problem('STS-KEYS-0189', '"' + key +
          '" names an algorithm twice.');
      }
      const signs = isSign ? list
        : (lists.sign ? SignaturePolicy.parsed(other(lists.sign)) : []);
      const accepts = isAccept ? list : (lists.accept
        ? SignaturePolicy.parsed(other(lists.accept)) : []);
      // Where nothing is listed to sign with, what the surface signs with by
      // default must still be accepted, or the realm refuses its own tokens.
      const signed = signs.length ? signs
        : (surfaces[i] === 'jose' || surfaces[i] === 'xml' ? ['RS256'] : []);
      const missing = signed.filter(function (id: string) {
        return accepts.length > 0 && accepts.indexOf(id) < 0;
      });
      if (missing.length) {
        log.debug("Leaving SignaturePolicy.writeRule(). Would refuse itself.");
        return SignaturePolicy.problem('STS-KEYS-0190', '"' + lists.accept +
          '" must include what this realm signs with, or it refuses its own ' +
          'signatures: ' + missing.join(', ') + '.');
      }
    }
    const chosen = CHOSEN[key];
    if (chosen && value && value !== 'default') {
      const lists = LISTS[chosen.surface];
      const signs = SignaturePolicy.parsed(other(lists.sign));
      if (signs.length && signs.indexOf(String(value)) < 0 &&
          !(chosen.surface === 'jose' && value === 'RS256')) {
        log.debug("Leaving SignaturePolicy.writeRule(). Outside its list.");
        return SignaturePolicy.problem('STS-KEYS-0192', '"' + key + '" must ' +
          'name an algorithm ' + lists.sign + ' lists; ' + String(value) +
          ' is not one.');
      }
    }
    if (key === 'saml.signatureAlgorithm' ||
        key === 'saml.signatureAlgorithms') {
      const signs = SignaturePolicy.parsed(key === 'saml.signatureAlgorithms'
        ? value : other('saml.signatureAlgorithms'));
      const named = String(key === 'saml.signatureAlgorithm'
        ? value : other('saml.signatureAlgorithm'));
      const row = SignaturePolicy.xmlRowNamed(named);
      if (signs.length && named && row && signs.indexOf(row.id) < 0) {
        log.debug("Leaving SignaturePolicy.writeRule(). SAML outside its " +
                  "list.");
        return SignaturePolicy.problem('STS-KEYS-0192',
          '"saml.signatureAlgorithm" must name an algorithm ' +
          'saml.signatureAlgorithms lists; ' + named + ' is not one.');
      }
    }
    if ((key === 'keys.pqcOnly' && value === true &&
         other('keys.postQuantumSigning') === false) ||
        (key === 'keys.postQuantumSigning' && value === false &&
         other('keys.pqcOnly') === true)) {
      log.debug("Leaving SignaturePolicy.writeRule(). Nothing could sign.");
      return SignaturePolicy.problem('STS-KEYS-0193',
        'keys.pqcOnly cannot be on while keys.postQuantumSigning is off: ' +
        'nothing could sign.');
    }
    if (key === 'tls.signatureAlgorithms' && value) {
      const unknown = String(value).split(':').filter(function (name: string) {
        return name && !algorithmRegistry.bySpelling('tls', name);
      });
      if (unknown.length) {
        log.debug("Leaving SignaturePolicy.writeRule(). An unknown sigalg.");
        return SignaturePolicy.problem('STS-KEYS-0194', '"' + key + '" names ' +
          'what this service has no row for: ' + unknown.join(', ') + '.');
      }
    }
    log.debug("Leaving SignaturePolicy.writeRule().");
    return null;
  }
}

config.addWriteRule(SignaturePolicy.writeRule);

export = SignaturePolicy;
