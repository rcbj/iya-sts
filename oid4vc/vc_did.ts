// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: vc_did.ts
//
// ---------------------------------------------------------------------------
// This issuer's DECENTRALIZED IDENTIFIER (W3C DID Core 1.0) and the two
// documents that make it discoverable and believable: the did:web document, and
// the DIF Well Known DID Configuration that links the DID to this origin.
//
// Kept apart from vc_issuer.ts because it is asked about from both directions —
// the metadata advertises the DID, the credential builders name it, and the two
// documents here are served whether or not any credential uses one. It reads
// vc_configs.ts to decide per configuration and is read by vc_issuer.ts in
// turn, which is why the configuration registry is its own module: with the
// registry inside vc_issuer.ts these two would require each other.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape: `VcDid` takes the logger, the key and base-URL readers of
// `helpers.js`, the identity registry, the settings, the error codes, the
// signer and the configuration table through its constructor, and registers
// its four routes from `registerRoutes(app)`. Loading the module registers
// nothing (#50, R1): the module exports
// `registerRoutes(app)`, and `common/protocol_stack.ts` calls it at the point
// in the route order where the `app.get()` calls used to run at load, so the
// route order is unchanged. The two DID flags are still read ONCE, at
// require time, as module-scope constants. Since #50's R2 the composition
// root builds the instance; the module's old names are FACADES forwarding to
// it, for `vc_issuer.ts` and the tests, and a process without the root builds
// a default at load.
// ---------------------------------------------------------------------------

// One signer and one verifier for the whole service since 2026-08-27.
import stsCrypto = require('../common/crypto');
import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
// THE BBS SUITE, THIS SERVICE'S OWN SINCE #663, REQUIRED AT FIRST USE
// (#348): it requires `jsonld` at its top, and together they are resident
// memory in every request worker that never issues or verifies a BBS
// credential. `common/lazy_module.ts` argues it; `common/helpers.js` defers
// the same file by hand.
type Bbs2023 = typeof import('../common/crypto_impl/bbs2023.js');
const bbs2023: Bbs2023 = stsCrypto.bbs;
import InstanceSlot = require('../common/instance_slot');
// The identity registry, for ONE call at the generator endpoint below: a DID
// this service mints is an identity it has created, and this is the funnel the
// embedded directory grows an entry off. A library — it registers no route and
// nothing it requires reaches this module — so requiring it here cannot move a
// route or make a cycle.
import stats = require('../common/admin_stats');
// The configuration table, for the two DID flags below. A library like the
// others here: it registers no route and requires only two leaves
// (`config_file.js`, `error_codes.js`), so it cannot join a cycle wherever it
// is required from.
import config = require('../common/config');
// The error codes (common/error_codes.js). A LEAF that requires nothing; a code
// is marked on the response object and never written into a response.
import errorCodes = require('../common/error_codes');
import vcConfigs = require('./vc_configs');
// The wallet compatibility mode (#657).
import VcAlgorithms = require('./vc_algorithms');

interface VcDidDeps {
  log: typeof helpers.log;
  logArtifact: typeof helpers.logArtifact;
  PORT: typeof helpers.PORT;
  STS: typeof helpers.STS;
  baseUrlOf: typeof helpers.baseUrlOf;
  bbsKeyPair: typeof helpers.bbsKeyPair;
  bbsGenerations: typeof helpers.bbsGenerations;
  signingKeyFor: typeof helpers.signingKeyFor;
  signingKeyForAsync: typeof helpers.signingKeyForAsync;
  stsKeysFor: typeof helpers.stsKeysFor;
  stats: typeof stats;
  config: typeof config;
  errorCodes: typeof errorCodes;
  stsCrypto: typeof stsCrypto;
  VCI_CONFIGS: Record<string, { format?: string; issuerDid?: boolean }>;
}

// ---------------------------------------------------------------------------
// This issuer's DECENTRALIZED IDENTIFIER (W3C DID Core 1.0).
//
// did:web, because it is the only method with a document to serve: did:jwk and
// did:key resolve from the identifier itself and would make this endpoint
// pointless. The method-specific id is the host with its port percent-encoded,
// which is why a DID for localhost:8081 reads did:web:localhost%3A8081 — and
// why the document lives at /.well-known/did.json.
//
// The DID is always SERVED — the document and the domain linkage below cost
// nothing and are what make the DID discoverable. What is opt-in is naming
// CREDENTIALS by it, and there are two ways to ask, for two different reasons:
//
//   * the IdentityCredentialDid / IdentityCredentialLdpVcDid configurations,
//     which always do. A wallet asks for one by name, so both routes are live
//     in the same issuer at the same time and can be compared.
//   * the two startup flags below, which switch the PLAIN configurations over —
//     what a deployment that had gone to DIDs throughout would look like.
//
// The flags default OFF, and the reason is per format:
//
//   ldp_vc      VC Data Model 2.0 and Data Integrity are DID-native; naming the
//               issuer by DID is ordinary there. Off only because ldp_vc's
//               verificationMethod is an https URL that existing tests
//               dereference, and switching it to a DID URL silently breaks that.
//   dc+sd-jwt   draft-ietf-oauth-sd-jwt-vc defines NO DID-based issuer signature
//               mechanism — "A DID-based mechanism is not explicitly provided
//               herein but still possible via profile/extension" (-10 changelog).
//               So this is an extension, and the spec's own route
//               (/.well-known/jwt-vc-issuer) is what the plain configuration must
//               go on exercising.
// ---------------------------------------------------------------------------
// BOTH ARE READ FROM THE CONFIGURATION TABLE, and were `process.env` here until
// 2026-08-24. They were the last two environment variables in this service with
// no row in config.js, which cost two things: they could not be set in an
// appconfig file at all, and `didFlag()` compared against the literal 'true',
// so `OID4VCI_LDP_VC_ISSUER_DID=1` was silently false where every other boolean
// setting here takes 1/yes/on. `oid4vci.sdJwtIssuerDid` and
// `oid4vci.ldpVcIssuerDid` are those variables, unchanged in name and default.
//
// Still read ONCE, at require time, which is why the table marks them
// restart-only: the metadata below is built from what they said, and a value
// that changed underneath it would leave a credential and the document
// describing it disagreeing about how the issuer is named.
const SD_JWT_ISSUER_DID = config.value('oid4vci.sdJwtIssuerDid');

const LDP_VC_ISSUER_DID = config.value('oid4vci.ldpVcIssuerDid');

const DID_CONFIGURATION_CONTEXT =
    'https://identity.foundation/.well-known/did-configuration/v1';

/**
 * This issuer's decentralized identifier (W3C DID Core 1.0) and the two
 * documents that make it discoverable and believable: the `did:web` document
 * and the DIF Well Known DID Configuration linking it to this origin.
 */
class VcDid {
  /**
   * The `@context` of a DIF Well Known DID Configuration.
   */
  static readonly DID_CONFIGURATION_CONTEXT = DID_CONFIGURATION_CONTEXT;
  /**
   * Whether the plain SD-JWT VC configuration names the issuer by DID
   * (`oid4vci.sdJwtIssuerDid`), read once at load.
   */
  static readonly SD_JWT_ISSUER_DID = SD_JWT_ISSUER_DID;
  /**
   * Whether the plain `ldp_vc` configuration names the issuer by DID
   * (`oid4vci.ldpVcIssuerDid`), read once at load.
   */
  static readonly LDP_VC_ISSUER_DID = LDP_VC_ISSUER_DID;

  /**
   * Builds the DID surface from the modules it reads.
   *
   * @param deps - the modules the composition root passes
   */
  constructor(private readonly deps: VcDidDeps) {
    deps.log.debug("Entering VcDid.constructor().");
    deps.log.debug("Leaving VcDid.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies built from the real modules.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): VcDidDeps {
    helpers.log.debug("Entering VcDid.defaultDeps().");
    helpers.log.debug("Leaving VcDid.defaultDeps().");
    return {
      log: helpers.log,
      logArtifact: helpers.logArtifact,
      PORT: helpers.PORT,
      STS: helpers.STS,
      baseUrlOf: helpers.baseUrlOf,
      bbsKeyPair: helpers.bbsKeyPair,
      bbsGenerations: helpers.bbsGenerations,
      signingKeyFor: helpers.signingKeyFor,
      signingKeyForAsync: helpers.signingKeyForAsync,
      stsKeysFor: helpers.stsKeysFor,
      stats: stats,
      config: config,
      errorCodes: errorCodes,
      stsCrypto: stsCrypto,
      VCI_CONFIGS: vcConfigs.VCI_CONFIGS
    };
  }

  // did:web for whatever host this request arrived on, so the same container
  // works at localhost:8081, sts:8081 and behind a published port without being
  // told which it is.
  //
  // ---------------------------------------------------------------------------
  // DERIVED FROM `baseUrlOf(req)` SINCE 2026-09-12, AND THE PATH IS PART OF IT.
  //
  // It read the raw Host header, which was wrong three ways at once:
  //
  //   * A TRUST REALM'S DID WAS THE DEFAULT REALM'S.
  //     /realm/acme/.well-known/did.json published `did:web:host%3A8081` with
  //     acme's keys in it, so resolving the DID a realm's credential names
  //     fetched the DEFAULT realm's document and the signature failed against
  //     the wrong key — or, worse, two realms claimed one DID.
  //   * `global.publicBaseUrl` and `global.trustProxy` were ignored, so behind
  //     a proxy the DID named the last hop while the issuer identifier beside
  //     it named the public origin.
  //   * A base URL WITH A PATH has a did:web of its own shape. The did:web
  //     method specification turns path segments into `:`-separated components
  //     —
  //     `did:web:example.com:realm:acme` — and resolves that to
  //     `https://example.com/realm/acme/did.json`, NOT to a well-known path.
  //
  // So the host is `baseUrlOf()`'s host, its port colon percent-encoded as
  // before, and every path segment of the base becomes a component. With no
  // realm prefix and nothing pinned the base has no path, and the DID is
  // byte-for-byte what the Host header produced — which is the compatibility
  // line every existing caller rests on. The document for a path-ful DID is
  // served at `<base>/did.json` below.
  // ---------------------------------------------------------------------------
  /**
   * Returns this realm's `did:web`, built from the realm's base URL: its host,
   * and each path segment as a component.
   *
   * @param req - the request, whose realm and base URL name the DID
   * @returns the DID
   */
  stsDid(req?: any): string {
    const { log, PORT, baseUrlOf } = this.deps;
    log.debug("Entering VcDid.stsDid().");
    if (!req || !req.get) {
      log.debug("Leaving VcDid.stsDid().");
      return 'did:web:' + ('localhost:' + PORT).replace(/:/g, '%3A');
    }
    const parts = this.didWebPartsOf(baseUrlOf(req));
    log.debug("Leaving VcDid.stsDid().");
    return 'did:web:' +
           [parts.host.replace(/:/g, '%3A')].concat(
               parts.segments.map(function (one) {
      return one.replace(/:/g, '%3A');
    })).join(':');
  }

  // A base URL as did:web sees it: the authority, and the path segments.
  // Parsed by hand rather than through `new URL()`, which would drop a default
  // port the Host header carried and change the DID for a caller who sent one.
  /**
   * Splits a base URL as `did:web` sees it: its authority and its path
   * segments, parsed by hand so a port the Host header carried is kept.
   *
   * @param base - the base URL
   * @returns `{ host, segments }`
   */
  didWebPartsOf(base: unknown): { host: string; segments: string[] } {
    const { log } = this.deps;
    log.debug("Entering VcDid.didWebPartsOf().");
    const rest = String(base || '').replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
    const slash = rest.indexOf('/');
    log.debug("Leaving VcDid.didWebPartsOf().");
    return {
      host: slash < 0 ? rest : rest.slice(0, slash),
      segments: slash < 0 ? [] : rest.slice(slash).split('/').filter(Boolean)
    };
  }

  // ---------------------------------------------------------------------------
  // AN APPLICATION'S DID (2026-10-01): did:web under this realm's base, with
  // `applications` and the application's identifier as the last two
  // components — did:web:host[:realm:acme]:applications:<identifier> — which
  // the did:web method resolves to <base>/applications/<identifier>/did.json.
  // The identifier is one component, so every character did:web does not
  // allow unescaped in one (anything but ALPHA, DIGIT, ".", "-" and "_") is
  // percent-encoded; a resolver keeps the escapes in the URL it fetches and
  // express decodes them back into the route's parameter. Derived from the
  // base, never stored, for the reason the realm's own DID is.
  // ---------------------------------------------------------------------------
  /**
   * Returns the `did:web` an application with this identifier has under a
   * base URL.
   *
   * @param base - the realm's base URL
   * @param identifier - the application's identifier
   * @returns the DID
   */
  applicationDid(base: unknown, identifier: string): string {
    const { log } = this.deps;
    log.debug("Entering VcDid.applicationDid().");
    const parts = this.didWebPartsOf(base);
    const segment = encodeURIComponent(String(identifier || ''))
      .replace(/[!'()*~]/g, function (c) {
        return '%' + c.charCodeAt(0).toString(16).toUpperCase();
      });
    log.debug("Leaving VcDid.applicationDid().");
    return 'did:web:' + [parts.host.replace(/:/g, '%3A')].concat(
      parts.segments.map(function (one) {
        return one.replace(/:/g, '%3A');
      })).concat(['applications', segment]).join(':');
  }

  // The DID document of an application declared for `did`: its keys as
  // JsonWebKey2020 methods (authentication and assertionMethod), its services
  // and its alsoKnownAs. `{ ok: false, code, why }` when it has none to
  // publish: no such application in this realm, not declared for `did`, or no
  // key — a DID document with no verification method describes nothing a
  // relying party can check.
  /**
   * Builds the DID document of an application declared for `did`.
   *
   * @param base - the realm's base URL
   * @param identifier - the application's identifier
   * @returns `{ ok: true, did, document }`, or `{ ok: false, code, why }`
   */
  applicationDidDocument(base: unknown, identifier: string): any {
    const { log } = this.deps;
    log.debug("Entering VcDid.applicationDidDocument().");
    // Required LAZILY: the application registry is loaded long before this
    // runs, and a top-level import would add it to the modules this one
    // pulls in at load for nothing a request needs earlier.
    const applications = require('../common/applications');
    const view = applications.get(String(identifier || ''));
    const fields = (view && view.fields) || {};
    const listOf = function (value: any): string[] {
      log.debug("Entering listOf().");
      log.debug("Leaving listOf().");
      return [].concat(value == null ? [] : value).map(String)
        .map(function (one) { return one.trim(); }).filter(Boolean);
    };
    if (!view) {
      log.debug("Leaving VcDid.applicationDidDocument(). No application.");
      return { ok: false, code: 'STS-VC-0114',
               why: 'There is no application called "' + identifier +
                    '" in this realm.' };
    }
    if (applications.declaredFamiliesOf(view).indexOf('did') < 0) {
      log.debug("Leaving VcDid.applicationDidDocument(). Not declared.");
      return { ok: false, code: 'STS-VC-0114',
               why: 'The application "' + identifier + '" is not declared ' +
                    'for the Decentralized Identifier (DID) family, so this ' +
                    'service advertises no DID for it.' };
    }
    const did = this.applicationDid(base, identifier);
    const methods = [];
    listOf(fields.didPublicKeyJwk).forEach(function (text) {
      let jwk = null;
      try {
        jwk = JSON.parse(text);
      } catch (e) {
        log.debug("Caught in VcDid.applicationDidDocument(): " +
                  ((e && e.message) || e));
        jwk = null;
      }
      if (!jwk || applications.didValueProblem('didPublicKeyJwk', text)) {
        return;
      }
      let kid = String(jwk.kid || '');
      if (!kid) {
        try {
          kid = stsCrypto.jwkThumbprint(jwk);
        } catch (e) {
          log.debug("Caught in VcDid.applicationDidDocument(): " +
                    ((e && e.message) || e));
          kid = '';
        }
      }
      const id = did + '#' + (kid || ('key-' + (methods.length + 1)));
      if (methods.some(function (m) { return m.id === id; })) {
        return;
      }
      methods.push({ id: id, type: 'JsonWebKey2020', controller: did,
                     publicKeyJwk: jwk });
    });
    if (!methods.length) {
      log.debug("Leaving VcDid.applicationDidDocument(). No key.");
      return { ok: false, code: 'STS-VC-0114',
               why: 'The application "' + identifier + '" has no public key ' +
                    'in didPublicKeyJwk, so its DID document would describe ' +
                    'nothing a relying party can check. Generate a key pair ' +
                    'on its page, or add the public half of one.' };
    }
    const document: any = {
      '@context': ['https://www.w3.org/ns/did/v1',
                   'https://w3id.org/security/suites/jws-2020/v1'],
      id: did
    };
    const aka = listOf(fields.didAlsoKnownAs).filter(function (one) {
      return !applications.didValueProblem('didAlsoKnownAs', one);
    });
    if (aka.length) {
      document.alsoKnownAs = aka;
    }
    document.verificationMethod = methods;
    document.authentication = methods.map(function (m) { return m.id; });
    document.assertionMethod = methods.map(function (m) { return m.id; });
    const services = listOf(fields.didService).filter(function (one) {
      return !applications.didValueProblem('didService', one);
    }).map(function (one, index) {
      const bar = one.indexOf('|');
      return { id: did + '#service-' + (index + 1),
               type: one.slice(0, bar).trim(),
               serviceEndpoint: one.slice(bar + 1).trim() };
    });
    if (services.length) {
      document.service = services;
    }
    log.debug("Leaving VcDid.applicationDidDocument(). " + methods.length +
              " method(s).");
    return { ok: true, did: did, document: document };
  }

  // ---------------------------------------------------------------------------
  // AN APPLICATION'S DOMAIN LINKAGE (rcbj, 2026-10-01): the DIF Well-Known DID
  // Configuration resource an application hosts at
  // https://<origin>/.well-known/did-configuration.json, proving that its DID
  // and that origin are one party. One Domain Linkage Credential in the JWT
  // form, self-issued by the application's DID, credentialSubject
  // { id: did, origin }, signed with a key the DID document publishes whose
  // private half this service KEPT (didPrivateKeys, sealed) — a key pasted
  // into didPublicKeyJwk by hand cannot sign one. The origin must be one of
  // the document's LinkedDomains services, because a linkage the document
  // does not point at is half a claim. Lifetime `oid4vci.domainLinkageLifetimeS`,
  // the realm's own linkage's.
  // ---------------------------------------------------------------------------
  /**
   * Signs the DID Configuration resource for one of an application's
   * LinkedDomains origins.
   *
   * @param base - the realm's base URL
   * @param identifier - the application's identifier
   * @param origin - the LinkedDomains origin
   * @returns `{ ok: true, did, origin, kid, didConfiguration, filename }`, or
   *   `{ ok: false, errors }` marked STS-VC-0115
   */
  applicationDomainLinkage(base: unknown, identifier: string,
                           origin: string): any {
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering VcDid.applicationDomainLinkage().");
    const refuse = function (why: string): any {
      log.debug("Entering refuse().");
      log.debug("Leaving refuse().");
      return errorCodes.mark({ ok: false, errors: [why] }, 'STS-VC-0115');
    };
    const built = this.applicationDidDocument(base, identifier);
    if (!built.ok) {
      log.debug("Leaving VcDid.applicationDomainLinkage(). No document.");
      return refuse(built.why);
    }
    const did = built.did;
    const wanted = String(origin || '').trim().replace(/\/+$/, '');
    const linked = (built.document.service || []).filter(function (one) {
      return one.type === 'LinkedDomains';
    }).map(function (one) {
      return String(one.serviceEndpoint).replace(/\/+$/, '');
    });
    if (!linked.length) {
      log.debug("Leaving VcDid.applicationDomainLinkage(). No origin.");
      return refuse('The application "' + identifier + '" names no ' +
        'LinkedDomains service in didService, so there is no origin to ' +
        'link its DID to. Add one, such as ' +
        'LinkedDomains|https://app.example.com.');
    }
    if (linked.indexOf(wanted) < 0) {
      log.debug("Leaving VcDid.applicationDomainLinkage(). Not linked.");
      return refuse('"' + wanted + '" is not one of the LinkedDomains ' +
        'origins of "' + identifier + '": ' + linked.join(', ') + '.');
    }
    const applications = require('../common/applications');
    const view = applications.get(String(identifier));
    let kept = [];
    try {
      kept = JSON.parse(String((view.fields || {}).didPrivateKeys || '[]'));
    } catch (e) {
      log.debug("Caught in VcDid.applicationDomainLinkage(): " +
                ((e && e.message) || e));
      kept = [];
    }
    const published = built.document.verificationMethod.map(function (m) {
      return m.id.slice(did.length + 1);
    });
    let signer: any = null;
    // A POST-QUANTUM KEPT KEY (#2714) is an AKP JWK whose `priv` is the seed
    // (RFC 9964 section 3); it signs, as `signJws()` takes one, with those
    // raw octets, under its own `alg`. While keys.postQuantumSigning is off
    // it is PASSED OVER, as every post-quantum key this realm holds is: a
    // classical kept key the document also publishes signs instead, and
    // with none the refusal names the switch.
    const pqOn = stsCrypto.postQuantumSigningOn();
    let pqPassedOver = false;
    [].concat(Array.isArray(kept) ? kept : []).some(function (jwk: any) {
      let key = null;
      let kid = '';
      if (jwk && jwk.kty === 'AKP') {
        if (!pqOn) {
          pqPassedOver = true;
          return false;
        }
        try {
          key = Buffer.from(String(jwk.priv || ''), 'base64url');
          kid = stsCrypto.jwkThumbprint({ kty: 'AKP', alg: jwk.alg,
                                          pub: jwk.pub });
        } catch (e) {
          log.debug("Caught in VcDid.applicationDomainLinkage(): " +
                    ((e && e.message) || e));
          return false;
        }
        const pqNamed = published.indexOf(String(jwk.kid || '')) >= 0
          ? String(jwk.kid) : (published.indexOf(kid) >= 0 ? kid : '');
        if (!pqNamed || !key.length) {
          return false;
        }
        signer = { key: key, kid: pqNamed, alg: String(jwk.alg) };
        return true;
      }
      try {
        key = stsCrypto.privateKeyFrom({ key: jwk, format: 'jwk' });
        kid = stsCrypto.jwkThumbprint(
          stsCrypto.exportJwk(stsCrypto.publicKeyOf(key)));
      } catch (e) {
        log.debug("Caught in VcDid.applicationDomainLinkage(): " +
                  ((e && e.message) || e));
        return false;
      }
      const named = published.indexOf(String(jwk.kid || '')) >= 0
        ? String(jwk.kid) : (published.indexOf(kid) >= 0 ? kid : '');
      if (!named) {
        return false;
      }
      signer = { key: key, kid: named,
                 alg: String(jwk.alg || (jwk.kty === 'OKP' ? 'EdDSA'
                   : (jwk.crv === 'P-384' ? 'ES384' : 'ES256'))) };
      return true;
    });
    if (!signer && pqPassedOver) {
      log.debug("Leaving VcDid.applicationDomainLinkage(). Only a " +
                "post-quantum kept key, and post-quantum signing is off.");
      return refuse('The keys this service kept for the DID of "' +
        identifier + '" are post-quantum, and keys.postQuantumSigning is ' +
        'off, so this realm signs nothing with them. Turn it on, or ' +
        'generate an ES256, ES384 or EdDSA key pair.');
    }
    if (!signer) {
      log.debug("Leaving VcDid.applicationDomainLinkage(). No kept key.");
      return refuse('None of the keys the DID document of "' + identifier +
        '" publishes has a private half this service kept, so it cannot ' +
        'sign the linkage. Generate a key pair on the application\'s page; ' +
        'a key added to didPublicKeyJwk by hand cannot sign.');
    }
    const now = Math.floor(Date.now() / 1000);
    const exp = now +
                (Number(config.value('oid4vci.domainLinkageLifetimeS')) ||
                 365 * 24 * 3600);
    const vc = {
      '@context': ['https://www.w3.org/2018/credentials/v1',
                   DID_CONFIGURATION_CONTEXT],
      issuer: did,
      issuanceDate: new Date(now * 1000).toISOString(),
      expirationDate: new Date(exp * 1000).toISOString(),
      type: ['VerifiableCredential', 'DomainLinkageCredential'],
      credentialSubject: { id: did, origin: wanted }
    };
    // certificate-header: none — the DIF specification allows exactly `alg`
    // and `kid` in this header (common/jose_certificate_header.js).
    const token = stsCrypto.signJws({ iss: did, sub: did, nbf: now, exp: exp,
                                      vc: vc }, signer.key, {
      algorithm: signer.alg,
      noTimestamp: true,
      header: { alg: signer.alg, kid: did + '#' + signer.kid, typ: undefined }
    });
    const host = wanted.replace(/^https?:\/\//, '').replace(/[^A-Za-z0-9.-]/g,
                                                            '_');
    log.debug("Leaving VcDid.applicationDomainLinkage(). origin=" + wanted);
    return {
      ok: true, did: did, origin: wanted, kid: signer.kid,
      didConfiguration: { '@context': DID_CONFIGURATION_CONTEXT,
                          linked_dids: [token] },
      filename: 'did-configuration-' + host + '.json',
      hostAt: wanted + '/.well-known/did-configuration.json'
    };
  }

  // The algorithm and key this issuer's DID-named artefacts are signed with —
  // `oid4vci.credentialSigningAlgorithm`, the same setting the credentials use,
  // because a credential whose `iss` is this DID is verified against a key the
  // DID document publishes, and the Domain Linkage Credential is the same DID
  // signing. RS256 is the RSA key exactly as before.
  private didSigner(): { alg: string; key: any; kid: string } {
    const { log, STS, signingKeyFor } = this.deps;
    log.debug("Entering VcDid.didSigner().");
    const alg = VcAlgorithms.credentialAlg();
    // As the credentials' own signer refuses it (#2771).
    const refused = VcAlgorithms.credentialRefusal(alg,
      'oid4vci.credentialSigningAlgorithm');
    if (refused) {
      log.debug("Leaving VcDid.didSigner(). Not a listed algorithm.");
      throw refused;
    }
    if (alg === 'RS256') {
      log.debug("Leaving VcDid.didSigner(). RS256.");
      return { alg: 'RS256', key: STS.privateKey, kid: STS.kid };
    }
    const signer = signingKeyFor(alg);
    log.debug("Leaving VcDid.didSigner(). " + alg + ".");
    return { alg: alg, key: signer.key, kid: signer.kid };
  }

  // The same answer, with a post-quantum key set generated on libuv's thread
  // pool rather than on this thread (#38's follow-ups: credentials may be
  // signed with ML-DSA, and the DID document must publish that key).
  private async didSignerAsync(): Promise<{ alg: string; key: any;
                                            kid: string }> {
    const { log, STS, signingKeyForAsync } = this.deps;
    log.debug("Entering VcDid.didSignerAsync().");
    const alg = VcAlgorithms.credentialAlg();
    if (alg === 'RS256') {
      log.debug("Leaving VcDid.didSignerAsync(). RS256.");
      return { alg: 'RS256', key: STS.privateKey, kid: STS.kid };
    }
    const signer = await signingKeyForAsync(alg);
    log.debug("Leaving VcDid.didSignerAsync(). " + alg + ".");
    return { alg: alg, key: signer.key, kid: signer.kid };
  }

  // The DID Document. At least two verification methods, because this issuer
  // signs two quite different things: JWTs (RS256 for every token, and for the
  // SD-JWT VCs unless `oid4vci.credentialSigningAlgorithm` names another key —
  // which is then a third method, below) and bbs-2023 Data Integrity proofs
  // (the ldp_vc credentials). A BBS key has no
  // registered JOSE kty, so it appears as a Multikey exactly as it does at
  // /bbs/keys/1 rather than being forced into a publicKeyJwk it does not fit.
  /**
   * Builds the realm's DID document: a verification method for the JWT signing
   * key, one for the bbs-2023 key as a Multikey, and a third when SD-JWT VCs
   * are signed with another key.
   *
   * @param req - the request
   * @returns the DID document
   */
  async stsDidDocument(req?: any): Promise<any> {
    const { log, errorCodes, STS, stsKeysFor, bbsKeyPair } = this.deps;
    log.debug("Entering VcDid.stsDidDocument().");
    const did = this.stsDid(req);
    // The same RSA public key the JWKS publishes, read out of the certificate
    // the same way — one source of truth for what this issuer signs with, so a
    // DID document and a JWKS can never describe different keys.
    const pub = stsCrypto.rsaPublicJwkOf(STS.certPem);
    const methods: any[] = [{
      id: did + '#' + STS.kid,
      type: 'JsonWebKey2020',
      controller: did,
      publicKeyJwk: {
        kty: 'RSA', use: 'sig', alg: 'RS256', kid: STS.kid,
        n: pub.n, e: pub.e
      }
    }];
    // THE CREDENTIAL KEY, WHERE IT IS NOT THE RSA ONE (2026-09-12). A realm
    // whose `oid4vci.credentialSigningAlgorithm` names a curve algorithm signs
    // its DID-named credentials and its Domain Linkage Credential with that
    // curve key, and a verifier resolving this DID must find it here. Its
    // public JWK is read off the realm's key set — the same object
    // /oauth2/jwks publishes — so the two documents cannot describe different
    // keys. Nothing is added for RS256, which keeps the document exactly as it
    // was.
    // EVERY LIVE GENERATION OF THE RSA KEY (#42): a credential outlives a
    // rotation, so a verifier resolving this DID must find the retired key
    // that signed it — and the `next` one, published ahead of its use.
    helpers.ownRsaCertificates('jose').forEach(function (own: any): void {
      if (own.role === 'current') {
        return;
      }
      const jwk: any = stsCrypto.exportJwk(
        stsCrypto.publicKeyOf(own.certPem));
      methods.push({ id: did + '#' + own.kid, type: 'JsonWebKey2020',
                     controller: did,
                     publicKeyJwk: { kty: 'RSA', use: 'sig', alg: 'RS256',
                                     kid: own.kid, n: jwk.n, e: jwk.e } });
    });
    // NOT A POST-QUANTUM ONE while `keys.postQuantumSigning` is off
    // (2026-10-23): the realm then signs nothing with it — didSignerAsync()
    // would be refused (STS-KEYS-0158) — and publishes it nowhere, so the
    // document is the RSA key's and the rest below. One that
    // `keys.signingAlgorithms` leaves out STAYS (#2771): nothing new is
    // signed with it, and a credential issued before the list was narrowed
    // is verified against it here.
    const credentialAlg = VcAlgorithms.credentialAlg();
    const pqOff = stsCrypto.isPqJwsAlg(credentialAlg) &&
      !stsCrypto.postQuantumSigningOn();
    const signer = pqOff
      ? { alg: 'RS256', key: STS.privateKey, kid: STS.kid }
      : await this.didSignerAsync();
    if (signer.alg !== 'RS256' && signer.kid !== STS.kid) {
      const held = stsKeysFor();
      const extra = (held.extraKeys || []).concat(held.pqKeys || [])
        .filter(function (one) {
          return one.publicJwk && one.publicJwk.kid === signer.kid;
        })[0];
      if (extra) {
        methods.push({ id: did + '#' + signer.kid, type: 'JsonWebKey2020',
                       controller: did,
                       publicKeyJwk: extra.publicJwk });
        // And that unit's live standby keys (#42), for the RSA key's reason.
        helpers.standbyOf(held).forEach(function (one: any): void {
          if (one.kind !== 'rsa' && one.alg === extra.alg &&
              (one.crv || '') === (extra.publicJwk.crv || '') &&
              (one.role === 'next' || !(Number(one.retiredUntil) > 0) ||
               Number(one.retiredUntil) > Date.now())) {
            methods.push({ id: did + '#' + one.kid, type: 'JsonWebKey2020',
                           controller: did, publicKeyJwk: one.publicJwk });
          }
        });
      } else {
        log.error(errorCodes.tag('STS-VC-0043') +
                  'the ' + signer.alg + ' key credentials are signed with ' +
                  'is not in this realm\'s key set, so the DID document ' +
                  'cannot publish it.');
      }
    }
    // THE CREDENTIAL SIGNERS (#1880): what this realm's credentials and
    // status lists are signed with under `keys.credentialSigner`'s default,
    // a DID-named credential included — every one the realm has made, so a
    // credential signed by any of them resolves here. Not a post-quantum one
    // while `keys.postQuantumSigning` is off, for the reason above.
    helpers.credentialVerificationKeys().forEach(function (one: any): void {
      const id = did + '#' + one.publicJwk.kid;
      const listed = methods.some(function (m: any): boolean {
        return m.id === id;
      });
      if (listed ||
          (one.publicJwk.kty === 'AKP' && !stsCrypto.postQuantumSigningOn())) {
        return;
      }
      methods.push({ id: id, type: 'JsonWebKey2020', controller: did,
                     publicKeyJwk: one.publicJwk });
    });
    // THE KEY A SIGNED OPENID4VP REQUEST IS SIGNED WITH (#657), where it is
    // not one already listed: under the decentralized_identifier prefix the
    // request names its key as `<this DID>#<kid>`, so a wallet resolving this
    // document must find it — `oid4vp.requestObjectSigningAlgorithm`'s key,
    // which may be a curve or post-quantum one. Not one the wallet
    // compatibility mode or keys.postQuantumSigning turns off: no request is
    // signed with it then.
    const requestAlg = String(this.deps.config.value(
      'oid4vp.requestObjectSigningAlgorithm') || 'RS256');
    if (requestAlg !== 'RS256' && !VcAlgorithms.turnedOff(requestAlg) &&
        !(stsCrypto.isPqJwsAlg(requestAlg) &&
          !stsCrypto.postQuantumSigningOn())) {
      try {
        const own = await helpers.ownPublicJwkForAsync(requestAlg,
                                                      'vp-request-object');
        const id = did + '#' + own.kid;
        if (!methods.some(function (m: any) { return m.id === id; })) {
          methods.push({ id: id, type: 'JsonWebKey2020', controller: did,
                         publicKeyJwk: own.publicJwk });
        }
      } catch (e) {
        log.debug("Caught in VcDid.stsDidDocument(): " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-VC-0155') + 'the ' + requestAlg +
                  ' key OpenID4VP requests are signed with could not be ' +
                  'published in the DID document: ' +
                  ((e && e.message) || e));
      }
    }
    try {
      // EVERY LIVE GENERATION OF THE REALM'S BBS KEY (#49 P5), each named by
      // its kid — the verification method an ldp_vc names — so a credential
      // issued before a rotation still resolves here.
      void bbsKeyPair;
      const generations = await this.deps.bbsGenerations();
      generations.forEach(function (one: any): void {
        methods.push({
          id: did + '#' + one.kid,
          type: 'Multikey',
          controller: did,
          // Same encoding as /bbs/keys/<kid>: vc-di-bbs section 2.1.1's
          // Multikey, `z` and base58btc of 0xeb01 and the compressed G2
          // point (#1878; it was `u` and the raw bytes). A BBS key has no
          // registered JOSE kty, so it cannot be a publicKeyJwk however
          // convenient that would be.
          publicKeyMultibase: bbs2023.publicKeyMultibase(one.publicKey)
        });
      });
    } catch (e) {
      log.debug("Caught in VcDid.stsDidDocument(): " +
                ((e && e.message) || e));
      // The BBS half is optional here: an ldp_vc issued while it is
      // unavailable would fail earlier and louder than a missing verification
      // method.
      log.error(errorCodes.tag('STS-VC-0044') +
                'the BBS key could not be published in the DID document: ' +
                e.message);
    }
    log.debug("Leaving VcDid.stsDidDocument().");
    // THE MULTIKEY CONTEXT WHEN A MULTIKEY IS PUBLISHED (#199, 2026-09-26):
    // the BBS generations are `Multikey` methods with a `publicKeyMultibase`,
    // and neither term is defined by the DID or the JWS 2020 context — so a
    // JSON-LD consumer in safe mode refused this document, and one that was
    // not dropped the BBS keys as undefined terms. The W3C DID test suite's
    // fixtures, generated from this document, found it.
    const contexts = ['https://www.w3.org/ns/did/v1',
                      'https://w3id.org/security/suites/jws-2020/v1'];
    if (methods.some(function (m: any) { return m.type === 'Multikey'; })) {
      contexts.push('https://w3id.org/security/multikey/v1');
    }
    return {
      '@context': contexts,
      id: did,
      verificationMethod: methods,
      authentication: [methods[0].id],
      assertionMethod: methods.map(function (m) { return m.id; })
    };
  }

  // Is this request's DID one with a PATH — a trust realm, or a pinned base
  // URL with a path in it? Such a DID resolves to `<base>/did.json` rather
  // than to the well-known location.
  private didHasPath(req: any): boolean {
    const { log, baseUrlOf } = this.deps;
    log.debug("Entering VcDid.didHasPath().");
    log.debug("Leaving VcDid.didHasPath().");
    return this.didWebPartsOf(baseUrlOf(req)).segments.length > 0;
  }

  // did:web resolution is a plain GET of this document. no-store for the same
  // reason the JWKS is: the keys it describes are regenerated on every start
  // in development mode, so a cached copy outlives them — and every document
  // that describes a key is no-store in either mode (root CLAUDE.md).
  private async sendDidDocument(req: any, res: any): Promise<void> {
    const { log, logArtifact } = this.deps;
    log.debug("Entering VcDid.sendDidDocument(), the did:web document " +
              "endpoint.");
    const doc = await this.stsDidDocument(req);
    logArtifact('DID Document', 'as served', doc);
    res.set('Cache-Control', 'no-store');
    res.status(HttpStatus.OK)
       .type('application/did+json')
       .send(JSON.stringify(doc, null, 2));
    log.debug("Leaving VcDid.sendDidDocument(), the did:web document " +
              "endpoint. " +
        doc.verificationMethod.length + " method(s).");
  }

  // ---------------------------------------------------------------------------
  // Well Known DID Configuration (DIF) — /.well-known/did-configuration.json
  //
  // This is the document that answers the question the other two cannot. The
  // DID document says "this DID has these keys". The credential says "I was
  // issued by did:web:sts%3A8081". Neither says why anyone should believe that
  // DID is the same entity as the https issuer the wallet discovered, and for
  // did:web the circularity is the trap: the DID resolves by fetching the very
  // origin whose claim is in question, so "the DID document says so"
  // establishes nothing extra.
  //
  // A Domain Linkage Credential is the assertion in the other direction — the
  // DID, signing with its own key, naming the origin — and it is checkable:
  // resolve the issuer DID independently, verify the signature against its
  // assertionMethod, and require that credentialSubject.origin is the origin
  // the document came from. On success the origin's controller and the DID's
  // controller are one entity.
  //
  // The JWT form rather than the Linked Data Proof form, for two reasons: this
  // issuer signs RS256 JWTs everywhere else, so the same key and the same JWKS
  // verify it; and the LD form would need a JsonWebSignature2020 over
  // URDNA2015 canonicalization, which is real work for no additional teaching.
  //
  // Two details of the JWT form are easy to get wrong and are asserted by
  // tests/did_document.js, because both produce a document that looks right:
  //
  //   * the header MUST NOT carry typ, and jsonwebtoken adds typ: "JWT" unless
  //     the header override explicitly sets it undefined;
  //   * the payload permits no members beyond iss/sub/nbf/exp/vc, and
  //     jsonwebtoken adds iat unless told noTimestamp.
  //
  // Note the origin here is whatever this container is reached at, http
  // included. The spec assumes https; the stacks here are https by default,
  // but one run with `STS_HTTPS=false` has no TLS, and the same deviation is
  // already taken by did:web resolution over http.
  // ---------------------------------------------------------------------------
  /**
   * Builds the Domain Linkage Credential, JWT form, in which the DID names this
   * origin under its own signature.
   *
   * @param req - the request
   * @returns the signed JWT
   */
  async domainLinkageCredential(req?: any): Promise<string> {
    const { log, logArtifact, baseUrlOf, config, stsCrypto } = this.deps;
    log.debug("Entering VcDid.domainLinkageCredential().");
    const did = this.stsDid(req);
    const origin = baseUrlOf(req);
    const now = Math.floor(Date.now() / 1000);
    // `oid4vci.domainLinkageLifetimeS`, a year by default (2026-09-12).
    const exp = now +
                (Number(config.value('oid4vci.domainLinkageLifetimeS')) ||
                 365 * 24 * 3600);
    // issuer and credentialSubject.id are both the DID: a domain linkage
    // credential is self-issued by definition — nobody else is in a position
    // to say which origin a DID controls. `id` is deliberately absent at the
    // credential root, which the specification requires.
    const vc = {
      '@context': ['https://www.w3.org/2018/credentials/v1',
                   DID_CONFIGURATION_CONTEXT],
      issuer: did,
      issuanceDate: new Date(now * 1000).toISOString(),
      expirationDate: new Date(exp * 1000).toISOString(),
      type: ['VerifiableCredential', 'DomainLinkageCredential'],
      credentialSubject: { id: did, origin: origin }
    };
    logArtifact('Domain Linkage Credential', 'before signing', vc);
    // The configured credential algorithm — see didSigner() — with the kid
    // still a DID URL into this DID's own document, which is what the DIF
    // specification requires of the JWT form.
    const signer = this.didSigner();
    // On libuv's thread pool (#1368): a post-quantum signature took seconds of
    // this thread when made here synchronously.
    // certificate-header: none — the DIF specification allows exactly `alg`
    // and `kid` in this header, so an x5c or x5u would make the linkage
    // non-conformant (common/jose_certificate_header.js).
    const token = await stsCrypto.signJwsAsync({ iss: did, sub: did, nbf: now,
                                                 exp: exp, vc: vc },
                                               signer.key, {
      algorithm: signer.alg,
      noTimestamp: true,
      header: { alg: signer.alg, kid: did + '#' + signer.kid,
                typ: undefined }
    });
    logArtifact('Domain Linkage Credential', 'after signing (JWT form)',
                token);
    log.debug("Leaving VcDid.domainLinkageCredential(). did=" + did +
              ", origin=" + origin);
    return token;
  }

  // The DID this issuer should be named by for a given CONFIGURATION, or ""
  // when it should keep the https identifier it has always used — in which
  // case every builder behaves exactly as it did before any of this existed.
  //
  // Two ways to arrive at a DID, and they answer different questions. A
  // configuration declared with issuerDid (IdentityCredentialDid,
  // IdentityCredentialLdpVcDid) always uses one: that is the point of it, it
  // is advertised in the metadata, and a wallet asks for it by name. The
  // startup flags are the other way, and they apply to the PLAIN
  // configurations: they are how a whole deployment says "name me by DID
  // throughout", which is what a real issuer that had gone over to DIDs would
  // look like. Off by default, because for dc+sd-jwt this is an extension and
  // for ldp_vc it changes a verificationMethod that existing tests dereference
  // as an https URL.
  /**
   * Returns the DID the issuer is named by for a configuration: always for a
   * configuration declared with `issuerDid`, and for a plain one when the
   * start-up flag says so.
   *
   * @param configId - the configuration's id
   * @param req - the request
   * @returns the DID, or '' to keep the https identifier
   */
  issuerDidFor(configId: string, req?: any): string {
    const { log, VCI_CONFIGS } = this.deps;
    log.debug("Entering VcDid.issuerDidFor().");
    const config = VCI_CONFIGS[configId] || {};
    if (config.issuerDid) {
      log.debug("Leaving VcDid.issuerDidFor().");
      return this.stsDid(req);
    }
    if (config.format === 'ldp_vc') {
      log.debug("Leaving VcDid.issuerDidFor().");
      return LDP_VC_ISSUER_DID ? this.stsDid(req) : '';
    }
    log.debug("Leaving VcDid.issuerDidFor().");
    return SD_JWT_ISSUER_DID ? this.stsDid(req) : '';
  }

  // The routes, in the order they were registered at load before #50's R1
  // (`/did/generate`, a test control that minted a DID and a credential
  // signed by it, left on #594: test tooling makes its own keys). Called by
  // `common/protocol_stack.ts`.
  /**
   * Registers the routes — the two DID documents, the DID configuration and
   * an application's DID document — in the order they were always
   * registered.
   *
   * Called by `common/protocol_stack.ts`.
   *
   * @param app - the shared express application
   */
  registerRoutes(app: any): void {
    const { log, errorCodes, logArtifact, baseUrlOf } = this.deps;
    log.debug("Entering VcDid.registerRoutes().");
    const self = this;

    app.get('/.well-known/did.json', function (req, res) {
      return self.sendDidDocument(req, res);
    });

    // -------------------------------------------------------------------------
    // THE did:web LOCATION FOR A DID WITH A PATH (2026-09-12). The method
    // specification resolves `did:web:example.com:realm:acme` to
    // `https://example.com/realm/acme/did.json`, so a realm's DID — see
    // stsDid() — is only resolvable if its document is there. The realm
    // middleware strips the prefix, so this route is `/did.json` and it
    // answers in the realm the request named.
    //
    // Where the DID has NO path this answers 404 with the location that does
    // resolve, rather than serving the document at a second address: a DID of
    // the bare-host shape is resolved at the well-known path and nowhere else,
    // and a document served where no resolver looks is a document that
    // disagrees with nothing until the day it does.
    // -------------------------------------------------------------------------
    app.get('/did.json', async function (req, res) {
      log.debug("Entering the path-form did:web document endpoint.");
      if (!self.didHasPath(req)) {
        log.debug("Leaving the path-form did:web document endpoint. This DID " +
                  "has no path.");
        res.set('Cache-Control', 'no-store');
        errorCodes.mark(res, 'STS-VC-0045');
        return res.status(HttpStatus.NOT_FOUND).type('application/json')
          .send(JSON.stringify({
          error: 'not_found',
          error_description: 'This DID (' + self.stsDid(req) + ') has no ' +
                             'path, so did:web resolves it at ' +
            baseUrlOf(req) + '/.well-known/did.json.'
        }, null, 2));
      }
      log.debug("Leaving the path-form did:web document endpoint. Handing " +
                "over.");
      return self.sendDidDocument(req, res);
    });

    app.get('/.well-known/did-configuration.json',
            async function (req, res) {
      log.debug("Entering the DID Configuration endpoint.");
      let linkage: string;
      try {
        linkage = await self.domainLinkageCredential(req);
      } catch (e) {
        log.debug("Caught in the DID Configuration endpoint: " +
                  ((e && e.message) || e));
        if (!e || e.code !== 'STS-KEYS-0166') {
          throw e;
        }
        // THE REALM DOES NOT SIGN WITH THE CREDENTIALS' ALGORITHM (#2771),
        // so it has no linkage to publish: 404, which is what a verifier
        // reads as "not linked", under the refusal's own code.
        errorCodes.mark(res, 'STS-KEYS-0166');
        res.set('Cache-Control', 'no-store');
        res.status(HttpStatus.NOT_FOUND).type('application/json')
           .send(JSON.stringify({ error: 'not_found', error_description:
             'This issuer publishes no DID Configuration.' }, null, 2));
        log.debug("Leaving the DID Configuration endpoint. Not signed.");
        return;
      }
      const doc = {
        '@context': DID_CONFIGURATION_CONTEXT,
        linked_dids: [linkage]
      };
      logArtifact('DID Configuration', 'as served', doc);
      // no-store for the same reason as the DID document: the key that signed
      // this is regenerated on every start in development mode, so a cached
      // copy verifies against nothing.
      res.set('Cache-Control', 'no-store');
      res.status(HttpStatus.OK).type('application/json')
         .send(JSON.stringify(doc, null, 2));
      log.debug("Leaving the DID Configuration endpoint.");
    });

    // -------------------------------------------------------------------------
    // AN APPLICATION'S DID DOCUMENT (2026-10-01), where the did:web method
    // resolves did:web:host[:realm:acme]:applications:<identifier>. Answered
    // in the realm the request names; 404 with STS-VC-0114 for an
    // application this realm does not hold, one not declared for `did`, or
    // one with no key. no-store, for the rule every document describing a key
    // follows.
    // -------------------------------------------------------------------------
    app.get('/applications/:application/did.json', function (req, res) {
      log.debug("Entering the application DID document endpoint.");
      const identifier = String(req.params.application || '');
      const answer = self.applicationDidDocument(baseUrlOf(req), identifier);
      res.set('Cache-Control', 'no-store');
      if (!answer.ok) {
        errorCodes.mark(res, answer.code);
        // error-code: none — marked on the line above: the answer's own code
        res.status(HttpStatus.NOT_FOUND).type('application/json').send(JSON
          .stringify({
          error: 'not_found', error_description: answer.why }, null, 2));
        log.debug("Leaving the application DID document endpoint. " +
                  answer.code);
        return;
      }
      logArtifact('application DID Document', 'as served', answer.document);
      res.status(HttpStatus.OK).type('application/did+json')
         .send(JSON.stringify(answer.document, null, 2));
      log.debug("Leaving the application DID document endpoint.");
    });
    log.debug("Leaving VcDid.registerRoutes().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds
// no instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when the module loads (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<VcDid>(
  'oid4vc/vc_did',
  () => new VcDid(VcDid.defaultDeps()),
  null,
  helpers.log);

// ROUTES ARE REGISTERED BY THE COMPOSITION ROOT (#50, R1): requiring this
// module no longer registers anything. `common/protocol_stack.ts` calls the
// exported `registerRoutes(app)` at the point in the route order where
// requiring this module used to register them.

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * This issuer's DID and the documents that make it discoverable: the `did:web`
 * document and the DIF Well Known DID Configuration.
 *
 * @namespace
 */
export = {
  registerRoutes: slot.forward('registerRoutes'),
  VcDid: VcDid,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: VcDid): void => slot.install(instance),
  /**
   * Says where the installed instance came from: `root`, `default`, or `none`.
   *
   * @returns the origin label
   */
  instanceOrigin: (): string => slot.origin(),
  stsDid: slot.forward('stsDid'),
  didWebPartsOf: slot.forward('didWebPartsOf'),
  applicationDid: slot.forward('applicationDid'),
  applicationDidDocument: slot.forward('applicationDidDocument'),
  applicationDomainLinkage: slot.forward('applicationDomainLinkage'),
  stsDidDocument: slot.forward('stsDidDocument'),
  domainLinkageCredential: slot.forward('domainLinkageCredential'),
  issuerDidFor: slot.forward('issuerDidFor'),
  DID_CONFIGURATION_CONTEXT: VcDid.DID_CONFIGURATION_CONTEXT,
  SD_JWT_ISSUER_DID: VcDid.SD_JWT_ISSUER_DID,
  LDP_VC_ISSUER_DID: VcDid.LDP_VC_ISSUER_DID
};
