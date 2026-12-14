// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pqc_support.ts
//
// ===========================================================================
// DOES THIS KEY PAIR USE A POST-QUANTUM ALGORITHM? — ONE ANSWER (2026-09-13).
//
// `/admin/pki` and `/admin/keys` mark every key pair that uses a post-quantum
// algorithm with an icon. The two pages name keys in FOUR vocabularies — a
// JOSE `alg` (`ML-DSA-44-ES256`), a key-material id
// (`mldsa44-ecdsa-p256-sha256`), an SPKI OID, and the SubjectPublicKeyInfo of a
// certificate — and a page that decided for itself would decide with whichever
// spelling it happened to be holding. This is the one function both ask, so an
// icon cannot appear on one page and not the other for the same key.
//
// ---------------------------------------------------------------------------
// FOUR KINDS, BECAUSE "PQC" IS FOUR DIFFERENT CLAIMS.
//
//   pq         the key IS post-quantum — ML-DSA (FIPS 204), SLH-DSA (FIPS 205)
//   composite  ONE key made of a post-quantum half and a classical half, both
//              of which must verify (draft-ietf-lamps-pq-composite-sigs, and
//              its JOSE twin)
//   kem        a post-quantum KEY-ESTABLISHMENT key — ML-KEM (FIPS 203). It
//              signs nothing, and saying "PQC" about it without saying that
//              would let a reader assume a signature.
//   hybrid     a CLASSICAL key whose certificate also carries an ALTERNATIVE
//              post-quantum key (X.509 (2019) clause 9.8). The primary key is
//              not post-quantum at all; the certificate is ready for a
//              relying party that is.
//
// A classical key is `null`, never a fifth kind: the icon marks what has a
// post-quantum property, and the absence of one is not a thing to draw.
//
// **THE CLASSIFICATION IS THE KEY'S, NOT THE SIGNATURE ON ITS CERTIFICATE.** A
// classical key certified by a post-quantum CA does not become a post-quantum
// key pair, and an ML-DSA key certified by an RSA CA — which is every ML-DSA
// key this service holds — is one. The question the icon answers is what the
// holder of the private key can do.
//
// A LIBRARY (rule 3): it registers no route. It requires `config`, `pkijs`,
// `asn1js`, the algorithm registry and `common/crypto.js` — through which
// it reads `pq_jose.js`'s composite table and the post-quantum registry
// since #2647. That registry is this service's own since #1280. None of
// them requires it back, so it is a LEAF.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16). `PqcSupport` takes the logger, the
// JOSE composite table and the post-quantum registry through its constructor,
// `PqcSupportDeps`. The module still exports `KINDS`, `ofAlgorithm`,
// `ofCertificate`, `of` and `sentence`, for the unconverted callers. Since
// #50's R2 the composition root builds the instance
// (`PqcSupport.defaultDeps()`) and installs it; the module's old export names
// are FACADES that forward to it, for the JavaScript callers, and a process
// without the root builds a default when this module finishes loading. The two
// helpers that were free functions are
// private static methods, logging through the logger they are handed.
// ===========================================================================

import bunyan = require('bunyan');
import config = require('./config');

const log = bunyan.createLogger({
  name: 'pqc_support',
  level: config.value('global.logLevel')
});

import pkijs = require('pkijs');
import asn1js = require('asn1js');
import algorithmRegistry = require('./crypto_impl/algorithm_registry');
// THIS SERVICE'S ONE CRYPTOGRAPHIC MODULE, for three tables (#2647): its own
// JOSE reading of the post-quantum algorithms (`PQ_JOSE_COMPOSITES`, for the
// JOSE composite names the X.509 registry does not use); the registry, every
// post-quantum algorithm by id, name and OID (`pqcAlgorithm()`,
// `pqcAlgorithmForOid()`), this service's own since #1280; and the JWE key
// establishment table (#82), for the JOSE KEM names — ML-KEM's key-wrapping
// forms and the HPKE suites — the X.509 registry does not use.
import stsCrypto = require('./crypto');
import InstanceSlot = require('./instance_slot');
import PqcBadgeView = require('../admin-ui/web_pqc_badge');

type PqcKind = 'pq' | 'composite' | 'kem' | 'hybrid';

// What every answer is: a kind, the algorithm, and the words a reader sees.
interface PqcInfo {
  kind: PqcKind;
  algorithm: string;
  label: string;
  family: string;
  standard: string;
}

// The classical half of a composite, as `pqc_x509.js` describes it.
interface TradDescription {
  kind?: string;
  name?: string;
  bits?: number;
  pss?: boolean;
  curve?: string;
}

// One entry of `pqc_x509.js`, in the fields this module reads.
interface RegistryEntry {
  id: string;
  name: string;
  family: string;
  use?: string;
  composite?: { mldsa: string; trad?: TradDescription };
}

interface Logger {
  debug(message: string): void;
}

interface PqcSupportDeps {
  log: Logger;
  joseComposites: Record<string, { ml: string; trad: string }>;
  // `common/crypto.js`'s describeJweKemAlg (#82): null for a name that is
  // not an ML-KEM or HPKE JWE alg.
  joseKem: (alg: string) => any;
  registry: {
    alg(name: string): RegistryEntry | null | undefined;
    algForOid(oid: string): RegistryEntry | null | undefined;
  };
}

interface OfOptions {
  certificatePem?: string;
  algorithms?: string | string[];
}

// The standard each family is defined in, for the sentence a reader is shown.
const STANDARDS: Record<string, string> = {
  'ML-DSA': 'FIPS 204',
  'SLH-DSA': 'FIPS 205',
  'ML-KEM': 'FIPS 203',
  'Composite ML-DSA': 'draft-ietf-lamps-pq-composite-sigs'
};

// X.509 (2019) clause 9.8 (ITU-T, not RFC 5280): the alternative public key
// extension.
const ALT_KEY_OID = '2.5.29.72';

/**
 * Answers whether a key pair uses a post-quantum algorithm, whatever
 * vocabulary names it: a JOSE `alg`, a key-material id, an OID or a
 * certificate's SubjectPublicKeyInfo.
 *
 * The one answer `/admin/pki` and `/admin/keys` both ask, so that the icon
 * cannot differ between them for the same key.
 */
class PqcSupport {
  /**
   * The four kinds of answer: `pq`, `composite`, `kem` and `hybrid`.
   */
  static readonly KINDS: PqcKind[] = ['pq', 'composite', 'kem', 'hybrid'];

  /**
   * Builds the instance over its dependencies.
   *
   * @param deps - the logger, the JOSE composite table and the registry
   *   read through `common/crypto.js`
   */
  constructor(private readonly deps: PqcSupportDeps) {
    deps.log.debug("Entering PqcSupport.constructor().");
    deps.log.debug("Leaving PqcSupport.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the composition root builds the instance with.
   *
   * @returns this module's logger, `PQ_JOSE_COMPOSITES` and the
   *   post-quantum registry, both through `common/crypto.js`
   */
  static defaultDeps(): PqcSupportDeps {
    log.debug("Entering PqcSupport.defaultDeps().");
    // WHICH NAMES ARE COMPOSITES IS THE REGISTRY'S (#1368); what each is made
    // of is the engine's, which it signs with.
    const joseComposites: PqcSupportDeps['joseComposites'] = {};
    algorithmRegistry.joseNames(function (row: { kind: string }) {
      return row.kind === 'composite';
    }).forEach(function (alg: string) {
      joseComposites[alg] = stsCrypto.PQ_JOSE_COMPOSITES[alg];
    });
    log.debug("Leaving PqcSupport.defaultDeps().");
    return {
      log: log,
      joseComposites: joseComposites,
      joseKem: stsCrypto.describeJweKemAlg,
      registry: { alg: stsCrypto.pqcAlgorithm,
                  algForOid: stsCrypto.pqcAlgorithmForOid }
    };
  }

  private static describeTrad(log: Logger,
                              trad: TradDescription | undefined): string {
    log.debug("Entering PqcSupport.describeTrad().");
    if (!trad) {
      log.debug("Leaving PqcSupport.describeTrad().");
      return 'a classical key';
    }
    let out = trad.name || '';
    if (trad.kind === 'rsa') {
      out = 'RSA-' + trad.bits + (trad.pss ? '-PSS' : '');
    } else if (trad.kind === 'ec') {
      out = 'ECDSA ' + trad.curve;
    }
    log.debug("Leaving PqcSupport.describeTrad().");
    return out;
  }

  private static fromRegistry(log: Logger, entry: RegistryEntry): PqcInfo {
    log.debug("Entering PqcSupport.fromRegistry().");
    if (entry.family === 'Composite ML-DSA') {
      const trad = entry.composite && entry.composite.trad;
      log.debug("Leaving PqcSupport.fromRegistry(). Composite.");
      return { kind: 'composite', algorithm: entry.id,
               label: entry.composite.mldsa + ' + ' +
                 PqcSupport.describeTrad(log, trad),
               family: entry.family, standard: STANDARDS[entry.family] };
    }
    log.debug("Leaving PqcSupport.fromRegistry().");
    return { kind: entry.use === 'kem' ? 'kem' : 'pq', algorithm: entry.id,
             label: entry.name, family: entry.family,
             standard: STANDARDS[entry.family] || '' };
  }

  // -------------------------------------------------------------------------
  // BY NAME: a JOSE `alg`, a key-material id, a node key type
  // (`ml-dsa-65`) or an OID. Anything else — every classical spelling — is
  // null.
  // -------------------------------------------------------------------------
  /**
   * Describes an algorithm named as a JOSE `alg`, a key-material id, a node key
   * type or an OID.
   *
   * @param name - the algorithm's name in any of those spellings
   * @returns its kind, algorithm, label, family and standard, or null for a
   *   classical algorithm or nothing named
   */
  ofAlgorithm(name: unknown): PqcInfo | null {
    const { log, joseComposites, registry } = this.deps;
    log.debug("Entering PqcSupport.ofAlgorithm(). name=" + name);
    const text = String(name || '').trim();
    if (!text) {
      log.debug("Leaving PqcSupport.ofAlgorithm(). Nothing named.");
      return null;
    }
    // A JOSE KEY ESTABLISHMENT ALG (#82): an ML-KEM one, or an HPKE suite
    // over ML-KEM or a PQ/T hybrid. The classical HPKE suites (HPKE-0 to 7)
    // are classical and fall through to null.
    const kemAlg = this.deps.joseKem ? this.deps.joseKem(text) : null;
    if (kemAlg && kemAlg.postQuantum) {
      log.debug("Leaving PqcSupport.ofAlgorithm(). A JOSE KEM alg.");
      return { kind: 'kem', algorithm: text,
               label: kemAlg.kem + (kemAlg.family === 'HPKE'
                 ? ' (HPKE, ' + kemAlg.mode + ')' : ''),
               family: kemAlg.hybrid ? 'PQ/T hybrid KEM' : 'ML-KEM',
               standard: kemAlg.spec };
    }
    const jose = joseComposites[text];
    if (jose) {
      log.debug("Leaving PqcSupport.ofAlgorithm(). A JOSE composite.");
      return { kind: 'composite', algorithm: text,
               label: jose.ml + ' + ' + jose.trad,
               family: 'Composite ML-DSA',
               standard: 'draft-ietf-jose-pq-composite-sigs' };
    }
    const entry = /^[0-9]+(\.[0-9]+)+$/.test(text)
      ? registry.algForOid(text) : registry.alg(text);
    log.debug("Leaving PqcSupport.ofAlgorithm(). " +
              (entry ? entry.id : 'classical'));
    return entry ? PqcSupport.fromRegistry(log, entry) : null;
  }

  // -------------------------------------------------------------------------
  // BY CERTIFICATE: the SubjectPublicKeyInfo's algorithm, and — for a
  // classical key — whether the certificate carries an alternative
  // post-quantum key. A certificate that will not parse is null: the icon
  // marks what is known.
  // -------------------------------------------------------------------------
  /**
   * Describes a certificate's key: its SubjectPublicKeyInfo algorithm, or for a
   * classical key an alternative post-quantum key it carries (a hybrid).
   *
   * @param pem - a PEM certificate
   * @returns the answer, or null for a classical key or a certificate that
   *   does not parse
   */
  ofCertificate(pem: unknown): PqcInfo | null {
    const { log } = this.deps;
    log.debug("Entering PqcSupport.ofCertificate().");
    const text = String(pem || '');
    const block = text.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
    if (!block) {
      log.debug("Leaving PqcSupport.ofCertificate(). No certificate.");
      return null;
    }
    let cert: pkijs.Certificate;
    try {
      const der = Buffer.from(block[0].replace(/-----[^-]+-----/g, '')
        .replace(/\s+/g, ''), 'base64');
      cert = pkijs.Certificate.fromBER(new Uint8Array(der));
    } catch (e) {
      log.debug("Caught in PqcSupport.ofCertificate(): " +
                ((e && e.message) || e));
      log.debug("Leaving PqcSupport.ofCertificate(). Unreadable.");
      return null;
    }
    const primary = this.ofAlgorithm(
      cert.subjectPublicKeyInfo.algorithm.algorithmId);
    if (primary) {
      log.debug("Leaving PqcSupport.ofCertificate(). " + primary.kind);
      return primary;
    }
    const alt = (cert.extensions || []).filter(function (one) {
      return one.extnID === ALT_KEY_OID;
    })[0];
    if (!alt) {
      log.debug("Leaving PqcSupport.ofCertificate(). Classical.");
      return null;
    }
    try {
      const parsed = asn1js.fromBER(alt.extnValue.valueBlock.valueHexView);
      // asn1js types the parse result as a generic BaseBlock; the value
      // blocks walked here are the SEQUENCE / OBJECT IDENTIFIER the
      // extension is defined as.
      const oid = (parsed.result as any).valueBlock.value[0]
        .valueBlock.value[0]
        .valueBlock.toString();
      const altKey = this.ofAlgorithm(oid);
      if (altKey) {
        log.debug("Leaving PqcSupport.ofCertificate(). Hybrid.");
        return { kind: 'hybrid', algorithm: altKey.algorithm,
                 label: 'alternative ' + altKey.label + ' key',
                 family: altKey.family,
                 standard: 'X.509 (2019) clause 9.8, ' + altKey.standard };
      }
    } catch (e) {
      log.debug("Caught in PqcSupport.ofCertificate(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving PqcSupport.ofCertificate(). Classical, with a " +
              "classical alt key.");
    return null;
  }

  // -------------------------------------------------------------------------
  // BY THE SIGNATURE ON A CERTIFICATE (#2009 P3): the algorithm its ISSUER
  // signed it with, which is the one question `ofCertificate()` never asks
  // (the key decides there). The post-login PIV re-issue reads this to tell
  // a certificate a classical CA signed from one a post-quantum CA signed.
  // A certificate that does not parse is null, as there.
  // -------------------------------------------------------------------------
  /**
   * Describes the algorithm a certificate's issuer signed it with.
   *
   * @param pem - a PEM certificate
   * @returns the answer, or null for a classical signature or a certificate
   *   that does not parse
   */
  ofSignature(pem: unknown): PqcInfo | null {
    const { log } = this.deps;
    log.debug("Entering PqcSupport.ofSignature().");
    const block = String(pem || '').match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
    if (!block) {
      log.debug("Leaving PqcSupport.ofSignature(). No certificate.");
      return null;
    }
    let oid = '';
    try {
      const der = Buffer.from(block[0].replace(/-----[^-]+-----/g, '')
        .replace(/\s+/g, ''), 'base64');
      oid = String(pkijs.Certificate.fromBER(new Uint8Array(der))
        .signatureAlgorithm.algorithmId || '');
    } catch (e) {
      log.debug("Caught in PqcSupport.ofSignature(): " +
                ((e && e.message) || e));
      log.debug("Leaving PqcSupport.ofSignature(). Unreadable.");
      return null;
    }
    const out = oid ? this.ofAlgorithm(oid) : null;
    log.debug("Leaving PqcSupport.ofSignature(). " +
              (out ? out.kind : 'classical'));
    return out;
  }

  // -------------------------------------------------------------------------
  // THE FIRST ANSWER AMONG SEVERAL SPELLINGS OF ONE KEY — a certificate
  // first, because it is the most specific (it is the only one that can see a
  // hybrid), then each name in the order given.
  // -------------------------------------------------------------------------
  /**
   * Returns the first answer among several spellings of one key: the
   * certificate first, then each algorithm name in the order given.
   *
   * @param options - `certificatePem`, and `algorithms` as one name or a list
   * @returns the first post-quantum answer, or null
   */
  of(options?: OfOptions | null): PqcInfo | null {
    const { log } = this.deps;
    log.debug("Entering PqcSupport.of().");
    const opts = options || {};
    const fromCert = opts.certificatePem
      ? this.ofCertificate(opts.certificatePem) : null;
    if (fromCert) {
      log.debug("Leaving PqcSupport.of(). From the certificate.");
      return fromCert;
    }
    const names: string[] = [].concat(opts.algorithms || []);
    for (let i = 0; i < names.length; i++) {
      const found = this.ofAlgorithm(names[i]);
      if (found) {
        log.debug("Leaving PqcSupport.of(). From a name.");
        return found;
      }
    }
    log.debug("Leaving PqcSupport.of(). Classical.");
    return null;
  }

  // The sentence the icon's tooltip and accessible name carry.
  /**
   * Returns the sentence the icon's tooltip and accessible name carry.
   *
   * @param info - an answer from `of()` or its siblings
   * @returns the sentence, or '' for no answer
   */
  sentence(info: PqcInfo | null | undefined): string {
    const { log } = this.deps;
    log.debug("Entering PqcSupport.sentence().");
    log.debug("Leaving PqcSupport.sentence().");
    // The badge renderer's (#446): a page drawn in a browser says it the
    // same way.
    return PqcBadgeView.sentence(info);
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
const slot = new InstanceSlot<PqcSupport>(
  'common/pqc_support',
  () => new PqcSupport(PqcSupport.defaultDeps()),
  null,
  log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Whether a key pair uses a post-quantum algorithm: one answer for every
 * page that marks such keys.
 *
 * The names below forward to the instance the composition root installs.
 * @namespace
 */
export = {
  PqcSupport: PqcSupport,
  /**
   * Installs the instance the composition root built.
   */
  installInstance: (instance: PqcSupport): void => slot.install(instance),
  /**
   * Names where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  KINDS: PqcSupport.KINDS,
  ofAlgorithm: slot.forward('ofAlgorithm'),
  ofCertificate: slot.forward('ofCertificate'),
  ofSignature: slot.forward('ofSignature'),
  of: slot.forward('of'),
  sentence: slot.forward('sentence')
};
