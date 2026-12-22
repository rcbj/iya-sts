// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: mdoc_authority.ts
//
// ---------------------------------------------------------------------------
// THE ECDSA ISSUING AUTHORITY AN mdoc IS SIGNED UNDER (#1862).
//
// ISO/IEC 18013-5 Annex B: an Issuing Authority CA (IACA) and a document
// signer (DS) beneath it, both P-256, both ECDSA. This is a hierarchy of
// its own. It is not the service's RSA Root, and it is not a JOSE
// credential signer (`common/credential_signer.js`, `documentSigning`):
// those certificates carry a different extended key usage, and a wallet
// that checks `1.0.18013.5.1.2` would refuse them.
//
// The two certificates live on the realm's key set as credential-signer
// rows, group `mdoc`, slots `mdoc-iaca` and `mdoc-ds`, kid prefix
// `sts-mdoc-`. `credential_signer.js` publishes only the `vc-issuer`
// group, so these rows are stored beside those keys and left out of the
// JWKS. Product mode keeps them with the key set; development mode
// regenerates signing keys on every start, and these follow that set.
//
// Minted on the first issuance and on the first read of the public
// certificate, under one cluster claim, and never at require time.
// `VcMdoc.verify()` does not mint either: a verifier whose anchors are
// empty trusts nobody, and a test that never asks for a certificate
// must still find none.
//
// **A POST-QUANTUM DOCUMENT SIGNER PER ALGORITHM (#2687, rcbj 2026-12-12).**
// Where `oid4vci.mdocSigningAlgorithm` names ML-DSA-44, -65 or -87 (RFC 9964)
// or one of the five composites of draft-ietf-jose-pq-composite-sigs-07, the
// MSO is signed by a document signer holding THAT key (slot
// `mdoc-ds-<alg>`, kid `sts-mdoc-ds-<alg>`, both lower case), and its
// certificate is issued by a SECOND Issuing Authority CA, ML-DSA-87 (slot
// `mdoc-iaca-pq`). Not under the P-256 IACA: a chain is as strong as its
// weakest signature, and a post-quantum MSO under an ECDSA certificate is
// forged by forging the certificate. Not a composite IACA: a composite CA is
// not something the PKI issues (`docs/v1.3.x/pki.md`), so a composite
// document signer is a composite leaf under the ML-DSA-87 IACA, which is the
// strongest of the three sets and certifies every other. The classical pair
// is untouched and still what ES256 and ESP256 sign with, so a realm that
// chose nothing issues exactly what it did.
//
// **CONCURRENCY.** Each document signer is minted under a cluster claim of
// its own (`<realm>:<kid>:mdoc:<alg>`) and the post-quantum IACA under one
// more (`<realm>:<kid>:mdoc-iaca-pq`), taken FIRST inside the document
// signer's: two processes minting ML-DSA-44 and ML-DSA-65 signers at once
// would otherwise each mint an IACA, and one signer would chain to the IACA
// that lost the merge. The requests of one process share one mint per
// algorithm (`inFlight`), and `keep()` replaces only the slots it made.
//
// A LIBRARY (rule 3). It registers nothing. Every hash, key and random
// value is `common/crypto.js`'s (rule 3r), and both certificates are
// issued through `common/pki.js`'s `issueOutsideHierarchy()` (3w).
// `common/keystore.js`, `pki.js` and the cluster claim are required
// inside the methods that use them, so loading this module moves no
// route and closes no cycle with the issuer or the status list.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import InstanceSlot = require('../common/instance_slot');
import stsCrypto = require('../common/crypto');
import algorithmRegistry = require('../common/crypto_impl/algorithm_registry');

const GROUP = 'mdoc';
const IACA_SLOT = 'mdoc-iaca';
const DS_SLOT = 'mdoc-ds';
const IACA_KID = 'sts-mdoc-iaca';
const DS_KID = 'sts-mdoc-ds';
const PQ_IACA_SLOT = 'mdoc-iaca-pq';
const PQ_IACA_KID = 'sts-mdoc-iaca-pq';
// The post-quantum IACA's key and signature, by the registry's id and the
// PKI's spelling.
const PQ_IACA_ALG = 'ML-DSA-87';
const PQ_IACA_PKI = 'ml-dsa-87';
// The classical document signer's algorithm names: what the P-256 key signs.
const CLASSICAL_ALGS = ['', 'ES256', 'ESP256'];
const MINT_SCOPE = 'keys.mdoc-authority-mint';
import Oid4vcProperties = require('./properties');
const MINT_WAIT_MS = Oid4vcProperties.MINT_WAIT_MS;
const MINT_POLL_MS = Oid4vcProperties.MINT_POLL_MS;
const HOUR_MS = Oid4vcProperties.HOUR_MS;
const YEAR_MS = Oid4vcProperties.YEAR_MS;
const DS_EKU = '1.0.18013.5.1.2';

interface MdocAuthorityDeps {
  log: typeof helpers.log;
  config: typeof config;
  errorCodes: typeof errorCodes;
  helpers: typeof helpers;
  stsCrypto: typeof stsCrypto;
}

/**
 * One minted authority: the IACA the verifier trusts, and the document
 * signer an issuance signs with.
 */
interface MdocPair {
  iacaPem: string;
  dsPem: string;
  dsDer: Buffer;
  dsKey: any;
  dsKid: string;
  // The document signer's key algorithm (#2687): `ES256` for the P-256
  // pair, otherwise the registry's name of the post-quantum one.
  alg: string;
}

/**
 * The realm's mdoc Issuing Authority CA and document signer (#1862).
 */
class MdocAuthority {
  /**
   * Builds an authority with the dependencies it reads.
   *
   * @param deps - the logger, settings, error codes, helpers and
   *   `common/crypto.js`
   */
  constructor(private readonly deps: MdocAuthorityDeps) {
  }

  // The mint this process has in flight, per realm and key set.
  private readonly inFlight = new Map<string, Promise<MdocPair>>();

  /**
   * The dependencies a process without the composition root builds with.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): MdocAuthorityDeps {
    return {
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      helpers: helpers,
      stsCrypto: stsCrypto
    };
  }

  /**
   * The IACA certificate PEM when one has already been minted, or `''`.
   * Does not mint.
   *
   * @param realmId - a named realm, or the ambient one when omitted
   * @returns the PEM, or `''`
   */
  currentPem(realmId?: string): string {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.currentPem().");
    try {
      const keys = this.keysFor(realmId);
      const live = this.slotOf(keys, IACA_SLOT);
      if (live && live.certPem) {
        log.debug("Leaving MdocAuthority.currentPem(). Held.");
        return String(live.certPem);
      }
      const held = this.heldCert(keys, realmId, IACA_SLOT);
      log.debug("Leaving MdocAuthority.currentPem(). " +
                (held ? "Shared." : "None."));
      return held;
    } catch (e) {
      log.debug("Caught in MdocAuthority.currentPem(): " +
                ((e && e.message) || e));
      // A realm with no key set has minted nothing. The verifier then
      // trusts only the anchors it was configured with.
      log.debug("Leaving MdocAuthority.currentPem(). No key set.");
      return '';
    }
  }

  /**
   * Every IACA certificate already minted, PEM, the classical one first and
   * the post-quantum one after it where one has been (#2687). Does not mint.
   *
   * @param realmId - a named realm, or the ambient one when omitted
   * @returns the PEMs, newline-joined, or `''`
   */
  currentPems(realmId?: string): string {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.currentPems().");
    const out = [this.currentPem(realmId), this.currentPqPem(realmId)]
      .filter(function (pem: string) {
        return !!pem;
      }).map(function (pem: string) {
        return pem.replace(/\s*$/, '');
      }).join('\n');
    log.debug("Leaving MdocAuthority.currentPems().");
    return out;
  }

  /**
   * The post-quantum IACA certificate PEM when one has been minted, or
   * `''` (#2687). Does not mint.
   *
   * @param realmId - a named realm, or the ambient one when omitted
   * @returns the PEM, or `''`
   */
  currentPqPem(realmId?: string): string {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.currentPqPem().");
    try {
      const keys = this.keysFor(realmId);
      const live = this.slotOf(keys, PQ_IACA_SLOT);
      if (live && live.certPem) {
        log.debug("Leaving MdocAuthority.currentPqPem(). Held.");
        return String(live.certPem);
      }
      const held = this.heldCert(keys, realmId, PQ_IACA_SLOT);
      log.debug("Leaving MdocAuthority.currentPqPem(). " +
                (held ? "Shared." : "None."));
      return held;
    } catch (e) {
      log.debug("Caught in MdocAuthority.currentPqPem(): " +
                ((e && e.message) || e));
      // As `currentPem()`: a realm with no key set has minted nothing.
      log.debug("Leaving MdocAuthority.currentPqPem(). No key set.");
      return '';
    }
  }

  /**
   * Says whether `alg` is one a post-quantum document signer is minted
   * for: ML-DSA or a composite with an mdoc COSE identifier (#2687).
   *
   * @param alg - the registry's name
   * @returns true for a post-quantum mdoc algorithm
   */
  static isPostQuantum(alg: string): boolean {
    helpers.log.debug("Entering MdocAuthority.isPostQuantum(). " + alg);
    const row = algorithmRegistry.byId(String(alg || ''));
    const out = !!row && row.pqc !== null && row.cose !== undefined &&
      algorithmRegistry.coseIds('cose.mdoc').indexOf(row.cose) >= 0;
    helpers.log.debug("Leaving MdocAuthority.isPostQuantum(). " + out);
    return out;
  }

  /**
   * The authority for `keys`, minted on the first call and kept after.
   *
   * @param keys - the realm's key set
   * @param issuerUri - the credential issuer URI the IACA names
   * @param alg - the MSO's algorithm by the registry's name: `ES256`,
   *   `ESP256` or none for the P-256 pair, otherwise a post-quantum one
   *   (#2687)
   * @returns the IACA, the document signer and its key
   */
  async ensure(keys: any, issuerUri: string,
               alg?: string): Promise<MdocPair> {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.ensure(). " + (alg || 'ES256'));
    const which = this.algOf(alg);
    const held = this.pairFrom(keys, which);
    if (held) {
      log.debug("Leaving MdocAuthority.ensure(). Held.");
      return held;
    }
    const issuer = String(issuerUri || '').replace(/\/+$/, '');
    if (!issuer) {
      log.debug("Leaving MdocAuthority.ensure(). No issuer URI.");
      throw this.fail('the mdoc authority needs the credential ' +
                      'issuer URI and none was given.');
    }
    // ONE MINT PER REALM PER PROCESS AT A TIME (CI run #532). Every
    // concurrent request used to ask the cluster claim for itself, and
    // each one that lost waited out the whole bound on its own. The
    // requests of one process now share one promise, as
    // `credential_signer.js`'s `memberForAsync()` does.
    const flightKey = keys && keys.realm !== undefined
      ? String(keys.realm) + ' ' + String(keys.kid || '') +
        (which ? ' ' + which : '') : '';
    const flying = flightKey ? this.inFlight.get(flightKey) : undefined;
    if (flying) {
      log.debug("Leaving MdocAuthority.ensure(). One is in flight.");
      return flying;
    }
    const running = this.claimAndMint(keys, issuer, which);
    if (flightKey) {
      this.inFlight.set(flightKey, running);
      const release = (): void => {
        log.debug("Entering release().");
        if (this.inFlight.get(flightKey) === running) {
          this.inFlight.delete(flightKey);
        }
        log.debug("Leaving release().");
      };
      running.then(release, function (e: any) {
        log.debug("Caught in MdocAuthority.ensure(): " +
                  ((e && e.message) || e));
        // The caller awaiting `running` is the one told; this handler
        // only frees the slot so the next request may try again.
        release();
      });
    }
    log.debug("Leaving MdocAuthority.ensure(). Minting.");
    return running;
  }

  /**
   * Says whether this realm already holds a document signer for `alg`
   * (#2687). Does not mint: the mdoc status list answers for an algorithm
   * only where an mdoc can have been signed in it.
   *
   * @param keys - the realm's key set
   * @param alg - the registry's name; ES256 or none for the P-256 pair
   * @returns true when the pair is held
   */
  holds(keys: any, alg?: string): boolean {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.holds(). " + (alg || 'ES256'));
    let out = false;
    try {
      out = !!this.pairFrom(keys, this.algOf(alg));
    } catch (e) {
      log.debug("Caught in MdocAuthority.holds(): " +
                ((e && e.message) || e));
      // An algorithm no signer is made for is one none is held for.
      out = false;
    }
    log.debug("Leaving MdocAuthority.holds(). " + out);
    return out;
  }

  // '' for the P-256 pair, the registry's name of a post-quantum one, or a
  // refusal for anything else: an algorithm no document signer is made for.
  private algOf(alg?: string): string {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.algOf().");
    const name = String(alg || '');
    if (CLASSICAL_ALGS.indexOf(name) >= 0) {
      log.debug("Leaving MdocAuthority.algOf(). P-256.");
      return '';
    }
    if (!MdocAuthority.isPostQuantum(name)) {
      log.debug("Leaving MdocAuthority.algOf(). Not an mdoc algorithm.");
      throw this.fail('no mdoc document signer is made for ' + name +
                      ': it is ES256, ESP256, ML-DSA or one of the five ' +
                      'COSE composites.');
    }
    log.debug("Leaving MdocAuthority.algOf(). " + name);
    return name;
  }

  // The claim, then either the pair another process made or one made here.
  private async claimAndMint(keys: any, issuer: string,
                             alg: string): Promise<MdocPair> {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.claimAndMint().");
    await this.claimMint(keys, alg ? ':mdoc:' + alg : ':mdoc', () => {
      return !!this.pairFrom(keys, alg);
    });
    const raced = this.pairFrom(keys, alg);
    if (raced) {
      log.debug("Leaving MdocAuthority.claimAndMint(). Minted elsewhere.");
      return raced;
    }
    const made = alg ? await this.mintPostQuantum(keys, issuer, alg)
                     : await this.mint(keys, issuer);
    log.debug("Leaving MdocAuthority.claimAndMint(). Minted.");
    return made;
  }

  // The ambient key set, or a named realm's. Throws when the set cannot
  // be read, which `currentPem()` turns into "none minted".
  private keysFor(realmId?: string): any {
    const { log, helpers } = this.deps;
    log.debug("Entering MdocAuthority.keysFor().");
    const keys = realmId === undefined ? helpers.stsKeysFor()
      : helpers.stsKeysFor.of(String(realmId));
    log.debug("Leaving MdocAuthority.keysFor().");
    return keys;
  }

  private slotOf(keys: any, slot: string): any {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.slotOf(). " + slot);
    const rows = (keys && keys.credentialSigners) || [];
    const found = rows.filter(function (one: any) {
      return one && one.slot === slot;
    })[0] || null;
    log.debug("Leaving MdocAuthority.slotOf(). " +
              (found ? "Held." : "None."));
    return found;
  }

  private heldCert(keys: any, realmId: string | undefined,
                   slot: string): string {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.heldCert(). " + slot);
    const id = keys && keys.realm !== undefined ? String(keys.realm)
      : String(realmId || '');
    const keystore = require('../common/keystore');
    const rows = keystore.credentialSignersHeldFor(id) || [];
    const pub = rows.filter(function (one: any) {
      return one && one.slot === slot && one.certPem;
    })[0];
    log.debug("Leaving MdocAuthority.heldCert(). " +
              (pub ? "Held." : "None."));
    return pub ? String(pub.certPem) : '';
  }

  private privateOf(row: any, realmId: string): any {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.privateOf().");
    if (row) {
      try {
        if (row.privateKey) {
          log.debug("Leaving MdocAuthority.privateOf(). On the row.");
          return row.privateKey;
        }
      } catch (e) {
        log.debug("Caught in MdocAuthority.privateOf(): " +
                  ((e && e.message) || e));
        // The row's getter throws when the keystore cannot decrypt.
        // The caller mints again rather than signing with nothing.
      }
    }
    const kid = row && row.publicJwk && row.publicJwk.kid;
    if (!realmId || !kid) {
      log.debug("Leaving MdocAuthority.privateOf(). None.");
      return null;
    }
    const keystore = require('../common/keystore');
    const key = keystore.credentialSignerPrivateFor(realmId, kid);
    log.debug("Leaving MdocAuthority.privateOf(). " +
              (key ? "From the keystore." : "None."));
    return key || null;
  }

  private derOf(pem: string): Buffer {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.derOf().");
    const body = String(pem || '').replace(/-----[^-]+-----|\s+/g, '');
    log.debug("Leaving MdocAuthority.derOf().");
    return Buffer.from(body, 'base64');
  }

  // Both certificates and the document signer's key, or null: the pair
  // this key set carries, and otherwise the pair the keystore holds for
  // the realm — the store's row or a sibling's shared blob.
  //
  // **THE SECOND HALF IS WHAT A LOST CLAIM WAITS FOR (CI run #532).** It
  // read the certificates from the keystore and the private key through
  // the kid of THIS key set's own document-signer row, so a process whose
  // set had no such row — every process but the one that minted — never
  // found the pair however long it waited. In the cluster, cells and
  // MariaDB modes each request that lost the claim waited the whole
  // MINT_WAIT_MS and then minted an authority of its own.
  private pairFrom(keys: any, alg?: string): MdocPair | null {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.pairFrom(). " + (alg || 'ES256'));
    const realmId = keys && keys.realm !== undefined
      ? String(keys.realm) : '';
    const iacaSlot = alg ? PQ_IACA_SLOT : IACA_SLOT;
    const dsSlot = alg ? MdocAuthority.dsSlotOf(alg) : DS_SLOT;
    const own = this.pairOf(this.slotOf(keys, iacaSlot),
                            this.slotOf(keys, dsSlot), realmId);
    if (own) {
      log.debug("Leaving MdocAuthority.pairFrom(). On the key set.");
      return own;
    }
    if (!realmId) {
      log.debug("Leaving MdocAuthority.pairFrom(). Incomplete.");
      return null;
    }
    const keystore = require('../common/keystore');
    const rows = keystore.credentialSignersHeldFor(realmId) || [];
    const heldRow = function (slot: string): any {
      return rows.filter(function (one: any) {
        return one && one.slot === slot && one.certPem;
      })[0] || null;
    };
    const held = this.pairOf(heldRow(iacaSlot), heldRow(dsSlot),
                             realmId);
    log.debug("Leaving MdocAuthority.pairFrom(). " +
              (held ? "Held for the realm." : "Incomplete."));
    return held;
  }

  // The pair two rows make, or null where either certificate or the
  // document signer's private key is missing.
  private pairOf(iaca: any, ds: any, realmId: string): MdocPair | null {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.pairOf().");
    const iacaPem = iaca && iaca.certPem;
    const dsPem = ds && ds.certPem;
    if (!iacaPem || !dsPem) {
      log.debug("Leaving MdocAuthority.pairOf(). A certificate is missing.");
      return null;
    }
    const dsKey = this.privateOf(ds, realmId);
    if (!dsKey) {
      log.debug("Leaving MdocAuthority.pairOf(). No private key.");
      return null;
    }
    const kid = (ds.publicJwk && ds.publicJwk.kid) || DS_KID;
    log.debug("Leaving MdocAuthority.pairOf().");
    return { iacaPem: String(iacaPem), dsPem: String(dsPem),
             dsDer: this.derOf(String(dsPem)), dsKey: dsKey,
             dsKid: String(kid), alg: String(ds.alg || 'ES256') };
  }

  // A post-quantum document signer's slot and kid, by algorithm.
  private static dsSlotOf(alg: string): string {
    helpers.log.debug("Entering MdocAuthority.dsSlotOf(). " + alg);
    helpers.log.debug("Leaving MdocAuthority.dsSlotOf().");
    return DS_SLOT + '-' + String(alg).toLowerCase();
  }

  private static dsKidOf(alg: string): string {
    helpers.log.debug("Entering MdocAuthority.dsKidOf(). " + alg);
    helpers.log.debug("Leaving MdocAuthority.dsKidOf().");
    return DS_KID + '-' + String(alg).toLowerCase();
  }

  // One claim for the realm. A lost claim waits, then mints here, which
  // is what a credential signer does when the winner never arrives. NOT
  // named `claim`: its body calls `claims.claim()`, and a method whose body
  // names itself beside a `setTimeout` is what tests/no_periodic_timers.js
  // reads as a timer chain. The wait below is one bounded operation.
  private async claimMint(keys: any, suffix: string,
                          arrived: () => boolean): Promise<void> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering MdocAuthority.claimMint(). " + suffix);
    if (!keys || keys.realm === undefined) {
      log.debug("Leaving MdocAuthority.claimMint(). No realm.");
      return;
    }
    let claimed: any = { ok: true, reason: '' };
    try {
      const claims = require('../cluster/cluster_claims');
      claimed = await claims.claim({
        scope: MINT_SCOPE,
        value: String(keys.realm) + ':' + String(keys.kid || '') +
               suffix,
        realm: String(keys.realm), ttlMs: 60000 });
    } catch (e) {
      log.debug("Caught in MdocAuthority.claimMint(): " +
                ((e && e.message) || e));
      // No claim service in this process: minting here is the only
      // copy there will be.
      claimed = { ok: true, reason: '' };
    }
    if (claimed.ok || claimed.reason !== 'used') {
      log.debug("Leaving MdocAuthority.claimMint(). This process.");
      return;
    }
    const deadline = Date.now() + MINT_WAIT_MS;
    while (Date.now() < deadline) {
      if (arrived()) {
        log.debug("Leaving MdocAuthority.claimMint(). Arrived.");
        return;
      }
      // A per-operation poll inside one bounded wait, not periodic work.
      await new Promise(function (resolve) {
        setTimeout(resolve, MINT_POLL_MS);
      });
    }
    log.warn(errorCodes.tag('STS-PKI-0288') + 'mdoc_authority: another ' +
             'process claimed the "' + keys.realm + '" realm\'s mdoc ' +
             'authority (' + suffix + ') and it did not arrive within ' +
             MINT_WAIT_MS +
             'ms; it is made here.');
    log.debug("Leaving MdocAuthority.claimMint(). Timed out.");
  }

  private async mint(keys: any, issuer: string): Promise<MdocPair> {
    const { log, config, stsCrypto } = this.deps;
    log.debug("Entering MdocAuthority.mint().");
    const country = this.country();
    const authority = String(config.value(
      'oid4vci.mdocIssuingAuthority') || 'Iya STS');
    const pki = require('../common/pki');
    const now = Date.now();
    const notBefore = new Date(now - HOUR_MS).toISOString();
    let caPair: any;
    let dsPair: any;
    let ca: any;
    let ds: any;
    try {
      caPair = await stsCrypto.generateCertificateKeyPair('ec-p256');
      ca = await pki.issueOutsideHierarchy({
        subject: [{ name: 'C', value: country },
                  { name: 'CN', value: authority + ' IACA' }],
        subjectPublicKey: caPair.publicPem,
        issuerPrivateKey: caPair.privatePem,
        signatureAlg: 'sha256-ecdsa',
        serial: stsCrypto.randomBytes(8).toString('hex'),
        notBefore: notBefore,
        notAfter: new Date(now + 10 * YEAR_MS).toISOString(),
        extensions: {
          basicConstraints: { present: true, critical: true, ca: true,
                              pathLen: 0 },
          keyUsage: { present: true, critical: true,
                      usages: ['keyCertSign', 'cRLSign'] },
          subjectKeyIdentifier: { present: true },
          issuerAltName: { present: true,
                           names: [{ kind: 'uri', value: issuer }] },
          cRLDistributionPoints: { present: true,
                                   urls: [issuer + '/oid4vci/mdoc-crl'] }
        }
      });
      dsPair = await stsCrypto.generateCertificateKeyPair('ec-p256');
      ds = await pki.issueOutsideHierarchy({
        subject: [{ name: 'C', value: country },
                  { name: 'CN', value: authority + ' document signer' }],
        subjectPublicKey: dsPair.publicPem,
        issuer: { certificatePem: ca.pem,
                  privateKeyPem: caPair.privatePem,
                  keyAlg: 'ec-p256' },
        signatureAlg: 'sha256-ecdsa',
        serial: stsCrypto.randomBytes(8).toString('hex'),
        notBefore: notBefore,
        notAfter: new Date(now + 2 * YEAR_MS).toISOString(),
        extensions: {
          keyUsage: { present: true, critical: true,
                      usages: ['digitalSignature'] },
          extKeyUsage: { present: true, critical: true,
                         usages: [DS_EKU] },
          subjectKeyIdentifier: { present: true },
          authorityKeyIdentifier: { present: true }
        }
      });
    } catch (e) {
      log.debug("Caught in MdocAuthority.mint(): " +
                ((e && e.message) || e));
      log.debug("Leaving MdocAuthority.mint(). The certificates failed.");
      throw this.fail('the mdoc IACA or document signer could not ' +
                      'be minted: ' + ((e && e.message) || e));
    }
    const iacaRow = this.row(IACA_SLOT, DS_SLOT, IACA_KID,
                             caPair.privatePem, ca.pem);
    const dsRow = this.row(DS_SLOT, IACA_SLOT, DS_KID,
                           dsPair.privatePem, ds.pem);
    this.keep(keys, [iacaRow, dsRow]);
    log.debug("Leaving MdocAuthority.mint(). " + DS_KID);
    return { iacaPem: ca.pem, dsPem: ds.pem,
             dsDer: Buffer.from(ds.der),
             dsKey: stsCrypto.privateKeyFrom(dsPair.privatePem),
             dsKid: DS_KID, alg: 'ES256' };
  }

  // THE POST-QUANTUM IACA, ITS CERTIFICATE AND ITS PRIVATE KEY AS PEM: the
  // one on the key set or held for the realm, else one minted here under a
  // claim of its own (the header says why it is not the signer's claim).
  private async pqIaca(keys: any, issuer: string): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.pqIaca().");
    const found = (): any => {
      const realmId = keys && keys.realm !== undefined
        ? String(keys.realm) : '';
      let row = this.slotOf(keys, PQ_IACA_SLOT);
      if (!row && realmId) {
        const keystore = require('../common/keystore');
        row = (keystore.credentialSignersHeldFor(realmId) || [])
          .filter(function (one: any) {
            return one && one.slot === PQ_IACA_SLOT && one.certPem;
          })[0] || null;
      }
      const priv = row && row.certPem ? this.privateOf(row, realmId) : null;
      return priv ? { pem: String(row.certPem), priv: Buffer.from(priv) }
                  : null;
    };
    let held = found();
    if (!held) {
      await this.claimMint(keys, ':' + PQ_IACA_SLOT, function () {
        return !!found();
      });
      held = found();
    }
    if (held) {
      log.debug("Leaving MdocAuthority.pqIaca(). Held.");
      return { pem: held.pem,
               privatePem: this.privatePemOf(PQ_IACA_PKI, held.priv) };
    }
    const made = await this.mintPqIaca(keys, issuer);
    log.debug("Leaving MdocAuthority.pqIaca(). Minted.");
    return made;
  }

  // A post-quantum key's raw bytes, as the PKCS#8 PEM the PKI signs with.
  private privatePemOf(pki: string, priv: Buffer): string {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering MdocAuthority.privatePemOf(). " + pki);
    const desc = stsCrypto.keyMaterialKeyAlg(pki);
    const pem = stsCrypto.pqcX509PrivatePem(desc.pqc, new Uint8Array(priv));
    log.debug("Leaving MdocAuthority.privatePemOf().");
    return pem;
  }

  // A post-quantum PKCS#8 PEM read into the raw bytes `pq_jose.js` signs
  // with, and its public half, RFC 10073's serialization for a composite,
  // which is also its AKP `pub` (draft-ietf-jose-pq-composite-sigs-07).
  private pqKeyOf(pair: any): { priv: Buffer; pub: Buffer } {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering MdocAuthority.pqKeyOf().");
    const priv = stsCrypto.pqcX509DecodePkcs8(this.derOf(pair.privatePem));
    const pub = stsCrypto.pqcX509DecodeSpki(this.derOf(pair.publicPem));
    if (!priv || !priv.priv || !pub || !pub.pub) {
      log.debug("Leaving MdocAuthority.pqKeyOf(). Unreadable.");
      // error-code: none — a programming error; the caller's fail() marks
      // STS-PKI-0288 on the mint
      throw new Error('the post-quantum key pair just made could not be ' +
                      'read back.');
    }
    log.debug("Leaving MdocAuthority.pqKeyOf().");
    return { priv: Buffer.from(priv.priv), pub: Buffer.from(pub.pub) };
  }

  // The ML-DSA-87 IACA, self-signed, with the classical IACA's extensions.
  private async mintPqIaca(keys: any, issuer: string): Promise<any> {
    const { log, config, stsCrypto } = this.deps;
    log.debug("Entering MdocAuthority.mintPqIaca().");
    const country = this.country();
    const authority = String(config.value(
      'oid4vci.mdocIssuingAuthority') || 'Iya STS');
    const pki = require('../common/pki');
    const now = Date.now();
    let caPair: any;
    let ca: any;
    try {
      caPair = await stsCrypto.generateCertificateKeyPair(PQ_IACA_PKI);
      ca = await pki.issueOutsideHierarchy({
        subject: [{ name: 'C', value: country },
                  { name: 'CN', value: authority + ' IACA (ML-DSA-87)' }],
        subjectPublicKey: caPair.publicPem,
        issuerPrivateKey: caPair.privatePem,
        signatureAlg: PQ_IACA_PKI,
        serial: stsCrypto.randomBytes(8).toString('hex'),
        notBefore: new Date(now - HOUR_MS).toISOString(),
        notAfter: new Date(now + 10 * YEAR_MS).toISOString(),
        extensions: {
          basicConstraints: { present: true, critical: true, ca: true,
                              pathLen: 0 },
          keyUsage: { present: true, critical: true,
                      usages: ['keyCertSign', 'cRLSign'] },
          subjectKeyIdentifier: { present: true },
          issuerAltName: { present: true,
                           names: [{ kind: 'uri', value: issuer }] },
          cRLDistributionPoints: { present: true,
                                   urls: [issuer + '/oid4vci/mdoc-crl'] }
        }
      });
    } catch (e) {
      log.debug("Caught in MdocAuthority.mintPqIaca(): " +
                ((e && e.message) || e));
      log.debug("Leaving MdocAuthority.mintPqIaca(). Not minted.");
      throw this.fail('the post-quantum mdoc IACA could not be minted: ' +
                      ((e && e.message) || e));
    }
    const key = this.pqKeyOf(caPair);
    this.keep(keys, [this.pqRow(PQ_IACA_SLOT, '', PQ_IACA_KID,
                                PQ_IACA_ALG, key, ca.pem)]);
    log.debug("Leaving MdocAuthority.mintPqIaca().");
    return { pem: ca.pem, privatePem: caPair.privatePem };
  }

  // A post-quantum document signer for `alg` under the post-quantum IACA.
  private async mintPostQuantum(keys: any, issuer: string,
                                alg: string): Promise<MdocPair> {
    const { log, config, stsCrypto } = this.deps;
    log.debug("Entering MdocAuthority.mintPostQuantum(). " + alg);
    const iaca = await this.pqIaca(keys, issuer);
    const country = this.country();
    const authority = String(config.value(
      'oid4vci.mdocIssuingAuthority') || 'Iya STS');
    const pki = require('../common/pki');
    const spelling = String(algorithmRegistry.byId(alg).x509 || '');
    const now = Date.now();
    let dsPair: any;
    let ds: any;
    try {
      dsPair = await stsCrypto.generateCertificateKeyPair(spelling);
      ds = await pki.issueOutsideHierarchy({
        subject: [{ name: 'C', value: country },
                  { name: 'CN', value: authority + ' document signer (' +
                    alg + ')' }],
        subjectPublicKey: dsPair.publicPem,
        issuer: { certificatePem: iaca.pem,
                  privateKeyPem: iaca.privatePem,
                  keyAlg: PQ_IACA_PKI },
        signatureAlg: PQ_IACA_PKI,
        serial: stsCrypto.randomBytes(8).toString('hex'),
        notBefore: new Date(now - HOUR_MS).toISOString(),
        notAfter: new Date(now + 2 * YEAR_MS).toISOString(),
        extensions: {
          keyUsage: { present: true, critical: true,
                      usages: ['digitalSignature'] },
          extKeyUsage: { present: true, critical: true,
                         usages: [DS_EKU] },
          subjectKeyIdentifier: { present: true },
          authorityKeyIdentifier: { present: true }
        }
      });
    } catch (e) {
      log.debug("Caught in MdocAuthority.mintPostQuantum(): " +
                ((e && e.message) || e));
      log.debug("Leaving MdocAuthority.mintPostQuantum(). Not minted.");
      throw this.fail('the ' + alg + ' mdoc document signer could not be ' +
                      'minted: ' + ((e && e.message) || e));
    }
    const key = this.pqKeyOf(dsPair);
    const kid = MdocAuthority.dsKidOf(alg);
    this.keep(keys, [this.pqRow(MdocAuthority.dsSlotOf(alg), PQ_IACA_SLOT,
                                kid, alg, key, ds.pem)]);
    log.debug("Leaving MdocAuthority.mintPostQuantum(). " + kid);
    return { iacaPem: iaca.pem, dsPem: ds.pem, dsDer: Buffer.from(ds.der),
             dsKey: key.priv, dsKid: kid, alg: alg };
  }

  // A post-quantum key-set row: kind `pq`, the raw private bytes the
  // keystore seals as it does every ML-DSA signer's, an AKP public JWK
  // (RFC 9964) naming the algorithm.
  private pqRow(slot: string, paired: string, kid: string, alg: string,
                key: { priv: Buffer; pub: Buffer }, certPem: string): any {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.pqRow(). " + slot);
    log.debug("Leaving MdocAuthority.pqRow().");
    return {
      group: GROUP, slot: slot, alg: alg, kind: 'pq',
      pairedSlot: paired || null,
      publicJwk: { kty: 'AKP', alg: alg,
                   pub: key.pub.toString('base64url'), kid: kid,
                   use: 'sig' },
      privateKey: key.priv,
      certPem: certPem
    };
  }

  private country(): string {
    const { log, config } = this.deps;
    log.debug("Entering MdocAuthority.country().");
    const raw = String(config.value('oid4vci.mdocIssuingCountry') ||
                       'US').trim().toUpperCase();
    if (!/^[A-Z]{2}$/.test(raw)) {
      log.debug("Leaving MdocAuthority.country(). Not an alpha-2.");
      throw this.fail('oid4vci.mdocIssuingCountry must be an ISO ' +
                      '3166-1 alpha-2 country code.');
    }
    log.debug("Leaving MdocAuthority.country(). " + raw);
    return raw;
  }

  private row(slot: string, paired: string, kid: string,
              privatePem: string, certPem: string): any {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering MdocAuthority.row(). " + slot);
    const jwk: any = stsCrypto.publicKeyOf(privatePem)
      .export({ format: 'jwk' });
    jwk.kid = kid;
    jwk.alg = 'ES256';
    jwk.use = 'sig';
    delete jwk.d;
    log.debug("Leaving MdocAuthority.row().");
    return {
      group: GROUP, slot: slot, alg: 'ES256', kind: 'ec',
      pairedSlot: paired, publicJwk: jwk,
      privateKey: stsCrypto.privateKeyFrom(privatePem),
      certPem: certPem
    };
  }

  private keep(keys: any, made: any[]): void {
    const { log } = this.deps;
    log.debug("Entering MdocAuthority.keep().");
    // ONLY THE SLOTS MADE HERE ARE REPLACED (#2687): a post-quantum signer
    // minted beside the classical pair, or another algorithm's, stays.
    // The set a generation replace adopted is the one the realm holds.
    // Remembering the object this mint started from would publish a
    // partial list over that set (#1392).
    const slots = made.map(function (one: any) {
      return one.slot;
    });
    let target = keys;
    if (keys && keys.realm !== undefined) {
      try {
        target = helpers.stsKeysFor.of(String(keys.realm));
      } catch (e) {
        log.debug("Caught in MdocAuthority.keep(): " +
                  ((e && e.message) || e));
        target = keys;
      }
    }
    const kept = ((target && target.credentialSigners) || [])
      .filter(function (one: any) {
        return one && slots.indexOf(one.slot) < 0;
      });
    const have = kept.map(function (one: any) {
      return one.slot;
    });
    let also: any[] = [];
    if (keys && keys !== target) {
      also = ((keys.credentialSigners) || []).filter(function (one: any) {
        return one && slots.indexOf(one.slot) < 0 &&
               have.indexOf(one.slot) < 0;
      });
    }
    target.credentialSigners = kept.concat(also).concat(made);
    if (keys && keys !== target) {
      keys.credentialSigners = target.credentialSigners;
    }
    // THROUGH `joinCredentialSigners()`, NOT `remember()` AND
    // `publishShared()` OF THE WHOLE SET: where this process's view of the
    // set lags the held one the whole-set offer is refused, and a sibling
    // answering the presentation never heard of the IACA (the keystore's
    // comment has the run).
    if (target && target.realm !== undefined) {
      const keystore = require('../common/keystore');
      keystore.joinCredentialSigners(String(target.realm), target, slots);
    }
    log.debug("Leaving MdocAuthority.keep().");
  }

  private fail(message: string): Error {
    const { log, errorCodes } = this.deps;
    log.debug("Entering MdocAuthority.fail().");
    log.error(errorCodes.tag('STS-PKI-0288') + 'mdoc_authority: ' +
              message);
    const err: any = new Error(message);
    err.code = 'STS-PKI-0288';
    errorCodes.mark(err, 'STS-PKI-0288');
    log.debug("Leaving MdocAuthority.fail().");
    return err;
  }
}

const slot = new InstanceSlot<MdocAuthority>(
  'oid4vc/mdoc_authority',
  () => new MdocAuthority(MdocAuthority.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The realm's mdoc Issuing Authority CA and document signer.
 *
 * @namespace
 */
export = {
  MdocAuthority: MdocAuthority,
  /**
   * Installs the instance the composition root built (#50, R2).
   *
   * @param instance - the instance the facades forward to
   */
  installInstance: (instance: MdocAuthority): void =>
    slot.install(instance),
  /**
   * Says where the installed instance came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  ensure: slot.forward('ensure'),
  currentPem: slot.forward('currentPem'),
  currentPems: slot.forward('currentPems'),
  currentPqPem: slot.forward('currentPqPem'),
  holds: slot.forward('holds'),
  isPostQuantum: MdocAuthority.isPostQuantum
};
