// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: openpgp_attestation.ts
//
// ===========================================================================
// WHICH DEVICE HOLDS AN OPENPGP KEY: A YUBIKEY'S OPENPGP ATTESTATION (#3148).
//
// **WHAT ONE IS.** `ykman openpgp keys attest <SIG|DEC|AUT>` asks a YubiKey
// (firmware 5.2 or later) for a certificate over the public key in one of its
// OpenPGP slots, signed by the device's attestation key, whose certificate
// (`ykman openpgp certificates export ATT`) chains to a Yubico root. A key
// that was imported cannot be attested, so a verified statement says that the
// key was generated on that device and has never left it. Yubico's format:
// developers.yubico.com/PGP/Attestation.html; `crypto.js`'s
// `yubicoOpenpgpAttestationFacts()` reads its extensions.
//
// **WHAT IS CHECKED**, each a refusal with its own code, in both modes:
//   * the block holds one to three statements (STS-OPENPGP-0042);
//   * each is over a key of the OpenPGP key being registered, compared as
//     PUBLIC KEYS (STS-OPENPGP-0043). **Never by the fingerprint, the
//     cardholder name or the generation date in the statement**: the admin
//     PIN can overwrite all three, and Yubico's page says not to trust them;
//   * each chains to the realm's anchors through the #1360 validation door,
//     use case `openpgp-attestation` (STS-OPENPGP-0044). The attestation key
//     on a device can be replaced by its owner, so nothing but the anchors
//     says whose statement it is;
//   * each says the key was generated on the device (STS-OPENPGP-0045);
//   * each names a serial, and all of them the same one (STS-OPENPGP-0046).
// A statement that is sent and does not verify is REFUSED, never ignored.
// None sent is no evidence, unless `openpgp.requireAttestation`
// (STS-OPENPGP-0047).
//
// **IT PROVES NO POSSESSION.** A statement is public: anybody may hold a copy
// of somebody's. The signed challenge of `openpgp_keys.ts` is still required.
//
// **WHICH KEYS.** An OpenPGP key is a primary and subkeys, each attested on
// its own, and the primary is often kept off the device. So `hardware` is
// true when every key of it that signs or is encrypted to is attested; a
// primary that only certifies does not count against it. A key partly
// attested is still filed under the device, so that reporting the device
// lost finds it.
//
// A LIBRARY (rule 3): no route. `openpgp_keys.ts` asks it and records the
// token.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import config = require('./config');
import pki = require('./pki');
import stsCrypto = require('./crypto');
import errorCodes = require('./error_codes');
import CertificateTrust = require('./certificate_trust');
import truststores = require('./truststores');
import CommonProperties = require('./properties');

type Json = any;

const USE_CASE = 'openpgp-attestation';
const MAX_STATEMENTS = CommonProperties.MAX_OPENPGP_STATEMENTS;
const MAX_BUNDLE = CommonProperties.MAX_OPENPGP_ATTESTATION_CERTS;

const SLOT_SUBJECT = /YubiKey OPGP Attestation\s+(SIG|DEC|AUT)\b/i;

interface OpenPgpAttestationDeps {
  log: typeof helpers.log;
  config: typeof config;
  pki: typeof pki;
  stsCrypto: typeof stsCrypto;
  errorCodes: typeof errorCodes;
  trust: Json;
  now: () => number;
}

/**
 * A YubiKey's OpenPGP key attestation, verified against the key being
 * registered (#3148).
 */
class OpenPgpAttestation {
  constructor(private readonly deps: OpenPgpAttestationDeps) {
  }

  /**
   * The dependencies the shared instance runs with.
   *
   * @returns the dependencies
   */
  static defaultDeps(): OpenPgpAttestationDeps {
    helpers.log.debug("Entering OpenPgpAttestation.defaultDeps().");
    helpers.log.debug("Leaving OpenPgpAttestation.defaultDeps().");
    return { log: helpers.log, config: config, pki: pki,
             stsCrypto: stsCrypto, errorCodes: errorCodes,
             trust: CertificateTrust, now: Date.now };
  }

  private refuse(code: string, why: string): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering OpenPgpAttestation.refuse(). " + code);
    log.debug("Leaving OpenPgpAttestation.refuse().");
    return codes.mark({ ok: false, error: why, errors: [why] }, code);
  }

  /**
   * Whether this realm registers only a key whose every signing and
   * encryption key is attested.
   *
   * @returns true when it does
   */
  required(): boolean {
    const { log } = this.deps;
    log.debug("Entering OpenPgpAttestation.required().");
    log.debug("Leaving OpenPgpAttestation.required().");
    return this.deps.config.value('openpgp.requireAttestation') === true;
  }

  /**
   * Decides what the attestation sent with an OpenPGP key says.
   *
   * @param spec - `pem` (the statements and the device's attestation
   *   certificate, in any order; '' for none), `keys`
   *   (`crypto.openpgpPublicKeys()`), `inUse` (the fingerprints of the
   *   keys that sign or are encrypted to) and `provenBy` (the fingerprint of
   *   the key whose possession was proven, which must be attested)
   * @returns `{ ok: true, facts }`, facts null when none was sent; or a
   *   refusal
   */
  async evidenceFor(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OpenPgpAttestation.evidenceFor().");
    const s = spec || {};
    if (!String(s.pem || '').trim()) {
      if (this.required()) {
        log.debug("Leaving OpenPgpAttestation.evidenceFor(). Required.");
        return this.refuse('STS-OPENPGP-0047', 'This realm registers an ' +
          'OpenPGP key only with a YubiKey attestation of it ' +
          '(openpgp.requireAttestation), and none was sent. Send the ' +
          'output of ykman openpgp keys attest for each key.');
      }
      log.debug("Leaving OpenPgpAttestation.evidenceFor(). None.");
      return { ok: true, facts: null };
    }
    const out = await this.verify(s);
    if (out.ok && !out.facts.hardware && this.required()) {
      log.debug("Leaving OpenPgpAttestation.evidenceFor(). In part.");
      return this.refuse('STS-OPENPGP-0047', 'This realm registers an ' +
        'OpenPGP key only when every key of it that signs or is encrypted ' +
        'to is attested (openpgp.requireAttestation), and ' +
        out.facts.missing.join(', ') + ' is not.');
    }
    log.debug("Leaving OpenPgpAttestation.evidenceFor(). ok=" + out.ok);
    return out;
  }

  // The certificates of the block: the statements, told by the key source
  // only a statement carries, and the rest, offered to the path builder.
  private split(pem: string): { statements: Json[]; rest: Json[] } {
    const { log, pki: p, stsCrypto: c } = this.deps;
    log.debug("Entering OpenPgpAttestation.split().");
    const statements: Json[] = [];
    const rest: Json[] = [];
    p.certificateBundle(pem).certificates.slice(0, MAX_BUNDLE + 1).forEach(
      function (one: Json): void {
        const read = p.attestationCertificateFacts(one.der);
        const facts = read
          ? c.yubicoOpenpgpAttestationFacts(read.extensions) : null;
        if (facts && facts.statement) {
          const slot = SLOT_SUBJECT.exec(String(read.subject.CN || ''));
          statements.push({ der: one.der, facts: facts,
                            slot: slot ? slot[1].toUpperCase() : '' });
        } else {
          rest.push(one.der);
        }
      });
    log.debug("Leaving OpenPgpAttestation.split(). " + statements.length);
    return { statements: statements, rest: rest };
  }

  private async verify(s: Json): Promise<Json> {
    const { log, pki: p, stsCrypto: c, trust } = this.deps;
    log.debug("Entering OpenPgpAttestation.verify().");
    const block = this.split(String(s.pem));
    if (!block.statements.length ||
        block.statements.length > MAX_STATEMENTS ||
        block.statements.length + block.rest.length > MAX_BUNDLE) {
      log.debug("Leaving OpenPgpAttestation.verify(). Unreadable.");
      return this.refuse('STS-OPENPGP-0042', 'An OpenPGP attestation is one ' +
        'to ' + MAX_STATEMENTS + ' attestation statements (ykman openpgp ' +
        'keys attest) and the device\'s attestation certificate (ykman ' +
        'openpgp certificates export ATT), as PEM. This holds ' +
        block.statements.length + ' statement(s) and ' + block.rest.length +
        ' other certificate(s).');
    }
    // `openpgp-attestation`'s truststores, or unassigned
    // openpgp.attestationAnchors; empty, the shipped Yubico roots.
    const anchors = p.openpgpAttestationAnchors(
      truststores.configuredPems(USE_CASE).join('\n'));
    const intermediates = block.rest.map(function (d: Buffer): Buffer {
      return Buffer.from(d);
    }).concat(anchors.intermediates.map(function (one: Json): Buffer {
      return one.der;
    }));
    const attested: Json[] = [];
    let device: Json = null;
    let anchor = '';
    for (const one of block.statements) {
      const spki = c.canonicalSpki(p.spkiOf({ der: one.der }));
      // One public key can be in the OpenPGP key twice.
      const matches = (s.keys || []).filter(function (k: Json): boolean {
        return !!spki && !!k.spki && c.bytesEqualConstantTime(spki, k.spki);
      });
      const name = 'The attestation statement' +
        (one.slot ? ' of slot ' + one.slot : '');
      if (!matches.length) {
        log.debug("Leaving OpenPgpAttestation.verify(). Another key.");
        return this.refuse('STS-OPENPGP-0043', name + ' is of a public key ' +
          'that is neither the primary key nor a subkey of the OpenPGP key.');
      }
      if (!anchors.anchors.length) {
        log.debug("Leaving OpenPgpAttestation.verify(). No anchor.");
        return this.refuse('STS-OPENPGP-0044', 'No OpenPGP attestation ' +
          'anchor of this realm could be used.');
      }
      const path = await trust.path(USE_CASE, one.der, intermediates,
        anchors.anchors, { now: this.deps.now() });
      if (!path.ok) {
        log.debug("Leaving OpenPgpAttestation.verify(). " + path.reason);
        return this.refuse('STS-OPENPGP-0044', name + ' does not chain to ' +
          'an OpenPGP attestation anchor of this realm (' + anchors.source +
          '): ' + String(path.reason || 'no path') + '.');
      }
      if (one.facts.keySource !== 'generated') {
        log.debug("Leaving OpenPgpAttestation.verify(). Not generated.");
        return this.refuse('STS-OPENPGP-0045', name + ' does not say that ' +
          'the key was generated on the device (' +
          (one.facts.keySource || 'not stated') + '), so a copy of it may ' +
          'exist elsewhere.');
      }
      if (!one.facts.serial ||
          (device && device.serial !== one.facts.serial)) {
        log.debug("Leaving OpenPgpAttestation.verify(). The serial.");
        return this.refuse('STS-OPENPGP-0046', !one.facts.serial
          ? name + ' names no serial number, so no hardware token can be ' +
            'recorded from it.'
          : 'The attestation statements are of two devices, serial numbers ' +
            device.serial + ' and ' + one.facts.serial + '.');
      }
      const top = path.chain && path.chain.length
        ? path.chain[path.chain.length - 1] : null;
      anchor = String((top && top.x509 && top.x509.subject) || '')
        .replace(/\n/g, ', ') + ' (' + anchors.source + ')';
      device = one.facts;
      matches.forEach(function (match: Json): void {
        if (!attested.some(function (a) {
          return a.fingerprint === match.fingerprint;
        })) {
          attested.push({ fingerprint: match.fingerprint, slot: one.slot,
                          touchPolicy: one.facts.touchPolicy });
        }
      });
    }
    // THE KEY THAT SIGNED THE CHALLENGE MUST BE ON THE DEVICE. An encryption
    // or authentication subkey is bound by the primary's signature alone, so
    // a statement of one says only whose device made that key, not that this
    // person has it.
    if (!s.provenBy || !attested.some(function (a) {
      return a.fingerprint === s.provenBy;
    })) {
      log.debug("Leaving OpenPgpAttestation.verify(). Not the signer.");
      return this.refuse('STS-OPENPGP-0053', 'The attestation does not ' +
        'cover the key that signed the challenge, so it does not show that ' +
        'you have the device. Send the statement of the signing key too ' +
        '(ykman openpgp keys attest sig).');
    }
    const missing = (s.inUse || []).filter(function (f: string): boolean {
      return !attested.some(function (a) {
        return a.fingerprint === f;
      });
    });
    log.debug("Leaving OpenPgpAttestation.verify(). Serial " + device.serial +
              ", " + missing.length + " key(s) not attested.");
    return { ok: true, facts: {
      source: USE_CASE, vendor: 'yubico', serial: device.serial,
      firmware: device.firmware, formFactor: device.formFactorName,
      shape: device.shape, fips: device.fips, cspn: device.cspn,
      attested: attested, missing: missing,
      hardware: (s.inUse || []).length > 0 && !missing.length,
      anchor: anchor,
      verifiedAt: new Date(this.deps.now()).toISOString() } };
  }
}

const slot = new InstanceSlot<OpenPgpAttestation>(
  'common/openpgp_attestation',
  () => new OpenPgpAttestation(OpenPgpAttestation.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * A YubiKey's OpenPGP key attestation (#3148). A library (rule 3).
 * @namespace
 */
export = {
  OpenPgpAttestation: OpenPgpAttestation,
  installInstance: (instance: OpenPgpAttestation): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  required: slot.forward('required'),
  evidenceFor: slot.forward('evidenceFor')
};
