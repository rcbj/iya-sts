// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: device_blocks.ts
//
// ===========================================================================
// THE DEVICES AND KEYS A REALM REFUSES (#3147, rcbj 2026-12-22).
//
// "A record must be maintained that can be used to prevent use of that
// device (and any key or application functionality) with it again for that
// realm." A hardware token reported lost or stolen is written here BEFORE
// its credentials are retired, and every door that registers a credential
// or accepts one at a sign-in asks here first.
//
// Two kinds of row:
//
//   d:<vendor>/<serial>   the DEVICE. Matched by serial and maker (or
//                         AAGUID), as the token register matches one
//                         (`hardware_tokens.HardwareTokens.makerOf()`).
//   k:<identity>          a KEY that was on it, so the same key is refused
//                         wherever it is offered, with or without evidence
//                         of the device: `fido:<credential id>`,
//                         `spki:<sha256 hex>` (a certificate's key, and the
//                         same key offered to the SSH CA), `ssh:<SHA-256
//                         fingerprint>` and `openpgp:<fingerprint>`.
//
// **A SHARED SECRET HAS NO KEY ROW** (HOTP, TOTP, Yubico OTP): the seed of a
// vendor's token cannot be changed, so a key row would keep a recovered
// token useless after it was unblocked. Its device row refuses it while it
// is missing, and the credential itself is off its holder's entry.
//
// **UNBLOCKING RELEASES THE DEVICE AND NEVER ITS KEYS.** An administrator
// lets a recovered device back; the keys that were on it may have been used
// by whoever had it, so they stay refused and the person makes new ones.
// The device row is kept, marked `released`.
//
// **WHY A STORE BESIDE THE TOKEN REGISTER.** The register is cell tier and
// follows the holder's entry: a row goes when the last person on it goes.
// A refusal has to outlive the person, hold in every cell, and cover a key
// with no token record at all (a passkey on a device that gave no serial).
// So this one is GLOBAL (`persistence/tiers.js`) and **names no person**:
// who reported the device and who released it are on the register's record
// and the audit row.
//
// **IT IS NEVER EJECTED BY AGE**: a refusal that lapsed would let the device
// back in with nobody deciding so. It grows by one row per report and one
// per credential on the device, each behind a signed-in act. Like every
// minted store, development mode does not keep it across a restart.
//
// **A STORE THAT CANNOT BE READ REFUSES** (STS-HWTOKEN-0019): not knowing
// whether a device was stolen is not knowing that it was not.
//
// A LIBRARY (rule 3): no route. The token register is reached lazily, since
// it requires this file.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import cacheRegistry = require('./cache_registry');
import stsCrypto = require('./crypto');

type Json = any;

const HELD = 5000;

/** What a report may say happened to a device. */
const REASONS = ['lost', 'stolen'];

const blocks = realms.map({
  persist: 'hardware_tokens.blocks',
  onDemand: { maxEntries: HELD },
  // A hot path (every row a flush writes): no Entering/Leaving pair.
  indexBy: function (row: Json): string[] {
    return row && row.serial ? ['s:' + String(row.serial)] : [];
  },
  sortBy: function (row: Json): number | null {
    const at = row ? Date.parse(String(row.at || '')) : NaN;
    return at > 0 ? at : null;
  }
});

cacheRegistry.register({
  name: 'hardware_tokens.blocks',
  title: 'Blocked devices and keys',
  description: 'The hardware tokens reported lost or stolen in this realm ' +
    'and the keys that were on them, refused at every registration and ' +
    'sign-in. A row names no person and holds no secret.',
  owner: 'common/device_blocks.ts',
  scope: 'realm',
  kind: 'cache',
  persisted: true,
  settings: [],
  maxEntries: function (): number {
    return HELD;
  },
  bound: 'Enforced: the rows a process holds are a cache of 5,000 per ' +
    'realm, the oldest dropped and read from the store again when next ' +
    'asked.',
  lifetime: function (): string {
    return 'Kept: a device until an administrator unblocks it, a key for ' +
           'good.';
  },
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, blocks,
      function (row: Json, key: unknown): object {
        return { key: String(key) + ' (' + String((row && row.status) ||
                      '?') + ')', basis: 'none' };
      });
  }
});

interface DeviceBlocksDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  crypto: typeof stsCrypto;
  now: () => number;
  // `hardware_tokens.HardwareTokens`, for its maker comparison.
  makerOf: (vendor: unknown) => string;
}

/** What a door knows of the credential it is about to take. */
interface BlockQuestion {
  vendor?: string;
  serial?: string;
  aaguid?: string;
  keys?: string[];
}

/**
 * The devices and keys a realm refuses (#3147).
 */
class DeviceBlocks {
  static readonly REASONS = REASONS;

  /**
   * Builds the register over its dependencies.
   *
   * @param deps - the modules it reads through
   */
  constructor(private readonly deps: DeviceBlocksDeps) {
    deps.log.debug("Entering DeviceBlocks.constructor().");
    deps.log.debug("Leaving DeviceBlocks.constructor().");
  }

  /**
   * The dependencies the service uses.
   *
   * @returns the dependencies
   */
  static defaultDeps(): DeviceBlocksDeps {
    helpers.log.debug("Entering DeviceBlocks.defaultDeps().");
    helpers.log.debug("Leaving DeviceBlocks.defaultDeps().");
    return {
      log: helpers.log, errorCodes: errorCodes, crypto: stsCrypto,
      now: Date.now,
      makerOf: function (vendor: unknown): string {
        return require('./hardware_tokens').HardwareTokens.makerOf(vendor);
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE IDENTITIES OF A KEY (header). Each answers [] for nothing usable, so
  // a caller concatenates what it knows.
  // -------------------------------------------------------------------------
  /**
   * A FIDO credential's identity.
   *
   * @param credentialId - the credential id, base64url
   * @returns the identities
   */
  static fidoKeys(credentialId: unknown): string[] {
    helpers.log.debug("Entering DeviceBlocks.fidoKeys().");
    const id = String(credentialId || '');
    helpers.log.debug("Leaving DeviceBlocks.fidoKeys().");
    return id ? ['fido:' + id] : [];
  }

  /**
   * A public key's identity, from its SubjectPublicKeyInfo.
   *
   * @param key - an SPKI PEM, or a node KeyObject
   * @returns the identities
   */
  static spkiKeys(key: Json): string[] {
    helpers.log.debug("Entering DeviceBlocks.spkiKeys().");
    let der: Buffer | null = null;
    try {
      der = key ? Buffer.from(stsCrypto.exportSpkiDer(
        stsCrypto.publicKeyOf(key))) : null;
    } catch (e) {
      helpers.log.debug("Caught in DeviceBlocks.spkiKeys(): " +
                        ((e && e.message) || e));
      // A key with no SubjectPublicKeyInfo form is named by its other
      // identities.
      der = null;
    }
    const out = der && der.length
      ? ['spki:' + stsCrypto.digest('sha256', der, 'hex')] : [];
    helpers.log.debug("Leaving DeviceBlocks.spkiKeys(). " + out.length);
    return out;
  }

  /**
   * A certificate's key's identity.
   *
   * @param certificate - the certificate, PEM or DER
   * @returns the identities
   */
  static certificateKeys(certificate: Json): string[] {
    helpers.log.debug("Entering DeviceBlocks.certificateKeys().");
    let out: string[] = [];
    try {
      out = certificate ? DeviceBlocks.spkiKeys(
        stsCrypto.parseCertificate(certificate).publicKey) : [];
    } catch (e) {
      helpers.log.debug("Caught in DeviceBlocks.certificateKeys(): " +
                        ((e && e.message) || e));
      out = [];
    }
    helpers.log.debug("Leaving DeviceBlocks.certificateKeys().");
    return out;
  }

  /**
   * An SSH key's identity by its fingerprint.
   *
   * @param fingerprint - `SHA256:<base64>`, or without the prefix
   * @returns the identities
   */
  static sshKeys(fingerprint: unknown): string[] {
    helpers.log.debug("Entering DeviceBlocks.sshKeys().");
    const print = String(fingerprint || '').replace(/^SHA256:/i, '')
      .replace(/=+$/, '');
    helpers.log.debug("Leaving DeviceBlocks.sshKeys().");
    return print ? ['ssh:' + print] : [];
  }

  /**
   * An OpenPGP key's identities: its fingerprint and its subkeys'.
   *
   * @param fingerprints - the fingerprints, hex
   * @returns the identities
   */
  static openpgpKeys(fingerprints: unknown[]): string[] {
    helpers.log.debug("Entering DeviceBlocks.openpgpKeys().");
    const out = (fingerprints || []).map(function (one) {
      return String(one || '').replace(/[^0-9a-f]/gi, '').toLowerCase();
    }).filter(Boolean).map(function (one) {
      return 'openpgp:' + one;
    });
    helpers.log.debug("Leaving DeviceBlocks.openpgpKeys().");
    return Array.from(new Set(out));
  }

  // -------------------------------------------------------------------------
  // THE QUESTION every door asks.
  // -------------------------------------------------------------------------
  /**
   * Why this realm refuses a device or key, or null when it does not.
   *
   * @param question - what the door knows: the attested device, and the
   *   identities of the key
   * @returns a refusal marked with its code, or null
   */
  refusalFor(question: BlockQuestion): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering DeviceBlocks.refusalFor().");
    const q = question || {};
    try {
      const device = this.deviceRow(q);
      const key = device ? null : (q.keys || []).map(function (one) {
        return blocks.get('k:' + one);
      }).filter(Boolean)[0] || null;
      if (!device && !key) {
        log.debug("Leaving DeviceBlocks.refusalFor(). Not blocked.");
        return null;
      }
      const why = (device
        ? 'This device was reported ' : 'This key was on a device reported ') +
        String((device || key).reason || 'lost') + ' in this realm, so it ' +
        'cannot be used here. ' + (device
          ? 'If it was found, ask an administrator to unblock it.'
          : 'Use another key.');
      log.debug("Leaving DeviceBlocks.refusalFor(). Blocked.");
      return codes.mark({ ok: false, status: 403, error: why, why: why,
                          reason: 'device-blocked', errors: [why] },
                        'STS-HWTOKEN-0018');
    } catch (e) {
      log.error(codes.tag('STS-HWTOKEN-0019') + 'device_blocks: whether a ' +
                'device or key is blocked could not be read, so it was ' +
                'refused: ' + ((e && e.message) || e));
      const why = 'Whether this device was reported lost or stolen could ' +
        'not be checked just now. Try again.';
      log.debug("Leaving DeviceBlocks.refusalFor(). Unreadable.");
      return codes.mark({ ok: false, status: 503, error: why, why: why,
                          reason: 'device-unknown', errors: [why] },
                        'STS-HWTOKEN-0019');
    }
  }

  // The blocked device this question names, by one indexed question.
  private deviceRow(q: BlockQuestion): Json {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.deviceRow().");
    const serial = String(q.serial || '');
    if (!serial) {
      log.debug("Leaving DeviceBlocks.deviceRow(). No serial.");
      return null;
    }
    const maker = this.deps.makerOf(q.vendor);
    const model = String(q.aaguid || '').toLowerCase();
    const named = /[1-9a-f]/.test(model);
    let out: Json = null;
    for (const key of blocks.lookup('s:' + serial)) {
      const row = blocks.get(key);
      if (row && row.status === 'blocked' && String(row.serial) === serial &&
          (row.vendor === q.vendor ||
           (maker && this.deps.makerOf(row.vendor) === maker) ||
           (named && (row.aaguids || []).indexOf(model) >= 0))) {
        out = row;
        break;
      }
    }
    log.debug("Leaving DeviceBlocks.deviceRow(). " + !!out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE TWO WRITES, both the token register's acts.
  // -------------------------------------------------------------------------
  /**
   * Blocks a device and the keys that were on it.
   *
   * @param spec - `{ vendor?, serial?, aaguids?, keys?, reason }`; with no
   *   serial only the keys are blocked
   */
  block(spec: Json): void {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.block().");
    const s = spec || {};
    const at = new Date(this.deps.now()).toISOString();
    const reason = REASONS.indexOf(String(s.reason)) >= 0
      ? String(s.reason) : 'lost';
    if (s.serial) {
      blocks.set('d:' + s.vendor + '/' + s.serial, {
        vendor: String(s.vendor || ''), serial: String(s.serial),
        aaguids: (s.aaguids || []).map(function (one: unknown) {
          return String(one).toLowerCase();
        }), reason: reason, status: 'blocked', at: at });
    }
    (s.keys || []).forEach(function (one: string) {
      blocks.set('k:' + one, { reason: reason, status: 'blocked', at: at });
    });
    log.debug("Leaving DeviceBlocks.block(). " + (s.keys || []).length +
              " key(s).");
  }

  /**
   * Releases a device, and none of the keys that were on it.
   *
   * @param vendor - the vendor it was blocked under
   * @param serial - its serial
   * @returns true when it was blocked
   */
  release(vendor: string, serial: string): boolean {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.release().");
    // EVERY ROW THE REFUSAL WOULD MATCH, by the same rule (`deviceRow()`):
    // one device may be blocked under two spellings of its maker, where an
    // earlier release filed its credentials as two records (#3146), and
    // releasing one of them would leave it refused.
    const maker = this.deps.makerOf(vendor);
    let released = 0;
    for (const key of blocks.lookup('s:' + serial)) {
      const row = blocks.get(key);
      if (row && row.status === 'blocked' && String(row.serial) === serial &&
          (row.vendor === vendor ||
           (maker && this.deps.makerOf(row.vendor) === maker))) {
        blocks.set(key, Object.assign({}, row, { status: 'released',
          releasedAt: new Date(this.deps.now()).toISOString() }));
        released += 1;
      }
    }
    log.debug("Leaving DeviceBlocks.release(). " + released);
    return released > 0;
  }
}

const slot = new InstanceSlot<DeviceBlocks>(
  'common/device_blocks',
  () => new DeviceBlocks(DeviceBlocks.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The devices and keys a realm refuses (#3147). A library (rule 3).
 * @namespace
 */
export = {
  DeviceBlocks: DeviceBlocks,
  installInstance: (instance: DeviceBlocks): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  refusalFor: slot.forward('refusalFor'),
  block: slot.forward('block'),
  release: slot.forward('release')
};
