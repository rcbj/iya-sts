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
//   d:<serial>            the DEVICES of one serial number, one for each
//                         spelling of a maker. Matched by maker (or AAGUID),
//                         as the token register matches one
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
// whether a device was stolen is not knowing that it was not. The store is
// STRICT for it (`realms.map()`): an on-demand store otherwise answers a read
// that failed as "absent", which here would let the device in.
//
// **IT IS KEY-RESIDENT, SO "NOT BLOCKED" READS NOTHING.** Every sign-in with
// a passkey, a certificate or a code token asks, and almost every answer is
// no. As `admin_stats.revokedJtis` does, each process holds the key digest
// of every row and no bodies, so no is answered from memory: no read of the
// store holds the event loop, and a store that has stalled stops nobody
// whose device was never reported. Only a key that IS here is read, once in
// each process, and then held. That is why a device is asked for by its
// serial alone, a key, and not through an index. The cost is one digest for
// each row in each process, and the rows grow with reports, not sign-ins. A
// report made in another process is known here when its change is applied,
// as a revocation is: at once with the store's nudge, and otherwise within
// one `persistence.pollInterval` (five seconds, or one on a store that sends
// no nudge). `hardware_tokens.ts`'s entries job retires what a registration
// slipped in before that. **A PROCESS THAT HAS HEARD NOTHING FOR A MINUTE
// REFUSES** (0019) what it would have answered "not blocked"
// (`persistence.globalChangesHeard()`; three polls where that is longer),
// and so does one whose change-log pull is switched off, at once: it cannot
// know. A long pull still applying rows is not that. **IN PRODUCT MODE ONLY**
// (`mode.refusesWhileDeviceReportsUnheard()`, rcbj 2026-12-23): development
// answers from what it holds. A row that cannot be read refuses in both. The
// hardware tokens page says when it is so.
//
// **A KEY BLOCKED BECAUSE NOBODY COULD CHECK** has the reason `unchecked`: a
// certificate was issued, the second question could not be answered, and the
// revocation failed too. Its device was reported by nobody, so revoking the
// certificate lifts it (`releaseUnchecked()`), its expiry does too, since an
// expired certificate's record may be gone and nothing left to revoke, and a
// real report of the key always stands over it.
//
// **TWO NODES' WRITES OF ONE DEVICE ARE MERGED** (`mergeRow`), by the loss
// they are about: `at` is the instant of the loss on the token's record, so
// a release ends the loss it names and never a later one, and a node still
// finishing an old loss does not block again a device released since.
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
import HttpStatus = require('./http_status');
import mode = require('./mode');

type Json = any;

const HELD = 5000;

/** What a report may say happened to a device. */
const REASONS = ['lost', 'stolen'];

/** A key's block that no report made (header). */
const UNCHECKED = 'unchecked';

const blocks = realms.map({
  persist: 'hardware_tokens.blocks',
  onDemand: { maxEntries: HELD, keysResident: true, strict: true },
  // Two nodes' writes of one device (header).
  mergeRow: function (mine: Json, theirs: Json): Json {
    return DeviceBlocks.mergeRow(mine, theirs);
  },
  mergeOnApply: true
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
        const states = row && row.devices
          ? row.devices.map(function (one: Json) {
            return one.vendor + ' ' + one.status;
          }).join(', ') : String((row && row.status) || '?');
        return { key: String(key) + ' (' + states + ')', basis: 'none' };
      });
  }
});

interface DeviceBlocksDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  crypto: typeof stsCrypto;
  now: () => number;
  // Whether another process's report may be missing here.
  behind: () => boolean;
  // Whether that refuses, in this realm's mode.
  refusesUnheard: () => boolean;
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
  static readonly UNCHECKED = UNCHECKED;
  private unread = 0;
  private unreadSaidAt = 0;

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
      behind: function (): boolean {
        return require('../persistence/persistence').globalChangesHeard()
          .behind;
      },
      refusesUnheard: mode.refusesWhileDeviceReportsUnheard,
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
      }).filter((row) => {
        return row && row.status === 'blocked' &&
          !(row.reason === UNCHECKED && row.until &&
            Date.parse(row.until) <= this.deps.now());
      })[0] || null;
      if (!device && !key) {
        // The mode first: development does not ask.
        if ((q.serial || (q.keys || []).length) &&
            this.deps.refusesUnheard() && this.deps.behind()) {
          throw new Error('this process has not heard what the others wrote ' +
                          'for too long');
        }
        log.debug("Leaving DeviceBlocks.refusalFor(). Not blocked.");
        return null;
      }
      if (!device && key.reason === UNCHECKED) {
        const unsure = 'Whether the device this key is on was reported lost ' +
          'could not be checked when its certificate was issued. Ask an ' +
          'administrator to revoke that certificate, then enrol again.';
        log.debug("Leaving DeviceBlocks.refusalFor(). Unchecked.");
        return codes.mark({ ok: false,
                            status: HttpStatus.FORBIDDEN, error: unsure,
                            why: unsure, reason: 'device-unknown',
                            errors: [unsure] }, 'STS-HWTOKEN-0019');
      }
      const why = (device
        ? 'This device was reported ' : 'This key was on a device reported ') +
        String((device || key).reason || 'lost') + ' in this realm, so it ' +
        'cannot be used here. ' + (device
          ? 'If it was found, ask an administrator to unblock it.'
          : 'Use another key.');
      log.debug("Leaving DeviceBlocks.refusalFor(). Blocked.");
      return codes.mark({ ok: false,
                          status: HttpStatus.FORBIDDEN, error: why, why: why,
                          reason: 'device-blocked', errors: [why] },
                        'STS-HWTOKEN-0018');
    } catch (e) {
      this.noteUnread((e && e.message) || e);
      const why = 'Whether this device was reported lost or stolen could ' +
        'not be checked just now. Try again.';
      log.debug("Leaving DeviceBlocks.refusalFor(). Unreadable.");
      return codes.mark({ ok: false,
                          status: HttpStatus.SERVICE_UNAVAILABLE,
                          error: why, why: why,
                          reason: 'device-unknown', errors: [why] },
                        'STS-HWTOKEN-0019');
    }
  }

  // One line a minute, with how many it stands for: every sign-in asks, so a
  // stalled store would write one for each.
  private noteUnread(why: string): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering DeviceBlocks.noteUnread(). " + why);
    this.unread += 1;
    if (this.deps.now() - this.unreadSaidAt >= 60000) {
      log.error(codes.tag('STS-HWTOKEN-0019') + 'device_blocks: whether a ' +
                'device or key is blocked could not be told, so it was ' +
                'refused (' + this.unread + ' since this was last said): ' +
                why);
      this.unread = 0;
      this.unreadSaidAt = this.deps.now();
    }
    log.debug("Leaving DeviceBlocks.noteUnread().");
  }

  /**
   * Whether a refusal is of the DEVICE: it or the key is blocked, or holds
   * another person's credential (#3168), or whether it does could not be
   * told, or its maker has to be named first (#3195). A door that has
   * already written the credential takes it back for any of them.
   *
   * @param refusal - a refusal, or anything else
   * @returns true for one of the five
   */
  static isRefusal(refusal: Json): boolean {
    helpers.log.debug("Entering DeviceBlocks.isRefusal().");
    const code = refusal ? String(errorCodes.codeOf(refusal) || '') : '';
    helpers.log.debug("Leaving DeviceBlocks.isRefusal(). " + code);
    return ['STS-HWTOKEN-0018', 'STS-HWTOKEN-0019', 'STS-HWTOKEN-0026',
            'STS-HWTOKEN-0027', 'STS-HWTOKEN-0029'].indexOf(code) >= 0;
  }

  // The blocked device this question names, by its serial's row.
  private deviceRow(q: BlockQuestion): Json {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.deviceRow().");
    const serial = String(q.serial || '').toLowerCase();
    if (!serial) {
      log.debug("Leaving DeviceBlocks.deviceRow(). No serial.");
      return null;
    }
    const maker = this.deps.makerOf(q.vendor);
    const model = String(q.aaguid || '').toLowerCase();
    const named = /[1-9a-f]/.test(model);
    const row = blocks.get('d:' + serial);
    const out = ((row && row.devices) || []).filter((one: Json) => {
      return one.status === 'blocked' &&
        (one.vendor === q.vendor ||
         (maker && this.deps.makerOf(one.vendor) === maker) ||
         (named && (one.aaguids || []).indexOf(model) >= 0));
    })[0] || null;
    log.debug("Leaving DeviceBlocks.deviceRow(). " + !!out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE TWO WRITES, both the token register's acts.
  // -------------------------------------------------------------------------
  /**
   * Blocks a device and the keys that were on it.
   *
   * @param spec - `{ vendor?, serial?, aaguids?, keys?, reason, at? }`; with
   *   no serial only the keys are blocked; `at` is the instant of the loss,
   *   now when it is not given. `UNCHECKED` is a reason for keys alone, and
   *   `until` is when such a block ends by itself
   */
  block(spec: Json): void {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.block().");
    const s = spec || {};
    const at = String(s.at || '') || new Date(this.deps.now()).toISOString();
    const reason = REASONS.concat(UNCHECKED).indexOf(String(s.reason)) >= 0
      ? String(s.reason) : 'lost';
    if (s.serial) {
      this.writeDevices(String(s.serial), [{
        vendor: String(s.vendor || ''),
        aaguids: (s.aaguids || []).map(function (one: unknown) {
          return String(one).toLowerCase();
        }), reason: reason, status: 'blocked', at: at }]);
    }
    (s.keys || []).forEach((one: string) => {
      this.writeKey(one, Object.assign({ reason: reason, status: 'blocked',
        at: at }, reason === UNCHECKED && s.until
        ? { until: String(s.until) } : {}));
    });
    log.debug("Leaving DeviceBlocks.block(). " + (s.keys || []).length +
              " key(s).");
  }

  /**
   * Lifts what blocked a key because nobody could check it: its certificate
   * is revoked. A key a report blocked stays blocked.
   *
   * @param keys - the key's identities
   */
  releaseUnchecked(keys: string[]): void {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.releaseUnchecked().");
    (keys || []).forEach((one) => {
      const row = blocks.get('k:' + one);
      if (row && row.reason === UNCHECKED && row.status === 'blocked') {
        this.writeKey(one, Object.assign({}, row, { status: 'released',
          releasedAt: new Date(this.deps.now()).toISOString() }));
      }
    });
    log.debug("Leaving DeviceBlocks.releaseUnchecked().");
  }

  // One key's row, merged with the one there, as a device's is.
  private writeKey(key: string, row: Json): void {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.writeKey().");
    let held: Json = null;
    try {
      held = blocks.get('k:' + key) || null;
    } catch (e) {
      log.debug("Caught in DeviceBlocks.writeKey(): " +
                ((e && e.message) || e));
      held = blocks.peek('k:' + key) || null;
    }
    blocks.set('k:' + key, DeviceBlocks.mergeRow(row, held));
    log.debug("Leaving DeviceBlocks.writeKey().");
  }

  // One serial's row, merged with the one there. A store that cannot be read
  // does not stop a REPORT: its row is merged where it is written.
  private writeDevices(serial: string, devices: Json[]): void {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.writeDevices().");
    // Without its case (#3195), as the token register compares one.
    const key = 'd:' + serial.toLowerCase();
    const row = { serial: serial.toLowerCase(), devices: devices };
    let held: Json = null;
    try {
      held = blocks.get(key) || null;
    } catch (e) {
      log.debug("Caught in DeviceBlocks.writeDevices(): " +
                ((e && e.message) || e));
      held = blocks.peek(key) || null;
    }
    blocks.set(key, DeviceBlocks.mergeRow(row, held));
    log.debug("Leaving DeviceBlocks.writeDevices().");
  }

  // HOT PATH: every row a flush writes, so no Entering/Leaving pair.
  /**
   * Merges two writes of one row (the store's `mergeRow`). The later loss
   * stands; of one loss, its release does. Pure, and the same whichever side
   * is `mine`.
   *
   * @param mine - one row
   * @param theirs - the other
   * @returns the row both become
   */
  static mergeRow(mine: Json, theirs: Json): Json {
    if (!mine || !theirs) {
      return mine || theirs;
    }
    const rank = function (row: Json): string {
      // A report stands over a block nobody reported, whichever is later.
      return (row.reason === UNCHECKED ? '0' : '1') +
        String(row.at || '') + (row.status === 'released' ? '1' : '0') +
        String(row.releasedAt || '') + String(row.reason || '');
    };
    if (!mine.devices || !theirs.devices) {
      return rank(mine) >= rank(theirs) ? mine : theirs;
    }
    const byVendor = new Map<string, Json>();
    mine.devices.concat(theirs.devices).forEach(function (one: Json) {
      const held = byVendor.get(one.vendor);
      const later = !held || rank(one) >= rank(held) ? one : held;
      byVendor.set(one.vendor, Object.assign({}, later, {
        aaguids: Array.from(new Set((one.aaguids || [])
          .concat((held && held.aaguids) || []))).sort() }));
    });
    return { serial: mine.serial,
             devices: Array.from(byVendor.keys()).sort()
               .map(function (vendor) {
                 return byVendor.get(vendor);
               }) };
  }

  /**
   * Releases a device, and none of the keys that were on it.
   *
   * @param vendor - the vendor it was blocked under
   * @param serial - its serial
   * @param at - the instant of the loss being released: a row is written for
   *   it even where the device has none, so a node still blocking for that
   *   loss does not bring it back
   * @returns true when it was blocked
   */
  release(vendor: string, serial: string, at?: string): boolean {
    const { log } = this.deps;
    log.debug("Entering DeviceBlocks.release().");
    // EVERY ROW THE REFUSAL WOULD MATCH, by the same rule (`deviceRow()`):
    // one device may be blocked under two spellings of its maker, where an
    // earlier release filed its credentials as two records (#3146), and
    // releasing one of them would leave it refused.
    const maker = this.deps.makerOf(vendor);
    const now = new Date(this.deps.now()).toISOString();
    const row = blocks.get('d:' + serial.toLowerCase());
    const freed: Json[] = ((row && row.devices) || []).filter((one: Json) => {
      // Not one blocked for a LATER loss, which this release is not about.
      return one.status === 'blocked' &&
        (!at || String(one.at || '') <= at) &&
        (one.vendor === vendor ||
         (maker && this.deps.makerOf(one.vendor) === maker));
    }).map(function (one: Json): Json {
      return Object.assign({}, one, { status: 'released', releasedAt: now });
    });
    const released = freed.length;
    if (at) {
      freed.push({ vendor: vendor, aaguids: [], reason: 'lost',
                   status: 'released', at: at, releasedAt: now });
    }
    if (freed.length) {
      this.writeDevices(serial, freed);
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
  release: slot.forward('release'),
  releaseUnchecked: slot.forward('releaseUnchecked')
};
