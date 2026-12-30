// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: hardware_tokens.ts
//
// ===========================================================================
// THE HARDWARE TOKEN REGISTER (#1955 P1, design X1, X2 and X3).
//
// One physical token — a YubiKey, a smart card — holds several credentials:
// FIDO credentials, PIV certificates, and in later phases a Yubico OTP
// public id, OATH secrets, SSH and OpenPGP keys. This register keeps ONE
// RECORD PER TOKEN in a realm, keyed by (vendor, serial):
//
//   { vendor, serial, model, firmware, formFactor,
//     holder         the entryUUID of the person who holds it,
//     credentials:   [{ kind, ref, holder, family?, label?, algorithm?,
//                       addedAt, evidence }],
//     evidence:      [{ source, at, format?, aaguid?, keyId?, detail? }],
//     status:        'active' | 'lost',
//     lost:          { at, by, via, retired: [...] } | null,
//     registeredAt, updatedAt }
//
// **A SERIAL IS RECORDED ONLY FROM ATTESTATION.** The one writer,
// `recordAttested()`, takes an evidence SOURCE from a closed list
// (`EVIDENCE_SOURCES`): today the FIDO enterprise attestation serial (#532,
// `pki.attestationDeviceSerial()`, read by `authn/webauthn_attestation.ts`
// only for an enterprise request), and the PIV attestation and an
// administrator's vendor import that P2 and P4 add. No door takes a serial
// from a request body: a self-declared serial would let anybody claim
// somebody else's key, and every later rule (X3, X4) reads this register as
// evidence.
//
// **WHY A REGISTER OF ITS OWN AND NOT THE DEVICE REGISTER (#164).** The
// design said "extends the device register"; the code says otherwise, and
// the code is right. A device here is the computer or phone a person signs
// in FROM: `device_enrolment.ts` refuses to link a roaming authenticator
// ("it is carried between devices and identifies none of them",
// STS-DEVICE-0022), and everything that reads the device register reads it
// that way — device recognition puts `registeredDevice` on every sign-in
// event whose credential a device holds, the compliant-device acr and the
// `DEVICE.*` XACML attributes are met by a recognised device, risk scoring
// asks `holdsAny()`, `devices.maxPerPerson` evicts a person's least
// recently used device at a Native SSO sign-in, and a compromise ends the
// sessions the device's keys authenticated. A YubiKey filed there would
// make every sign-in with it "from a registered device" and could be
// evicted by a phone's sign-in. So a token is a sibling register, and the
// two meet where they should: the console draws both under Directory, and
// the device page's word for a security key ("security key (Security Key
// NFC by Yubico)", `credentials.keyKind()`) is the model this register
// records.
//
// **WHERE IT IS KEPT.** A per-realm store at its declaration
// (`realms.map()`, `persist: 'hardware_tokens.register'`), cell tier
// (`persistence/tiers.js`: a token is somebody's), sealed in `sts_minted`
// like every other minted row, ON DEMAND (#820) with an index: by holder
// (`h:`), by serial (`s:`) and by credential (`c:<kind>:<ref>`), rewritten
// on every `set()` (the upsert replaces a row's index rows), so a person's
// tokens and a credential's token are one indexed question, never a walk. No
// table is added, so no schema version and no upgrade script. **Like every
// minted store it is not kept across a restart in DEVELOPMENT mode**
// (`persistence/CLAUDE.md`), where the certificate authorities are not
// either; in product mode it is.
//
// **THE BOUND** is the credentials it indexes: a record exists only with a
// credential on it, and a person's FIDO credentials are capped by
// `webauthn.maxKeysPerPerson` at the one writer (`credentials.addKey()`),
// so this register cannot grow faster than the keys it describes. A token
// holds at most MAX_CREDENTIALS credentials and MAX_EVIDENCE evidence rows,
// the oldest dropped at the insert.
//
// **A LOST OR STOLEN DEVICE IS REFUSED IN ITS REALM (#3147, rcbj
// 2026-12-22).** `markLost()` writes the device and every key on it to
// `device_blocks.ts`, whose header says who asks it, before anything else;
// `unblock()` is an administrator's, with a reason, and releases the device
// and none of its keys. A report retires every holder's credentials.
//
// **ONE PERSON PER DEVICE, IN PRODUCT (#3168, rcbj 2026-12-23).** A device
// that holds one person's credential is refused to anybody else, unless the
// realm's default passkey policy says `allowSharedDevices`. People who
// already share one keep it, and may add to it.
//
// A CREDENTIAL HOLDS THE DEVICE ONLY WHILE ITS HOLDER STILL HAS IT
// (`stillHeld()`): the person's entry is asked, and then the kind
// (`Retirer.holds`), because only a removed passkey leaves this record by
// itself. So a device can be HANDED ON once its last holder has nothing on
// it or is deleted: it is the next person's, the former one's credentials
// leave the record, and their keys stay as `formerKeys`, blocked with the
// device if it is reported. What cannot be read counts as held, and a node
// whose directory is behind (`caughtUp()`) refuses: there, a credential just
// registered on another node looks removed. An SSH key
// counts until its holder is deleted: its certificates last minutes and the
// next is issued to the same key.
//
// Two people registering at once on two nodes would each find
// it free, so every door records through `underDevice()`: a claim on the
// serial, the others' writes read, the act, its commit, the claim back
// (`holder_lock.js`). The refusal says somebody holds it and never who.
//
// **THE LOST-KEY ACT (X2) IS A DISPATCH BY CREDENTIAL KIND.** `markLost()`
// then marks the token lost (so a sign-in racing it already finds the
// token lost — `evidenceFor()` answers nothing for a lost token) and then
// hands each credential to the RETIRER registered for its kind. Two are
// built in, reached lazily so this file closes no cycle:
//
//   * `fido`: the credential is REMOVED from the person's entry
//     (`credentials.removeKey(..., { lost: true })`), a CAEP
//     credential-change `delete` is sent, and the sessions it signed in
//     end. Removed rather than "disabled": no sign-in door reads a disabled
//     mark on a key (`attestationAtSignIn()`, the passkey step, the
//     usernameless ceremony, the device link and step-up all look the key
//     up and use it), so a mark would be a promise kept by some doors;
//     a removed key is refused by every one. `{ lost: true }` passes the
//     last-way-in guard: a lost key is
//     not a way in for its holder and is one for whoever found it.
//   * `x509`: the certificate is revoked for keyCompromise through
//     `cert_enrollment.revokeEnrolled()`, the existing path, which updates
//     the CRL and OCSP, stamps the entry's record and sends CAEP's
//     certificate credential-change and RISC's credential-compromise.
//
// **`registerRetirer(kind, retirer)` IS A HOOK, ARGUED UNDER RULE 3e.**
// Later phases' modules (HOTP and PSKC, Yubico OTP, the SSH CA, OpenPGP)
// each RECORD their credentials here, so each requires this file; this file
// requiring them back to retire their credentials would close a cycle every
// time, and the other way round — each phase editing `markLost()` to call
// its module lazily — is a dispatch written as a chain of ifs that a new
// kind can be missing from with nothing failing. The hook is validated
// WHOLE (`retire` a function, `label` a string, a kind from `CREDENTIAL_
// KINDS`), and a credential of a kind with no retirer is NOT silently
// skipped: it is reported as not retired (STS-HWTOKEN-0009) on the answer
// and the audit row, so the page says which credential is still live.
//
// **X3: WHAT A CERTIFICATE SIGN-IN MAY CLAIM.** `evidenceFor('x509', serial)`
// answers whether an active token's attestation evidence covers the key
// (`hardware`) and whether that evidence says the key is on a smart card
// (`smartCard`, which earns RFC 8176 `sc`). PKINIT and the two certificate
// sign-in doors ask it. The old PKINIT inference (smart-card-logon EKU and a
// key this service did not generate) stays as the realm setting
// `hardwareTokens.hardwareClaims`: `inference` (the default, the behaviour
// before #1955, with evidence ADDED) or `evidence` (only recorded evidence
// earns `hwk` and `pkinit-hardware`). The default is still `inference` for
// every kind, PIV included: P2 added the evidence PIV earns, and did not
// switch a realm's setting. A realm that wants only evidence sets
// `evidence`, and then a WebAuthn assertion earns `hwk` too only from a
// trusted attestation of its key (`fidoAmr()`), `swk` otherwise.
//
// **A CERTIFICATE IS FILED BY ITS SHA-256 THUMBPRINT** (`sha256:<hex>`,
// since the #1955 review), with its serial beside it, and the person asking
// must be the credential's holder (`certificateEvidence()`). A serial is
// unique per issuer only, so a certificate an outside CA issued with the
// same serial as an attested one earned that one's `hwk` and `sc`. Rows
// filed by serial before the review are still read: a serial match counts
// only when the enrolled record's thumbprint is the presented
// certificate's. A slot 9e (Card Authentication) key's credential is no
// evidence at all: it works without a PIN.
//
// A LIBRARY (rule 3): it registers no route. It requires `realms`, `config`,
// `audit`, `error_codes` and `helpers`; `credentials`, `cert_enrollment`,
// `ssf/account_signals` and `logout/logout` are reached at the moment of
// use.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import realms = require('./realms');
import config = require('./config');
import audit = require('./audit');
import errorCodes = require('./error_codes');
import cacheRegistry = require('./cache_registry');
import stsCrypto = require('./crypto');

type Json = any;

/**
 * The kinds of credential a token record lists. `fido` and `x509` are
 * recorded since #1955 P1; `hotp` and `totp` since P4 (an OATH token an
 * administrator imported from its vendor's PSKC file, `common/oath_tokens.ts`,
 * which registers both retirers); `yubico-otp` (P5), `ssh` (P3) and
 * `openpgp` (P6) are reserved for the phases that add them, each with its
 * own retirer (`registerRetirer()`).
 */
const CREDENTIAL_KINDS = ['fido', 'x509', 'hotp', 'totp', 'yubico-otp',
                          'ssh', 'openpgp'];

/**
 * Where a serial may come from: the FIDO enterprise attestation (#532), a
 * PIV key attestation (P2), an administrator's vendor import, since P4
 * `pskc-import` (an OATH token's serial from the DeviceInfo of its vendor's
 * RFC 6030 seed file, recorded when the token is assigned or claimed),
 * since P5 `yubiotp-import` (a YubiKey OTP serial from an administrator's
 * CSV, recorded when the token is assigned or claimed), and since P3
 * `ssh-security-key-attestation` (the serial an OpenSSH security key's
 * attestation names when an SSH user certificate is issued for it). A
 * secret enrolled from the portal names no attested serial and is never
 * recorded. A secret enrolled from a QR code names no serial and is never
 * recorded. Nothing else records a serial.
 */
const EVIDENCE_SOURCES = ['fido-enterprise-attestation', 'piv-attestation',
                          'vendor-import', 'pskc-import', 'yubiotp-import',
                          'ssh-security-key-attestation',
                          'openpgp-attestation'];

/** A token's status: `active` or `lost`. */
const STATUSES = ['active', 'lost'];

/** What `hardwareTokens.hardwareClaims` may be. */
const HARDWARE_CLAIMS = ['inference', 'evidence'];

/**
 * Trailing words of a company's name that say its legal form. Never a word
 * that is part of what it is called ("Technologies"): without it, two
 * companies become one.
 */
const LEGAL_FORMS = ['inc', 'incorporated', 'ltd', 'limited', 'co',
                     'company', 'corp', 'corporation', 'llc', 'plc',
                     'gmbh', 'ag', 'ab', 'oy', 'sa', 'sas', 'srl', 'spa',
                     'bv', 'nv'];

/** How a token is physically made, where its evidence says. */
const FORM_FACTORS = ['', 'usb-a', 'usb-c', 'nfc', 'lightning', 'smart-card',
                      'other'];

import CommonProperties = require('./properties');
const MAX_CREDENTIALS = CommonProperties.MAX_CREDENTIALS;
const MAX_EVIDENCE = CommonProperties.MAX_EVIDENCE;
const MIN_MAKER_LENGTH = CommonProperties.MIN_MAKER_LENGTH;
const LOSS_SETTLE_MS = CommonProperties.LOSS_SETTLE_MS;
const MAX_TEXT = 128;
// The maker of an import that named none (#3195).
const NO_MAKER = 'unknown';
// The most rows one console page asks for; the newest-rows question the
// on-demand store answers is capped at a thousand (`minted.newest`).
const MAX_PAGE = CommonProperties.MAX_PAGE;
const NEWEST_CAP = CommonProperties.NEWEST_CAP;

// ---------------------------------------------------------------------------
// THE REGISTER, per realm at its declaration. On demand (#820): a process
// holds the tokens it was asked about, and finds a person's or a
// credential's through the index. `indexBy` and `sortBy` run on every row a
// flush writes, so neither has an Entering/Leaving pair (a hot path).
// ---------------------------------------------------------------------------
const register = realms.map({
  persist: 'hardware_tokens.register',
  onDemand: { maxEntries: 5000 },
  // Two nodes' writes of one token, merged (#3146).
  mergeRow: function (mine: Json, theirs: Json): Json {
    return HardwareTokens.mergeRecord(mine, theirs);
  },
  mergeOnApply: true,
  indexBy: function (record: Json): string[] {
    const out: string[] = [];
    if (!record) {
      return out;
    }
    if (record.holder) {
      out.push('h:' + String(record.holder));
    }
    if (record.serial) {
      // Without case (#3195), and as written for a node of an earlier
      // release.
      const serial = String(record.serial);
      out.push('s:' + serial.toLowerCase());
      if (serial !== serial.toLowerCase()) {
        out.push('s:' + serial);
      }
    }
    // The keys of the records merged into this one, and whether it may be a
    // device that has another (#3195).
    (record.mergedKeys || []).forEach(function (one: unknown) {
      out.push('m:' + String(one));
    });
    const twins = record.twins && record.twins.state;
    if (twins) {
      out.push(twins === 'check' ? TWIN_CHECK_INDEX : TWIN_INDEX);
    }
    (record.credentials || []).forEach(function (c: Json) {
      if (c && c.kind && c.ref) {
        out.push('c:' + String(c.kind) + ':' + String(c.ref));
      }
      if (c && c.holder && c.holder !== record.holder) {
        out.push('h:' + String(c.holder));
      }
    });
    // A row whose holders' entries were not written (#2051).
    // Or one reported lost with a credential nothing has retired (#3146).
    if (record.entrySync === 'pending' ||
        HardwareTokens.unsettled(record).length) {
      out.push('e:pending');
    }
    // One several people hold, for the administrator's list (#3168).
    if (HardwareTokens.holdersOf(record).length > 1) {
      out.push(SHARED_INDEX);
    }
    return out;
  },
  sortBy: function (record: Json): number | null {
    const at = record ? Date.parse(String(record.registeredAt || '')) : NaN;
    return at > 0 ? at : null;
  }
});

const SHARED_INDEX = 'x:shared';
// Rows to be asked whether their device has another record, and the ones
// that may have (#3195).
const TWIN_CHECK_INDEX = 'x:twin-check';
const TWIN_INDEX = 'x:twin';
// HOW FAR `blockOldLosses()` HAS READ THE REGISTER, a row a pass, `progress`
// (the losses) and `shared`: `{ cursor, done, at }`. Cell tier, as the
// register is.
const oldLosses = realms.map({ persist: 'hardware_tokens.oldLosses' });

cacheRegistry.register({
  name: 'hardware_tokens.register',
  title: 'Hardware token register',
  description: 'One row per physical hardware token (a YubiKey, a smart ' +
    'card) in this realm, keyed by vendor and serial: who holds it, its ' +
    'model and the credentials on it. A serial is recorded only from ' +
    'attestation. Never a secret.',
  owner: 'common/hardware_tokens.ts',
  scope: 'realm',
  kind: 'cache',
  persisted: true,
  settings: [],
  maxEntries: function (): number {
    return 5000;
  },
  bound: 'Enforced: the rows a process holds are a cache of 5,000 per ' +
    'realm, the oldest dropped and read from the store again when next ' +
    'asked; the register itself is bounded by the credentials it lists ' +
    '(webauthn.maxKeysPerPerson for FIDO).',
  lifetime: function (): string {
    return 'Until the token is removed; a lost token is kept, marked lost.';
  },
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, register,
      function (row: Json, key: unknown): object {
        return { key: String(key) + ' (' + String((row && row.status) ||
                      '?') + ')', basis: 'none' };
      });
  }
});

interface TokenCredential {
  kind: string;
  ref: string;
  holder: string;
  family?: string;
  label?: string;
  // The signature algorithm the door named (an ML-DSA passkey's COSE
  // name). Absent when the door did not name one.
  algorithm?: string;
  addedAt: string;
  // The instant of the loss the token had come back from when this was
  // added, '' for none (#3146): `owed()`.
  sinceLoss?: string;
  // A certificate's serial (hex) and SHA-256 thumbprint (hex), beside a
  // `sha256:` reference (the #1955 review).
  serial?: string;
  thumbprint?: string;
  // Its key's other identities (`device_blocks.ts`): an OpenPGP key's
  // subkeys.
  keys?: string[];
  evidence: { source: string; hardware: boolean; smartCard: boolean;
              // A PIV slot's key's policies, from its attestation (#1955 P2):
              // per credential, since each slot has its own.
              pinPolicy?: string; touchPolicy?: string;
              // The PIV slot the attestation named.
              slot?: string };
  retired?: { at: string; ok: boolean; code?: string; why?: string };
}

interface Retirer {
  label: string;
  retire: (token: Json, credential: TokenCredential, ctx: Json) =>
    Promise<Json> | Json;
  // Whether the person still has it (#3168); without one, they do.
  holds?: (credential: TokenCredential, username: string) => boolean;
}

interface HardwareTokensDeps {
  log: typeof helpers.log;
  helpers: typeof helpers;
  config: typeof config;
  audit: typeof audit;
  errorCodes: typeof errorCodes;
  crypto: typeof stsCrypto;
  now: () => number;
  // Reached at the moment of use (header).
  loadCredentials: () => Json;
  loadEnrollment: () => Json;
  loadSignals: () => Json;
  loadLogout: () => Json;
  loadBlocks: () => Json;
  loadCounters: () => Json;
  loadLock: () => Json;
  // A person's entry by entryUUID, null when there is none; it THROWS when
  // that cannot be read, where `nameForSubject()` answers nobody.
  personEntry: (uuid: string) => Json;
  // The same by name, as each kind of credential reads it.
  personNamed: (username: string) => Json;
  // Whether this process's directory holds everything other nodes had
  // committed when it was asked.
  caughtUp: () => Promise<boolean>;
  // Whether a device that holds one person's credential is refused to
  // another here (#3168).
  refusesSharing: () => boolean;
  // Resolves once every minted row written so far is in the store.
  committed: () => Promise<unknown>;
}

/**
 * The hardware token register (#1955 P1): one record per physical token,
 * keyed by vendor and serial, with the credentials on it.
 */
class HardwareTokens {
  static readonly CREDENTIAL_KINDS = CREDENTIAL_KINDS;
  static readonly EVIDENCE_SOURCES = EVIDENCE_SOURCES;
  static readonly STATUSES = STATUSES;
  static readonly HARDWARE_CLAIMS = HARDWARE_CLAIMS;
  static readonly FORM_FACTORS = FORM_FACTORS;
  static readonly MAX_PAGE = MAX_PAGE;

  private readonly retirers: Record<string, Retirer> = {};

  /**
   * Builds the register over its dependencies.
   *
   * @param deps - the modules it reads through
   */
  constructor(private readonly deps: HardwareTokensDeps) {
    deps.log.debug("Entering HardwareTokens.constructor().");
    this.installBuiltInRetirers();
    deps.log.debug("Leaving HardwareTokens.constructor().");
  }

  /**
   * The dependencies the service uses.
   *
   * @returns the dependencies
   */
  static defaultDeps(): HardwareTokensDeps {
    helpers.log.debug("Entering HardwareTokens.defaultDeps().");
    helpers.log.debug("Leaving HardwareTokens.defaultDeps().");
    return {
      log: helpers.log, helpers: helpers, config: config, audit: audit,
      errorCodes: errorCodes, crypto: stsCrypto, now: Date.now,
      loadCredentials: function (): Json {
        return require('./credentials');
      },
      loadEnrollment: function (): Json {
        return require('./cert_enrollment');
      },
      loadSignals: function (): Json {
        return require('../ssf/account_signals');
      },
      // `logout/logout` requires the directory, whose JavaScript module
      // registers routes at its require: reached only inside an act, when
      // the stack is long loaded (rule 1).
      loadLogout: function (): Json {
        return require('../logout/logout');
      },
      loadBlocks: function (): Json {
        return require('./device_blocks');
      },
      loadCounters: function (): Json {
        return require('../cluster/cluster_counters');
      },
      loadLock: function (): Json {
        return require('./holder_lock');
      },
      personEntry: function (uuid: string): Json {
        return require('../ldap/ldap_server').entryByUuid(uuid);
      },
      personNamed: function (username: string): Json {
        return require('../ldap/ldap_server').locateEntry(username).stored;
      },
      caughtUp: async function (): Promise<boolean> {
        const persistence = require('../persistence/persistence');
        const state = persistence.clusterStore()
          ? await persistence.syncNow() : null;
        return !state || !state.coordinating || !!state.caughtUp;
      },
      // The mode first: development reads no policy for it.
      refusesSharing: function (): boolean {
        return require('./mode').refusesSharedHardware() &&
          !require('./passkey_policy').allowsSharedDevices();
      },
      committed: async function (): Promise<void> {
        const persistence = require('../persistence/persistence');
        // A save that failed is an answer with an `error`, not a rejection.
        const failed = (await persistence.commitThrough({ directory: 0,
          minted: persistence.writeGeneration().minted }) || [])
          .filter(function (one: Json) {
            return one && one.error;
          })[0];
        if (failed) {
          throw new Error(String(failed.error));
        }
      }
    };
  }

  // -------------------------------------------------------------------------
  // NAMES. A vendor is a lower-case slug; Yubico is `yubico` whichever place
  // named it (the serial extension, an attestation certificate's O=), so a
  // YubiKey's FIDO and PIV evidence meet on one record.
  // -------------------------------------------------------------------------
  /**
   * A vendor's name as the register keys it.
   *
   * @param text - what the evidence named
   * @returns the slug, or '' for nothing usable
   */
  static vendorSlug(text: unknown): string {
    helpers.log.debug("Entering HardwareTokens.vendorSlug().");
    const raw = String(text || '').trim();
    if (/yubico/i.test(raw)) {
      helpers.log.debug("Leaving HardwareTokens.vendorSlug(). Yubico.");
      return 'yubico';
    }
    const slug = raw.toLowerCase().replace(/[^a-z0-9:-]+/g, '-')
      .replace(/^-+|-+$/g, '').slice(0, 64);
    helpers.log.debug("Leaving HardwareTokens.vendorSlug().");
    return slug;
  }

  /**
   * The register's key for a token.
   *
   * @param vendor - the vendor slug
   * @param serial - the serial
   * @returns `<vendor>/<serial>`
   */
  static keyOf(vendor: string, serial: string): string {
    helpers.log.debug("Entering HardwareTokens.keyOf().");
    helpers.log.debug("Leaving HardwareTokens.keyOf().");
    return HardwareTokens.vendorSlug(vendor) + '/' + String(serial || '');
  }

  // -------------------------------------------------------------------------
  // ONE MAKER, SEVERAL SPELLINGS (#3146). An attestation certificate's O= is
  // a legal name ("Example Technologies Co., Ltd.", WebAuthn Level 3
  // section 8.2.1) and a PSKC seed file's Manufacturer is whatever its
  // writer put there: RFC 6030 section 4.3.1 asks for "iana." and the
  // registered organization name. So two names are COMPARED here without the
  // "iana." prefix and the trailing words that say its legal form.
  //
  // ONLY THE LEGAL FORM IS DROPPED, AND A SHORT NAME IS NOT SHORTENED (the
  // #3152 review). A serial is unique to its maker only, and joining two
  // makers' devices files one person's credentials on another's token, where
  // either may report the other's lost. "Token Co" and "Token AG" may be two
  // companies, so a one-word name under MIN_MAKER_LENGTH letters is compared
  // as it was written. The price is a device whose seed file and certificate
  // name its maker differently: it stays two records unless the model joins
  // them, and each has to be reported.
  //
  // FOR COMPARING ONLY: a record keeps the vendor it was filed under, since
  // its key is stored, answered and named in access policies. RFC 6030's
  // other form, an "oath." prefix code, names nobody without OATH's table
  // and matches only itself.
  // -------------------------------------------------------------------------
  /**
   * A maker's name without its legal form, for comparing two spellings.
   *
   * @param text - a vendor as evidence named it, or a stored vendor slug
   * @returns the comparable name, or '' when it names no maker
   */
  static makerOf(text: unknown): string {
    helpers.log.debug("Entering HardwareTokens.makerOf().");
    const slug = HardwareTokens.vendorSlug(text);
    if (!slug || slug === 'unknown' || slug.indexOf('aaguid:') === 0) {
      helpers.log.debug("Leaving HardwareTokens.makerOf(). No maker.");
      return '';
    }
    const whole = slug.replace(/^iana-/, '');
    const words = whole.split('-');
    // The first word is never dropped, so a name is never reduced to none.
    while (words.length > 1 &&
           LEGAL_FORMS.indexOf(words[words.length - 1]) >= 0) {
      words.pop();
    }
    const out = words.length > 1 || words[0].length >= MIN_MAKER_LENGTH
      ? words.join('-') : whole;
    helpers.log.debug("Leaving HardwareTokens.makerOf().");
    return out;
  }

  // -------------------------------------------------------------------------
  // ONE DEVICE, TWO RECORDS (#3195; rcbj, 2026-12-24).
  //
  // A SERIAL IS COMPARED WITHOUT ITS CASE, and with its leading zeros: two
  // devices may differ by those alone. A record keeps it as written.
  //
  // `unknown` IS THE MAKER OF AN IMPORT THAT NAMED NONE, and says nothing
  // about whose number it is, so its record is not joined to another. It MAY
  // be another's device (`mayBeOne()`), and nothing here can tell. So:
  //
  //   * such a token is given to nobody while its number is on a device
  //     somebody else holds or that was reported lost (`unnamedRefusal()`),
  //     until an administrator names the maker;
  //   * two records that may be one device are listed (`twins`) for an
  //     administrator to merge (`merge()`), and never merged here: a wrong
  //     merge blocks somebody else's device.
  //
  // `twins`, `{ n, state }`, is `check` on a new record, settled by the
  // entries job, which reads the store after both of two nodes have written:
  // `yes`, or ''. EACH TIME `n` GOES UP: a flush merges a write with the
  // stored row (`mergeRecord()`), and without it an answer could not be told
  // from an older copy that still asks.
  // -------------------------------------------------------------------------
  /**
   * A serial number for comparing: without its case.
   *
   * @param serial - the serial as written
   * @returns the comparable form
   */
  static serialKey(serial: unknown): string {
    helpers.log.debug("Entering HardwareTokens.serialKey().");
    helpers.log.debug("Leaving HardwareTokens.serialKey().");
    return HardwareTokens.text(serial).toLowerCase();
  }

  // The makers a record is known by: its own, and those of the records
  // merged into it.
  private static namesOf(record: Json): string[] {
    helpers.log.debug("Entering HardwareTokens.namesOf().");
    const out = [String(record.vendor || '')]
      .concat((record.mergedVendors || []).map(String));
    helpers.log.debug("Leaving HardwareTokens.namesOf().");
    return out.filter(function (one, i) {
      return out.indexOf(one) === i;
    });
  }

  // Whether two records of one serial are one device (`oneDevice()`), by any
  // name either is known by.
  private static isDevice(a: Json, b: Json): boolean {
    helpers.log.debug("Entering HardwareTokens.isDevice().");
    const one = HardwareTokens.namesOf(a);
    const two = HardwareTokens.namesOf(b);
    const mine = HardwareTokens.modelsOf(a);
    const theirs = HardwareTokens.modelsOf(b);
    const out = one.some(function (x) {
      return two.some(function (y) {
        return x === y || HardwareTokens.oneDevice(
          { vendor: x, models: mine }, { vendor: y, models: theirs });
      });
    });
    helpers.log.debug("Leaving HardwareTokens.isDevice(). " + out);
    return out;
  }

  // Whether they may be: the above, or one of them names no maker and their
  // models do not say otherwise.
  private static mayBeOne(a: Json, b: Json): boolean {
    helpers.log.debug("Entering HardwareTokens.mayBeOne().");
    const mine = HardwareTokens.modelsOf(a);
    const theirs = HardwareTokens.modelsOf(b);
    const apart = !!mine.length && !!theirs.length &&
      !mine.some(function (one) {
        return theirs.indexOf(one) >= 0;
      });
    const out = HardwareTokens.isDevice(a, b) || (!apart &&
      (!HardwareTokens.makerOf(a.vendor) ||
       !HardwareTokens.makerOf(b.vendor)));
    helpers.log.debug("Leaving HardwareTokens.mayBeOne(). " + out);
    return out;
  }

  // A record's `twins`, answered or asked again.
  private static twinsAs(record: Json, state: string): Json {
    helpers.log.debug("Entering HardwareTokens.twinsAs().");
    helpers.log.debug("Leaving HardwareTokens.twinsAs(). " + state);
    return { n: (Number(((record && record.twins) || {}).n) || 0) + 1,
             state: state };
  }

  // The models a record's evidence names. The all-zero AAGUID names none.
  private static modelsOf(record: Json): string[] {
    helpers.log.debug("Entering HardwareTokens.modelsOf().");
    const out = ((record && record.evidence) || []).map(function (e: Json) {
      return String((e && e.aaguid) || '').toLowerCase();
    }).filter(function (one: string, i: number, all: string[]) {
      return /[1-9a-f]/.test(one) && all.indexOf(one) === i;
    });
    helpers.log.debug("Leaving HardwareTokens.modelsOf().");
    return out;
  }

  // -------------------------------------------------------------------------
  // WHETHER TWO RECORDS OF ONE SERIAL ARE ONE DEVICE (#3146). The serial
  // alone never says so. A device has one model, so:
  //
  //   * both name a model: they must name the same one, and their makers must
  //     not contradict each other. An AAGUID is the authenticator's own word
  //     unless its certificate carries it, so it does not overrule two
  //     makers' names. Two names agree here when one begins the other
  //     ("Example" and "Example Technologies");
  //   * otherwise their makers are the same (`makerOf()`).
  // -------------------------------------------------------------------------
  /**
   * Whether two records of one serial describe one device.
   *
   * @param a - a vendor and the models its evidence names
   * @param b - the other's
   * @returns true when they are one device
   */
  static oneDevice(a: { vendor: string; models: string[] },
                   b: { vendor: string; models: string[] }): boolean {
    helpers.log.debug("Entering HardwareTokens.oneDevice().");
    const one = HardwareTokens.makerOf(a.vendor);
    const two = HardwareTokens.makerOf(b.vendor);
    let out = !!one && one === two;
    if (a.models.length && b.models.length) {
      const agree = !one || !two || (one + '-').indexOf(two + '-') === 0 ||
        (two + '-').indexOf(one + '-') === 0;
      out = agree && a.models.some(function (m) {
        return b.models.indexOf(m) >= 0;
      });
    }
    helpers.log.debug("Leaving HardwareTokens.oneDevice(). " + out);
    return out;
  }

  // The FIDO half of the vendor question: the serial's place names Yubico,
  // else the maker its trusted attestation certificate names
  // (`deviceVendor`, recorded with the serial since #3146), else the
  // AAGUID — a serial is unique per maker, and an AAGUID names one maker's
  // model.
  /**
   * The vendor a FIDO attestation's serial belongs to.
   *
   * @param attestation - the key's recorded attestation
   * @returns the vendor slug
   */
  static fidoVendor(attestation: Json): string {
    helpers.log.debug("Entering HardwareTokens.fidoVendor().");
    const a = attestation || {};
    let out = '';
    if (a.deviceSerialSource === 'yubico-extension' ||
        /yubico|yubikey/i.test(String(a.model || '')) ||
        /yubico/i.test(String(a.deviceVendor || ''))) {
      out = 'yubico';
    } else if (a.deviceVendor) {
      out = HardwareTokens.vendorSlug(a.deviceVendor);
    }
    if (!out && a.aaguid) {
      out = 'aaguid:' + String(a.aaguid).toLowerCase();
    }
    helpers.log.debug("Leaving HardwareTokens.fidoVendor(). " + out);
    return out;
  }

  // A certificate is referred to by its serial in lower-case hex with no
  // leading zeros and no separators (`pki.certificateSerialHex()`'s form,
  // and what a TLS peer certificate's `serialNumber` becomes), so the
  // writer and every reader agree; any other kind's reference is as given.
  /**
   * A credential reference as the register files it.
   *
   * @param kind - the credential's kind
   * @param ref - its reference
   * @returns the reference, normalised
   */
  static refOf(kind: string, ref: unknown): string {
    helpers.log.debug("Entering HardwareTokens.refOf().");
    const text = HardwareTokens.text(ref);
    // A thumbprint keeps its prefix and every digit; a serial (the form
    // before the #1955 review) loses its separators and leading zeros.
    const thumb = kind === 'x509' && /^sha256:/i.test(text)
      ? 'sha256:' + text.slice(7).toLowerCase().replace(/[^0-9a-f]/g, '')
      : '';
    const out = thumb ? (thumb.length === 71 ? thumb : '')
      : (kind === 'x509'
        ? text.toLowerCase().replace(/[^0-9a-f]/g, '').replace(/^0+(?=.)/, '')
        : text);
    helpers.log.debug("Leaving HardwareTokens.refOf().");
    return out;
  }

  private holderOf(username: string): string {
    const { log, helpers: h } = this.deps;
    log.debug("Entering HardwareTokens.holderOf().");
    const sub = String(h.subjectForName(username) || '');
    log.debug("Leaving HardwareTokens.holderOf().");
    return sub.indexOf('urn:uuid:') === 0 ? sub.slice(9) : '';
  }

  private nameOfHolder(holder: string): string {
    const { log, helpers: h } = this.deps;
    log.debug("Entering HardwareTokens.nameOfHolder().");
    const name = holder ? String(h.nameForSubject('urn:uuid:' + holder) ||
                                 '') : '';
    log.debug("Leaving HardwareTokens.nameOfHolder().");
    return name;
  }

  private nowIso(): string {
    return new Date(this.deps.now()).toISOString();
  }

  private refuse(code: string, why: string, extra?: Json): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering HardwareTokens.refuse(). " + code);
    const out = Object.assign({ ok: false, error: why, errors: [why] },
                              extra || {});
    log.debug("Leaving HardwareTokens.refuse().");
    return codes.mark(out, code);
  }

  private static text(value: unknown): string {
    return String(value === undefined || value === null ? '' : value)
      .replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, MAX_TEXT);
  }

  // -------------------------------------------------------------------------
  // THE ONE WRITER (header). `spec`:
  //   { username, vendor, serial, model?, firmware?, formFactor?,
  //     credential: { kind, ref, family?, label?, algorithm? },
  //     evidence: { source, format?, aaguid?, keyId?, smartCard?, detail? },
  //     actor?, via? }
  // A lost token is refused until an administrator unblocks it (#3147), and
  // then starts a new life as active: what the physical key holds now is new
  // credentials, and the old ones were retired when it was reported. The
  // lost record is kept on
  // `previousLoss`.
  // -------------------------------------------------------------------------
  /**
   * Records a credential on a token, the serial taken from attestation.
   *
   * @param spec - the person, the token, the credential and the evidence
   * @returns `{ ok, token, created }`, or a refusal
   */
  recordAttested(spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.recordAttested().");
    const s = spec || {};
    const ev = s.evidence || {};
    const cred = s.credential || {};
    if (EVIDENCE_SOURCES.indexOf(String(ev.source || '')) < 0) {
      log.debug("Leaving HardwareTokens.recordAttested(). No evidence.");
      return this.refuse('STS-HWTOKEN-0001', 'A token\'s serial is ' +
        'recorded only from attestation (' + EVIDENCE_SOURCES.join(', ') +
        '); "' + HardwareTokens.text(ev.source) + '" is not one.');
    }
    let vendor = HardwareTokens.vendorSlug(s.vendor);
    const serial = HardwareTokens.text(s.serial);
    if (!vendor || !serial || !/^[\x21-\x7e]{1,64}$/.test(serial)) {
      log.debug("Leaving HardwareTokens.recordAttested(). No serial.");
      return this.refuse('STS-HWTOKEN-0002', 'The attestation named no ' +
        'vendor and serial this register can key a token by.');
    }
    const kind = String(cred.kind || '');
    const ref = HardwareTokens.refOf(kind, cred.ref);
    if (CREDENTIAL_KINDS.indexOf(kind) < 0 || !ref) {
      log.debug("Leaving HardwareTokens.recordAttested(). Credential.");
      return this.refuse('STS-HWTOKEN-0003', 'Unknown credential kind "' +
        HardwareTokens.text(kind) + '" or an empty reference. The kinds ' +
        'are ' + CREDENTIAL_KINDS.join(', ') + '.');
    }
    const holder = this.holderOf(String(s.username || ''));
    if (!holder) {
      log.debug("Leaving HardwareTokens.recordAttested(). Nobody.");
      return this.refuse('STS-HWTOKEN-0004', 'The person "' +
        HardwareTokens.text(s.username) + '" has no directory entry to ' +
        'hold a token.');
    }
    let key = HardwareTokens.keyOf(vendor, serial);
    const now = this.nowIso();
    let held: Json = register.get(key) || null;
    const into = held ? '' : this.mergedInto(key);
    if (into) {
      key = into;
      held = register.get(key);
      vendor = String(held.vendor || vendor);
    }
    if (!held) {
      // THE SAME DEVICE UNDER ANOTHER SPELLING OF ITS MAKER (#3146).
      const same = this.sameDevice(vendor, serial, ev.aaguid);
      if (same) {
        key = same.key;
        held = same.record;
        vendor = String(held.vendor || vendor);
      }
    }
    // A DEVICE REPORTED LOST OR STOLEN IS REFUSED until an administrator
    // unblocks it (#3147). A loss recorded before the block register existed
    // has no row there, so the record's own state is asked as well.
    const blocked = this.blockedRefusal(held, { vendor: vendor,
      serial: serial, aaguid: String(ev.aaguid || ''),
      keys: this.identitiesOf({ kind: kind, ref: ref, keys: cred.keys }) });
    if (blocked) {
      log.debug("Leaving HardwareTokens.recordAttested(). Blocked.");
      return blocked;
    }
    // Another person's device (#3168): asked here, at the one writer, of
    // what this process holds, as well as by `underDevice()` of the store.
    const others = this.deps.refusesSharing() ? this.sharedRefusal(holder,
      { vendor: vendor, serial: serial, aaguid: ev.aaguid },
      this.heldOfSerial(serial)) : null;
    if (others) {
      log.debug("Leaving HardwareTokens.recordAttested(). Shared.");
      return others;
    }
    const unnamed = this.unnamedRefusal(holder,
      { vendor: vendor, serial: serial }, this.heldOfSerial(serial));
    if (unnamed) {
      log.debug("Leaving HardwareTokens.recordAttested(). No maker.");
      return unnamed;
    }
    const created = !held || held.status === 'lost';
    const formFactor = FORM_FACTORS.indexOf(String(s.formFactor || '')) >= 0
      ? String(s.formFactor || '') : 'other';
    const base: Json = created ? {
      vendor: vendor, serial: serial, holder: holder,
      model: HardwareTokens.text(s.model), firmware:
        HardwareTokens.text(s.firmware), formFactor: formFactor,
      // What the loss did not retire is still live, so the entries job and
      // the next report must find it (#3146). It is evidence of nothing:
      // `owed()`.
      credentials: HardwareTokens.unretired(held).map(function (c: Json) {
        return Object.assign({}, c, { sinceLoss: String(c.sinceLoss || '') });
      }), evidence: [], twins: HardwareTokens.twinsAs(held, 'check'),
      status: 'active', lost: null, registeredAt: now, updatedAt: now,
      previousLoss: held && held.status === 'lost' ? held.lost : null
    } : JSON.parse(JSON.stringify(held));
    if (created && held) {
      ['mergedKeys', 'mergedVendors'].forEach(function (name) {
        if (held[name]) {
          base[name] = held[name];
        }
      });
    }
    const previousHolder = created ? '' : String(base.holder || '');
    // THE TOKEN'S HOLDER IS WHOEVER REGISTERED IT FIRST, and stays so (the
    // #1955 review): a second person's credential on the same key is filed
    // under that person (`credentials[].holder`), who may act on the token
    // for their own credentials (`markLost()`), and is audited. Moving the
    // record's holder to the latest registrant let anybody who registered a
    // credential on a key take the token's record from its holder.
    if (!base.holder) {
      base.holder = holder;
    } else if (this.deps.refusesSharing() && !this.livingHolders(base).some(
      function (one) {
        return one !== holder;
      }) && HardwareTokens.holdersOf(base).concat(base.holder).some(
      function (one) {
        return one !== holder;
      })) {
      // HANDED ON (#3168, header): nobody else has anything on it.
      const former = (base.credentials || []).filter(function (c: Json) {
        return String(c.holder || base.holder) !== holder;
      });
      base.formerKeys = [].concat.apply([].concat(base.formerKeys || []),
        former.map((c: Json) => {
          return this.identitiesOf(c);
        })).filter(function (one: string, i: number, all: string[]) {
        return all.indexOf(one) === i;
      }).slice(-MAX_CREDENTIALS);
      base.credentials = (base.credentials || []).filter(function (c: Json) {
        return former.indexOf(c) < 0;
      });
      base.holder = holder;
    }
    if (s.model) {
      base.model = HardwareTokens.text(s.model);
    }
    if (s.firmware) {
      base.firmware = HardwareTokens.text(s.firmware);
    }
    if (s.formFactor && FORM_FACTORS.indexOf(String(s.formFactor)) >= 0) {
      base.formFactor = String(s.formFactor);
    }
    const smartCard = ev.smartCard === true || base.formFactor ===
      'smart-card';
    const entry: TokenCredential = {
      kind: kind, ref: ref, holder: holder, addedAt: now,
      // False only where the door says the attestation covers part of it.
      evidence: { source: String(ev.source), hardware: ev.hardware !== false,
                  smartCard: kind === 'x509' && smartCard }
    };
    entry.sinceLoss = String((base.previousLoss || {}).at || '');
    // WHAT A PIV ATTESTATION SAID OF THE KEY (#1955 P2, design X4): kept on
    // the credential for the issuance policy's attributes.
    if (ev.pinPolicy) {
      entry.evidence.pinPolicy = HardwareTokens.text(ev.pinPolicy);
    }
    if (ev.touchPolicy) {
      entry.evidence.touchPolicy = HardwareTokens.text(ev.touchPolicy);
    }
    if (ev.slot) {
      entry.evidence.slot = HardwareTokens.text(ev.slot).toLowerCase();
    }
    if (kind === 'x509' && cred.serial) {
      entry.serial = HardwareTokens.refOf('x509', cred.serial);
    }
    if (kind === 'x509' && cred.thumbprint) {
      entry.thumbprint = HardwareTokens.text(cred.thumbprint).toLowerCase()
        .replace(/[^0-9a-f]/g, '');
    }
    // And of the token: a FIPS-certified key, said by its f9 certificate.
    if (s.fips === true) {
      base.fips = true;
    }
    if (cred.family) {
      entry.family = HardwareTokens.text(cred.family);
    }
    // Every other name its key goes by (an OpenPGP key's subkeys), so a
    // report blocks them all (#3147).
    if (Array.isArray(cred.keys) && cred.keys.length) {
      entry.keys = cred.keys.map(String).slice(0, 32);
    }
    if (cred.label) {
      entry.label = HardwareTokens.text(cred.label);
    }
    // Only what the door named. A FIDO key's COSE algorithm is one; a
    // credential with no signature algorithm is not given one.
    if (cred.algorithm) {
      const algorithm = HardwareTokens.text(cred.algorithm);
      if (algorithm) {
        entry.algorithm = algorithm;
      }
    }
    base.credentials = (base.credentials || []).filter(function (c: Json) {
      return !(c.kind === kind && c.ref === ref);
    }).concat([entry]).slice(-MAX_CREDENTIALS);
    base.evidence = (base.evidence || []).concat([{
      source: String(ev.source), at: now,
      format: HardwareTokens.text(ev.format),
      aaguid: HardwareTokens.text(ev.aaguid),
      keyId: HardwareTokens.text(ev.keyId),
      detail: HardwareTokens.text(ev.detail)
    }]).slice(-MAX_EVIDENCE);
    base.updatedAt = now;
    this.put(key, base, held);
    const username = String(s.username || '');
    this.recordAudit(created ? 'hardware-token.create'
                             : 'hardware-token.credential-add',
      s.actor || username, username,
      (created ? 'Hardware token ' : 'A credential was added to hardware ' +
        'token ') + vendor + ' ' + serial + ' (' + kind + ', from ' +
        ev.source + ')',
      { key: key, kind: kind, source: ev.source, via: s.via || '' });
    if (previousHolder && previousHolder !== holder) {
      log.info('hardware_tokens: token ' + key + ' carries a credential ' +
               'of another person than the one who holds it.');
      this.recordAudit('hardware-token.holder-change', s.actor || username,
        username, 'Hardware token ' + key + (base.holder === holder
          ? ' was handed on: its last holder had nothing left on it'
          : ' carries a credential of a second person; its holder is ' +
            'unchanged'),
        { key: key, holder: this.nameOfHolder(previousHolder) });
    }
    log.debug("Leaving HardwareTokens.recordAttested(). " +
              (created ? 'Created.' : 'Updated.'));
    return { ok: true, token: this.view(key, base), created: created };
  }

  /**
   * The people with a live credential on a token, by entryUUID.
   *
   * @param record - a register row
   * @returns each of them once
   */
  static holdersOf(record: Json): string[] {
    helpers.log.debug("Entering HardwareTokens.holdersOf().");
    const out = ((record && record.credentials) || []).filter(
      function (c: Json) {
        return c && !(c.retired && c.retired.ok);
      }).map(function (c: Json): string {
      return String(c.holder || record.holder || '');
    }).filter(function (one: string, i: number, all: string[]): boolean {
      return !!one && all.indexOf(one) === i;
    });
    helpers.log.debug("Leaving HardwareTokens.holdersOf(). " + out.length);
    return out;
  }

  // Whether the holder of a credential still has it (#3168, header).
  private stillHeld(record: Json, c: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.stillHeld().");
    let held = true;
    try {
      if (!this.deps.personEntry(String(c.holder || record.holder || ''))) {
        held = false;
      } else {
        const name = this.nameOfHolder(String(c.holder || record.holder));
        const retirer = this.retirers[c.kind];
        // The kinds read by name, and answer a failed read as nothing held.
        held = !name || !retirer || typeof retirer.holds !== 'function' ||
          !this.deps.personNamed(name) || retirer.holds(c, name) !== false;
      }
    } catch (e) {
      log.debug("Caught in HardwareTokens.stillHeld(): " +
                ((e && e.message) || e));
      held = true;
    }
    log.debug("Leaving HardwareTokens.stillHeld(). " + held);
    return held;
  }

  // `holdersOf()`, of the credentials still held.
  private livingHolders(record: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.livingHolders().");
    const out = HardwareTokens.holdersOf(Object.assign({}, record, {
      credentials: ((record && record.credentials) || []).filter(
        (c: Json) => {
          return c && !(c.retired && c.retired.ok) &&
            this.stillHeld(record, c);
        }) }));
    log.debug("Leaving HardwareTokens.livingHolders(). " + out.length);
    return out;
  }

  // Why this person may not register on this device (#3168), or null, from
  // the register's rows of its serial.
  private sharedRefusal(holder: string, device: Json, rows: Json[]): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.sharedRefusal().");
    const asked = HardwareTokens.askedOf(device);
    let theirs = false;
    let others = 0;
    rows.forEach((r: Json) => {
      const record = r && r.value;
      if (record && HardwareTokens.isDevice(asked, record)) {
        theirs = theirs || HardwareTokens.holdersOf(record)
          .indexOf(holder) >= 0;
        others += theirs ? 0 : this.livingHolders(record).length;
      }
    });
    if (theirs || !others) {
      log.debug("Leaving HardwareTokens.sharedRefusal(). Free.");
      return null;
    }
    log.debug("Leaving HardwareTokens.sharedRefusal(). Another's.");
    return this.refuse('STS-HWTOKEN-0026', 'This hardware device already ' +
      'holds another person\'s credential in this realm, so nobody else can ' +
      'register it. Use a different device, or ask an administrator.');
  }

  // A device as a door names it, in a record's shape.
  private static askedOf(device: Json): Json {
    helpers.log.debug("Entering HardwareTokens.askedOf().");
    helpers.log.debug("Leaving HardwareTokens.askedOf().");
    return { vendor: HardwareTokens.vendorSlug(device.vendor),
             serial: HardwareTokens.text(device.serial),
             evidence: [{ aaguid: HardwareTokens.text(device.aaguid) }] };
  }

  // Why a device that may be another one's is not given to this person
  // (#3195), or null: one of the two names no maker, and the other was
  // reported lost, or is somebody else's where a device has one holder.
  // Either way round. One who has the device already adds to it, as #3168
  // lets them.
  private unnamedRefusal(holder: string, device: Json, rows: Json[]): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.unnamedRefusal().");
    const asked = HardwareTokens.askedOf(device);
    const nameless = asked.vendor === NO_MAKER;
    const theirs = rows.some(function (r: Json) {
      return r && r.value && HardwareTokens.isDevice(asked, r.value) &&
        HardwareTokens.holdersOf(r.value).indexOf(holder) >= 0;
    });
    const clash = !theirs && rows.some((r: Json) => {
      const record = r && r.value;
      if (!record || HardwareTokens.isDevice(asked, record) ||
          !(nameless || record.vendor === NO_MAKER) ||
          !HardwareTokens.mayBeOne(asked, record)) {
        return false;
      }
      return HardwareTokens.isBlocked(record) ||
        (this.deps.refusesSharing() &&
         HardwareTokens.holdersOf(record).indexOf(holder) < 0 &&
         this.livingHolders(record).length > 0);
    });
    log.debug("Leaving HardwareTokens.unnamedRefusal(). " + clash);
    // Neither why nor whose: a person claiming a token is told this too.
    return clash ? this.refuse('STS-HWTOKEN-0029', (nameless
      ? 'The import of this token did not name its maker, so it cannot be ' +
        'told apart from another device. An administrator has to name its ' +
        'maker first.'
      : 'This device cannot be told apart from a token that was imported ' +
        'without its maker\'s name. An administrator has to name that ' +
        'token\'s maker first.')) : null;
  }

  // The rows of a serial, read into this process, where the writer looks
  // (`recordAttested()` waits for nothing): a record another node wrote, or
  // one a key was merged into there. What cannot be read is left to the
  // checks that say so.
  private async warmSerial(serial: string, rows?: Json[]): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.warmSerial().");
    try {
      const found = rows || (serial ? await this.rowsOfSerial(serial) : []);
      if (found.length) {
        await register.warm(found.map(function (r: Json) {
          return r.key;
        }));
      }
    } catch (e) {
      log.debug("Caught in HardwareTokens.warmSerial(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving HardwareTokens.warmSerial().");
  }

  /**
   * Why a token whose import named no maker is not given to a person
   * (#3195), read from the store: for a door to ask before it gives one.
   *
   * @param device - `{ username, vendor, serial }`
   * @returns a promise of the refusal, or null
   */
  async unnamedRefusalFor(device: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.unnamedRefusalFor().");
    if (HardwareTokens.vendorSlug(device.vendor) !== NO_MAKER) {
      log.debug("Leaving HardwareTokens.unnamedRefusalFor(). Named.");
      return null;
    }
    let rows: Json[] = [];
    try {
      rows = await this.rowsOfSerial(device.serial);
    } catch (e) {
      log.debug("Caught in HardwareTokens.unnamedRefusalFor(): " +
                ((e && e.message) || e));
      if (this.deps.refusesSharing()) {
        return this.refuse('STS-HWTOKEN-0027', 'Whether somebody else ' +
          'holds this hardware device could not be settled just now. Try ' +
          'again.');
      }
      rows = this.heldOfSerial(device.serial);
    }
    const out = this.unnamedRefusal(
      this.holderOf(String(device.username || '')), device, rows);
    log.debug("Leaving HardwareTokens.unnamedRefusalFor(). " + !!out);
    return out;
  }

  // The index keys a serial's rows are under. As written and in capitals
  // too, until this realm's rows of earlier releases are indexed without
  // their case (`blockOldLosses()`).
  private serialIndexes(serial: unknown): string[] {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.serialIndexes().");
    const given = HardwareTokens.text(serial);
    const done = (oldLosses.get('serials') || {}).done;
    const out = [given.toLowerCase()].concat(done ? []
      : [given, given.toUpperCase()]);
    log.debug("Leaving HardwareTokens.serialIndexes().");
    return out.filter(function (one, i) {
      return !!one && out.indexOf(one) === i;
    }).map(function (one) {
      return 's:' + one;
    });
  }

  // The rows of one serial, each once: an index may answer a record of
  // another serial, or none, where it is stale.
  private static ofSerial(rows: Json[], serial: unknown): Json[] {
    helpers.log.debug("Entering HardwareTokens.ofSerial().");
    const seen: Record<string, boolean> = {};
    const asked = HardwareTokens.serialKey(serial);
    helpers.log.debug("Leaving HardwareTokens.ofSerial().");
    return rows.filter(function (r: Json) {
      const ok = !!r && !!r.value && !seen[String(r.key)] &&
        HardwareTokens.serialKey(r.value.serial) === asked;
      seen[String(r && r.key)] = true;
      return ok;
    });
  }

  // The rows of one serial, from the store; it rejects where that cannot be
  // asked. `limit` is of each index key.
  private async rowsOfSerial(serial: unknown, limit?: number):
      Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.rowsOfSerial().");
    let rows: Json[] = [];
    for (const index of this.serialIndexes(serial)) {
      rows = rows.concat(await this.filedUnder(index, limit));
    }
    log.debug("Leaving HardwareTokens.rowsOfSerial().");
    return HardwareTokens.ofSerial(rows, serial);
  }

  // The same, of what this process can read at once.
  private heldOfSerial(serial: unknown): Json[] {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.heldOfSerial().");
    const keys: Json[] = [].concat.apply([],
      this.serialIndexes(serial).map(function (index) {
        return register.lookup(index);
      }));
    log.debug("Leaving HardwareTokens.heldOfSerial().");
    return HardwareTokens.ofSerial(keys.map(function (k: Json) {
      return { key: k, value: register.get(k) };
    }), serial);
  }

  // The same from the store. It rejects where that cannot be asked.
  private async mergedIntoAsync(key: string): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.mergedIntoAsync().");
    let out = this.mergedInto(key);
    if (!out) {
      const found = (await this.filedUnder('m:' + key)).filter(
        function (r: Json) {
          return r && r.value &&
            (r.value.mergedKeys || []).indexOf(key) >= 0;
        })[0];
      out = found ? String(found.key) : '';
    }
    log.debug("Leaving HardwareTokens.mergedIntoAsync().");
    return out;
  }

  // The record a key was merged into (#3195), or ''.
  private mergedInto(key: string): string {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.mergedInto().");
    const found = register.lookup('m:' + key).filter(function (k: Json) {
      const row = register.get(k);
      return !!row && (row.mergedKeys || []).indexOf(key) >= 0;
    })[0];
    log.debug("Leaving HardwareTokens.mergedInto().");
    return found ? String(found) : '';
  }

  // The lock every registration on a device, and every merge, holds: by the
  // serial alone, since a maker has more than one spelling (#3146).
  private lockDevice(serial: unknown): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.lockDevice().");
    log.debug("Leaving HardwareTokens.lockDevice().");
    return this.deps.loadLock().acquire({ kind: 'hardware-token',
      purpose: 'holder', holderKind: 'device',
      holder: HardwareTokens.serialKey(serial),
      noun: 'hardware credential' });
  }

  /**
   * Runs a registration on a device alone, on every node, where a device
   * may hold one person's credentials only (#3168); just runs it where it
   * may hold several people's, or names no serial.
   *
   * @param device - `{ username, vendor, serial, aaguid? }`
   * @param act - the registration
   * @returns a promise of the act's answer, or a refusal with the act not
   *   run
   */
  async underDevice(device: Json, act: () => Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.underDevice().");
    const serial = HardwareTokens.text(device.serial);
    if (!serial || !this.deps.refusesSharing()) {
      await this.warmSerial(serial);
      log.debug("Leaving HardwareTokens.underDevice(). Not asked.");
      return act();
    }
    const locks = this.deps.loadLock();
    const lock: Json = await this.lockDevice(serial);
    if (!lock.ok) {
      log.debug("Leaving HardwareTokens.underDevice(). No lock.");
      return this.refuse('STS-HWTOKEN-0027', 'Whether somebody else holds ' +
        'this hardware device could not be settled just now. Try again.');
    }
    try {
      const refused = await this.sharedRefusalFor(device);
      if (!refused) {
        await this.warmSerial(serial);
      }
      const out = refused || await act();
      log.debug("Leaving HardwareTokens.underDevice(). " +
                (refused ? 'Refused.' : 'Run.'));
      return out;
    } finally {
      await locks.release(lock);
    }
  }

  /**
   * Why a person may not register on a device (#3168), read from the store:
   * for a door to ask before it issues anything.
   *
   * @param device - `{ username, vendor, serial, aaguid? }`
   * @returns a promise of the refusal, or null
   */
  async sharedRefusalFor(device: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.sharedRefusalFor().");
    const serial = HardwareTokens.text(device.serial);
    if (!serial || !this.deps.refusesSharing()) {
      log.debug("Leaving HardwareTokens.sharedRefusalFor(). Not asked.");
      return null;
    }
    let rows: Json[] = [];
    try {
      rows = await this.rowsOfSerial(serial);
      const mine = this.holderOf(String(device.username || ''));
      if (rows.some(function (r: Json) {
        return r && r.value && HardwareTokens.holdersOf(r.value).some(
          function (one) {
            return one !== mine;
          });
      }) && !await this.deps.caughtUp()) {
        throw new Error('the directory of this node is behind the store');
      }
    } catch (e) {
      log.debug("Caught in HardwareTokens.sharedRefusalFor(): " +
                ((e && e.message) || e));
      return this.refuse('STS-HWTOKEN-0027', 'Whether somebody else holds ' +
        'this hardware device could not be settled just now. Try again.');
    }
    const holder = this.holderOf(String(device.username || ''));
    const out = this.sharedRefusal(holder, device, rows) ||
      this.unnamedRefusal(holder, device, rows);
    log.debug("Leaving HardwareTokens.sharedRefusalFor(). " + !!out);
    return out;
  }

  // -------------------------------------------------------------------------
  // THE RECORD A DEVICE ALREADY HAS UNDER ANOTHER VENDOR NAME (#3146). One
  // device filed twice is a security matter: reporting it lost retires the
  // credentials of the record that was named and leaves the others live.
  //
  // One indexed question, by serial, judged by `oneDevice()`. Where several
  // records match, an active one before a lost one and then the oldest, so
  // every node picks the same.
  // -------------------------------------------------------------------------
  private sameDevice(vendor: string, serial: string, aaguid: unknown):
      { key: string; record: Json } | null {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.sameDevice().");
    const asked = HardwareTokens.askedOf({ vendor: vendor, serial: serial,
                                           aaguid: aaguid });
    const found = this.heldOfSerial(serial).filter(function (r: Json) {
      return HardwareTokens.isDevice(asked, r.value);
    }).map(function (r: Json): { key: string; record: Json } {
      return { key: String(r.key), record: r.value };
    });
    const out = found.sort(HardwareTokens.activeThenOldest)[0] || null;
    log.debug("Leaving HardwareTokens.sameDevice(). " +
              (out ? out.key : 'None') + ".");
    return out;
  }

  private static activeThenOldest(a: { key: string; record: Json },
                                  b: { key: string; record: Json }): number {
    const rank = function (one: { key: string; record: Json }): string {
      return (one.record.status === 'active' ? '0' : '1') + ' ' +
        String(one.record.registeredAt || '') + ' ' + one.key;
    };
    const x = rank(a);
    const y = rank(b);
    return x < y ? -1 : (x > y ? 1 : 0);
  }

  // The other records of a record's device: registered by two nodes at once,
  // or filed apart by an earlier release. Read from the store.
  private async siblingsOf(key: string, record: Json): Promise<string[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.siblingsOf().");
    const out = (await this.othersOfSerial(key, record)).filter(
      function (r: Json) {
        return HardwareTokens.isDevice(record, r.value);
      }).map(function (r: Json) {
      return { key: String(r.key), record: r.value };
    }).sort(HardwareTokens.activeThenOldest).map(function (one) {
      return one.key;
    });
    log.debug("Leaving HardwareTokens.siblingsOf(). " + out.length);
    return out;
  }

  // The other rows of this record's serial.
  private async othersOfSerial(key: string, record: Json): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.othersOfSerial().");
    let rows: Json[] = [];
    try {
      rows = await this.rowsOfSerial(record.serial);
    } catch (e) {
      log.debug("Caught in HardwareTokens.othersOfSerial(): " +
                ((e && e.message) || e));
      // The read pool cannot be asked: what this process holds.
      rows = this.heldOfSerial(record.serial);
    }
    log.debug("Leaving HardwareTokens.othersOfSerial().");
    return rows.filter(function (r: Json) {
      return String(r.key) !== key;
    });
  }

  // Reported lost, and not unblocked since.
  private static isBlocked(record: Json): boolean {
    helpers.log.debug("Entering HardwareTokens.isBlocked().");
    helpers.log.debug("Leaving HardwareTokens.isBlocked().");
    return !!record && record.status === 'lost' &&
      !(record.lost || {}).released;
  }

  // The register's rows of one index key, at most `limit`.
  private filedUnder(index: string, limit?: number): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.filedUnder().");
    log.debug("Leaving HardwareTokens.filedUnder().");
    return register.lookupEntriesAsync(index, limit);
  }

  // THE SAME SERIAL UNDER ANOTHER MAKER (#3182), in use: another device
  // whose maker uses the same number, or this one filed under a name nothing
  // ties to it (`oneDevice()`). Nothing here can tell which, so a loss
  // report blocks none of them and names them, for a person to decide.
  //
  // `check` says what `keys` leaves out: '' for nothing, `more` where the
  // number is on more records than are read, `unchecked` where the store
  // could not be asked and `keys` is what this process holds.
  //
  // WITH `onlyHolder` IT READS THAT PERSON'S OWN RECORDS and no others, so
  // neither the names nor `more` can tell them somebody else holds one.
  private async sameSerialAs(key: string, record: Json,
                             onlyHolder?: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.sameSerialAs().");
    const serial = String((record && record.serial) || '');
    if (!serial) {
      log.debug("Leaving HardwareTokens.sameSerialAs(). No serial.");
      return { keys: [], check: '' };
    }
    const most = CommonProperties.SAME_SERIAL_READ;
    let check = '';
    let rows: Json[] = [];
    try {
      rows = onlyHolder
        ? HardwareTokens.ofSerial(await this.filedUnder('h:' + onlyHolder),
                                  serial)
        : await this.rowsOfSerial(serial, most + 1);
      check = !onlyHolder && rows.length > most ? 'more' : '';
    } catch (e) {
      log.debug("Caught in HardwareTokens.sameSerialAs(): " +
                ((e && e.message) || e));
      check = 'unchecked';
      rows = this.heldOfSerial(serial);
    }
    const keys = (onlyHolder ? rows : rows.slice(0, most)).filter(
      function (r: Json) {
        return String(r.key) !== key &&
          !HardwareTokens.isBlocked(r.value) &&
          !HardwareTokens.isDevice(record, r.value) &&
          (!onlyHolder || r.value.holder === onlyHolder ||
           (r.value.credentials || []).some(function (c: Json) {
             return c && c.holder === onlyHolder;
           }));
      }).map(function (r: Json) {
      return String(r.key);
    }).sort();
    log.debug("Leaving HardwareTokens.sameSerialAs(). " + keys.length +
              " " + check);
    return { keys: keys, check: check };
  }

  // A drawn token with what `sameSerialAs()` answered on it.
  private static warned(token: Json, found: Json): Json {
    helpers.log.debug("Entering HardwareTokens.warned().");
    token.sameSerial = found.keys;
    token.sameSerialCheck = found.check;
    helpers.log.debug("Leaving HardwareTokens.warned().");
    return token;
  }

  // -------------------------------------------------------------------------
  // TWO NODES' WRITES OF ONE TOKEN (#3146): the store's `mergeRow`, which
  // runs on every write against the row stored. Without it two credentials
  // registered on one token at once left one of them off the record, and a
  // loss report then left it live.
  //
  //   * CREDENTIALS are the union by kind and reference, less those removed
  //     since (`removed`, kept by `advance()`): a union alone would bring a
  //     removed credential back.
  //   * THE LOSS is the later one, and a record registered again after a
  //     loss (`previousLoss`) is past that loss and no other.
  //   * EVERY OTHER FIELD is the further write's (`rev`), a tie going to the
  //     record registered first.
  //   * What neither writer put on the people's entries is marked pending,
  //     so the entries job writes them again.
  //
  // Pure, and the same whichever side is `mine`: each part is the greater of
  // two in one order, so merging the answer again changes nothing.
  // -------------------------------------------------------------------------
  // HOT PATH: asked for the index of every row written, so no
  // Entering/Leaving pair in these four.
  // The loss a record is under, or the one it came back from.
  private static lossOf(record: Json): Json {
    return (record && (record.status === 'lost' ? record.lost
      : record.previousLoss)) || null;
  }

  /**
   * Whether a credential was put on a token in use before the loss it came
   * back from: nothing retired it, and it is evidence of nothing.
   *
   * Told by the loss the record had come back from when the credential was
   * added (`sinceLoss`), never by comparing times, which are two nodes'
   * clocks. A credential of an earlier release names none and is the
   * record's own.
   *
   * @param record - a register row
   * @param c - one of its credentials
   * @returns true for one left over from before the loss
   */
  static owed(record: Json, c: Json): boolean {
    return !!record && !!c && record.status !== 'lost' &&
      c.sinceLoss !== undefined &&
      c.sinceLoss !== String((record.previousLoss || {}).at || '');
  }

  /**
   * Lists the credentials a loss report has yet to deal with: on a token
   * reported lost, or left over on one registered again.
   *
   * @param record - a register row
   * @returns the credentials with no outcome, successful or not
   */
  static unsettled(record: Json): Json[] {
    return HardwareTokens.afterLoss(record, false);
  }

  // The same, with those whose retirement failed.
  private static unretired(record: Json): Json[] {
    return HardwareTokens.afterLoss(record, true);
  }

  private static afterLoss(record: Json, failed: boolean): Json[] {
    const loss = HardwareTokens.lossOf(record);
    return !loss ? [] : (record.credentials || []).filter(
      function (c: Json) {
        return (record.status === 'lost' || HardwareTokens.owed(record, c)) &&
          !(loss.retired || []).some(function (r: Json) {
            return (r.ok || !failed) && r.kind === c.kind && r.ref === c.ref;
          });
      });
  }

  /**
   * Two copies of one token's record, merged.
   *
   * @param mine - this node's copy, or null
   * @param theirs - the stored copy, or null
   * @returns the merged record
   */
  static mergeRecord(mine: Json, theirs: Json): Json {
    const { log } = helpers;
    log.debug("Entering HardwareTokens.mergeRecord().");
    if (!mine || !theirs) {
      log.debug("Leaving HardwareTokens.mergeRecord(). One side.");
      return mine || theirs;
    }
    const greater = function (order: (row: Json) => string[]): Json {
      const x = order(mine);
      const y = order(theirs);
      for (let i = 0; i < x.length; i += 1) {
        if (x[i] !== y[i]) {
          return x[i] > y[i] ? mine : theirs;
        }
      }
      return mine;
    };
    const digits = function (n: unknown): string {
      return String(Number(n) || 0).padStart(12, '0');
    };
    const main = HardwareTokens.mainOf;
    const lossOf = HardwareTokens.lossOf;
    const life = function (row: Json): string[] {
      const at = lossOf(row);
      return [String((at && at.at) || ''),
              at && row.status !== 'lost' ? '2'
                : (at && at.released ? '1' : '0')];
    };
    // A tie between two writes goes to the record registered first, so the
    // date is compared the other way round.
    // The later loss, and past it the record that came back, goes first: its
    // holder is the one who holds the token now.
    const further = greater(function (row) {
      return [...life(row), digits(row.rev), digits(1e13 -
                (Date.parse(String(row.registeredAt || '')) || 0)),
              JSON.stringify(main(row))];
    });
    const loss = greater(function (row) {
      const at = lossOf(row);
      const bare = at ? Object.assign({}, at, { retired: [] }) : null;
      return [...life(row),
              JSON.stringify([bare, row.status === 'lost'
                ? row.previousLoss || null : null])];
    });
    const id = function (one: Json): string {
      return String(one.kind) + ':' + String(one.ref);
    };
    // What became of each credential, from both copies of one report: a
    // retirement that worked stands over one that did not.
    const settled = function (): Json[] {
      const byId = new Map<string, Json>();
      [mine, theirs].forEach(function (row: Json): void {
        const at = lossOf(row);
        if (!at || at.at !== lossOf(loss).at) {
          return;
        }
        (at.retired || []).forEach(function (one: Json): void {
          const was = byId.get(id(one));
          const rank = function (r: Json): string {
            return (r.ok ? '1' : '0') + JSON.stringify(r);
          };
          if (!was || rank(one) > rank(was)) {
            byId.set(id(one), one);
          }
        });
      });
      return Array.from(byId.values()).sort(function (a, b) {
        return id(a) < id(b) ? -1 : (id(a) > id(b) ? 1 : 0);
      });
    };
    // The later of each, by the time `field` says.
    const union = function (name: string, field: string): Json[] {
      const byId = new Map<string, Json>();
      [mine, theirs].forEach(function (row: Json): void {
        (row[name] || []).forEach(function (one: Json): void {
          const was = byId.get(id(one));
          const rank = function (c: Json): string {
            // One that says which loss it came after over an older copy.
            return String(c[field] || '') + (c.retired ? '1' : '0') +
              (c.sinceLoss !== undefined ? '1' : '0') + JSON.stringify(c);
          };
          if (!was || rank(one) > rank(was)) {
            byId.set(id(one), one);
          }
        });
      });
      return Array.from(byId.values()).sort(function (a, b) {
        const x = String(a[field] || '') + id(a);
        const y = String(b[field] || '') + id(b);
        return x < y ? -1 : (x > y ? 1 : 0);
      }).slice(-MAX_CREDENTIALS);
    };
    const removed = union('removed', 'at');
    const goneAt: Record<string, string> = {};
    removed.forEach(function (one: Json): void {
      goneAt[id(one)] = String(one.at);
    });
    const seen: Record<string, boolean> = {};
    const evidence = [].concat(mine.evidence || [], theirs.evidence || [])
      .map(function (one: Json): string {
        return JSON.stringify(one);
      }).filter(function (text: string) {
        const first = !seen[text];
        seen[text] = true;
        return first;
      }).map(function (text: string): Json {
        return JSON.parse(text);
      }).sort(function (a: Json, b: Json): number {
        const x = String(a.at) + JSON.stringify(a);
        const y = String(b.at) + JSON.stringify(b);
        return x < y ? -1 : (x > y ? 1 : 0);
      }).slice(-MAX_EVIDENCE);
    const out: Json = Object.assign({}, further, {
      credentials: union('credentials', 'addedAt').filter(function (c) {
        return !goneAt[id(c)] || String(c.addedAt || '') > goneAt[id(c)];
      }),
      evidence: evidence, status: loss.status, lost: loss.lost || null,
      // Counted within one life of the token: a copy from before the loss
      // may have been written more often.
      rev: Math.max.apply(null, [mine, theirs].filter(function (row: Json) {
        return life(row).join() === life(further).join();
      }).map(function (row: Json): number {
        return Number(row.rev) || 0;
      })) });
    if (loss.previousLoss) {
      out.previousLoss = loss.previousLoss;
    } else {
      delete out.previousLoss;
    }
    // What was merged into it (#3195), from both; and to be asked again
    // where either is.
    ['mergedKeys', 'mergedVendors'].forEach(function (name) {
      const both = [].concat(mine[name] || [], theirs[name] || [])
        .map(String).sort();
      if (both.length) {
        out[name] = both.filter(function (one, i) {
          return both.indexOf(one) === i;
        });
      }
    });
    const twins = [mine.twins, theirs.twins].filter(Boolean)
      .sort(function (a: Json, b: Json): number {
        const order = ['', 'yes', 'check'];
        return b.n - a.n || order.indexOf(b.state) - order.indexOf(a.state);
      })[0];
    if (twins) {
      out.twins = twins;
    }
    // A maker named at one node (`nameMaker()`) over a copy that names none.
    if (!HardwareTokens.makerOf(out.vendor)) {
      out.vendor = [mine.vendor, theirs.vendor].filter(function (one) {
        return !!HardwareTokens.makerOf(one);
      })[0] || out.vendor;
    }
    if (lossOf(loss)) {
      out[loss.status === 'lost' ? 'lost' : 'previousLoss'] =
        Object.assign({}, lossOf(loss), { retired: settled() });
    }
    // One the report retired is not put back by a copy that had not heard.
    const ended = (out.credentials as Json[]).filter(function (c) {
      return HardwareTokens.owed(out, c) &&
        (out.previousLoss.retired || []).some(function (r: Json) {
          return r.ok && r.kind === c.kind && r.ref === c.ref;
        });
    });
    out.credentials = (out.credentials as Json[]).filter(function (c) {
      return ended.indexOf(c) < 0;
    });
    const gone = removed.filter(function (one: Json) {
      return !ended.some(function (c) {
        return id(c) === id(one);
      });
    }).concat(ended.map(function (c: Json): Json {
      return { kind: c.kind, ref: c.ref, at: String(c.addedAt || '') };
    })).sort(function (a: Json, b: Json): number {
      const x = String(a.at) + id(a);
      const y = String(b.at) + id(b);
      return x < y ? -1 : (x > y ? 1 : 0);
    }).slice(-MAX_CREDENTIALS);
    if (gone.length) {
      out.removed = gone;
    }
    const said = function (row: Json): string {
      return JSON.stringify([main(row), row.status, row.lost || null,
        (row.credentials || []).map(function (c: Json): string {
          return JSON.stringify(c);
        }).sort()]);
    };
    if (said(out) !== said(further)) {
      out.entrySync = 'pending';
    }
    log.debug("Leaving HardwareTokens.mergeRecord().");
    return out;
  }

  // The fields a merge takes whole from one side, in one order.
  private static mainOf(row: Json): Json[] {
    return ['vendor', 'serial', 'holder', 'model', 'firmware', 'formFactor',
            'fips', 'registeredAt', 'updatedAt',
            'formerKeys'].map(function (name) {
      return row[name] === undefined ? '' : row[name];
    });
  }

  // What a write adds for the merge above: one more than the write before
  // it, and the credentials it took off, each with when. A credential put
  // back is dated after its removal, so the merge keeps it.
  private advance(next: Json, previous: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.advance().");
    const was = previous || {};
    const row = Object.assign({}, next, {
      rev: Math.max(Number(was.rev) || 0, Number(next.rev) || 0) + 1 });
    const has = function (list: Json[], c: Json): boolean {
      return (list || []).some(function (one: Json) {
        return one.kind === c.kind && one.ref === c.ref;
      });
    };
    const now = this.nowIso();
    const before: Json[] = (was.removed || []).concat(
      (next.removed || []).filter(function (c: Json) {
        return !has(was.removed, c);
      }));
    const gone: Json[] = before.concat(
      (was.credentials || []).filter(function (c: Json) {
        return !has(next.credentials, c) && !has(before, c);
      }).map(function (c: Json): Json {
        return { kind: c.kind, ref: c.ref, at: now };
      })).map(function (one: Json): Json {
      // Removed again: dated now.
      return has(was.credentials, one) && !has(next.credentials, one)
        ? Object.assign({}, one, { at: now }) : one;
    });
    row.credentials = (next.credentials || []).map(function (c: Json): Json {
      const at = gone.filter(function (one: Json) {
        return one.kind === c.kind && one.ref === c.ref;
      }).map(function (one: Json): string {
        return String(one.at);
      })[0];
      return at && !(String(c.addedAt || '') > at)
        ? Object.assign({}, c, { addedAt:
            new Date(Date.parse(at) + 1).toISOString() }) : c;
    });
    if (gone.length) {
      row.removed = gone.slice(-MAX_CREDENTIALS);
    } else {
      delete row.removed;
    }
    log.debug("Leaving HardwareTokens.advance().");
    return row;
  }

  // -------------------------------------------------------------------------
  // A CREDENTIAL ON A TOKEN THAT IS NOT EVIDENCE (#1955 P2, D7): an escrowed
  // piv-key-management certificate whose key this service generated and the
  // holder loaded onto one of their tokens. It RECORDS NO SERIAL — the token
  // is already in the register, from its own attestation — and its evidence
  // says `hardware: false`, so `evidenceFor()` earns it nothing; it is here
  // only so that the lost-key act retires it with the rest of the card. The
  // token must be active and the holder's.
  // -------------------------------------------------------------------------
  /**
   * Adds a non-evidence credential to an active token its holder names.
   *
   * @param spec - `key`, `username`, `credential: { kind, ref, family?,
   *   label?, algorithm? }`, `actor`
   * @returns `{ ok, token }`, or a refusal
   */
  attachCredential(spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.attachCredential().");
    const s = spec || {};
    const key = String(s.key || '');
    const holder = this.holderOf(String(s.username || ''));
    const held: Json = register.get(key) || null;
    if (!held || !holder || held.status !== 'active' ||
        !(held.holder === holder ||
          (held.credentials || []).some(function (c: Json) {
            return c && c.holder === holder;
          }))) {
      log.debug("Leaving HardwareTokens.attachCredential(). Not theirs.");
      return this.refuse('STS-PIV-0025', 'No active hardware token "' +
        HardwareTokens.text(key) + '" is held by you.');
    }
    // One this person had, and somebody else's now (#3168).
    const others = this.deps.refusesSharing()
      ? this.sharedRefusal(holder, held, [{ key: key, value: held }]) : null;
    if (others) {
      log.debug("Leaving HardwareTokens.attachCredential(). Shared.");
      return others;
    }
    const cred = s.credential || {};
    const kind = String(cred.kind || '');
    const ref = HardwareTokens.refOf(kind, cred.ref);
    if (CREDENTIAL_KINDS.indexOf(kind) < 0 || !ref) {
      log.debug("Leaving HardwareTokens.attachCredential(). Credential.");
      return this.refuse('STS-HWTOKEN-0003', 'Unknown credential kind "' +
        HardwareTokens.text(kind) + '" or an empty reference.');
    }
    const next = JSON.parse(JSON.stringify(held));
    const entry: TokenCredential = {
      kind: kind, ref: ref, holder: holder, addedAt: this.nowIso(),
      evidence: { source: 'escrow', hardware: false, smartCard: false },
      sinceLoss: String((held.previousLoss || {}).at || '')
    };
    if (cred.family) {
      entry.family = HardwareTokens.text(cred.family);
    }
    if (cred.label) {
      entry.label = HardwareTokens.text(cred.label);
    }
    if (cred.algorithm) {
      const algorithm = HardwareTokens.text(cred.algorithm);
      if (algorithm) {
        entry.algorithm = algorithm;
      }
    }
    next.credentials = (next.credentials || []).filter(function (c: Json) {
      return !(c.kind === kind && c.ref === ref);
    }).concat([entry]).slice(-MAX_CREDENTIALS);
    next.updatedAt = this.nowIso();
    this.put(key, next, held);
    this.recordAudit('hardware-token.credential-add',
      String(s.actor || s.username || ''), String(s.username || ''),
      'An escrowed credential was noted on hardware token ' + key + ' (' +
      kind + ', not evidence)', { key: key, kind: kind, source: 'escrow' });
    log.debug("Leaving HardwareTokens.attachCredential(). Attached.");
    return { ok: true, token: this.view(key, next) };
  }

  // -------------------------------------------------------------------------
  // THE FIDO DOOR: a key `credentials.addKey()` has just written. Only a key
  // whose attestation this service verified AND trusts, from an enterprise
  // request, carries a serial (`webauthn_attestation.ts` records it only
  // then), so a key without one is no token and answers null quietly.
  // -------------------------------------------------------------------------
  /**
   * Records a FIDO credential just written, when its attestation named a
   * device serial.
   *
   * @param username - the person
   * @param key - the stored key record
   * @param opts - `actor`, `via`
   * @returns the writer's answer, or null when the key names no serial
   */
  noteFidoKey(username: string, key: Json, opts?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.noteFidoKey().");
    const att = (key && key.attestation) || {};
    if (!att.deviceSerial || att.verified !== true || att.trusted !== true) {
      log.debug("Leaving HardwareTokens.noteFidoKey(). No attested serial.");
      return null;
    }
    let algorithm = '';
    if (key && (key.algorithm || key.coseAlg)) {
      const credentials = require('./credentials');
      algorithm = String(credentials.keyAlgorithm(key).name || '');
    }
    const out = this.recordAttested({
      username: username, vendor: HardwareTokens.fidoVendor(att),
      serial: String(att.deviceSerial), model: String(att.model || ''),
      formFactor: HardwareTokens.formFactorOf(key),
      credential: { kind: 'fido', ref: String(key.credentialId || ''),
                    label: String(key.label || ''),
                    algorithm: algorithm },
      evidence: { source: 'fido-enterprise-attestation',
                  format: String(att.format || ''),
                  aaguid: String(att.aaguid || key.aaguid || ''),
                  keyId: String(att.attestationKeyId || ''),
                  detail: String(att.deviceSerialSource || '') },
      actor: (opts && opts.actor) || username,
      via: (opts && opts.via) || 'webauthn'
    });
    log.debug("Leaving HardwareTokens.noteFidoKey().");
    return out;
  }

  // What the transports a FIDO key reported say of how it is made, where
  // they say anything: `nfc` alone is an NFC key, `smart-card` a card.
  /**
   * A FIDO key's form factor, from its transports.
   *
   * @param key - the stored key record
   * @returns one of FORM_FACTORS
   */
  static formFactorOf(key: Json): string {
    helpers.log.debug("Entering HardwareTokens.formFactorOf().");
    const t: string[] = Array.isArray(key && key.transports)
      ? key.transports.map(String) : [];
    const out = t.indexOf('smart-card') >= 0 ? 'smart-card'
      : (t.length === 1 && t[0] === 'nfc' ? 'nfc' : '');
    helpers.log.debug("Leaving HardwareTokens.formFactorOf().");
    return out;
  }

  // A credential that left by another door (a passkey removed on the
  // portal, a certificate revoked by an administrator) is dropped from the
  // record so the page does not list it; the token stays.
  /**
   * Drops a credential from the token that lists it.
   *
   * @param kind - the credential's kind
   * @param ref - its reference
   * @returns true when a record changed
   */
  forgetCredential(kind: string, ref: string): boolean {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.forgetCredential(). " + kind);
    const found = this.byCredential(kind, ref);
    if (!found) {
      log.debug("Leaving HardwareTokens.forgetCredential(). Not listed.");
      return false;
    }
    const next = JSON.parse(JSON.stringify(found.record));
    next.credentials = next.credentials.filter(function (c: Json) {
      return !(c.kind === kind && c.ref === String(ref));
    });
    next.updatedAt = this.nowIso();
    this.put(found.key, next, found.record);
    log.debug("Leaving HardwareTokens.forgetCredential(). Dropped.");
    return true;
  }

  // -------------------------------------------------------------------------
  // READS.
  // -------------------------------------------------------------------------
  private byCredential(kind: string, ref: string):
      { key: string; record: Json } | null {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.byCredential().");
    const keys = register.lookup('c:' + kind + ':' + String(ref || ''));
    for (const key of keys) {
      const record = register.get(key);
      // A stale index row answers a record that no longer lists it.
      if (record && (record.credentials || []).some(function (c: Json) {
        return c.kind === kind && c.ref === String(ref);
      })) {
        log.debug("Leaving HardwareTokens.byCredential(). Found.");
        return { key: String(key), record: record };
      }
    }
    log.debug("Leaving HardwareTokens.byCredential(). None.");
    return null;
  }

  /**
   * One token by its key.
   *
   * @param key - `<vendor>/<serial>`
   * @returns its view, or null
   */
  byKey(key: string): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.byKey().");
    // A session or a certificate may name a record merged since (#3195).
    const at = register.get(String(key || '')) ? String(key)
      : this.mergedInto(String(key || ''));
    const record = at ? register.get(at) : null;
    log.debug("Leaving HardwareTokens.byKey().");
    return record ? this.view(at, record) : null;
  }

  /**
   * The tokens a person holds, or held, through the holder index.
   *
   * @param username - the person
   * @returns their tokens' views, newest first
   */
  async tokensOf(username: string): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.tokensOf().");
    const holder = this.holderOf(username);
    const out = (await this.rowsOf(holder)).map((r: Json) => {
      return this.view(String(r.key), r.value, holder);
    }).sort(HardwareTokens.newestFirst);
    log.debug("Leaving HardwareTokens.tokensOf(). " + out.length);
    return out;
  }

  // The rows one person, by entryUUID, holds or has a credential on.
  private async rowsOf(holder: string): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.rowsOf().");
    if (!holder) {
      log.debug("Leaving HardwareTokens.rowsOf(). Nobody.");
      return [];
    }
    let rows: Json[] = [];
    try {
      rows = await register.lookupEntriesAsync('h:' + holder);
    } catch (e) {
      log.debug("Caught in HardwareTokens.rowsOf(): " +
                ((e && e.message) || e));
      // The read pool cannot be asked: what this process holds.
      rows = register.lookup('h:' + holder).map(function (k: Json) {
        return { key: k, value: register.get(k) };
      });
    }
    const seen: Record<string, boolean> = {};
    const out = rows.filter(function (r: Json) {
      const ok = r && r.value && !seen[String(r.key)] &&
        (r.value.holder === holder || (r.value.credentials || [])
          .some(function (c: Json) {
            return c.holder === holder;
          }));
      seen[String(r.key)] = true;
      return ok;
    });
    log.debug("Leaving HardwareTokens.rowsOf(). " + out.length);
    return out;
  }

  private static newestFirst(a: Json, b: Json): number {
    return String(b.registeredAt).localeCompare(String(a.registeredAt));
  }

  // -------------------------------------------------------------------------
  // THE REALM'S LIST, PAGED. Held whole (memory mode, development, an
  // incomplete index) it is the Map, sorted; on demand it is the store's
  // newest rows by `sortBy`, at most a thousand, which the page says. A
  // search by serial or by person is exact and answers any row.
  // -------------------------------------------------------------------------
  /**
   * A page of the realm's tokens.
   *
   * @param opts - `offset`, `limit`, `status` (`active`, `lost`, or
   *   `shared` for those several people hold, or `duplicate` for those
   *   whose device may have another record), `q` (a serial, or a username
   *   for that person's tokens)
   * @returns `{ ok, tokens, total, offset, limit, capped }`
   */
  async list(opts?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.list().");
    const o = opts || {};
    const limit = Math.max(1, Math.min(MAX_PAGE, Number(o.limit) || 25));
    const offset = Math.max(0, Number(o.offset) || 0);
    const status = STATUSES.concat(['shared', 'duplicate']).indexOf(
      String(o.status || '')) >= 0 ? String(o.status) : '';
    const q = HardwareTokens.text(o.q);
    let rows: Json[] = [];
    let capped = false;
    let total: number | null = null;
    // The record behind each row drawn, for the warning below.
    const records = new Map<string, Json>();
    const draw = (key: string, value: Json, holder?: string): Json => {
      log.debug("Entering draw().");
      records.set(key, value);
      log.debug("Leaving draw().");
      return this.view(key, value, holder);
    };
    if (q) {
      const person = this.holderOf(q);
      const byPerson = (await this.rowsOf(person)).map(function (r: Json) {
        return draw(String(r.key), r.value, person);
      }).sort(HardwareTokens.newestFirst);
      // A serial is one indexed question (`s:`), never a walk.
      let found: Json[] = [];
      try {
        found = await this.rowsOfSerial(q);
      } catch (e) {
        log.debug("Caught in HardwareTokens.list(): " +
                  ((e && e.message) || e));
        // The read pool cannot be asked: what this process holds.
        found = this.heldOfSerial(q);
      }
      const bySerial: Json[] = found.map((r: Json) => {
        return draw(String(r.key), r.value);
      });
      rows = byPerson.concat(bySerial.filter(function (one) {
        return !byPerson.some(function (p) {
          return p.key === one.key;
        });
      }));
    } else if (status === 'shared' && register.onDemandLive()) {
      // Every one of them, whatever its age: one indexed question.
      rows = (await register.lookupEntriesAsync(SHARED_INDEX)).filter(
        function (r: Json) {
          return r && r.value;
        }).map((r: Json) => {
        return draw(String(r.key), r.value);
      }).sort(HardwareTokens.newestFirst);
    } else if (status === 'duplicate' && register.onDemandLive()) {
      const marked = await this.filedUnder(TWIN_INDEX, NEWEST_CAP + 1);
      capped = marked.length > NEWEST_CAP;
      rows = marked.slice(0, NEWEST_CAP).filter(function (r: Json) {
        return r && r.value;
      }).map((r: Json) => {
        return draw(String(r.key), r.value);
      }).sort(HardwareTokens.newestFirst);
    } else if (register.onDemandLive()) {
      const newest = await register.newestAsync(NEWEST_CAP);
      rows = (newest || []).map((r: Json) => {
        return draw(String(r.key), r.value);
      });
      total = await register.countAsync();
      capped = total !== null && total > rows.length;
    } else {
      register.forEach((value: Json, key: Json) => {
        rows.push(draw(String(key), value));
      });
      rows.sort(HardwareTokens.newestFirst);
    }
    if (status) {
      rows = rows.filter(function (r) {
        return status === 'shared' ? r.shared
          : (status === 'duplicate' ? r.possibleDuplicate
                                    : r.status === status);
      });
    }
    let shown = rows.slice(offset, offset + limit);
    // One small indexed question for each blocked row drawn (#3182), a few
    // at a time: a page may hold three hundred.
    const blocked = shown.filter(function (r) {
      return r.blocked;
    });
    const atOnce = CommonProperties.SAME_SERIAL_AT_ONCE;
    for (let i = 0; i < blocked.length; i += atOnce) {
      await Promise.all(blocked.slice(i, i + atOnce).map(async (r) => {
        HardwareTokens.warned(r,
          await this.sameSerialAs(r.key, records.get(r.key)));
      }));
    }
    if (status === 'duplicate') {
      for (let i = 0; i < shown.length; i += atOnce) {
        await Promise.all(shown.slice(i, i + atOnce).map(async (r) => {
          r.duplicateOf = await this.twinsOf(r.key, records.get(r.key));
        }));
      }
      // One whose other record is gone since it was marked.
      shown = shown.filter(function (r) {
        return r.duplicateOf.length > 0;
      });
    }
    const out = { ok: true, tokens: shown,
                  total: total !== null && !status && !q ? total
                                                          : rows.length,
                  offset: offset, limit: limit, capped: capped };
    log.debug("Leaving HardwareTokens.list(). " + out.tokens.length);
    return out;
  }

  // The records that may be of this one's device, by key. It rejects where
  // the store cannot be asked.
  private async twinsOf(key: string, record: Json): Promise<string[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.twinsOf().");
    const rows = !record || !record.serial ? []
      : await this.rowsOfSerial(record.serial,
                                CommonProperties.SAME_SERIAL_READ + 1);
    log.debug("Leaving HardwareTokens.twinsOf().");
    return rows.filter(function (r: Json) {
      return String(r.key) !== key &&
        HardwareTokens.mayBeOne(record, r.value);
    }).map(function (r: Json) {
      return String(r.key);
    }).sort();
  }

  // Settles a record's `twins`; answers whether it wrote.
  private async settleTwins(key: string): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.settleTwins().");
    const read: Json = await this.rowAsync(key);
    const twins = (await this.twinsOf(key, read)).length ? 'yes' : '';
    // Read again after the wait: a merge may have taken it away.
    const now = register.get(key);
    if (!now || String((now.twins || {}).state || '') === twins) {
      log.debug("Leaving HardwareTokens.settleTwins(). As it was.");
      return false;
    }
    const row = this.advance(now, now);
    row.twins = HardwareTokens.twinsAs(now, twins);
    register.set(key, row);
    log.debug("Leaving HardwareTokens.settleTwins(). " + twins);
    return true;
  }

  // -------------------------------------------------------------------------
  // X3: THE EVIDENCE A CREDENTIAL CARRIES. Only an ACTIVE token's: a lost
  // token's credentials prove nothing about where their key is now.
  // -------------------------------------------------------------------------
  /**
   * What recorded attestation evidence says of one credential's key.
   *
   * @param kind - `fido` or `x509` (or a later phase's kind)
   * @param ref - the credential id, or the certificate's serial in hex
   * @returns `{ hardware, smartCard, token, source }`; both false when no
   *   active token lists it
   */
  evidenceFor(kind: string, ref: string): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.evidenceFor(). " + kind);
    const none = { hardware: false, smartCard: false, token: '',
                   source: '', pinPolicy: '', touchPolicy: '', firmware: '',
                   formFactor: '', fips: false };
    const wanted = HardwareTokens.refOf(kind, ref);
    if (!wanted) {
      log.debug("Leaving HardwareTokens.evidenceFor(). No reference.");
      return none;
    }
    let found: Json = null;
    try {
      found = this.byCredential(kind, wanted);
    } catch (e) {
      log.debug("Caught in HardwareTokens.evidenceFor(): " +
                ((e && e.message) || e));
      // A read that failed is no evidence: the claim is not earned.
      found = null;
    }
    if (!found || found.record.status !== 'active') {
      log.debug("Leaving HardwareTokens.evidenceFor(). None.");
      return none;
    }
    const c = (found.record.credentials || []).filter(function (one: Json) {
      return one.kind === kind && String(one.ref) === wanted;
    })[0];
    // A CARD AUTHENTICATION KEY (PIV slot 9e) IS NO EVIDENCE (the #1955
    // review): it works without a PIN, so it earns neither `hwk` nor `sc`,
    // whatever profile it was certified under.
    // NOR IS ONE FROM BEFORE THE TOKEN'S LAST LOSS (#3146), which is still to
    // be retired.
    if (HardwareTokens.owed(found.record, c)) {
      log.debug("Leaving HardwareTokens.evidenceFor(). Before a loss.");
      return none;
    }
    if (c && c.evidence && String(c.evidence.slot || '') === '9e') {
      log.debug("Leaving HardwareTokens.evidenceFor(). A card-auth key.");
      return none;
    }
    // The attestation's facts (#1955 P2, X4) beside the evidence: the
    // credential's policies and the token's firmware, form factor and FIPS
    // mark, each '' (false) where the evidence did not say.
    const out = c && c.evidence ? {
      hardware: c.evidence.hardware === true,
      smartCard: c.evidence.smartCard === true,
      token: found.key, source: String(c.evidence.source || ''),
      pinPolicy: String(c.evidence.pinPolicy || ''),
      touchPolicy: String(c.evidence.touchPolicy || ''),
      firmware: String(found.record.firmware || ''),
      formFactor: String(found.record.formFactor || ''),
      fips: found.record.fips === true } : none;
    log.debug("Leaving HardwareTokens.evidenceFor(). " +
              (out.hardware ? 'Hardware.' : 'None.'));
    return out;
  }

  /**
   * Whether the realm still lets the old PKINIT inference earn a hardware
   * claim (`hardwareTokens.hardwareClaims` is `inference`, the default).
   *
   * @returns true when the inference stands
   */
  inferenceAllowed(): boolean {
    const { log, config: cfg } = this.deps;
    log.debug("Entering HardwareTokens.inferenceAllowed().");
    let value = 'inference';
    try {
      value = String(cfg.value('hardwareTokens.hardwareClaims') ||
                     'inference');
    } catch (e) {
      log.debug("Caught in HardwareTokens.inferenceAllowed(): " +
                ((e && e.message) || e));
      // A setting that cannot be read keeps the behaviour before #1955.
      value = 'inference';
    }
    log.debug("Leaving HardwareTokens.inferenceAllowed(). " + value);
    return value !== 'evidence';
  }

  // -------------------------------------------------------------------------
  // A CERTIFICATE'S EVIDENCE (header, the #1955 review). `spec`: { der?,
  // thumbprint? (hex, any case, colons allowed: Node's `fingerprint256`),
  // serial?, username? }. By thumbprint first; a row filed by serial alone
  // (before the review) counts only when the enrolled record of that serial
  // is the same certificate; and with `username`, only when that person is
  // the credential's holder.
  // -------------------------------------------------------------------------
  /**
   * What recorded attestation evidence says of one certificate's key.
   *
   * @param spec - the certificate (its DER or thumbprint, and its serial)
   *   and the person presenting it
   * @returns evidenceFor()'s answer
   */
  certificateEvidence(spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.certificateEvidence().");
    const s = spec || {};
    let thumb = String(s.thumbprint || '').toLowerCase()
      .replace(/[^0-9a-f]/g, '');
    if (s.der) {
      try {
        thumb = this.deps.crypto.digest('sha256', Buffer.from(s.der), 'hex');
      } catch (e) {
        log.debug("Caught in HardwareTokens.certificateEvidence(): " +
                  ((e && e.message) || e));
        thumb = '';
      }
    }
    const serial = HardwareTokens.refOf('x509', s.serial);
    let ev = thumb.length === 64 ? this.evidenceFor('x509', 'sha256:' + thumb)
                                 : this.evidenceFor('x509', '');
    let ref = ev.token ? 'sha256:' + thumb : '';
    if (!ev.token && serial && thumb.length === 64) {
      const old = this.evidenceFor('x509', serial);
      if (old.token && this.sameCertificate(old.token, serial, thumb)) {
        ev = old;
        ref = serial;
      }
    }
    if (ev.token && s.username !== undefined) {
      ev = this.holdersOwn(ev, 'x509', ref, String(s.username || ''));
    }
    log.debug("Leaving HardwareTokens.certificateEvidence(). " +
              (ev.hardware ? 'Hardware.' : 'None.'));
    return ev;
  }

  /**
   * What recorded evidence says of an imported token's one-time-code
   * credential, for the person presenting a code of it. The reference is
   * read off that person's entry, so the register is asked whose it is.
   *
   * @param kind - `hotp` or `totp`
   * @param ref - the credential's reference, the token it names
   * @param username - the person presenting the code
   * @returns evidenceFor()'s answer, empty for anybody but the holder
   */
  oathEvidence(kind: string, ref: string, username: string): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.oathEvidence(). " + kind);
    const ev = this.evidenceFor(kind, ref);
    const out = ev.token ? this.holdersOwn(ev, kind,
      HardwareTokens.refOf(kind, ref), username) : ev;
    log.debug("Leaving HardwareTokens.oathEvidence(). " +
              (out.hardware ? 'Hardware.' : 'None.'));
    return out;
  }

  // Evidence of a credential for its holder, and none for anybody else.
  private holdersOwn(ev: Json, kind: string, ref: string,
                     username: string): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.holdersOwn(). " + kind);
    const holder = this.holderOf(username);
    const record = register.get(ev.token);
    const c = ((record && record.credentials) || []).filter(
      function (one: Json) {
        return one.kind === kind && String(one.ref) === ref;
      })[0];
    const theirs = String((c && c.holder) ||
                          (record && record.holder) || '');
    if (!holder || theirs !== holder) {
      log.info('hardware_tokens: a credential (' + kind + ') on token ' +
               ev.token + ' was presented by somebody other than its ' +
               'holder; it earns nothing.');
      log.debug("Leaving HardwareTokens.holdersOwn(). Not the holder.");
      return this.evidenceFor(kind, '');
    }
    log.debug("Leaving HardwareTokens.holdersOwn(). The holder's.");
    return ev;
  }

  // Whether a credential filed by serial is the certificate with this
  // thumbprint: the credential's own thumbprint where it has one, else the
  // enrolled record of that serial (`cert_enrollment.findEnrolled()`).
  private sameCertificate(key: string, serial: string,
                          thumb: string): boolean {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.sameCertificate().");
    const record = register.get(key);
    const c = ((record && record.credentials) || []).filter(
      function (one: Json) {
        return one.kind === 'x509' && String(one.ref) === serial;
      })[0];
    if (c && c.thumbprint) {
      log.debug("Leaving HardwareTokens.sameCertificate(). Its own.");
      return String(c.thumbprint) === thumb;
    }
    let found: Json = null;
    try {
      found = this.deps.loadEnrollment().findEnrolled(serial,
        c && c.family ? c.family : undefined);
    } catch (e) {
      log.debug("Caught in HardwareTokens.sameCertificate(): " +
                ((e && e.message) || e));
      found = null;
    }
    const same = !!(found && found.record && found.record.thumbprint &&
      String(found.record.thumbprint).toLowerCase() === thumb);
    log.debug("Leaving HardwareTokens.sameCertificate(). " + same);
    return same;
  }

  // The certificate sign-in's claim (the two TLS doors): `swk` as before,
  // `hwk` where the evidence says the key is hardware, and `sc` beside it
  // where the evidence says the key is on a smart card. Never inferred: a
  // TLS sign-in had no inference to keep.
  /**
   * The RFC 8176 amr a certificate sign-in earns.
   *
   * @param cert - `certificateEvidence()`'s spec, or (before the #1955
   *   review) the certificate's serial in hex
   * @returns `['swk']`, `['hwk']` or `['hwk','sc']`
   */
  certificateAmr(cert: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.certificateAmr().");
    const ev = cert && typeof cert === 'object'
      ? this.certificateEvidence(cert)
      : this.evidenceFor('x509', String(cert || ''));
    const out = ev.hardware ? (ev.smartCard ? ['hwk', 'sc'] : ['hwk'])
                            : ['swk'];
    log.debug("Leaving HardwareTokens.certificateAmr(). " + out.join(','));
    return out;
  }

  // -------------------------------------------------------------------------
  // X3 FOR A PASSKEY (the #1955 review). Under `inference` (the default) a
  // WebAuthn assertion earns `hwk` as it always did. Under `evidence` it
  // earns `hwk` only where its key's attestation was verified and trusted —
  // an active token in this register lists it, or the stored attestation
  // chained to the realm's anchors — and `swk` otherwise: a synced passkey
  // or a key with `none` attestation proves possession of a key, not where
  // it lives.
  // -------------------------------------------------------------------------
  /**
   * The RFC 8176 key value a WebAuthn assertion earns.
   *
   * @param username - the person
   * @param credentialId - the credential that answered
   * @returns `hwk` or `swk`
   */
  fidoAmr(username: string, credentialId: string): string {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.fidoAmr().");
    if (this.inferenceAllowed()) {
      log.debug("Leaving HardwareTokens.fidoAmr(). Inferred.");
      return 'hwk';
    }
    const id = String(credentialId || '');
    const ev = this.evidenceFor('fido', id);
    if (ev.hardware) {
      log.debug("Leaving HardwareTokens.fidoAmr(). A token's.");
      return 'hwk';
    }
    let key: Json = null;
    try {
      key = (this.deps.loadCredentials().keysOf(String(username || '')) ||
             []).filter(function (one: Json) {
        return String(one.credentialId) === id;
      })[0] || null;
    } catch (e) {
      log.debug("Caught in HardwareTokens.fidoAmr(): " +
                ((e && e.message) || e));
      // No key to read is no evidence.
      key = null;
    }
    const att = (key && key.attestation) || {};
    const out = att.verified === true && att.trusted === true ? 'hwk'
                                                              : 'swk';
    log.debug("Leaving HardwareTokens.fidoAmr(). " + out);
    return out;
  }

  // -------------------------------------------------------------------------
  // WHICH TOKEN A CALLER'S KEY NAMES (#2095). The register files a token
  // under `<vendor>/<serial>` (`keyOf()`), and that is what the console,
  // the portal's token list and every answer of this register call its
  // key. An importer that keeps an inventory of its own answers ITS key:
  // the PSKC import answers `<vendor>/<serial>/<key id>` (`oath_tokens.
  // keyOf()`), because one device may carry several seeds. A caller
  // holding only the import's answer could not report the token lost
  // (404, STS-HWTOKEN-0005). So a key that names no token is looked up as
  // a CREDENTIAL REFERENCE: an assigned OATH token's credential is filed
  // with `ref` the inventory key, and the credential index (`c:<kind>:
  // <ref>`) answers the token that lists it in one indexed question per
  // kind, never a walk. `<vendor>/<serial>` is asked first and answers as
  // it always did (backwards compatibility since 1.0.0). An unassigned
  // inventory row names no token here, and stays a 404: there is nothing
  // in the register to mark.
  // -------------------------------------------------------------------------
  private async tokenKeyOf(given: string): Promise<string> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.tokenKeyOf().");
    if (!given || await this.rowAsync(given)) {
      log.debug("Leaving HardwareTokens.tokenKeyOf(). As given.");
      return given;
    }
    let into = '';
    try {
      into = await this.mergedIntoAsync(given);
    } catch (e) {
      log.debug("Caught in HardwareTokens.tokenKeyOf(): " +
                ((e && e.message) || e));
      // Unknown here, as a key nobody holds is.
    }
    if (into) {
      log.debug("Leaving HardwareTokens.tokenKeyOf(). Merged.");
      return into;
    }
    for (const kind of CREDENTIAL_KINDS) {
      const index = 'c:' + kind + ':' + given;
      let rows: Json[] = [];
      try {
        rows = await register.lookupEntriesAsync(index);
      } catch (e) {
        log.debug("Caught in HardwareTokens.tokenKeyOf(): " +
                  ((e && e.message) || e));
        // The read pool cannot be asked: what this process holds.
        rows = register.lookup(index).map(function (k: Json) {
          return { key: k, value: register.get(k) };
        });
      }
      // A stale index row answers a record that no longer lists it.
      const found = rows.filter(function (r: Json) {
        return r && r.value && (r.value.credentials || [])
          .some(function (c: Json) {
            return c && c.kind === kind && c.ref === given;
          });
      })[0];
      if (found) {
        log.debug("Leaving HardwareTokens.tokenKeyOf(). A " + kind +
                  " credential's token.");
        return String(found.key);
      }
    }
    log.debug("Leaving HardwareTokens.tokenKeyOf(). None.");
    return given;
  }

  // -------------------------------------------------------------------------
  // X2: THE LOST-KEY ACT. `spec`: { key (the token's `<vendor>/<serial>`,
  // or a credential reference on it such as the PSKC import's key, #2095),
  // actor, via, initiatingEntity
  // ('user' | 'admin'), onlyHolder? (a username: the portal, which retires
  // only the caller's own credentials and refuses another's token) }.
  // -------------------------------------------------------------------------
  // THE KEY IDENTITIES OF ONE CREDENTIAL (`device_blocks.ts`): what it
  // recorded, what its reference says, and a certificate's public key off
  // the enrolled record.
  private identitiesOf(c: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.identitiesOf().");
    const names = this.deps.loadBlocks().DeviceBlocks;
    const ref = String((c && c.ref) || '');
    let out: string[] = Array.isArray(c.keys) ? c.keys.map(String) : [];
    if (c.kind === 'fido') {
      out = out.concat(names.fidoKeys(ref));
    } else if (c.kind === 'ssh') {
      out = out.concat(names.sshKeys(ref));
    } else if (c.kind === 'openpgp') {
      out = out.concat(names.openpgpKeys([ref]));
    } else if (c.kind === 'x509') {
      const serial = c.serial || (ref.indexOf('sha256:') === 0 ? '' : ref);
      try {
        const found = serial ? this.deps.loadEnrollment().findEnrolled(
          serial, c.family || undefined) : null;
        out = out.concat(names.certificateKeys(
          found && found.record && found.record.certificatePem));
      } catch (e) {
        log.debug("Caught in HardwareTokens.identitiesOf(): " +
                  ((e && e.message) || e));
        // Not enrolled here: the certificate is revoked by its serial, and
        // the device is blocked by its own.
      }
    }
    log.debug("Leaving HardwareTokens.identitiesOf(). " + out.length);
    return Array.from(new Set(out));
  }

  // Why a registration on this device is refused, or null.
  private blockedRefusal(held: Json, question: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.blockedRefusal().");
    const refused = this.deps.loadBlocks().refusalFor(question);
    if (refused) {
      log.debug("Leaving HardwareTokens.blockedRefusal(). Blocked.");
      return refused;
    }
    if (held && held.status === 'lost' && !(held.lost || {}).released) {
      log.debug("Leaving HardwareTokens.blockedRefusal(). Lost.");
      return this.refuse('STS-HWTOKEN-0018', 'This device was reported ' +
        String((held.lost || {}).reason || 'lost') + ' in this realm, so it ' +
        'cannot be used here. If it was found, ask an administrator to ' +
        'unblock it.');
    }
    log.debug("Leaving HardwareTokens.blockedRefusal(). Not blocked.");
    return null;
  }

  // What a report may say happened: '' for a value that is neither.
  private reasonOf(given: unknown): string {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.reasonOf().");
    const reason = String(given || 'lost');
    log.debug("Leaving HardwareTokens.reasonOf().");
    return this.deps.loadBlocks().DeviceBlocks.REASONS.indexOf(reason) >= 0
      ? reason : '';
  }

  // -------------------------------------------------------------------------
  // A PASSKEY'S DEVICE, WHERE THE DEVICE GAVE NO SERIAL (#3147). Most
  // retail keys name none, so there is no token to report; the person names
  // the passkey instead. The passkey is retired as a token's is and its
  // credential blocked. A NEW passkey made on that device cannot be told
  // from any other device's, and is not refused.
  // -------------------------------------------------------------------------
  // WHETHER ONE MORE OF A PERSON'S PASSKEYS WITH NO SERIAL IS BLOCKED. A
  // blocked key is kept for good and its digest is held by every process,
  // and anybody can make passkeys in software and report them, so a person's
  // reports block `SERIALLESS_BLOCKS` a year. Past that the passkey is still
  // removed, and refused only while it could not be. A device WITH a serial
  // is attested hardware, which nobody makes up. Counted in the store every
  // node shares; without one (a single process) there is no limit, and a
  // store that cannot be asked does not weaken a report.
  private async mayBlockSerialless(holder: string): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.mayBlockSerialless().");
    const answer = await this.deps.loadCounters().countInWindow({
      scope: 'hardware-tokens.serialless', key: holder,
      windowMs: CommonProperties.SERIALLESS_BLOCKS_WINDOW_MS });
    const out = !answer || !answer.ok ||
      Number(answer.count) <= CommonProperties.SERIALLESS_BLOCKS;
    log.debug("Leaving HardwareTokens.mayBlockSerialless(). " + out);
    return out;
  }

  /**
   * Reports the device of one passkey lost or stolen: the whole token when
   * the passkey is on a registered one, and the passkey alone otherwise.
   *
   * @param spec - `{ username, credentialId, reason?, actor, via,
   *   initiatingEntity, onlyHolder? }`
   * @returns what `markLost()` answers; for a device that is not in the
   *   register, `token` is a row of the same shape whose `key`, `vendor`
   *   and `serial` are empty. It is never null: `/admin-api` has published
   *   an object there since 1.2.0
   */
  async markPasskeyLost(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.markPasskeyLost().");
    const s = spec || {};
    const username = String(s.username || '');
    const ref = String(s.credentialId || '');
    const reason = this.reasonOf(s.reason);
    if (!reason) {
      log.debug("Leaving HardwareTokens.markPasskeyLost(). Reason.");
      return this.refuse('STS-HWTOKEN-0020',
        'reason must be "lost" or "stolen".');
    }
    const key = ref ? (this.deps.loadCredentials().keysOf(username) || [])
      .filter(function (k: Json) {
        return String(k.credentialId) === ref;
      })[0] : null;
    if (!key) {
      log.debug("Leaving HardwareTokens.markPasskeyLost(). Unknown.");
      return this.refuse('STS-HWTOKEN-0005', 'No such passkey is held by ' +
        HardwareTokens.text(username) + '.');
    }
    const token = await this.tokenKeyOf(ref);
    if (token !== ref) {
      log.debug("Leaving HardwareTokens.markPasskeyLost(). Its token.");
      return this.markLost(Object.assign({}, s, { key: token }));
    }
    const actor = String(s.actor || username);
    const holder = this.holderOf(username);
    const block = () => {
      this.deps.loadBlocks().block({ reason: reason,
        keys: this.identitiesOf({ kind: 'fido', ref: ref }) });
    };
    const within = await this.mayBlockSerialless(holder);
    if (within) {
      block();
    }
    const credential: Json = { kind: 'fido', ref: ref, holder: holder };
    const recoveries = this.noteLossRecoveries({ holder: holder,
      credentials: [credential] }, '');
    const answer = this.retireFido({ vendor: '', serial: '',
      lost: { reason: reason } }, credential as TokenCredential, {
      username: username, actor: actor, via: String(s.via || ''),
      initiatingEntity: s.initiatingEntity === 'admin' ? 'admin' : 'user' });
    if (!within && !answer.ok) {
      // Still on the entry, so it has to be refused at a sign-in.
      block();
    }
    const blocked = within || !answer.ok;
    const row = { kind: 'fido', ref: ref, label: 'FIDO credential',
                  ok: !!answer.ok, errorCode: String(answer.errorCode || ''),
                  why: String(answer.why || ''),
                  sessionsEnded: Number(answer.sessionsEnded || 0) };
    this.recordAudit('hardware-token.lost', actor, username,
      'The device of a passkey of ' + username + ' was reported ' + reason +
      ': the passkey was ' + (row.ok ? '' : 'NOT ') + 'removed',
      { reason: reason, via: String(s.via || ''),
        evidence: String(s.evidence || ''),
        retired: row.ok ? [row] : [], notRetired: row.ok ? [] : [row],
        keyBlocked: blocked,
        recoveryNoted: recoveries, errorCode: row.errorCode || undefined });
    log.debug("Leaving HardwareTokens.markPasskeyLost(). " + row.ok);
    const now = this.nowIso();
    const drawn = this.view('', { holder: holder,
      status: 'lost', lost: { at: now, by: actor, reason: reason },
      updatedAt: now, credentials: [Object.assign({}, credential, {
        label: row.label, retired: { ok: row.ok } })] },
                            String(s.onlyHolder || '') ? holder : undefined);
    // Said only where it is so: past the year's limit the passkey is gone
    // and its key is not refused.
    drawn.blocked = blocked;
    return { ok: true, token: drawn,
             retired: row.ok ? [row] : [],
             notRetired: row.ok ? [] : [row], recoveryNoted: recoveries };
  }

  // -------------------------------------------------------------------------
  // THE DEVICE CAME BACK (#3147, rcbj 2026-12-22: "administrators only,
  // with a required reason and audit entry"). The DEVICE is released; every
  // credential that was on it stays revoked and every key stays refused, so
  // its owner makes new ones on it. The loss stays on the record with who
  // released it and why, and the next registration starts a new life
  // (`recordAttested()`), which keeps it as `previousLoss`.
  // -------------------------------------------------------------------------
  /**
   * Whether a device was reported lost and an administrator unblocked it.
   *
   * @param vendor - its maker, as the caller's source spells it
   * @param serial - its serial
   * @returns a promise of true when it was
   */
  async wasUnblocked(vendor: string, serial: string): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.wasUnblocked().");
    const key = HardwareTokens.keyOf(vendor, serial);
    const same = register.get(key) ? null
      : this.sameDevice(HardwareTokens.vendorSlug(vendor), serial, '');
    const row: Json = await this.rowAsync(same ? same.key : key);
    const lost = row && (row.lost || row.previousLoss);
    log.debug("Leaving HardwareTokens.wasUnblocked().");
    return !!(lost && lost.released);
  }

  /**
   * Unblocks a device that was reported lost or stolen.
   *
   * @param spec - `{ key, reason, actor, via }`
   * @returns `{ ok, token }`, or a refusal
   */
  async unblock(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.unblock().");
    const s = spec || {};
    const why = HardwareTokens.text(s.reason).trim();
    if (!why) {
      log.debug("Leaving HardwareTokens.unblock(). No reason.");
      return this.refuse('STS-HWTOKEN-0021', 'Say why the device is being ' +
        'unblocked (reason).');
    }
    const key = await this.tokenKeyOf(String(s.key || ''));
    let record: Json = await this.rowAsync(key);
    if (!record) {
      log.debug("Leaving HardwareTokens.unblock(). Unknown.");
      return this.refuse('STS-HWTOKEN-0005', 'No hardware token "' +
        HardwareTokens.text(s.key) + '" is in this realm\'s register.');
    }
    if (record.status !== 'lost' || (record.lost || {}).released) {
      log.debug("Leaving HardwareTokens.unblock(). Not blocked.");
      return this.refuse('STS-HWTOKEN-0022', 'Hardware token ' + key +
        ' is not blocked.');
    }
    // What the loss never retired goes before the device comes back (#3146):
    // its keys stay blocked.
    const finished = async (k: string, of: Json): Promise<Json> => {
      log.debug("Entering finished().");
      if (HardwareTokens.unsettled(of).length) {
        await this.markRecordLost({ key: k, via: String(of.lost.via || ''),
          actor: String(of.lost.by || ''), initiatingEntity: 'admin' },
          { finishing: String(of.lost.at) });
      }
      log.debug("Leaving finished().");
      return await this.rowAsync(k) || of;
    };
    record = await finished(key, record);
    // THE BLOCK MUST BE READABLE TO BE RELEASED: asked before the record says
    // it is, or a store that failed between the two would leave a device
    // that is refused and that nobody can unblock.
    const asked = this.deps.loadBlocks().refusalFor({
      vendor: String(record.vendor), serial: String(record.serial) });
    if (errorCodes.codeOf(asked) === 'STS-HWTOKEN-0019') {
      log.debug("Leaving HardwareTokens.unblock(). The block was not read.");
      return asked;
    }
    const now = this.nowIso();
    const actor = String(s.actor || '');
    const next = JSON.parse(JSON.stringify(record));
    next.lost = Object.assign({}, next.lost, {
      released: { at: now, by: actor, via: String(s.via || ''),
                  reason: why } });
    next.updatedAt = now;
    // THE BLOCK FIRST: a failure between the two leaves the record saying
    // lost, which refuses the device at a registration on its own
    // (`blockedRefusal()`), and the unblock can be made again. The other way
    // round the record would say unblocked while the block still refused.
    const release = (of: Json): void => {
      log.debug("Entering release().");
      HardwareTokens.namesOf(of).forEach((vendor) => {
        this.deps.loadBlocks().release(vendor, String(of.serial),
                                       String((of.lost || {}).at || ''));
      });
      log.debug("Leaving release().");
    };
    release(record);
    this.put(key, next, record);
    // And every other record of the device (#3146), or one of them would go
    // on refusing it.
    for (const other of await this.siblingsOf(key, record)) {
      let held: Json = await this.rowAsync(other);
      if (held && held.status === 'lost' && !(held.lost || {}).released) {
        held = await finished(other, held);
        const freed = JSON.parse(JSON.stringify(held));
        freed.lost = Object.assign({}, freed.lost,
                                   { released: next.lost.released });
        freed.updatedAt = now;
        release(held);
        this.put(other, freed, held);
      }
    }
    this.recordAudit('hardware-token.unblock', actor,
      this.nameOfHolder(record.holder), 'Hardware token ' + key + ', ' +
      'reported ' + String((record.lost || {}).reason || 'lost') + ', was ' +
      'unblocked: ' + why, { key: key, via: String(s.via || ''),
                             reason: why });
    log.debug("Leaving HardwareTokens.unblock(). Released.");
    return { ok: true, token: this.view(key, next) };
  }

  // -------------------------------------------------------------------------
  // TWO RECORDS OF ONE DEVICE MADE ONE (#3195), by an administrator, who
  // says they are: the serial is the same, and nothing here can tell more.
  // `key` stays and `duplicate` goes. TWO MAKERS' DEVICES ARE REFUSED
  // (`mayBeOne()`): a loss report would block somebody else's.
  //
  // A DEVICE REPORTED LOST UNDER EITHER IS LOST: the other's credentials are
  // retired first, as a report retires them.
  //
  // THE ONE THAT STAYS IS WRITTEN AND COMMITTED BEFORE THE OTHER GOES, so a
  // merge that stops half way leaves both, and doing it again finishes it.
  // Under the lock a registration on the device holds. A LOSS REPORT TAKES NO
  // LOCK, since it must never wait for one: both records are written in one
  // commit, which merges in what another node wrote, and then read again.
  // Where the one that stays was reported lost meanwhile, what came to it is
  // retired too; where the other changed, it is left, to be merged again,
  // and where the change is a loss the one that stays is reported lost. A
  // report not in the store by then finds the merge itself (`markLost()`).
  // -------------------------------------------------------------------------
  /**
   * Merges a duplicate record into the one that stays.
   *
   * @param spec - `{ key, duplicate, actor, via }`
   * @returns `{ ok, token, merged, retired, notRetired }`, or a refusal
   */
  async merge(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.merge().");
    const s = spec || {};
    const key = HardwareTokens.text(s.key);
    const other = HardwareTokens.text(s.duplicate);
    const missing = (name: string): Json => {
      log.debug("Entering missing().");
      log.debug("Leaving missing().");
      return this.refuse('STS-HWTOKEN-0005', 'No hardware token "' + name +
                         '" is in this realm\'s register.');
    };
    const again = (why: string): Json => {
      log.debug("Entering again().");
      log.debug("Leaving again().");
      return this.refuse('STS-HWTOKEN-0031', why + ' Try again.');
    };
    let into: Json = await this.rowAsync(key);
    let from: Json = await this.rowAsync(other);
    // Merged already: asked twice, or by somebody else a moment ago.
    const before = (): boolean => {
      log.debug("Entering before().");
      log.debug("Leaving before().");
      return !!into && !from && (into.mergedKeys || []).indexOf(other) >= 0;
    };
    const said = (retired: Json[], notRetired: Json[]): Json => {
      log.debug("Entering said().");
      log.debug("Leaving said().");
      return { ok: true, token: this.view(key, register.get(key) || into),
               merged: other, retired: retired, notRetired: notRetired };
    };
    if (before()) {
      log.debug("Leaving HardwareTokens.merge(). Merged before.");
      return said([], []);
    }
    if (!into || !from) {
      log.debug("Leaving HardwareTokens.merge(). Unknown.");
      return missing(into ? other : key);
    }
    const wrong = this.mergeProblem(key, other, into, from);
    if (wrong) {
      log.debug("Leaving HardwareTokens.merge(). Refused.");
      return this.refuse('STS-HWTOKEN-0030', wrong);
    }
    const lock: Json = await this.lockDevice(into.serial);
    if (!lock.ok) {
      log.debug("Leaving HardwareTokens.merge(). No lock.");
      return again('Another change to this device is under way.');
    }
    let retired: Json[] = [];
    let notRetired: Json[] = [];
    let written = false;
    const report = (how: string): void => {
      log.debug("Entering report().");
      this.recordAudit('hardware-token.merge', s.actor,
        this.nameOfHolder(String(into.holder || '')), 'Hardware token ' +
        other + ' was merged into ' + key + ', as one device' + how,
        { key: key, merged: other, via: String(s.via || ''),
          retired: retired, notRetired: notRetired });
      log.debug("Leaving report().");
    };
    const partly = (why: string): Json => {
      log.debug("Entering partly().");
      report('; its credentials are on both, and it is still there');
      log.debug("Leaving partly().");
      return again(why);
    };
    try {
      into = await this.rowAsync(key);
      from = await this.rowAsync(other);
      if (before()) {
        log.debug("Leaving HardwareTokens.merge(). Merged meanwhile.");
        return said([], []);
      }
      if (!into || !from) {
        log.debug("Leaving HardwareTokens.merge(). Gone.");
        return missing(into ? other : key);
      }
      // Asked again of what is there now: a merge or a registration may have
      // ended while this waited.
      const now = this.mergeProblem(key, other, into, from);
      if (now) {
        log.debug("Leaving HardwareTokens.merge(). Refused now.");
        return this.refuse('STS-HWTOKEN-0030', now);
      }
      if (HardwareTokens.isBlocked(into) !== HardwareTokens.isBlocked(from)) {
        const lost = HardwareTokens.isBlocked(into) ? into : from;
        const ended = await this.markRecordLost({
          key: lost === into ? other : key, actor: s.actor, via: s.via,
          initiatingEntity: 'admin', reason: (lost.lost || {}).reason },
          { sibling: true });
        if (!ended.ok) {
          log.debug("Leaving HardwareTokens.merge(). Not reported.");
          return again('The other record could not be reported lost.');
        }
        retired = ended.retired;
        notRetired = ended.notRetired;
        into = await this.rowAsync(key);
        from = await this.rowAsync(other);
      }
      const next = this.mergedOf(other, into, from);
      this.put(key, next, into);
      register.set(other, this.advance(from, from));
      await this.deps.committed();
      written = true;
      const refsOf = function (row: Json): string[] {
        return ((row && row.credentials) || []).map(function (c: Json) {
          return String(c.kind) + ':' + String(c.ref);
        }).sort();
      };
      const kept = refsOf(register.get(key));
      if (HardwareTokens.isBlocked(register.get(key)) &&
          next.status !== 'lost') {
        const ended = await this.markRecordLost({ key: key, actor: s.actor,
          via: s.via, initiatingEntity: 'admin',
          reason: (register.get(key).lost || {}).reason });
        // Nothing left to retire is a report that saw them all.
        if (!ended.ok && errorCodes.codeOf(ended) !== 'STS-HWTOKEN-0006') {
          log.debug("Leaving HardwareTokens.merge(). Lost meanwhile.");
          return partly('The device was reported lost while the records ' +
                        'were being merged.');
        }
        retired = retired.concat(ended.retired || []);
        notRetired = notRetired.concat(ended.notRetired || []);
      }
      const left: Json = register.get(other);
      // Reported lost or unblocked by itself. A report of the one that stays
      // reaches both, and is no reason to stop.
      const stays = HardwareTokens.isBlocked(register.get(key));
      // A REPORT THAT LOOKED BEFORE THIS MERGE WAS IN THE STORE did not see
      // the one that stays, which holds the device's credentials by now.
      if (left && !stays && HardwareTokens.isBlocked(left) &&
          !HardwareTokens.isBlocked(from)) {
        const ended = await this.markRecordLost({ key: key, actor: s.actor,
          via: s.via, initiatingEntity: 'admin',
          reason: (left.lost || {}).reason }, { sibling: true });
        retired = retired.concat(ended.retired || []);
        notRetired = notRetired.concat(ended.notRetired || []);
        log.debug("Leaving HardwareTokens.merge(). The other was lost.");
        return partly(ended.ok
          ? 'The other record was reported lost while the two were being ' +
            'merged, and so is this one now.'
          : 'The other record was reported lost while the two were being ' +
            'merged, and this one could not be.');
      }
      if (!left || refsOf(left).join() !== refsOf(from).join() ||
          (HardwareTokens.isBlocked(left) && !stays) ||
          (HardwareTokens.isBlocked(from) &&
           !HardwareTokens.isBlocked(left)) ||
          refsOf(from).some(function (one) {
            return refsOf(next).indexOf(one) >= 0 && kept.indexOf(one) < 0;
          })) {
        log.debug("Leaving HardwareTokens.merge(). Written meanwhile.");
        return partly('One of the records changed while they were being ' +
                      'merged.');
      }
      if (this.projectRecord(other, null, from)) {
        log.debug("Leaving HardwareTokens.merge(). An entry was not written.");
        return partly('A holder\'s entry could not be written.');
      }
      register.delete(other);
      await this.deps.committed();
    } catch (e) {
      log.error(this.deps.errorCodes.tag('STS-HWTOKEN-0031') +
                'hardware_tokens: token ' + other + ' was not merged into ' +
                key + ': ' + ((e && e.message) || e));
      log.debug("Leaving HardwareTokens.merge(). Failed.");
      return (written ? partly : again)(
        'The two records could not be merged.');
    } finally {
      await this.deps.loadLock().release(lock);
    }
    report('');
    try {
      for (const one of [key].concat(await this.twinsOf(key, into))) {
        await this.settleTwins(one);
      }
    } catch (e) {
      log.debug("Caught in HardwareTokens.merge(): " +
                ((e && e.message) || e));
      // The list drops one whose other record is gone.
    }
    log.debug("Leaving HardwareTokens.merge(). Merged.");
    return said(retired, notRetired);
  }

  // -------------------------------------------------------------------------
  // THE MAKER OF A DEVICE WHOSE RECORD NAMES NONE (#3195). Its key stays:
  // credentials, certificates and entries name it. The name it had joins
  // `mergedVendors`, so a later import that names no maker joins it, and an
  // unblock releases both.
  // -------------------------------------------------------------------------
  /**
   * Names the maker of a token's record that names none.
   *
   * @param spec - `{ key, manufacturer, actor, via }`
   * @returns `{ ok, token, others }`, `others` the records of other makers'
   *   devices with the same number, or a refusal
   */
  async nameMaker(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.nameMaker().");
    const s = spec || {};
    const maker = HardwareTokens.text(s.manufacturer);
    if (!HardwareTokens.makerOf(maker)) {
      log.debug("Leaving HardwareTokens.nameMaker(). No name.");
      return this.refuse('STS-HWTOKEN-0032', 'manufacturer must be the ' +
        'name of the device\'s maker, with a letter or a digit in it.');
    }
    const key = await this.tokenKeyOf(String(s.key || ''));
    const read: Json = await this.rowAsync(key);
    if (!read) {
      log.debug("Leaving HardwareTokens.nameMaker(). Unknown.");
      return this.refuse('STS-HWTOKEN-0005', 'No hardware token "' +
        HardwareTokens.text(s.key) + '" is in this realm\'s register.');
    }
    const lock: Json = await this.lockDevice(read.serial);
    if (!lock.ok) {
      log.debug("Leaving HardwareTokens.nameMaker(). No lock.");
      return this.refuse('STS-HWTOKEN-0033', 'Another change to this ' +
        'device is under way. Try again.');
    }
    try {
      const record: Json = await this.rowAsync(key);
      if (!record || HardwareTokens.makerOf(record.vendor)) {
        log.debug("Leaving HardwareTokens.nameMaker(). Named.");
        return this.refuse('STS-HWTOKEN-0033', 'Hardware token ' + key +
          ' already names its maker.');
      }
      const next = JSON.parse(JSON.stringify(record));
      next.vendor = HardwareTokens.vendorSlug(maker);
      const same = (await this.rowsOfSerial(record.serial)).filter(
        function (r: Json) {
          return String(r.key) !== key;
        });
      const own = same.filter(function (r: Json) {
        return HardwareTokens.isDevice(next, r.value);
      })[0];
      if (own) {
        log.debug("Leaving HardwareTokens.nameMaker(). Has a record.");
        return this.refuse('STS-HWTOKEN-0033', 'That maker\'s device with ' +
          'this serial number is on record as ' + String(own.key) +
          '. Merge the two records instead.');
      }
      next.mergedVendors = Array.from(new Set((next.mergedVendors || [])
        .concat([String(record.vendor)]))).sort();
      next.twins = HardwareTokens.twinsAs(record, 'check');
      next.updatedAt = this.nowIso();
      // Blocked by its new name before it has it.
      if (HardwareTokens.isBlocked(record)) {
        this.deps.loadBlocks().block({ vendor: next.vendor,
          serial: record.serial,
          reason: this.reasonOf(record.lost.reason) || 'lost',
          at: String(record.lost.at || '') });
      }
      this.put(key, next, record);
      const others = same.map(function (r: Json) {
        return String(r.key);
      });
      this.recordAudit('hardware-token.name-maker', s.actor,
        this.nameOfHolder(String(record.holder || '')), 'The maker of ' +
        'hardware token ' + key + ' was named: ' + maker,
        // The devices it is said not to be.
        { key: key, manufacturer: maker, others: others,
          via: String(s.via || '') });
      log.debug("Leaving HardwareTokens.nameMaker(). Named now.");
      return { ok: true, token: this.view(key, next), others: others };
    } finally {
      await this.deps.loadLock().release(lock);
    }
  }

  /**
   * The records of a serial that are not this maker's device (#3195): what
   * naming a maker says a token is not.
   *
   * @param device - `{ vendor, serial }`
   * @returns their keys
   */
  async othersOfNumber(device: Json): Promise<string[]> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.othersOfNumber().");
    const asked = HardwareTokens.askedOf(device);
    const rows = await this.rowsOfSerial(device.serial);
    log.debug("Leaving HardwareTokens.othersOfNumber().");
    return rows.filter(function (r: Json) {
      return !HardwareTokens.isDevice(asked, r.value);
    }).map(function (r: Json) {
      return String(r.key);
    });
  }

  // Why two records cannot be merged, or ''.
  private mergeProblem(key: string, other: string, into: Json, from: Json):
      string {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.mergeProblem().");
    let out = '';
    if (key === other) {
      out = 'Name two records: the one that stays and its duplicate.';
    } else if (HardwareTokens.serialKey(into.serial) !==
               HardwareTokens.serialKey(from.serial)) {
      out = 'Two records are of one device only where their serial numbers ' +
        'are the same. ' + key + ' and ' + other + ' have different ones.';
    } else if (!HardwareTokens.mayBeOne(into, from)) {
      out = key + ' and ' + other + ' name two makers, so they are two ' +
        'devices with one serial number.';
    } else if (!HardwareTokens.makerOf(into.vendor) &&
               HardwareTokens.makerOf(from.vendor)) {
      out = 'Merge the other way round: ' + other + ' names the device\'s ' +
        'maker and ' + key + ' does not.';
    } else if ((into.credentials || []).length +
               (from.credentials || []).length > MAX_CREDENTIALS) {
      out = 'The two records have more than ' + MAX_CREDENTIALS +
        ' credentials between them, which is the most one record holds.';
    }
    log.debug("Leaving HardwareTokens.mergeProblem(). " + !!out);
    return out;
  }

  // One record of two. Both are blocked or neither is. Where one is active
  // and the other came back from a loss, the record is active and past that
  // loss: what the loss never retired stays owed (`owed()`), and what is in
  // use does not become so.
  private mergedOf(other: string, into: Json, from: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.mergedOf().");
    const lossOf = HardwareTokens.lossOf;
    const later = String((lossOf(from) || {}).at || '') >
      String((lossOf(into) || {}).at || '') ? from : into;
    const lost = into.status === 'lost' && from.status === 'lost';
    const loss = lossOf(later);
    const next: Json = JSON.parse(JSON.stringify(into));
    const byId = new Map<string, Json>();
    [from, into].forEach((of: Json) => {
      const open = lost ? [] : HardwareTokens.unretired(of);
      (of.credentials || []).forEach(function (c: Json) {
        const left = open.indexOf(c) >= 0;
        if (!lost && of.status === 'lost' && !left) {
          return;
        }
        byId.set(String(c.kind) + ':' + String(c.ref), Object.assign({}, c,
          { holder: String(c.holder || of.holder || '') },
          lost || !loss ? {} : { sinceLoss: left ? ''
            : String(loss.at || '') }));
      });
    });
    next.credentials = Array.from(byId.values());
    next.evidence = [].concat(from.evidence || [], into.evidence || [])
      .sort(function (a: Json, b: Json): number {
        return String(a.at).localeCompare(String(b.at));
      }).slice(-MAX_EVIDENCE);
    next.status = lost ? 'lost' : 'active';
    next.lost = null;
    delete next.previousLoss;
    if (loss) {
      next[lost ? 'lost' : 'previousLoss'] = Object.assign({}, loss, {
        retired: [].concat((lossOf(into) || {}).retired || [],
                           (lossOf(from) || {}).retired || []) });
    }
    // In use by whoever the active one is held by.
    if (!next.holder || (into.status === 'lost' && !lost)) {
      next.holder = String(from.holder || next.holder || '');
    }
    ['model', 'firmware'].forEach(function (name) {
      next[name] = String(next[name] || from[name] || '');
    });
    if (from.fips === true) {
      next.fips = true;
    }
    if (from.formerKeys) {
      next.formerKeys = Array.from(new Set([].concat(next.formerKeys || [],
        from.formerKeys))).slice(-MAX_CREDENTIALS);
    }
    const all = function (mine: Json, theirs: Json): string[] {
      return Array.from(new Set([].concat(mine || [], theirs || [])
        .map(String))).sort();
    };
    next.mergedKeys = all(into.mergedKeys, [other]
      .concat(from.mergedKeys || []));
    next.mergedVendors = all(into.mergedVendors,
      HardwareTokens.namesOf(from)).filter(function (one) {
      return one !== String(into.vendor);
    });
    next.updatedAt = this.nowIso();
    log.debug("Leaving HardwareTokens.mergedOf().");
    return next;
  }

  /**
   * Reports a token lost or stolen: blocks the device and every key on it
   * in this realm, marks it, and retires every credential on it, whoever
   * registered it, through its kind's retirer.
   *
   * @param spec - the token, who acts and through which door
   * @returns `{ ok, token, retired, notRetired }`, or a refusal
   */
  async markLost(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.markLost().");
    const s = spec || {};
    const key = await this.tokenKeyOf(String(s.key || ''));
    const record = await this.rowAsync(key);
    let out = await this.markRecordLost(s);
    // EVERY RECORD OF THE DEVICE (#3146): one device may be on two, and the
    // credentials of the one nobody named would stay live. The person was
    // judged on the record they named, and the device is gone whoever holds
    // the others (#3147); the answer still names only what is theirs. One
    // already reported does not stop the others.
    if (record && (out.ok || errorCodes.codeOf(out) ===
          'STS-HWTOKEN-0006')) {
      const sibling = async (other: string): Promise<void> => {
        log.debug("Entering sibling().");
        const more = await this.markRecordLost(
          Object.assign({}, s, { key: other }), { sibling: true });
        if (more.ok) {
          const mine = s.onlyHolder ? this.holderOf(String(s.onlyHolder))
            : undefined;
          out = out.ok ? Object.assign({}, out, {
            retired: out.retired.concat(more.retired),
            notRetired: out.notRetired.concat(more.notRetired) })
            // The record they named, never one that is somebody else's.
            : Object.assign({}, more, { token: HardwareTokens.warned(
              this.view(key, record, mine),
              await this.sameSerialAs(key, record, mine)) });
        }
        log.debug("Leaving sibling().");
      };
      for (const other of await this.siblingsOf(key, record)) {
        await sibling(other);
      }
      // MERGED AT ANOTHER NODE MEANWHILE (#3195): the record this one went
      // into is the device's too. Asked once this report is committed, as
      // `merge()` reads again once it is, so of the two one sees the other
      // and neither waits.
      try {
        await this.deps.committed();
        const into = await this.mergedIntoAsync(key);
        if (into && into !== key) {
          await sibling(into);
        }
      } catch (e) {
        // A merge this process knows of needs no store.
        const known = this.mergedInto(key);
        if (known && known !== key) {
          await sibling(known);
        }
        log.error(this.deps.errorCodes.tag('STS-HWTOKEN-0034') +
                  'hardware_tokens: whether token ' + key + ', reported ' +
                  'lost, was merged into another record meanwhile could ' +
                  'not be told: ' + ((e && e.message) || e));
      }
    }
    log.debug("Leaving HardwareTokens.markLost(). " + !!out.ok);
    return out;
  }

  // One record's part of the act above; `how.sibling` for one the caller
  // did not name.
  // Asked again of a record already lost, it retires what is still open: a
  // credential another node added while the loss was being reported, or one
  // whose retirement failed. `how.finishing` is the entries job's and the
  // unblock's: the instant of the loss it is finishing, and only what has no
  // outcome at all. IT NEVER REPORTS A LOSS: the job's copy of the row may
  // be minutes old, and the token somebody else's by now. Nor does it block
  // again a device an administrator released.
  private async markRecordLost(spec: Json,
                               how?: { sibling?: boolean;
                                       finishing?: string }):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.markRecordLost().");
    const s = spec || {};
    const given = String(s.key || '');
    const key = await this.tokenKeyOf(given);
    // Read from the store when this process does not hold it: a token
    // found through the credential index may be another process's row.
    const record: Json = await this.rowAsync(key);
    const { sibling, finishing } = how || {};
    // One unblocked and lost again, before anything new was registered on
    // it, is reported as any other.
    const again = !!record && record.status === 'lost' &&
      (finishing !== undefined || !(record.lost || {}).released);
    const loss = HardwareTokens.lossOf(record);
    const onlyHolder = finishing !== undefined
      ? String((loss && loss.reportedFor) || '')
      : (s.onlyHolder ? this.holderOf(String(s.onlyHolder)) : '');
    // A PERSON MAY REPORT A TOKEN LOST WHEN THEY HOLD IT OR ANY CREDENTIAL
    // ON IT (the #1955 review). EVERY credential on it is retired, another
    // person's too (#3147; their own only until then): the device is gone
    // whoever says so. What the answer names is the reporter's alone.
    const holds = !!onlyHolder && !!record &&
      (record.holder === onlyHolder ||
       (record.credentials || []).some(function (c: Json) {
         return c && c.holder === onlyHolder;
       }));
    if (!record || (s.onlyHolder && !finishing && !holds && !sibling)) {
      log.debug("Leaving HardwareTokens.markRecordLost(). Unknown.");
      // The key the caller gave, never the token it resolved to: a token
      // somebody else holds is not named to this caller.
      return this.refuse('STS-HWTOKEN-0005', 'No hardware token "' +
        HardwareTokens.text(given) + '" is ' + (s.onlyHolder
          ? 'held by you.' : 'in this realm\'s register.'));
    }
    const reason = this.reasonOf(finishing !== undefined
      ? (loss || {}).reason : s.reason);
    if (!reason) {
      log.debug("Leaving HardwareTokens.markRecordLost(). Reason.");
      return this.refuse('STS-HWTOKEN-0020',
        'reason must be "lost" or "stolen".');
    }
    const openOf = (of: Json): TokenCredential[] => {
      log.debug("Entering openOf().");
      log.debug("Leaving openOf().");
      const at = HardwareTokens.lossOf(of);
      return finishing !== undefined
        ? (at && String(at.at) === finishing ? HardwareTokens.unsettled(of)
          : [])
        : (!again ? of.credentials || []
          : HardwareTokens.unretired(of).filter((c: Json) => {
            // One that failed for want of a retirer fails again without one.
            return !!this.retirers[c.kind] ||
                   HardwareTokens.unsettled(of).indexOf(c) >= 0;
          }));
    };
    if ((again || finishing !== undefined) && !openOf(record).length) {
      log.debug("Leaving HardwareTokens.markRecordLost(). Already.");
      return this.refuse('STS-HWTOKEN-0006', 'Hardware token ' + key +
        ' was already reported lost on ' + String((loss || {}).at || '?') +
        '.');
    }
    const now = this.nowIso();
    const actor = String(s.actor || '');
    // BLOCKED BEFORE ANYTHING ELSE (#3147), so a registration racing this
    // report is refused by its own check, or rolled back by the one after
    // its write; then the record is read again, for a credential that was
    // filed in between.
    const self = this;
    const freed = finishing !== undefined &&
      (record.status !== 'lost' || !!(record.lost || {}).released);
    const blockAll = (of: Json): void => {
      log.debug("Entering blockAll().");
      this.deps.loadBlocks().block({ vendor: of.vendor,
        serial: freed ? '' : of.serial, reason: reason,
        // THE LOSS THIS IS (`device_blocks.ts`'s merge): the new one's, or
        // the one being finished.
        at: again || finishing !== undefined
          ? String((loss || {}).at || now) : now,
        aaguids: (of.evidence || []).map(function (e: Json) {
          return String((e && e.aaguid) || '');
        }).filter(function (one: string, i: number, all: string[]) {
          return /[1-9a-f]/i.test(one) && all.indexOf(one) === i;
        }),
        keys: [].concat.apply([].concat(of.formerKeys || []),
          openOf(of).map(function (c: Json) {
            return self.identitiesOf(c);
          })) });
      // And by the makers of the records merged into it (#3195).
      (freed ? [] : HardwareTokens.namesOf(of).slice(1)).forEach((vendor) => {
        this.deps.loadBlocks().block({ vendor: vendor, serial: of.serial,
          reason: reason, at: again || finishing !== undefined
            ? String((loss || {}).at || now) : now });
      });
      log.debug("Leaving blockAll().");
    };
    blockAll(record);
    const latest = register.get(key) || record;
    if ((latest.credentials || []).length !==
        (record.credentials || []).length) {
      blockAll(latest);
    }
    // MARKED NEXT (header): from here no credential on it is evidence.
    const marked = JSON.parse(JSON.stringify(latest));
    if (!again && finishing === undefined) {
      if (marked.status === 'lost') {
        marked.previousLoss = marked.lost;
      }
      marked.status = 'lost';
      marked.lost = { reason: reason, at: now, by: actor,
                      via: String(s.via || ''), retired: [] };
      if (onlyHolder) {
        marked.lost.reportedFor = onlyHolder;
      }
      marked.updatedAt = now;
      this.put(key, marked, latest);
    }
    const open = openOf(marked);
    // THE RECOVERY THE LOSS OWES (#724, design X2): a person whose every
    // passkey is on this token is left with nothing as strong, so before
    // the keys go — while `credentials.holdsPasskey()` is still true — a
    // `lost-key` recovery is noted on their entry. The passkey policy's
    // `recoveryAssurance` then holds their next sign-in a passkey did not
    // answer exactly as it holds a reset link's (`not-weaker`: the
    // sign-in screen's set-up step registers a new passkey, and no session
    // until one signs them in); under `any` nothing is written.
    const recoveries = this.noteLossRecoveries(
      Object.assign({}, marked, { credentials: open }), '');
    const lossAt = String(HardwareTokens.lossOf(marked).at);
    const ctx = { actor: actor, via: String(s.via || ''),
                  initiatingEntity: s.initiatingEntity === 'admin'
                    ? 'admin' : 'user',
                  holderName: this.nameOfHolder(record.holder) };
    const retired: Json[] = [];
    const notRetired: Json[] = [];
    // ONE MAIL FOR THE TOKEN (#2163): every credential retired below is
    // told to its holder as one notice, a line each; the CAEP events are
    // still one per credential.
    const retireAll = async (): Promise<void> => {
      log.debug("Entering retireAll().");
      for (const c of open) {
        // Registered again under the same name since: the new one is not
        // this loss's to retire.
        const current = await this.rowAsync(key);
        if (((current && current.credentials) || []).some(function (o: Json) {
          return o.kind === c.kind && o.ref === c.ref &&
                 String(o.sinceLoss || '') !== String(c.sinceLoss || '');
        })) {
          continue;
        }
        const retirer = this.retirers[c.kind];
        if (!retirer) {
          notRetired.push({ kind: c.kind, ref: c.ref,
                            errorCode: 'STS-HWTOKEN-0009',
                            why: 'no retirer is installed for ' + c.kind });
          continue;
        }
        let answer: Json = null;
        try {
          answer = await retirer.retire(marked, c, Object.assign({}, ctx, {
            username: this.nameOfHolder(c.holder || record.holder) }));
        } catch (e) {
          log.debug("Caught in HardwareTokens.markRecordLost(): " +
                    ((e && e.message) || e));
          answer = { ok: false, errorCode: 'STS-HWTOKEN-0007',
                     why: String((e && e.message) || e) };
        }
        const row = { kind: c.kind, ref: c.ref, label: retirer.label,
                      ok: !!(answer && answer.ok),
                      errorCode: answer && !answer.ok
                        ? String(answer.errorCode || 'STS-HWTOKEN-0007') : '',
                      why: answer && !answer.ok ? String(answer.why || '') : '',
                      sessionsEnded: Number((answer && answer.sessionsEnded) ||
                                            0) };
        (row.ok ? retired : notRetired).push(row);
      }
      log.debug("Leaving retireAll().");
    };
    let signals: Json = null;
    try {
      signals = this.deps.loadSignals();
    } catch (e) {
      log.debug("Caught in HardwareTokens.markRecordLost(): " +
                ((e && e.message) || e));
      signals = null;
    }
    if (signals && typeof signals.batch === 'function') {
      await signals.batch(retireAll);
    } else {
      await retireAll();
    }
    const stands = await this.rowAsync(key) || marked;
    const done = JSON.parse(JSON.stringify(stands));
    const outcomeOf = function (c: Json): Json {
      return retired.concat(notRetired).filter(function (x) {
        return x.kind === c.kind && x.ref === c.ref;
      })[0];
    };
    // THE OUTCOMES GO ON THIS LOSS, wherever it is by now: the token may
    // have been registered again while this ran, or lost again.
    const under = HardwareTokens.lossOf(done);
    if (under && String(under.at) === lossAt) {
      done[done.status === 'lost' ? 'lost' : 'previousLoss'] =
        Object.assign({}, under, {
          retired: (under.retired || []).filter(function (r: Json) {
            return !outcomeOf(r);
          }).concat(retired.concat(notRetired).map(function (r) {
            return { kind: r.kind, ref: r.ref, ok: !!r.ok,
                     errorCode: r.errorCode || '' };
          }))
        });
      done.credentials = (done.credentials || []).map(function (c: Json) {
        const r = outcomeOf(c);
        return r && done.status === 'lost' ? Object.assign({}, c, {
          retired: { at: now, ok: !!r.ok, code: r.errorCode || '' } }) : c;
      });
    }
    done.credentials = (done.credentials || []).filter(function (c: Json) {
      return !(HardwareTokens.owed(done, c) && (outcomeOf(c) || {}).ok);
    });
    this.put(key, done, stands);
    const target = ctx.holderName;
    const sameSerial = await this.sameSerialAs(key, record);
    this.recordAudit('hardware-token.lost', actor, target,
      'Hardware token ' + key + ' was reported ' + reason + ': ' +
      retired.length +
      ' credential(s) retired, ' + notRetired.length + ' not',
      { key: key, via: ctx.via, reason: reason,
        evidence: String(s.evidence || ''), retired: retired,
        notRetired: notRetired,
        recoveryNoted: recoveries, sameSerial: sameSerial.keys,
        sameSerialCheck: sameSerial.check,
        errorCode: notRetired.length ? notRetired[0].errorCode : undefined });
    if (notRetired.length) {
      // The first row's own code (STS-HWTOKEN-0007 or -0009, or the
      // retirer's), read off the answer; STS-HWTOKEN-0007 when it has none.
      log.error(this.deps.errorCodes.tag(String(notRetired[0].errorCode ||
                                                'STS-HWTOKEN-0007')) +
                'hardware_tokens: token ' + key + ' was reported lost and ' +
                notRetired.length + ' credential(s) on it were not ' +
                'retired.');
    }
    log.debug("Leaving HardwareTokens.markRecordLost(). " + retired.length +
              ' retired, ' + notRetired.length + ' not.');
    const theirs = function (r: Json): boolean {
      return !onlyHolder || (marked.credentials || []).some(
        function (c: Json) {
          return c.kind === r.kind && c.ref === r.ref &&
                 String(c.holder || record.holder) === onlyHolder;
        });
    };
    const drawn = HardwareTokens.warned(
      this.view(key, done, onlyHolder || undefined), onlyHolder
        ? await this.sameSerialAs(key, record, onlyHolder) : sameSerial);
    return { ok: true, token: drawn,
             retired: retired.filter(theirs),
             notRetired: notRetired.filter(theirs),
             recoveryNoted: onlyHolder
               ? recoveries.filter((one) => this.holderOf(one) === onlyHolder)
               : recoveries };
  }

  // The holders a lost token leaves with no other passkey, each noted as a
  // `lost-key` recovery (above). Answers the usernames noted.
  private noteLossRecoveries(token: Json, onlyHolder: string): string[] {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.noteLossRecoveries().");
    const credentials = this.deps.loadCredentials();
    const byHolder: Record<string, string[]> = {};
    (token.credentials || []).forEach(function (c: Json) {
      const who = String(c.holder || token.holder || '');
      // A PIV CERTIFICATE COUNTS AS A PASSKEY DOES (#3149): the loss of the
      // last of either leaves the person with nothing as strong.
      if (who && (!onlyHolder || who === onlyHolder) &&
          (c.kind === 'fido' || c.kind === 'x509')) {
        const refs = byHolder[who] = byHolder[who] || [];
        if (c.kind === 'fido') {
          refs.push(String(c.ref));
        }
      }
    });
    const noted: string[] = [];
    Object.keys(byHolder).forEach((holder) => {
      const name = this.nameOfHolder(holder);
      if (!name) {
        return;
      }
      const lost = byHolder[holder];
      const others = (credentials.keysOf(name) || []).filter(
        function (k: Json) {
          return lost.indexOf(String(k.credentialId)) < 0;
        });
      if (others.length) {
        return;
      }
      try {
        // #2013 U9 is independent of recovery-assurance policy: write the
        // post-login replacement trigger whenever this loss removed the
        // person's last passkey/PIV credential.
        require('./post_login').noteLostToken(name);
        if (credentials.noteRecovery(name, 'lost-key')) {
          noted.push(name);
        }
      } catch (e) {
        log.debug("Caught in HardwareTokens.noteLossRecoveries(): " +
                  ((e && e.message) || e));
        // The removal goes ahead: a key a finder holds is worse than a
        // recovery not held to the policy. The audit row says none was
        // noted.
      }
    });
    log.debug("Leaving HardwareTokens.noteLossRecoveries(). " +
              noted.length);
    return noted;
  }

  // -------------------------------------------------------------------------
  // THE RETIRERS (header, rule 3e).
  // -------------------------------------------------------------------------
  /**
   * Installs the retire action of one credential kind; a later phase's
   * module calls it for the kind it adds.
   *
   * @param kind - one of CREDENTIAL_KINDS
   * @param retirer - `{ label, retire(token, credential, ctx) }`, the
   *   retire answering `{ ok, errorCode?, why?, sessionsEnded? }`
   * @returns true when installed
   */
  registerRetirer(kind: string, retirer: Retirer): boolean {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.registerRetirer(). " + kind);
    if (CREDENTIAL_KINDS.indexOf(String(kind)) < 0 || !retirer ||
        typeof retirer.retire !== 'function' ||
        typeof retirer.label !== 'string' || !retirer.label) {
      log.error(this.deps.errorCodes.tag('STS-HWTOKEN-0008') +
                'hardware_tokens: a retirer for "' + String(kind) +
                '" was refused: it must name a known kind, a label and a ' +
                'retire function.');
      log.debug("Leaving HardwareTokens.registerRetirer(). Refused.");
      return false;
    }
    this.retirers[kind] = retirer;
    log.debug("Leaving HardwareTokens.registerRetirer(). Installed.");
    return true;
  }

  /**
   * The kinds a retirer is installed for.
   *
   * @returns the kinds
   */
  retirerKinds(): string[] {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.retirerKinds().");
    log.debug("Leaving HardwareTokens.retirerKinds().");
    return Object.keys(this.retirers);
  }

  private installBuiltInRetirers(): void {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.installBuiltInRetirers().");
    const self = this;
    this.retirers.fido = {
      label: 'FIDO credential',
      retire: function (token: Json, c: TokenCredential, ctx: Json): Json {
        return self.retireFido(token, c, ctx);
      },
      holds: function (c: TokenCredential, username: string): boolean {
        return (self.deps.loadCredentials().keysOf(username) || []).some(
          function (k: Json) {
            return String(k.credentialId) === c.ref;
          });
      }
    };
    this.retirers.x509 = {
      label: 'X.509 certificate',
      retire: function (token: Json, c: TokenCredential, ctx: Json):
          Promise<Json> {
        return self.retireCertificate(token, c, ctx);
      },
      // One revoked or expired is held no more. `enrolledOf()` answers an
      // entry it could not read as one with none, so that is asked first.
      holds: function (c: TokenCredential, username: string): boolean {
        const enrollment = self.deps.loadEnrollment();
        const entry = { kind: 'person', id: username };
        return !enrollment.resolveEntry('person', username).ok ||
          (enrollment.enrolledOf(entry) || []).some(function (one: Json) {
          return one.status === 'valid' &&
            [c.ref, c.serial].indexOf(HardwareTokens.refOf('x509',
              one.serialHex)) >= 0;
        });
      }
    };
    log.debug("Leaving HardwareTokens.installBuiltInRetirers().");
  }

  private retireFido(token: Json, c: TokenCredential, ctx: Json): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.retireFido().");
    const credentials = this.deps.loadCredentials();
    const username = String(ctx.username || '');
    const going = (credentials.keysOf(username) || []).filter(
      function (k: Json) {
        return String(k.credentialId) === c.ref;
      })[0] || null;
    if (!going) {
      // Already gone from the entry (removed by another door): nothing is
      // live, which is what retiring was for.
      log.debug("Leaving HardwareTokens.retireFido(). Already removed.");
      return { ok: true, already: true };
    }
    const removed = credentials.removeKey(username, c.ref, { lost: true });
    if (!removed || !removed.ok) {
      log.debug("Leaving HardwareTokens.retireFido(). Refused.");
      return { ok: false, errorCode: this.deps.errorCodes.codeOf(removed) ||
                 'STS-HWTOKEN-0007',
               why: ((removed && removed.errors) || ['not removed'])[0] };
    }
    try {
      const signals = this.deps.loadSignals();
      signals.credentialChanged({ username: username,
        credentialType: signals.keyCredentialType(going),
        fido2Aaguid: String(going.aaguid || ''),
        friendlyName: String(going.label || ''),
        changeType: 'delete', initiatingEntity: ctx.initiatingEntity,
        via: ctx.via,
        reasonAdmin: (token.serial ? 'Hardware token ' + token.vendor + ' ' +
          token.serial : 'The device of a passkey') + ' was reported ' +
          String((token.lost || {}).reason || 'lost') + ' by ' + ctx.actor +
          '.',
        reasonUser: 'A security key of yours was reported ' +
          String((token.lost || {}).reason || 'lost') + ', and its ' +
          'passkey was removed.' });
    } catch (e) {
      log.debug("Caught in HardwareTokens.retireFido(): " +
                ((e && e.message) || e));
      // The removal stands; the signal is best effort, as every door's is.
    }
    let ended: Json = null;
    try {
      ended = this.deps.loadLogout().endFactorSessions(username,
        { kind: 'webauthn', credentialId: c.ref },
        { actor: ctx.actor, channel: 'http',
          initiatingEntity: ctx.initiatingEntity,
          by: ctx.actor + ' reporting hardware token ' + token.vendor + ' ' +
              token.serial + ' lost' });
    } catch (e) {
      log.debug("Caught in HardwareTokens.retireFido(): " +
                ((e && e.message) || e));
      // The key is gone, so no new session can start with it; a session
      // it already signed in is ended by the next sign-out or expiry.
      ended = null;
    }
    log.debug("Leaving HardwareTokens.retireFido(). Removed.");
    return { ok: true, sessionsEnded: Number((ended && ended.sessionsEnded) ||
                                             0) };
  }

  private async retireCertificate(token: Json, c: TokenCredential,
                                  ctx: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.retireCertificate().");
    const enrollment = this.deps.loadEnrollment();
    // A `sha256:` reference carries its serial beside it (the #1955 review);
    // an older one IS the serial.
    const serial = c.serial || (String(c.ref).indexOf('sha256:') === 0
      ? '' : c.ref);
    const answer = serial ? await enrollment.revokeEnrolled(serial,
      'keyCompromise', ctx.actor, c.family ? { family: c.family } : {})
      : { ok: false, error: 'the certificate\'s serial is not on the ' +
          'token record' };
    if (answer && answer.ok) {
      // THE SESSIONS IT SIGNED IN END TOO (the #1955 review), as a lost
      // passkey's do: revoking the certificate stops the next sign-in, and
      // a session it already started would otherwise go on satisfying
      // `attested-hardware` from its sign-in's snapshot.
      const ended = this.endCertificateSessions(token, c, ctx, serial);
      log.debug("Leaving HardwareTokens.retireCertificate(). Revoked.");
      return { ok: true, sessionsEnded: ended };
    }
    log.debug("Leaving HardwareTokens.retireCertificate(). Refused.");
    return { ok: false, errorCode: this.deps.errorCodes.codeOf(answer) ||
               'STS-HWTOKEN-0007',
             why: String((answer && (answer.error || (answer.errors || [])[0]))
                         || 'not revoked') };
  }

  // The sessions a lost certificate signed in, ended through the one
  // selective sign-out (`logout.endFactorSessions()`), by the certificate's
  // fingerprint as the sign-in door recorded it (Node's `fingerprint256`:
  // upper case, colon separated). The thumbprint is the credential's own,
  // or the enrolled record's for a row filed by serial. Answers how many
  // ended; a failure is logged and the revocation stands.
  private endCertificateSessions(token: Json, c: TokenCredential, ctx: Json,
                                 serial: string): number {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.endCertificateSessions().");
    let thumb = String(c.thumbprint || '');
    if (!thumb && String(c.ref).indexOf('sha256:') === 0) {
      thumb = String(c.ref).slice(7);
    }
    if (!thumb && serial) {
      try {
        const found = this.deps.loadEnrollment().findEnrolled(serial,
          c.family || undefined);
        thumb = String((found && found.record &&
                        found.record.thumbprint) || '');
      } catch (e) {
        log.debug("Caught in HardwareTokens.endCertificateSessions(): " +
                  ((e && e.message) || e));
        thumb = '';
      }
    }
    const print = (thumb.toUpperCase().match(/../g) || []).join(':');
    if (!print) {
      log.debug("Leaving HardwareTokens.endCertificateSessions(). No " +
                "thumbprint.");
      return 0;
    }
    let ended: Json = null;
    try {
      ended = this.deps.loadLogout().endFactorSessions(
        String(ctx.username || ''),
        { kind: 'certificate', certificateId: print },
        { actor: ctx.actor, channel: 'http',
          initiatingEntity: ctx.initiatingEntity,
          by: ctx.actor + ' reporting hardware token ' + token.vendor + ' ' +
              token.serial + ' lost' });
    } catch (e) {
      log.debug("Caught in HardwareTokens.endCertificateSessions(): " +
                ((e && e.message) || e));
      // The certificate is revoked, so no new session starts with it; one
      // it already started is ended by the next sign-out or expiry, and
      // `attested-hardware` reads the token's status now (lost).
      ended = null;
    }
    log.debug("Leaving HardwareTokens.endCertificateSessions().");
    return Number((ended && ended.sessionsEnded) || 0);
  }

  // -------------------------------------------------------------------------
  // WHAT A PAGE DRAWS. The holder by name, resolved now (a rename moves
  // nothing here: the record holds the entryUUID). `forHolder` limits the
  // credentials to that person's, for the portal.
  // -------------------------------------------------------------------------
  private view(key: string, record: Json, forHolder?: string): Json {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.view().");
    const r = record || {};
    const self = this;
    const out = {
      key: key, vendor: String(r.vendor || ''),
      serial: String(r.serial || ''), model: String(r.model || ''),
      firmware: String(r.firmware || ''),
      formFactor: String(r.formFactor || ''),
      holder: this.nameOfHolder(String(r.holder || '')),
      // An administrator's: `account_tokens.ts` hands a person's page none
      // of it (#3168).
      shared: HardwareTokens.holdersOf(r).length > 1,
      attested: (r.evidence || []).length > 0,
      evidenceSources: Array.from(new Set((r.evidence || [])
        .map(function (e: Json) {
          return String(e.source || '');
        }))),
      status: String(r.status || 'active'),
      lostAt: r.lost ? String(r.lost.at || '') : '',
      lostBy: r.lost ? String(r.lost.by || '') : '',
      // #3147: what was reported, whether it is refused now, and who let
      // it back in.
      lossReason: r.lost ? String(r.lost.reason || 'lost') : '',
      blocked: HardwareTokens.isBlocked(r),
      unblockedAt: String((((r.lost || r.previousLoss || {}).released) ||
                           {}).at || ''),
      unblockedBy: forHolder ? ''
        : String((((r.lost || r.previousLoss || {}).released) || {}).by ||
                 ''),
      unblockReason: forHolder ? ''
        : String((((r.lost || r.previousLoss || {}).released) || {})
          .reason || ''),
      // Filled where a blocked token is listed or reported (#3182).
      sameSerial: [] as string[], sameSerialCheck: '',
      // #3195: an administrator's; the records are named in the list of
      // them.
      possibleDuplicate: ((r.twins || {}).state) === 'yes',
      duplicateOf: [] as string[],
      namesMaker: !!HardwareTokens.makerOf(r.vendor),
      registeredAt: String(r.registeredAt || ''),
      updatedAt: String(r.updatedAt || ''),
      credentials: (r.credentials || []).filter(function (c: Json) {
        return !forHolder || !c.holder || c.holder === forHolder;
      }).map(function (c: Json) {
        const one: Json = {
          kind: String(c.kind), ref: String(c.ref),
          label: String(c.label || ''),
          holder: self.nameOfHolder(String(c.holder || '')),
          addedAt: String(c.addedAt || ''),
          source: String((c.evidence || {}).source || ''),
          smartCard: !!(c.evidence && c.evidence.smartCard),
          retired: c.retired ? !!c.retired.ok : false
        };
        if (c.algorithm) {
          one.algorithm = String(c.algorithm);
        }
        return one;
      })
    };
    log.debug("Leaving HardwareTokens.view().");
    return out;
  }

  private recordAudit(action: string, actor: string, target: string,
                      summary: string, detail: Json): void {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.recordAudit(). " + action);
    const d = Object.assign({}, detail || {});
    const code = d.errorCode;
    delete d.errorCode;
    this.deps.audit.audit(Object.assign({
      action: action, actor: String(actor || ''), target: String(target ||
                                                                  ''),
      outcome: 'success', summary: summary, detail: d
    }, code ? { errorCode: code } : {}));
    log.debug("Leaving HardwareTokens.recordAudit().");
  }

  // For the tests: the realm's register cleared.
  /**
   * Clears the ambient realm's register; for tests only.
   */
  forgetForTests(): void {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.forgetForTests().");
    register.clear();
    log.debug("Leaving HardwareTokens.forgetForTests().");
  }

  // -------------------------------------------------------------------------
  // THE TOKEN ON ITS HOLDERS' ENTRIES (#2051, `common/token_entries.ts`):
  // the entry is the master and this register its index. Every write goes
  // through `put()`, which writes each person the token names — its holder
  // and every person with a credential on it, before and after — and then
  // the row, marked `entrySync: 'pending'` where an entry could not be
  // written, which the entries job writes again.
  // -------------------------------------------------------------------------

  // The people a record names, by entryUUID.
  private static peopleOf(record: Json): string[] {
    helpers.log.debug("Entering HardwareTokens.peopleOf().");
    const out: string[] = [];
    if (record && record.holder) {
      out.push(String(record.holder));
    }
    ((record && record.credentials) || []).forEach(function (c: Json) {
      const who = String((c && c.holder) || '');
      if (who && out.indexOf(who) < 0) {
        out.push(who);
      }
    });
    helpers.log.debug("Leaving HardwareTokens.peopleOf(). " + out.length);
    return out;
  }

  /**
   * One person's value of `stsHardwareToken` for a token, or null when the
   * token names them no more.
   *
   * @param key - the token's key
   * @param record - the register's record
   * @param person - the person's entryUUID
   * @returns the value, or null
   */
  static entryValueOf(key: string, record: Json, person: string): Json {
    helpers.log.debug("Entering HardwareTokens.entryValueOf().");
    if (!record || HardwareTokens.peopleOf(record).indexOf(person) < 0) {
      helpers.log.debug("Leaving HardwareTokens.entryValueOf(). Not theirs.");
      return null;
    }
    const value: Json = {
      key: String(key), vendor: String(record.vendor || ''),
      serial: String(record.serial || ''),
      model: String(record.model || ''),
      firmware: String(record.firmware || ''),
      formFactor: String(record.formFactor || ''),
      status: String(record.status || 'active'),
      lost: record.lost || null,
      holder: String(record.holder || '') === person,
      credentials: (record.credentials || []).filter(function (c: Json) {
        return String((c && c.holder) || record.holder || '') === person;
      }),
      evidence: record.evidence || [],
      registeredAt: String(record.registeredAt || ''),
      updatedAt: String(record.updatedAt || '')
    };
    if (record.fips === true) {
      value.fips = true;
    }
    if (record.previousLoss) {
      value.previousLoss = record.previousLoss;
    }
    ['mergedKeys', 'mergedVendors'].forEach(function (name) {
      if (record[name]) {
        value[name] = record[name];
      }
    });
    helpers.log.debug("Leaving HardwareTokens.entryValueOf().");
    return value;
  }

  // Each person's value written, synchronously or off the loop; answers
  // whether any write failed (an absent entry is not a failure: a person
  // deleted, whose values went with the entry).
  private projectRecord(key: string, next: Json, previous: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.projectRecord().");
    const entries = require('./token_entries');
    let failed = false;
    const people = HardwareTokens.peopleOf(next);
    HardwareTokens.peopleOf(previous).forEach(function (one: string) {
      if (people.indexOf(one) < 0) {
        people.push(one);
      }
    });
    people.forEach(function (person: string) {
      const state = entries.project('urn:uuid:' + person,
        entries.ATTRIBUTES.hardware, key,
        HardwareTokens.entryValueOf(key, next, person));
      failed = failed || state === 'failed';
    });
    log.debug("Leaving HardwareTokens.projectRecord(). " + !failed);
    return failed;
  }

  private async projectRecordAsync(key: string, record: Json):
      Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.projectRecordAsync().");
    const entries = require('./token_entries');
    let failed = false;
    for (const person of HardwareTokens.peopleOf(record)) {
      const state = await entries.projectAsync('urn:uuid:' + person,
        entries.ATTRIBUTES.hardware, key,
        HardwareTokens.entryValueOf(key, record, person));
      failed = failed || state === 'failed';
    }
    log.debug("Leaving HardwareTokens.projectRecordAsync(). " + !failed);
    return failed;
  }

  // THE ONE WRITE (above): the entries first, then the index.
  private put(key: string, next: Json, previous: Json): void {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.put().");
    const row = this.advance(next, previous);
    const failed = this.projectRecord(key, row, previous);
    if (failed) {
      row.entrySync = 'pending';
    } else {
      delete row.entrySync;
    }
    register.set(key, row);
    log.debug("Leaving HardwareTokens.put(). " + (failed ? 'Pending.'
                                                          : 'In step.'));
  }

  /**
   * The entries job's part (`token_entries.syncEntries()`): every pending
   * row written again, and with `backfill` every row, in the ambient realm.
   *
   * @param opts - `{ backfill }`
   * @returns a promise of `{ ok, written, pending }`
   */
  async syncEntries(opts?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.syncEntries().");
    const rows: Json[] = [];
    if (opts && opts.backfill) {
      await register.scanAsync(function (value: Json, key: unknown) {
        rows.push({ key: String(key), value: value });
      });
    } else {
      rows.push.apply(rows, await register.lookupEntriesAsync('e:pending'));
    }
    let written = 0;
    let pending = 0;
    for (const one of rows) {
      if (!one || !one.value) {
        continue;
      }
      // READ AGAIN: the rows above it may have taken minutes.
      const key = String(one.key);
      const value: Json = await this.rowAsync(key);
      if (!value) {
        continue;
      }
      // A LOSS WITH A CREDENTIAL NOTHING RETIRED (#3146): added at another
      // node as the loss was reported, or left by a report that stopped
      // half way. The report itself gets its time first.
      const loss = HardwareTokens.lossOf(value);
      if (HardwareTokens.unsettled(value).length &&
          this.deps.now() - (Date.parse(String(loss.at)) || 0) >=
            LOSS_SETTLE_MS) {
        const ended = await this.markRecordLost({ key: key,
          actor: String(loss.by || ''), via: String(loss.via || ''),
          initiatingEntity: loss.reportedFor ? 'user' : 'admin' },
          { finishing: String(loss.at) });
        if (ended && ended.ok) {
          log.info('hardware_tokens: the loss of token ' + key +
                   ' was finished: ' + ended.retired.length +
                   ' credential(s) retired, ' + ended.notRetired.length +
                   ' not.');
          written += 1;
        } else {
          log.warn(this.deps.errorCodes.tag(this.deps.errorCodes.codeOf(
            ended) || 'STS-HWTOKEN-0007') + 'hardware_tokens: the loss of ' +
            'token ' + key + ' was not finished: ' +
            String(((ended && ended.errors) || ['no answer'])[0]));
          pending += 1;
        }
        continue;
      }
      const failed = await this.projectRecordAsync(key, value);
      if (failed) {
        pending += 1;
      } else {
        written += 1;
      }
      // Only what was projected is said to be in step.
      const now: Json = await this.rowAsync(key);
      if (now && now.rev === value.rev &&
          failed !== (now.entrySync === 'pending')) {
        const row = this.advance(now, now);
        if (failed) {
          row.entrySync = 'pending';
        } else {
          delete row.entrySync;
        }
        register.set(key, row);
      }
    }
    // WHETHER A NEW RECORD'S DEVICE HAS ANOTHER (#3195). One that cannot be
    // asked about stays as it is for the next run.
    for (const one of await this.filedUnder(TWIN_CHECK_INDEX, NEWEST_CAP)) {
      try {
        await this.settleTwins(String(one.key));
      } catch (e) {
        log.debug("Caught in HardwareTokens.syncEntries(): " +
                  ((e && e.message) || e));
        pending += 1;
      }
    }
    log.debug("Leaving HardwareTokens.syncEntries(). " + written + "/" +
              pending);
    return { ok: true, written: written, pending: pending };
  }

  // -------------------------------------------------------------------------
  // THE DEVICES REPORTED LOST BEFORE THERE WAS A BLOCK REGISTER (#3147;
  // rcbj, 2026-12-23: blocked, with a backfill). Their record already
  // refuses the device where it is registered again with its serial; the
  // block rows refuse it, and its keys, everywhere else and in every cell.
  //
  // ONE PASS OF THE REGISTER IN EACH REALM, a page at a time after a cursor
  // (`pageFrom()`, the store's own key order), for at most
  // `OLD_LOSS_BUDGET_MS` a run. The rows written before this have no index
  // key that says lost, so each is read once and never again.
  //
  // THE CURSOR MOVES ONLY ONCE THE PAGE'S BLOCKS ARE IN THE STORE. They are
  // in the global tier and the cursor in the cell's, so nothing else orders
  // them. A run that stops part way does its page again, which changes
  // nothing: a block carries the instant of its loss, and the store merges
  // by it (`DeviceBlocks.mergeRow()`), so a device an administrator has
  // unblocked since is not blocked again.
  //
  // `again` starts the pass over, finished or not: for the losses a node
  // still on the older release recorded while the nodes were upgraded.
  //
  // A FAILURE IS THROWN, so the scheduler's row of the run says failed.
  // -------------------------------------------------------------------------
  /**
   * Whether the ambient realm's three passes are made, so the scheduled job has
   * nothing left to do in it.
   *
   * @returns true once it is
   */
  oldLossesDone(): boolean {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.oldLossesDone().");
    const done = ['progress', 'shared', 'serials'].every(function (name) {
      const held: Json = oldLosses.get(name);
      return !!(held && held.done);
    });
    log.debug("Leaving HardwareTokens.oldLossesDone(). " + done);
    return done;
  }

  /**
   * One run of the job that blocks the devices reported lost before 1.3.0,
   * then lists the ones several people held (#3168), and then files each
   * serial without its case and marks the devices that may have two records
   * (#3195), in the ambient realm: three passes, each with its own cursor.
   *
   * @param opts - `{ again }` to start the pass over; `stillOwner`, asked
   *   before each page
   * @returns a promise of `{ ok, done, read, blocked, shared }`, `read` the
   *   first pass's; it rejects, marked
   *   STS-HWTOKEN-0025, when a page could not be read or committed
   */
  async blockOldLosses(opts?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.blockOldLosses().");
    const o = opts || {};
    let losses: Json = null;
    let shared: Json = null;
    let serials: Json = null;
    try {
      losses = await this.passOver('progress', o,
        (key: string, record: Json) => {
          return this.blockOldLoss(key, record);
        });
      shared = await this.passOver('shared', o,
        async (key: string, record: Json) => {
          return this.indexShared(key, record);
        });
      serials = await this.passOver('serials', o,
        (key: string, record: Json) => {
          return this.indexSerial(key, record);
        });
    } catch (e) {
      const why = String((e && e.message) || e);
      log.error(this.deps.errorCodes.tag('STS-HWTOKEN-0025') +
                'hardware_tokens: the devices reported lost, or shared, ' +
                'before 1.3.0 were not all read in this run, and the next ' +
                'one goes on from the last page finished: ' + why);
      log.debug("Leaving HardwareTokens.blockOldLosses(). Failed.");
      throw this.deps.errorCodes.mark(new Error('The devices reported ' +
        'lost, or shared, before 1.3.0 were not all read in this run: ' +
        why), 'STS-HWTOKEN-0025');
    }
    if (losses.wrote) {
      log.info('hardware_tokens: ' + losses.wrote + ' device(s) reported ' +
               'lost before are blocked in this realm (#3147).');
    }
    log.debug("Leaving HardwareTokens.blockOldLosses(). " + losses.read +
              " read.");
    return { ok: true, done: losses.done && shared.done && serials.done,
             read: losses.read,
             blocked: losses.wrote, shared: shared.wrote };
  }

  // One paged pass of the register from where its row of `oldLosses` says,
  // `each` answering whether it wrote.
  private async passOver(name: string, o: Json,
      each: (key: string, record: Json) => Promise<boolean>): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.passOver(). " + name);
    const held: Json = oldLosses.get(name) || {};
    if (held.done && !o.again) {
      log.debug("Leaving HardwareTokens.passOver(). Done before.");
      return { done: true, read: 0, wrote: 0 };
    }
    const started = this.deps.now();
    let cursor = o.again ? '' : String(held.cursor || '');
    let done = false;
    let read = 0;
    let wrote = 0;
    while (!done && this.deps.now() - started <
             CommonProperties.OLD_LOSS_BUDGET_MS &&
           (!o.stillOwner || o.stillOwner())) {
      const page: Json = register.pageFrom(cursor);
      let here = 0;
      for (const row of page.rows) {
        read += 1;
        here += await each(String(row.key), row.value) ? 1 : 0;
      }
      if (here) {
        await this.deps.committed();
      }
      wrote += here;
      cursor = String(page.next || '');
      done = !cursor;
      oldLosses.set(name, { cursor: cursor, done: done, at: this.nowIso() });
      // The event loop back between pages.
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
    }
    log.debug("Leaving HardwareTokens.passOver(). " + read + " read.");
    return { done: done, read: read, wrote: wrote };
  }

  // A device several people held before 1.3.0 has no index row saying so
  // (#3168); writing its record again adds the row. A PASS OF ITS OWN, since
  // the losses' may have finished on a build that knew no shared devices.
  private indexShared(key: string, record: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.indexShared().");
    // The page was read before an await, so the row now decides.
    const now = register.get(key) || record;
    const shared = HardwareTokens.holdersOf(now).length > 1;
    if (shared) {
      register.set(key, this.advance(now, now));
    }
    log.debug("Leaving HardwareTokens.indexShared(). " + shared);
    return shared;
  }

  // A serial with a capital in it is filed again, which files it without its
  // case too; then the record is asked whether its device has another. Of
  // two, the one read second finds the first, which is enough to list them.
  private async indexSerial(key: string, record: Json): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.indexSerial().");
    const now = register.get(key) || record;
    const serial = String((now && now.serial) || '');
    if (serial === serial.toLowerCase()) {
      log.debug("Leaving HardwareTokens.indexSerial(). Asked.");
      return this.settleTwins(key);
    }
    register.set(key, this.advance(now, now));
    await this.settleTwins(key);
    log.debug("Leaving HardwareTokens.indexSerial(). Filed again.");
    return true;
  }

  // One record's part: a lost device and the keys that were on it, or the
  // keys alone where an administrator has unblocked the device, or where it
  // was REGISTERED AGAIN SINCE UNDER ANOTHER SPELLING OF ITS MAKER, which an
  // earlier release filed as a second record (#3146) and let happen. Its
  // block would match both (`DeviceBlocks.deviceRow()`) and refuse the
  // credentials in use on the second one; so would a key that is on it too.
  private async blockOldLoss(key: string, record: Json): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.blockOldLoss().");
    if (!record || record.status !== 'lost') {
      log.debug("Leaving HardwareTokens.blockOldLoss(). Not lost.");
      return false;
    }
    const loss = record.lost || {};
    // Never the instant of this run, which would be a later loss.
    const at = String(loss.at || record.updatedAt || record.registeredAt ||
                      new Date(0).toISOString());
    const keysOf = (of: Json): string[] => {
      log.debug("Entering keysOf().");
      log.debug("Leaving keysOf().");
      return [].concat.apply([], (of.credentials || []).map((c: Json) => {
        return this.identitiesOf(c);
      }));
    };
    let inUse: string[] | null = null;
    for (const other of await this.siblingsOf(key, record)) {
      const of: Json = await this.rowAsync(other);
      if (of && of.status === 'active' &&
          (String(of.registeredAt || '') > at ||
           (of.credentials || []).some(function (c: Json) {
             return String((c && c.addedAt) || '') > at;
           }))) {
        inUse = (inUse || []).concat(keysOf(of));
      }
    }
    this.deps.loadBlocks().block({ vendor: record.vendor,
      serial: loss.released || inUse ? '' : record.serial,
      reason: this.reasonOf(loss.reason) || 'lost', at: at,
      aaguids: HardwareTokens.modelsOf(record),
      keys: keysOf(record).filter(function (one) {
        return !inUse || inUse.indexOf(one) < 0;
      }) });
    log.debug("Leaving HardwareTokens.blockOldLoss(). Blocked.");
    return true;
  }

  // The register's row of a key, read from the store when this process
  // does not hold it.
  private async rowAsync(key: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.rowAsync().");
    if (!register.get(key)) {
      try {
        await register.warm([key]);
      } catch (e) {
        log.debug("Caught in HardwareTokens.rowAsync(): " +
                  ((e && e.message) || e));
        // The store cannot be asked: what this process holds decides.
      }
    }
    log.debug("Leaving HardwareTokens.rowAsync().");
    return register.get(key) || null;
  }

  /**
   * What the index holds for one person's value of a token (the entry
   * observer's check, `token_entries.ts`): the value they may hold, or null.
   *
   * @param key - the token's key
   * @param change - the observer's change (`subject` the person)
   * @returns a promise of the value, or null
   */
  async entryValueFor(key: string, change: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.entryValueFor().");
    const person = String((change && change.subject) || '')
      .replace(/^urn:uuid:/i, '');
    const row = await this.rowAsync(String(key));
    log.debug("Leaving HardwareTokens.entryValueFor().");
    return person ? HardwareTokens.entryValueOf(String(key), row, person)
                  : null;
  }

  /**
   * A token's value removed from a person's entry by another door (the
   * entry observer, `token_entries.ts`): the entry is the master, so the
   * register's row drops that person's credentials — they are no longer
   * evidence at a sign-in — and hands the token to another holder of a
   * credential on it, or forgets it when nobody is left. Every other
   * person's entry is written first, as every write here is.
   *
   * @param key - the token's key
   * @param change - the observer's change
   * @returns a promise of `{ ok, changed }`
   */
  async entryRemoved(key: string, change: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.entryRemoved().");
    const c = change || {};
    const person = String(c.subject || '').replace(/^urn:uuid:/i, '');
    const row = await this.rowAsync(String(key));
    if (!row || !person ||
        HardwareTokens.peopleOf(row).indexOf(person) < 0) {
      log.debug("Leaving HardwareTokens.entryRemoved(). Not theirs.");
      return { ok: true, changed: false };
    }
    const next = JSON.parse(JSON.stringify(row));
    delete next.entrySync;
    next.credentials = (next.credentials || []).filter(function (cr: Json) {
      return String((cr && cr.holder) || row.holder || '') !== person;
    });
    if (String(next.holder || '') === person) {
      next.holder = String(((next.credentials || [])[0] || {}).holder || '');
    }
    next.updatedAt = this.nowIso();
    if (!next.holder && !(next.credentials || []).length) {
      register.delete(String(key));
    } else {
      this.put(String(key), next, row);
    }
    this.recordAudit('hardware-token.entry-removed',
      String(c.actor || c.door || 'directory'), String(c.username || ''),
      'Hardware token ' + key + ' was removed from the entry of ' +
      String(c.username || '') + ', so its credentials of theirs are no ' +
      'longer on the register', { key: String(key),
                                  door: String(c.door || '') });
    log.debug("Leaving HardwareTokens.entryRemoved(). Dropped.");
    return { ok: true, changed: true };
  }

  /**
   * The register rebuilt from the entries, which are the master
   * (`token_entries.rebuildIndexes()`), in the ambient realm.
   *
   * @returns a promise of `{ ok, rebuilt }`
   */
  async rebuildFromEntries(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering HardwareTokens.rebuildFromEntries().");
    const entries = require('./token_entries');
    const holders = await entries.holdersOf(entries.ATTRIBUTES.hardware);
    const byKey: Record<string, Json[]> = {};
    for (const person of holders) {
      const uuid = this.holderOf(person.username);
      (person.values || []).forEach(function (value: Json) {
        const key = String((value && value.key) || '');
        if (key && uuid) {
          (byKey[key] = byKey[key] || []).push({ uuid: uuid, value: value });
        }
      });
    }
    let rebuilt = 0;
    const self = this;
    Object.keys(byKey).forEach(function (key: string) {
      const parts = byKey[key];
      const main = parts.filter(function (p: Json) {
        return p.value.holder === true;
      })[0] || parts[0];
      const v = main.value;
      const record: Json = {
        vendor: v.vendor, serial: v.serial, model: v.model,
        firmware: v.firmware, formFactor: v.formFactor,
        holder: main.value.holder === true ? main.uuid
          : String(((register.get(key) || {}).holder) || main.uuid),
        credentials: [].concat.apply([], parts.map(function (p: Json) {
          return (p.value.credentials || []).map(function (c: Json) {
            return Object.assign({ holder: p.uuid }, c);
          });
        })),
        evidence: v.evidence || [], status: v.status, lost: v.lost || null,
        registeredAt: v.registeredAt, updatedAt: v.updatedAt
      };
      if (v.fips === true) {
        record.fips = true;
      }
      if (v.previousLoss) {
        record.previousLoss = v.previousLoss;
      }
      ['mergedKeys', 'mergedVendors'].forEach(function (name) {
        if (v[name]) {
          record[name] = v[name];
        }
      });
      const held = Object.assign({}, register.get(key) || {});
      delete held.entrySync;
      delete held.rev;
      delete held.removed;
      delete held.twins;
      if (entries.stored(held) !== entries.stored(record)) {
        record.twins = HardwareTokens.twinsAs(register.get(key), 'check');
        register.set(key, self.advance(record, register.get(key)));
        rebuilt += 1;
      }
    });
    log.debug("Leaving HardwareTokens.rebuildFromEntries(). " + rebuilt);
    return { ok: true, rebuilt: rebuilt };
  }
}

const slot = new InstanceSlot<HardwareTokens>(
  'common/hardware_tokens',
  () => new HardwareTokens(HardwareTokens.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The hardware token register (#1955 P1). A library (rule 3).
 * @namespace
 */
export = {
  HardwareTokens: HardwareTokens,
  CREDENTIAL_KINDS: CREDENTIAL_KINDS,
  EVIDENCE_SOURCES: EVIDENCE_SOURCES,
  HARDWARE_CLAIMS: HARDWARE_CLAIMS,
  installInstance: (instance: HardwareTokens): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  recordAttested: slot.forward('recordAttested'),
  underDevice: slot.forward('underDevice'),
  sharedRefusalFor: slot.forward('sharedRefusalFor'),
  noteFidoKey: slot.forward('noteFidoKey'),
  attachCredential: slot.forward('attachCredential'),
  forgetCredential: slot.forward('forgetCredential'),
  byKey: slot.forward('byKey'),
  tokensOf: slot.forward('tokensOf'),
  list: slot.forward('list'),
  evidenceFor: slot.forward('evidenceFor'),
  oathEvidence: slot.forward('oathEvidence'),
  inferenceAllowed: slot.forward('inferenceAllowed'),
  certificateAmr: slot.forward('certificateAmr'),
  certificateEvidence: slot.forward('certificateEvidence'),
  fidoAmr: slot.forward('fidoAmr'),
  markLost: slot.forward('markLost'),
  markPasskeyLost: slot.forward('markPasskeyLost'),
  unblock: slot.forward('unblock'),
  wasUnblocked: slot.forward('wasUnblocked'),
  unnamedRefusalFor: slot.forward('unnamedRefusalFor'),
  merge: slot.forward('merge'),
  nameMaker: slot.forward('nameMaker'),
  othersOfNumber: slot.forward('othersOfNumber'),
  registerRetirer: slot.forward('registerRetirer'),
  retirerKinds: slot.forward('retirerKinds'),
  entryValueOf: HardwareTokens.entryValueOf,
  syncEntries: slot.forward('syncEntries'),
  blockOldLosses: slot.forward('blockOldLosses'),
  oldLossesDone: slot.forward('oldLossesDone'),
  rebuildFromEntries: slot.forward('rebuildFromEntries'),
  entryValueFor: slot.forward('entryValueFor'),
  entryRemoved: slot.forward('entryRemoved'),
  forgetForTests: slot.forward('forgetForTests')
};
