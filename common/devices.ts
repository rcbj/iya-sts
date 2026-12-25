// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: devices.ts
//
// ===========================================================================
// THE DEVICE REGISTER (#130, 2026-09-23 — the foundation; #164 and #218,
// 2026-09-26 — the whole model).
//
// rcbj: "Devices should be tracked as first-class objects in embedded LDAP,
// linked to the current user and one or more applications." So a device is an
// ENTRY under `ou=devices`, not a field on its owner. #164 is built in six
// phases on one branch (register and views; recognition; compliance and the
// MDM feed; CAEP and RISC; risk scoring; policy, acr and token claims), and
// **this file's model was designed in phase one for all six**, so that no
// later phase has to reshape an entry that is already in somebody's
// directory. What each phase FILLS is said beside each attribute.
//
//   objectClass                 top, device (RFC 4519 section 3.4), stsDevice
//   cn                          the device's id, a UUID this service assigned
//   owner                       the DN of its ONE owner (RFC 4519): a person
//                               or an application entry (#164 decision 5)
//   stsDeviceOwnerKind          `person` or `application`
//   description                 what to call it on a page (RFC 4519)
//   stsDeviceApplication        the DN of every application that used it
//   stsDeviceKey                ONE JSON VALUE PER KEY the device holds —
//                               below, "THE KEYS"
//   stsDeviceKeyThumbprint      `<kind>:<thumbprint>` per key: an index an
//                               LDAP filter can match, derived on every write
//   stsDeviceAttestation        `attested` or `self-asserted`, derived from
//                               the keys on every write (decision 7)
//   stsDeviceCompliance         `compliant` or `not-compliant`; ABSENT is
//                               `unknown` (CAEP's vocabulary; phase 3)
//   stsDeviceComplianceChange   JSON: the last change — status, previous,
//                               at, source (admin, mdm, test-control, caep),
//                               actor, reason
//   stsDeviceStatus             `compromised`; ABSENT is `active` (phase 4's
//                               RISC credential-compromise)
//   stsDeviceStatusChange       JSON: the last change, the same shape
//   stsDeviceRiskLevel          LOW, MEDIUM or HIGH (CAEP's three); ABSENT
//                               is unassessed (phase 4 stores it, phase 5's
//                               risk scoring sets it through setRiskLevel())
//   stsDeviceRiskChange         JSON: the last change — level, previous, at,
//                               source, actor, reason
//   stsDevicePlatform           ios, ipados, android, macos, windows, linux,
//                               chromeos or other — a closed list, because
//                               phase 6's policy will compare it
//   stsDeviceModel, stsDeviceOs free text, descriptive only
//   stsDeviceEnrolment          JSON: how it was registered — method
//                               (native-sso, admin, portal, est, scep), at,
//                               actor (decision 6)
//   stsDeviceSecretHash         SHA-256 of its Native SSO device_secret
//                               (withheld from every LDAP read)
//   stsDeviceSession            the sign-on session that secret is good for
//   stsDeviceLastUsed           when it was last used, ISO 8601
//   stsDeviceBrowser            JSON: a REMEMBERED BROWSER's state (#265) —
//                               the token generation it holds, when that
//                               generation and the one before were issued,
//                               the browser it was bound to, and when the
//                               second factor was last given on it. Its
//                               presence with no keys makes the device's
//                               attestation `bearer` (below).
//
// **THE KEYS ARE ONE JSON VALUE EACH, NOT A SET OF PARALLEL ATTRIBUTES.** A
// key is several facts that are true only together — its kind, its
// thumbprint, the public material, when it was added and by whom, how it was
// PROVEN and what its attestation showed — and a directory holding them as
// five multi-valued attributes would hold five lists whose Nth members are
// related by nothing but their position, which no LDAP server preserves. It
// is the shape `stsAppPassword`, `stsSelfIssuedSubject` and
// `stsIdaVerification` already chose, for this reason. Each value is:
//
//   { id, kind, thumbprint, label, added, addedBy, proof,
//     attestation: { level, format, summary, verifiedAt, chainSerials?,
//                    revocation?, freshness? },
//     material: { … } }
//
//   * `kind` is `x509`, `jwk` or `webauthn` (decision 1). The Native SSO
//     device_secret is NOT a key here and stays exactly where #130 put it: it
//     is a shared secret, kept as a hash in a withheld attribute, where every
//     key here is PUBLIC material.
//   * `thumbprint` is base64url SHA-256, one digest per key whatever its
//     kind, so recognition (phase 2) asks one question: RFC 7638 over the JWK
//     for `jwk` — which is DPoP's `jkt`, so a DPoP proof names its device
//     with no conversion — and over the credential's public key for
//     `webauthn`; the SubjectPublicKeyInfo for `x509`
//     (`crypto.certificateSpkiThumbprint()`), so a renewed certificate over
//     the same key is the same key. **A thumbprint belongs to one device in
//     the realm**: a key that identified two devices would identify neither.
//   * `proof` is how possession was shown: `admin` (an administrator typed it
//     and NOTHING was proven), `webauthn`, `jwk-proof`, `dpop`, `est`,
//     `scep`, `mtls`.
//   * `attestation.level` is `attested` only where a verifier checked an
//     attestation statement (WebAuthn against FIDO MDS3, TPM key attestation
//     on EST and SCEP, Android Key Attestation, Apple App Attest — phase 2);
//     anything else is `self-asserted`. The DEVICE's level is `attested` when
//     any of its keys is, and is written beside the keys so a filter and a
//     policy read one attribute.
//   * **A key's value never changes once written.** Anything that moves on
//     every use (a last-used time) is on the DEVICE. Two nodes rewriting one
//     key's JSON at once would leave both versions in the multi-valued
//     attribute after `directory_merge.js` merged them by value — two keys
//     with one id.
//   * **No secret is ever in one**, which is why `stsDeviceKey` is NOT in
//     SECRET_ATTRIBUTES: a certificate, a public JWK and a credential id are
//     published by their holder. A JWK carrying a private member, or any
//     `oct` key, is refused (`STS-DEVICE-0004`).
//
// **WHAT PUTS ONE HERE.** Native SSO (`oauth-oidc/oauth2.ts`) since #130: the
// first app's authorization-code grant with `device_sso` mints a
// device_secret, and the device it names is this entry. An ADMINISTRATOR
// since #164 phase 1 — the console's Directory → Devices and `/admin-api/
// devices`, owned by a person or by an application (a workload host). The
// person's own portal proving a key, and EST and SCEP issuing a device
// certificate, are phase 2 and pass `method` here.
//
// **THE SECRET IS GOOD FOR ONE SIGN-ON SESSION, AND THE DEVICE OUTLIVES IT**
// (rcbj, #130). The secret is accepted only while `stsDeviceSession` names a
// live session of its owner, so a sign-out, an expiry, a disabled account or
// SSF session-revoked ends it with nothing to sweep. A later sign-in whose
// code grant PRESENTS that old secret (Native SSO section 3.3) re-binds the
// SAME device to the new session, and the secret is NEVER ROTATED (rcbj):
// every app on the device shares the value, and a rotation handed to one
// would strand the others. A secret presented by anybody but its owner, or
// naming nothing, is ignored and a new device is made. **A device given to
// another owner loses its secret** — it was bound to the first owner's
// session — and keeps its keys, which belong to the hardware.
//
// **BOUNDS.** A person holds at most `devices.maxPerPerson` (it was
// `oauth2.maxDevicesPerPerson` until #218 moved every device setting into a
// group of its own); at the bound a NATIVE SSO sign-in replaces their least
// recently used device whose session has ended — an entry per sign-in is what
// a register nobody bounds becomes — and an ADMINISTRATOR's create is
// refused instead (`STS-DEVICE-0002`), because an act a person chose must not
// silently delete something else. An application holds at most
// `devices.maxPerApplication`, and a device at most `devices.maxKeysPerDevice`
// keys.
//
// **THE EVENTS** (Monitoring → Devices): every creation, removal and eviction
// is a row in `devices.events`, per realm at its declaration, persisted, and
// bounded at the insert by `devices.eventsKept` (the oldest goes). A removal
// by an `ldapdelete` on the socket is not one of them — this file never sees
// it — and the page says so.
//
// **WHAT AN ACT HERE CAUSES (#164 phases 3 and 4, 2026-09-26).** This file
// is the FUNNEL for every change to a device — the console, `/admin-api`,
// the MDM feed, the portal, EST and SCEP, Native SSO — so what a change owes
// the rest of the service is sent from here, where no door can miss it (the
// #145 rule: send at the funnel where one exists):
//
//   * Shared Signals, through `ssf/account_signals.ts` (a library that finds
//     a loaded `ssf/ssf.ts` in `require.cache`, so nothing here waits on a
//     receiver or requires SSF): CAEP `device-compliance-change` when
//     compliance actually moves, `risk-level-change` (principal DEVICE) when
//     the risk level does, `credential-change` for every device key and
//     Native SSO secret created, re-issued, revoked or deleted, and RISC
//     `credential-compromise` and `sessions-revoked` when a person's device
//     is compromised or removed. `ssf/CLAUDE.md` argues each event's shape
//     and subject; `docs/v1.3.x/devices.md` lists them.
//   * **A COMPROMISED DEVICE LOSES EVERYTHING IT WAS TRUSTED WITH**: every
//     sign-on session one of its keys authenticated is ended (each a CAEP
//     session-revoked and its back-channel Logout Tokens, through
//     `authn.endSessionById()`), its Native SSO secret is revoked, and every
//     certificate this service's EST or SCEP Issuing CA issued it is revoked
//     for keyCompromise (`cert_enrollment.revokeDeviceCertificates()`), so
//     the CRL and OCSP say so. **A REMOVED device** loses the same sessions
//     and its certificates for cessationOfOperation (keyCompromise when it
//     was compromised). The device's own record keeps its keys: they belong
//     to the hardware, and a restored device is still that hardware.
//   * `authn` is found in `require.cache` rather than required, for the
//     reason `account_signals.ts` finds SSF that way — `authn` requires
//     `device_recognition`, which requires this file — and the enrolment
//     core is required lazily at the moment of use for the same cycle.
//
// **THE REGISTER IS LOOKED UP BY INDEX, NOT BY WALK** (the performance fix
// phase 2 owed). `byId()`, `byKeyThumbprint()` and `bySecret()` ask the
// directory's `deviceEntryByIndex()` for the ONE entry carrying `cn`, the
// derived `stsDeviceKeyThumbprint` or `stsDeviceSecretHash`, and parse only
// that entry. Phase 6 added the two it had left walking: `byCredentialId()`
// (a WebAuthn sign-in's, by the derived `stsDeviceCredentialId`) and
// `holdsAny()` (risk scoring's "does this person own a device", by `owner`,
// which several entries share — so the index answers ONE of them, which is
// all that question needs). `listForOwner()` walked until #636 — every
// device, to keep an owner's — and its callers include a Native SSO grant
// on a token request and the console's person page, which answered 503 at
// 6.4M people in a windowed process: it now asks the directory's
// `deviceEntriesOwnedBy()`, the store's `owner` index there. In a windowed
// process none of these build the index: each asks the store one indexed
// question (`ldap_server.js`, `windowedDeviceEntries()`).
// `ldap_server.js` argues why the index is safe across processes and nodes:
// it holds nothing the directory does not, and is validated against the
// directory on every hit.
//
// A LIBRARY (rule 3): it registers nothing. The directory is reached through
// `credentials.deviceStore()`, the hooks `ldap_server.js` passes in, as every
// other per-person store in `common/` is.
// ===========================================================================

import ModelTables = require('./model_tables');
import Classes = require('./domain_classes');
import DomainMap = require('./domain_map');
import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import config = require('./config');
import credentials = require('./credentials');
import stsCrypto = require('./crypto');
import realms = require('./realms');
import errorCodes = require('./error_codes');
import audit = require('./audit');
import cacheRegistry = require('./cache_registry');
import CommonProperties = require('./properties');
import holderLock = require('./holder_lock');
import HttpStatus = require('./http_status');
// What a change says over Shared Signals (#164 phase 4). A library that
// requires only the logger and `common/crypto`, and finds SSF in
// `require.cache` at the moment an event is due: the require moves nothing
// and closes no cycle — `cert_enrollment.ts` requires it the same way.
import accountSignals = require('../ssf/account_signals');

type Json = any;

// ---------------------------------------------------------------------------
// THE VOCABULARY. Closed lists, each read by a later phase's policy or
// signal, so a value outside one is refused rather than stored.
// ---------------------------------------------------------------------------
/** What may own a device: `person` or `application`. */
const OWNER_KINDS = ['person', 'application'];
/** The kinds of key a device holds: `x509`, `jwk` and `webauthn`. */
const KEY_KINDS = ['x509', 'jwk', 'webauthn'];

// The lock a registration is made under (`Devices.underLock()`).
const KEY_LOCK = holderLock.create(undefined, {
  scope: 'devices.key',
  ttlMs: CommonProperties.DEVICE_LOCK_MS,
  safetyMs: CommonProperties.DEVICE_LOCK_SAFETY_MS,
  waitMs: CommonProperties.DEVICE_LOCK_WAIT_MS,
  status: HttpStatus.CONFLICT,
  codes: { busy: 'STS-DEVICE-0055', store: 'STS-DEVICE-0056',
           commit: 'STS-DEVICE-0057' },
  says: {
    busy: function (): string {
      helpers.log.debug("Entering KEY_LOCK.says.busy().");
      helpers.log.debug("Leaving KEY_LOCK.says.busy().");
      return 'Another registration of that key, on that device or for that ' +
             'owner is still being made. Nothing was registered; try again.';
    },
    store: function (): string {
      helpers.log.debug("Entering KEY_LOCK.says.store().");
      helpers.log.debug("Leaving KEY_LOCK.says.store().");
      return 'The shared store could not be asked, so nothing was ' +
             'registered. Try again shortly.';
    }
  }
});
// What a key-kind FILTER may name: the three kinds, and the Native SSO
// secret, which is not a key but is the fourth way a device is recognised.
/** What a key-kind filter may name: the three key kinds and `native-sso`. */
const KEY_KIND_FILTERS = KEY_KINDS.concat(['native-sso']);
/** How a device key was proven when it was registered. */
const KEY_PROOFS = ['admin', 'webauthn', 'jwk-proof', 'dpop', 'est', 'scep',
                    'mtls'];
// `bearer` (#265) is a remembered browser known only by the cookie it
// carries: it proved no key, so anybody holding a copy of the cookie is it.
// The LOWEST level, never compliant (setCompliance()), never meets the
// compliant-device acr. A key added later lifts it to the key's level.
/** A device's attestation levels: `attested`, `self-asserted` and `bearer`. */
const ATTESTATION_LEVELS = ['attested', 'self-asserted', 'bearer'];
// The WebAuthn attestation statement formats (the IANA registry of WebAuthn
// Level 3 section 8), and the three key attestations decision 7 names for
// EST/SCEP (TCG TPM 2.0 key attestation) and JWK proofs (Android Key
// Attestation, Apple App Attest).
/** The attestation statement formats a key's attestation may name. */
const ATTESTATION_FORMATS = ['none', 'packed', 'tpm', 'android-key',
                             'android-safetynet', 'fido-u2f', 'apple',
                             'compound', 'tcg-tpm2-key',
                             'android-key-attestation', 'apple-app-attest'];
/** A device's compliance: `compliant`, `not-compliant` or `unknown`. */
const COMPLIANCE_STATES = ['compliant', 'not-compliant', 'unknown'];
/**
 * Who may set a device's compliance: `admin`, `mdm`, `test-control`,
 * `caep`.
 */
const COMPLIANCE_SOURCES = ['admin', 'mdm', 'test-control', 'caep'];
/** How a device came to be registered. */
const ENROLMENT_METHODS = ['native-sso', 'admin', 'portal', 'est', 'scep',
                           'browser'];
/** A device's status: `active` or `compromised`. */
const STATUSES = ['active', 'compromised'];
/** The platforms a device may name. */
const PLATFORMS = ['ios', 'ipados', 'android', 'macos', 'windows', 'linux',
                   'chromeos', 'other'];
/** The kinds of event the register counts: created, removed and evicted. */
const EVENT_KINDS = ['created', 'removed', 'evicted'];
// CAEP's risk-level vocabulary (section 3.8.1): a device's level is one of
// the three, or absent (never assessed).
/** CAEP's risk levels: `LOW`, `MEDIUM` and `HIGH`. */
const RISK_LEVELS = ['LOW', 'MEDIUM', 'HIGH'];
// Who set a device's risk level: phase 5's risk scoring, a compromise, an
// administrator.
/** Who set a device's risk level: `risk`, `compromise` or `admin`. */
const RISK_SOURCES = ['risk', 'compromise', 'admin'];
// Where a compliance source's act comes from, in CAEP section 2's
// `initiating_entity` words: an administrator is `admin`; an MDM or posture
// feed is "a system or platform assertion" (`system`), and so is
// development's test control, which stands in for one; a received CAEP event
// (#153) is the transmitter's system asserting it.
const COMPLIANCE_INITIATORS: Record<string, string> = {
  admin: 'admin', mdm: 'system', 'test-control': 'system', caep: 'system'
};
// The credential types a device credential goes out as in CAEP's
// credential-change and RISC's credential-compromise (CAEP section 3.3.1:
// "one of the following strings, or any other credential type supported
// mutually by the Transmitter and the Receiver"). A certificate is `x509`
// and a linked WebAuthn credential `fido2-platform` or `fido2-roaming` by
// its recorded attachment — both registered values. A device's JWK key and
// its Native SSO secret fit NO registered value — a JWK proven by a JWS is
// not an app authenticator, and a bearer secret is not a password a person
// chose — so each is a URN in this service's own namespace, the approach
// #236 suggested, which a receiver that does not know it still reads as "a
// credential changed" (the member is an open enumeration).
/** The CAEP credential type a device's JWK key goes out as. */
const DEVICE_KEY_CREDENTIAL_TYPE = 'urn:iya:sts:credential-type:device-key';
/** The CAEP credential type a Native SSO device secret goes out as. */
const DEVICE_SECRET_CREDENTIAL_TYPE =
  'urn:iya:sts:credential-type:device-secret';
// THE ANDROID MARKER (#615): each Android-attested key's id, derived on every
// write (`write()`), which the Android attestation recheck asks the directory
// for the holders of. What the recheck reads of each holder is the three
// attributes below — the id, the keys and the marker — never the whole entry.
const ANDROID_MARKER_ATTRIBUTE = 'stsDeviceAndroidKey';
const ANDROID_READ_ATTRIBUTES = ['cn', 'stsdevicekey', 'stsdeviceandroidkey'];
// How many devices the marker's backfill rewrites between two yields to the
// event loop.
const ANDROID_BATCH = CommonProperties.ANDROID_BATCH;
// JWK members that make a key PRIVATE (RFC 7518 section 6, RFC 8037, and
// the ML-DSA JOSE draft's `priv` and `seed`): a device key here is public.
const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k',
                             'priv', 'seed'];
const MAX_LABEL = CommonProperties.MAX_LABEL;

/** The thumbprints of a device's keys, by how a token names one. */
interface BoundKeys {
  jkt: string[];
  x5t: string[];
  spki: string[];
}

interface Attestation {
  level: string;
  format: string;
  summary: string;
  verifiedAt: string;
  // #256: an Android chain's serials, kept so a later status list can be
  // asked about it, and what the list said (`attestation_revocation.ts`).
  chainSerials?: string[];
  revocation?: Json;
  // #257: a TPM key attestation's freshness — `fresh` (its extraData was a
  // nonce EST /nonce issued to the same client and cookie, now spent) or
  // `unproven`, with the reason (`cert_enrollment.ts`).
  freshness?: { status: string; detail: string };
}

interface DeviceKey {
  id: string;
  kind: string;
  thumbprint: string;
  label: string;
  added: string;
  addedBy: string;
  proof: string;
  attestation: Attestation;
  material: Json;
}

interface Change {
  status: string;
  previous: string;
  at: string;
  source?: string;
  actor: string;
  reason: string;
}

interface RiskChange {
  level: string;
  previous: string;
  at: string;
  source: string;
  actor: string;
  reason: string;
  // The level before a COMPROMISE raised it, so restoring the device can put
  // it back (`setStatus()`).
  beforeCompromise?: string;
}

// What a door says about who acted, for CAEP's `initiating_entity` and the
// sessions a removal ends. Every member optional.
interface ActOptions {
  initiatingEntity?: string;
  via?: string;
  // Nothing is signalled or ended: a device `cert_enrollment.ts` created for
  // an issuance the authority then refused, removed again in the same act.
  quiet?: boolean;
  // A certificate re-issued over the key the device already holds (EST
  // simplereenroll): the old key's removal and the new one's addition are
  // ONE credential-change `update`, and the old certificate is revoked as
  // superseded.
  renewal?: boolean;
}

interface Enrolment {
  method: string;
  at: string;
  actor: string;
}

interface Device {
  id: string;
  dn: string;
  owner: string;
  ownerKind: string;
  label: string;
  applications: string[];
  keys: DeviceKey[];
  attestation: string;
  compliance: string;
  complianceChange: Change | null;
  status: string;
  statusChange: Change | null;
  riskLevel: string;
  riskChange: RiskChange | null;
  platform: string;
  model: string;
  os: string;
  enrolment: Enrolment;
  secretHash: string;
  session: string;
  lastUsed: string;
  created: string;
  browser: Json | null;
}

interface DevicesDeps {
  // The job that revokes what could not be read, found at the moment of use.
  leftovers: () => { revocationLeft(notice: any): void };
  log: typeof helpers.log;
  config: typeof config;
  credentials: typeof credentials;
  stsCrypto: typeof stsCrypto;
  errorCodes: typeof errorCodes;
  audit: typeof audit;
  now: () => number;
  // One registration of a key at a time, on every node (`underLock()`).
  keyLock: Json;
  // What a change says over Shared Signals (header).
  signals: typeof accountSignals;
  // `authn/authn` as it is loaded in this process, or null (header).
  findAuthn: () => Json;
  // `common/cert_enrollment`, required at the moment of use (header).
  loadEnrollment: () => Json;
  // `gnap/gnap_revocation` as it is loaded in this process, or null (#432):
  // a compromise ends the GNAP grants whose client key is the device's.
  findGnapRevocation: () => Json;
  // The token register, required at the moment of use (#432): a compromise
  // revokes the OAuth tokens bound to the device's keys (DPoP's jkt, mutual
  // TLS's x5t#S256).
  loadStats: () => Json;
}

// ---------------------------------------------------------------------------
// THE EVENTS, per realm at the declaration (common/CLAUDE.md, "A store
// becomes per realm at its DECLARATION"), persisted and tombstoned — a random
// id is never legitimately written again once the bound removed it. Keyed by
// a random id rather than counted per day, because two nodes incrementing one
// day's counter would each write their own total over the other's; a row per
// event merges by key with nothing lost.
// ---------------------------------------------------------------------------
const events = realms.map({ persist: 'devices.events', tombstone: true });

const eventsCounter = cacheRegistry.register({
  name: 'devices.events',
  title: 'Device register events',
  description: 'One row per device created, removed or evicted at a ' +
    'person\'s bound in this realm — what Monitoring → Devices draws over ' +
    'time. Never a key, a secret or an owner\'s name.',
  owner: 'common/devices.ts',
  scope: 'realm',
  kind: 'cache',
  persisted: true,
  settings: ['devices.eventsKept'],
  maxEntries: function (): number {
    return Number(config.value('devices.eventsKept'));
  },
  bound: 'Enforced: devices.eventsKept per realm, the oldest event dropped ' +
    'at the insert.',
  lifetime: function (): string {
    return 'Until devices.eventsKept newer events push it out.';
  },
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, events,
      function (row: Json, key: unknown): object {
        return { key: String(key) + ' (' + String((row && row.kind) || '?') +
                      ')', basis: 'none' };
      });
  }
});

/**
 * The device register: devices as entries under `ou=devices`, each with one
 * owner, the applications that used it, and the keys that identify it.
 *
 * Holds compliance, status and risk level, and sends CAEP and RISC when
 * they change.
 */
class Devices {
  /** What may own a device: `person` or `application`. */
  static readonly OWNER_KINDS = OWNER_KINDS;
  /** The kinds of key a device holds: `x509`, `jwk` and `webauthn`. */
  static readonly KEY_KINDS = KEY_KINDS;
  /** What a key-kind filter may name: the three key kinds and `native-sso`. */
  static readonly KEY_KIND_FILTERS = KEY_KIND_FILTERS;
  /** How a device key was proven when it was registered. */
  static readonly KEY_PROOFS = KEY_PROOFS;
  /**
   * A device's attestation levels: `attested`, `self-asserted` and `bearer`.
   */
  static readonly ATTESTATION_LEVELS = ATTESTATION_LEVELS;
  /** The attestation statement formats a key's attestation may name. */
  static readonly ATTESTATION_FORMATS = ATTESTATION_FORMATS;
  /** A device's compliance: `compliant`, `not-compliant` or `unknown`. */
  static readonly COMPLIANCE_STATES = COMPLIANCE_STATES;
  /**
   * Who may set a device's compliance: `admin`, `mdm`, `test-control`,
   * `caep`.
   */
  static readonly COMPLIANCE_SOURCES = COMPLIANCE_SOURCES;
  /** How a device came to be registered. */
  static readonly ENROLMENT_METHODS = ENROLMENT_METHODS;
  /** A device's status: `active` or `compromised`. */
  static readonly STATUSES = STATUSES;
  /** The platforms a device may name. */
  static readonly PLATFORMS = PLATFORMS;
  /** The kinds of event the register counts: created, removed and evicted. */
  static readonly EVENT_KINDS = EVENT_KINDS;
  /** CAEP's risk levels: `LOW`, `MEDIUM` and `HIGH`. */
  static readonly RISK_LEVELS = RISK_LEVELS;
  /** Who set a device's risk level: `risk`, `compromise` or `admin`. */
  static readonly RISK_SOURCES = RISK_SOURCES;
  /** The CAEP credential type a device's JWK key goes out as. */
  static readonly DEVICE_KEY_CREDENTIAL_TYPE = DEVICE_KEY_CREDENTIAL_TYPE;
  /** The CAEP credential type a Native SSO device secret goes out as. */
  static readonly DEVICE_SECRET_CREDENTIAL_TYPE =
    DEVICE_SECRET_CREDENTIAL_TYPE;

  /**
   * Builds the register over the given dependencies.
   *
   * @param deps - the logger, settings, `crypto` and the other services the
   *   register reads and signals through
   */
  constructor(private readonly deps: DevicesDeps) {
    deps.log.debug("Entering Devices.constructor().");
    deps.log.debug("Leaving Devices.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): DevicesDeps {
    helpers.log.debug("Entering Devices.defaultDeps().");
    helpers.log.debug("Leaving Devices.defaultDeps().");
    return { log: helpers.log, config: config, credentials: credentials,
             stsCrypto: stsCrypto, errorCodes: errorCodes, audit: audit,
             now: Date.now, signals: accountSignals, keyLock: KEY_LOCK,
             leftovers: function (): Json {
               return require('../oauth-oidc/authorization_revocation');
             },
             findAuthn: Devices.loadedAuthn,
             loadEnrollment: function (): Json {
               return require('./cert_enrollment');
             },
             findGnapRevocation: Devices.loadedGnapRevocation,
             loadStats: function (): Json {
               return require('./admin_stats');
             } };
  }

  // `gnap/gnap_revocation` as it is loaded in THIS process, or null — never
  // required (#432), for `loadedAuthn()`'s reason: this file is loaded long
  // before the GNAP family, and a process without it holds no grant.
  /**
   * Returns `gnap/gnap_revocation` as it is loaded in this process, found in
   * `require.cache`; it is never required from here.
   *
   * @returns the module, or null when it is not loaded
   */
  static loadedGnapRevocation(): Json {
    helpers.log.debug("Entering Devices.loadedGnapRevocation().");
    let id = '';
    try {
      id = require.resolve('../gnap/gnap_revocation');
    } catch (e) {
      helpers.log.debug("Caught in Devices.loadedGnapRevocation(): " +
                        ((e && e.message) || e));
      helpers.log.debug("Leaving Devices.loadedGnapRevocation(). Not " +
                        "resolvable.");
      return null;
    }
    const cached = require.cache[id];
    helpers.log.debug("Leaving Devices.loadedGnapRevocation(). " +
                      (cached ? 'Loaded.' : 'Not loaded.'));
    return cached && cached.exports ? cached.exports : null;
  }

  // `authn/authn` as it is loaded in THIS process, found in `require.cache`,
  // or null — never required (header).
  /**
   * Returns `authn/authn` as it is loaded in this process, found in
   * `require.cache`; it is never required from here.
   *
   * @returns the module, or null when it is not loaded
   */
  static loadedAuthn(): Json {
    helpers.log.debug("Entering Devices.loadedAuthn().");
    let id = '';
    try {
      id = require.resolve('../authn/authn');
    } catch (e) {
      helpers.log.debug("Caught in Devices.loadedAuthn(): " +
                        ((e && e.message) || e));
      helpers.log.debug("Leaving Devices.loadedAuthn(). Not resolvable.");
      return null;
    }
    const cached = require.cache[id];
    helpers.log.debug("Leaving Devices.loadedAuthn(). " +
                      (cached ? 'Loaded.' : 'Not loaded.'));
    return cached && cached.exports ? cached.exports : null;
  }

  // The SHA-256 a secret is kept as. A device_secret is 256 random bits, so
  // a fast hash is enough — there is nothing to guess.
  /**
   * Returns the SHA-256 a device secret is kept as.
   *
   * @param secret - the secret
   * @returns the hash
   */
  static hashOf(secret: unknown): string {
    helpers.log.debug("Entering Devices.hashOf().");
    helpers.log.debug("Leaving Devices.hashOf().");
    return stsCrypto.digest('sha256', String(secret || ''), 'base64url');
  }

  private store(operation: string, ...args: any[]): any {
    const { log, credentials } = this.deps;
    log.debug("Entering Devices.store(). " + operation);
    log.debug("Leaving Devices.store().");
    return credentials.deviceStore(operation, args);
  }

  private nowIso(): string {
    this.deps.log.debug("Entering Devices.nowIso().");
    this.deps.log.debug("Leaving Devices.nowIso().");
    return new Date(this.deps.now()).toISOString();
  }

  // A refusal, marked with its code and carrying the sentence both as
  // `error` (what the #130 callers read) and `errors` (what the console and
  // the API answer with).
  private refuse(code: string, why: string): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Devices.refuse(). " + code);
    log.debug("Leaving Devices.refuse().");
    return errorCodes.mark({ ok: false, error: why, errors: [why] }, code);
  }

  // One JSON value of an attribute, or null for one this service did not
  // write — skipped rather than thrown, so one malformed value written over
  // the socket cannot hide the device it is on.
  private static parsed(value: unknown): Json {
    helpers.log.debug("Entering Devices.parsed().");
    if (!value) {
      helpers.log.debug("Leaving Devices.parsed(). Empty.");
      return null;
    }
    try {
      const out = JSON.parse(String(value));
      helpers.log.debug("Leaving Devices.parsed().");
      return out && typeof out === 'object' ? out : null;
    } catch (e) {
      helpers.log.debug("Caught in Devices.parsed(): " +
                        ((e && e.message) || e));
      helpers.log.debug("Leaving Devices.parsed(). Not JSON.");
      return null;
    }
  }

  // The entry as the domain model says it means (#1390). The secret hash is
  // named because the device record has always carried it for the Native SSO
  // check; nothing else asks.
  private static conceptOf(entry: Json): IyaDomain.Device {
    helpers.log.debug("Entering Devices.conceptOf().");
    const held = Classes.Device.fromEntry((entry && entry.attributes) || {},
                                          { secrets: ['secretHash'] });
    helpers.log.debug("Leaving Devices.conceptOf().");
    return held;
  }

  // ONE ARGUMENT, ON PURPOSE: three callers hand this to `.map()`, which
  // passes the index second, so an optional second parameter here would be
  // handed a number for every row but the first.
  private static fromEntry(entry: Json): Device {
    helpers.log.debug("Entering Devices.fromEntry().");
    const out = Devices.fromConcept(entry, Devices.conceptOf(entry));
    helpers.log.debug("Leaving Devices.fromEntry().");
    return out;
  }

  // ONE CONCEPT PER ENTRY: this runs for every device on every read of the
  // register. A caller that wants a field of its own from the same entry
  // makes the concept itself and hands it in.
  private static fromConcept(entry: Json, d: IyaDomain.Device): Device {
    helpers.log.debug("Entering Devices.fromConcept().");
    const a = (entry && entry.attributes) || {};
    const keys = (d.key || []).map(Devices.parsed)
      .filter(function (k: Json) {
        return k && typeof k.id === 'string' && KEY_KINDS.indexOf(k.kind) >= 0;
      });
    const enrolment = Devices.parsed(d.enrolment) || {};
    const compliance = d.compliance || '';
    const riskLevel = d.riskLevel || '';
    helpers.log.debug("Leaving Devices.fromConcept().");
    return {
      id: d.identifier || '', dn: String(entry.dn || ''),
      owner: d.owner || '',
      // Every entry #130 wrote was a Native SSO device of a PERSON and
      // carries neither attribute; that is what an absent one says.
      ownerKind: d.ownerKind || 'person',
      label: d.description || '',
      applications: d.applications || [],
      keys: keys,
      attestation: Devices.levelOf(keys, !!Devices.parsed(d.browser)),
      compliance: COMPLIANCE_STATES.indexOf(compliance) >= 0
        ? compliance : 'unknown',
      complianceChange: Devices.parsed(d.complianceChange),
      status: d.status === 'compromised' ? 'compromised' : 'active',
      statusChange: Devices.parsed(d.statusChange),
      riskLevel: RISK_LEVELS.indexOf(riskLevel) >= 0 ? riskLevel : '',
      riskChange: Devices.parsed(d.riskChange),
      platform: d.platform || '',
      model: d.model || '',
      os: d.os || '',
      enrolment: {
        method: String(enrolment.method || 'native-sso'),
        at: String(enrolment.at || ''),
        actor: String(enrolment.actor || '')
      },
      secretHash: d.secretHash || '',
      session: d.session || '',
      lastUsed: d.lastUsed || '',
      // The directory's own operational attribute, DirectoryEntry's, read
      // as one field so that a register read costs no second concept
      // (#1579).
      created: String(DomainMap.fieldOf('DirectoryEntry', 'createTimestamp',
        a) || ''),
      browser: Devices.parsed(d.browser)
    };
  }

  // The device's attestation level, from its keys: attested when any key's
  // attestation was verified, self-asserted otherwise (decision 7) — and
  // `bearer` for a remembered browser that holds no key at all (#265).
  /**
   * Returns a device's attestation level from its keys.
   *
   * @param keys - the device's keys
   * @param rememberedBrowser - true for a remembered browser, which is
   *   `bearer` while it holds no key
   * @returns `attested` when any key's attestation verified, `bearer` for a
   *   keyless remembered browser, `self-asserted` otherwise
   */
  static levelOf(keys: DeviceKey[], rememberedBrowser?: boolean): string {
    helpers.log.debug("Entering Devices.levelOf().");
    const attested = (keys || []).some(function (k) {
      return !!k.attestation && k.attestation.level === 'attested';
    });
    helpers.log.debug("Leaving Devices.levelOf().");
    if (attested) {
      return 'attested';
    }
    return rememberedBrowser && !(keys || []).length ? 'bearer'
                                                    : 'self-asserted';
  }

  private write(device: Device): boolean {
    const { log } = this.deps;
    log.debug("Entering Devices.write(). id=" + device.id);
    const attributes: Json = {
      objectClass: ['top', 'device', 'stsDevice'],
      cn: [device.id],
      owner: [device.owner],
      stsDeviceOwnerKind: [device.ownerKind || 'person'],
      description: [device.label || 'a device'],
      stsDeviceAttestation: [Devices.levelOf(device.keys)],
      stsDeviceEnrolment: [JSON.stringify(device.enrolment)],
      stsDeviceLastUsed: [device.lastUsed || this.nowIso()]
    };
    const optional: Array<[string, string]> = [
      ['stsDevicePlatform', device.platform],
      ['stsDeviceModel', device.model],
      ['stsDeviceOs', device.os],
      ['stsDeviceSecretHash', device.secretHash],
      ['stsDeviceSession', device.session]
    ];
    optional.forEach(function (pair) {
      if (pair[1]) {
        attributes[pair[0]] = [pair[1]];
      }
    });
    if (device.applications.length) {
      attributes.stsDeviceApplication = device.applications.slice(0);
    }
    if (device.keys.length) {
      attributes.stsDeviceKey = device.keys.map(function (k) {
        return JSON.stringify(k);
      });
      attributes.stsDeviceKeyThumbprint = device.keys.map(function (k) {
        return k.kind + ':' + k.thumbprint;
      });
      // A LINKED WEBAUTHN CREDENTIAL'S ID, derived as the thumbprint is
      // (#164 phase 6): what a sign-in's assertion names its credential by,
      // so `byCredentialId()` is an index lookup rather than a walk.
      const credentialIds = device.keys.filter(function (k) {
        return k.kind === 'webauthn' && k.material &&
               !!k.material.credentialId;
      }).map(function (k) {
        return String(k.material.credentialId);
      });
      if (credentialIds.length) {
        attributes.stsDeviceCredentialId = credentialIds;
      }
      // EACH ANDROID-ATTESTED KEY'S ID, derived the same way (#615): the
      // keys the Android attestation recheck asks about, so that the
      // recheck reads the devices HOLDING this attribute — one statement
      // against the store's `attr_names` index — rather than every device.
      // A downgrade rewrites the keys, so it takes the id off here.
      const androidKeys = Devices.androidMarkerOf(device.keys);
      if (androidKeys.length) {
        attributes.stsDeviceAndroidKey = androidKeys;
      }
    }
    if (device.compliance && device.compliance !== 'unknown') {
      attributes.stsDeviceCompliance = [device.compliance];
    }
    if (device.complianceChange) {
      attributes.stsDeviceComplianceChange =
        [JSON.stringify(device.complianceChange)];
    }
    if (device.status === 'compromised') {
      attributes.stsDeviceStatus = ['compromised'];
    }
    if (device.statusChange) {
      attributes.stsDeviceStatusChange = [JSON.stringify(device.statusChange)];
    }
    if (device.riskLevel) {
      attributes.stsDeviceRiskLevel = [device.riskLevel];
    }
    if (device.riskChange) {
      attributes.stsDeviceRiskChange = [JSON.stringify(device.riskChange)];
    }
    if (device.browser) {
      attributes.stsDeviceBrowser = [JSON.stringify(device.browser)];
    }
    const written = !!this.store('writeDeviceEntry', device.id, attributes);
    log.debug("Leaving Devices.write(). " + written);
    return written;
  }

  // -------------------------------------------------------------------------
  // THE EVENTS. One row per creation, removal and eviction, bounded at the
  // insert (cache_registry.makeRoom()), never a sweep (root CLAUDE.md,
  // "Anything periodic is a scheduler job": a bound cannot wait for a timer).
  // -------------------------------------------------------------------------
  private noteEvent(kind: string, device: Device, reason?: string,
                    extra?: Json): void {
    const { log, config } = this.deps;
    log.debug("Entering Devices.noteEvent(). " + kind);
    cacheRegistry.makeRoom(events, Number(config.value('devices.eventsKept')),
                           { name: 'devices.events',
                             counter: eventsCounter,
                             setting: 'devices.eventsKept' });
    events.set(stsCrypto.randomUuid(), Object.assign({
      at: this.deps.now(), kind: kind, device: device.id,
      ownerKind: device.ownerKind, method: device.enrolment.method,
      reason: String(reason || '')
    }, extra || {}));
    log.debug("Leaving Devices.noteEvent().");
  }

  // This realm's events, oldest first.
  /**
   * Returns this realm's device events, oldest first.
   *
   * @returns the events
   */
  events(): Json[] {
    const { log } = this.deps;
    log.debug("Entering Devices.events().");
    const out: Json[] = [];
    events.forEach(function (row: Json) {
      out.push(Object.assign({}, row));
    });
    out.sort(function (a: Json, b: Json) {
      return Number(a.at) - Number(b.at);
    });
    log.debug("Leaving Devices.events(). " + out.length + ".");
    return out;
  }

  // The events of the last `days` UTC days, one row per day oldest first,
  // and the totals over every event this realm still holds. A COMPLIANCE
  // change (#164 phase 3) is counted by its SOURCE — admin, mdm,
  // test-control, caep — in each row's `compliance` and in the totals', which
  // is what "compliance changes over time by source" reads.
  /**
   * Returns the events of the last `days` UTC days, one row per day oldest
   * first, and the totals over every event this realm holds; compliance
   * changes are counted by source.
   *
   * @param days - how many days
   * @returns `{ days, rows, totals, since }`
   */
  timeline(days?: number): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.timeline().");
    const span = Math.max(1, Math.min(366, Number(days) || 30));
    const today = Math.floor(this.deps.now() / 86400000);
    const rows: Json[] = [];
    const byDay: Record<string, Json> = {};
    for (let d = today - span + 1; d <= today; d += 1) {
      const day = new Date(d * 86400000).toISOString().slice(0, 10);
      const row: Json = { day: day, created: 0, removed: 0, evicted: 0,
                          compliance: Devices.zeroSources() };
      rows.push(row);
      byDay[day] = row;
    }
    const totals: Json = { created: 0, removed: 0, evicted: 0,
                           compliance: Devices.zeroSources() };
    let since = '';
    this.events().forEach(function (e: Json) {
      const compliance = e.kind === 'compliance' &&
                         COMPLIANCE_SOURCES.indexOf(String(e.source)) >= 0;
      if (EVENT_KINDS.indexOf(e.kind) < 0 && !compliance) {
        return;
      }
      if (!since) {
        since = new Date(Number(e.at)).toISOString();
      }
      const day = new Date(Number(e.at)).toISOString().slice(0, 10);
      if (compliance) {
        totals.compliance[e.source] += 1;
        if (byDay[day]) {
          byDay[day].compliance[e.source] += 1;
        }
        return;
      }
      totals[e.kind] += 1;
      if (byDay[day]) {
        byDay[day][e.kind] += 1;
      }
    });
    log.debug("Leaving Devices.timeline().");
    return { days: span, rows: rows, totals: totals, since: since };
  }

  // One counter per compliance source, at zero.
  /**
   * Returns one counter per compliance source, at zero.
   *
   * @returns the counters
   */
  static zeroSources(): Json {
    helpers.log.debug("Entering Devices.zeroSources().");
    const out: Json = {};
    COMPLIANCE_SOURCES.forEach(function (source) {
      out[source] = 0;
    });
    helpers.log.debug("Leaving Devices.zeroSources().");
    return out;
  }

  // Every device in the realm.
  /**
   * Returns every device in the realm.
   *
   * @returns the devices
   */
  all(): Device[] {
    const { log } = this.deps;
    log.debug("Entering Devices.all().");
    const out = (this.store('listDeviceEntries') || [])
      .map(Devices.fromEntry);
    log.debug("Leaving Devices.all(). " + out.length + ".");
    return out;
  }

  // How many devices the realm holds, counted by the store without a copy of
  // any (#352) — `all().length` where the store offers no count.
  /**
   * Returns how many devices the realm holds, without reading them.
   *
   * @returns the count
   */
  count(): number {
    const { log } = this.deps;
    log.debug("Entering Devices.count().");
    if (this.store('hasHook', 'countDeviceEntries')) {
      const n = Number(this.store('countDeviceEntries')) || 0;
      log.debug("Leaving Devices.count(). " + n + ", counted.");
      return n;
    }
    const n = this.all().length;
    log.debug("Leaving Devices.count(). " + n + ", read.");
    return n;
  }

  /**
   * Says whether two DNs are the same, ignoring case and the spaces around
   * commas.
   *
   * @param a - one DN
   * @param b - the other
   * @returns true when they match and the first is not empty
   */
  static sameDn(a: string, b: string): boolean {
    helpers.log.debug("Entering Devices.sameDn().");
    const norm = function (dn: string): string {
      return String(dn || '').replace(/\s*,\s*/g, ',').toLowerCase();
    };
    helpers.log.debug("Leaving Devices.sameDn().");
    return !!a && norm(a) === norm(b);
  }

  private static byRecency(a: Device, b: Device): number {
    helpers.log.debug("Entering Devices.byRecency().");
    helpers.log.debug("Leaving Devices.byRecency().");
    return String(b.lastUsed).localeCompare(String(a.lastUsed));
  }

  // An owner's devices, most recently used first. [] for no owner.
  /**
   * Returns an owner's devices, most recently used first.
   *
   * @param ownerDn - the owner's DN
   * @returns the devices, empty for no owner
   */
  listForOwner(ownerDn: unknown): Device[] {
    const { log } = this.deps;
    log.debug("Entering Devices.listForOwner().");
    const dn = String(ownerDn || '');
    const out = dn ? this.ownedEntries(dn).filter(function (one) {
      return Devices.sameDn(one.owner, dn);
    }).sort(Devices.byRecency) : [];
    log.debug("Leaving Devices.listForOwner(). " + out.length + ".");
    return out;
  }

  // THE DEVICES THAT MAY BE AN OWNER'S (#636): the directory's
  // `deviceEntriesOwnedBy()` — in a windowed process the store's `owner`
  // index under `ou=devices`, one question — and `all()` where the
  // directory offers no such hook (an in-process test's stand-in). The
  // caller still filters by owner, so the answer is `all()`'s either way.
  // `all()` in a windowed process paged every device through the
  // synchronous bridge, and a page under `ou=devices` costs the whole
  // directory (`ldap_server.js`, `windowedDeviceEntries()`): the person
  // page answered 503 at 6.4M people.
  private ownedEntries(ownerDn: string): Device[] {
    const { log, credentials } = this.deps;
    log.debug("Entering Devices.ownedEntries().");
    const indexed = typeof credentials.deviceStore === 'function' &&
      credentials.deviceStore('hasHook', ['deviceEntriesOwnedBy']);
    if (!indexed) {
      log.debug("Leaving Devices.ownedEntries(). Every device.");
      return this.all();
    }
    const out = (this.store('deviceEntriesOwnedBy', ownerDn) || [])
      .map(Devices.fromEntry);
    log.debug("Leaving Devices.ownedEntries(). " + out.length + ".");
    return out;
  }

  // A person's devices, most recently used first. [] for nobody.
  /**
   * Returns a person's devices, most recently used first.
   *
   * @param username - the person
   * @returns the devices, empty for nobody
   */
  listFor(username: unknown): Device[] {
    const { log } = this.deps;
    log.debug("Entering Devices.listFor(). user=" + username);
    const ownerDn = String(this.store('personDnOf', String(username || '')) ||
                           '');
    log.debug("Leaving Devices.listFor().");
    return ownerDn ? this.listForOwner(ownerDn) : [];
  }

  // -------------------------------------------------------------------------
  // THE REALM'S DEVICES, FILTERED, most recently used first. Every member of
  // `filter` is optional and they are ANDed:
  //
  //   ownerKind    person | application
  //   owner        a DN, a username or an application identifier
  //   application  a DN or an application identifier the device was used by
  //   compliance   compliant | not-compliant | unknown
  //   attestation  attested | self-asserted
  //   keyKind      x509 | jwk | webauthn | native-sso
  //   status       active | compromised
  //   q            a substring of the id, the label, the owner's DN, a key's
  //                thumbprint or label, the platform, the model or the OS
  //
  // A value outside a closed list matches nothing rather than everything: a
  // misspelt `compliance=complaint` answering the whole register would read
  // as "every device is complaint".
  // -------------------------------------------------------------------------
  /**
   * Returns the realm's devices, filtered, most recently used first.
   *
   * Every member of the filter is optional and they are ANDed; a value
   * outside a closed list matches nothing.
   * @param filter - `owner`, `application`, `compliance`, `attestation`,
   *   `keyKind`, `status` and `q` (a substring of the id, label, owner, a
   *   key's thumbprint or label, the platform, model or OS)
   * @returns the matching devices
   */
  list(filter?: Json): Device[] {
    const { log } = this.deps;
    log.debug("Entering Devices.list().");
    const f = filter || {};
    // A HOT PATH: several times per device in the filter below, so no
    // Entering/Leaving pair — it would drown the log.
    const text = function (v: unknown): string {
      return String(v === undefined || v === null ? '' : v).trim();
    };
    const ownerDn = text(f.owner) ? this.ownerDnFor(text(f.owner),
                                                   text(f.ownerKind)) : '';
    const appDn = text(f.application)
      ? (text(f.application).indexOf('=') >= 0 ? text(f.application)
        : String(this.store('applicationDnOf', text(f.application)) || ''))
      : '';
    const needle = text(f.q).toLowerCase();
    // An owner named: only that owner's devices are read (#636), the
    // store's `owner` index in a windowed process, where `all()` paged the
    // whole register.
    const pool = text(f.owner) ? this.ownedEntries(ownerDn) : this.all();
    const out = pool.filter(function (d) {
      if (text(f.ownerKind) && d.ownerKind !== text(f.ownerKind)) {
        return false;
      }
      if (text(f.owner) && !Devices.sameDn(d.owner, ownerDn)) {
        return false;
      }
      if (text(f.application) && !d.applications.some(function (dn) {
        return Devices.sameDn(dn, appDn);
      })) {
        return false;
      }
      if (text(f.compliance) && d.compliance !== text(f.compliance)) {
        return false;
      }
      if (text(f.attestation) && d.attestation !== text(f.attestation)) {
        return false;
      }
      if (text(f.status) && d.status !== text(f.status)) {
        return false;
      }
      if (text(f.keyKind) && Devices.keyKindsOf(d)
            .indexOf(text(f.keyKind)) < 0) {
        return false;
      }
      if (needle) {
        const hay = [d.id, d.label, d.owner, d.platform, d.model, d.os]
          .concat(d.keys.map(function (k) {
            return k.thumbprint + ' ' + k.label;
          })).join('\n').toLowerCase();
        if (hay.indexOf(needle) < 0) {
          return false;
        }
      }
      return true;
    }).sort(Devices.byRecency);
    log.debug("Leaving Devices.list(). " + out.length + ".");
    return out;
  }

  // One page of `list(filter)`: `page` from 1, `per` rows, the page clamped
  // to the last one — the console's `pagingOf()` rule, for a caller without
  // the console (a test, a later phase's job).
  /**
   * Returns one page of `list(filter)`, the page clamped to the last one.
   *
   * @param filter - as for `list()`
   * @param page - the page, from 1
   * @param per - rows per page
   * @returns `{ rows, total, page, pages, perPage }`
   */
  page(filter: Json, page?: unknown, per?: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.page().");
    const rows = this.list(filter);
    const perPage = Math.max(1, Math.min(500, Number(per) || 50));
    const pages = Math.max(1, Math.ceil(rows.length / perPage));
    const at = Math.max(1, Math.min(pages, Number(page) || 1));
    log.debug("Leaving Devices.page().");
    return { rows: rows.slice((at - 1) * perPage, at * perPage),
             total: rows.length, page: at, pages: pages, perPage: perPage };
  }

  // The kinds of key a device can be recognised by — its keys' kinds, and
  // `native-sso` while it holds a secret.
  /**
   * Returns the kinds of key a device can be recognised by: its keys' kinds,
   * and `native-sso` while it holds a secret.
   *
   * @param device - the device
   * @returns the kinds
   */
  static keyKindsOf(device: Device): string[] {
    helpers.log.debug("Entering Devices.keyKindsOf().");
    const out: string[] = [];
    device.keys.forEach(function (k) {
      if (out.indexOf(k.kind) < 0) {
        out.push(k.kind);
      }
    });
    if (device.secretHash) {
      out.push('native-sso');
    }
    helpers.log.debug("Leaving Devices.keyKindsOf().");
    return out;
  }

  // ONE DEVICE BY AN INDEXED ATTRIBUTE (header): the directory's
  // `deviceEntryByIndex()`, parsed — or null. A directory too old to offer
  // the hook (an in-process test's stand-in) answers from the walk it
  // replaced, so the answer never depends on which one ran.
  private byIndex(attribute: string, value: string,
                  test: (one: Device) => boolean): Device | null {
    const { log, credentials } = this.deps;
    log.debug("Entering Devices.byIndex(). " + attribute);
    if (!value) {
      log.debug("Leaving Devices.byIndex(). Nothing asked.");
      return null;
    }
    const indexed = typeof credentials.deviceStore === 'function' &&
      credentials.deviceStore('hasHook', ['deviceEntryByIndex']);
    if (!indexed) {
      const walked = this.all().filter(test)[0] || null;
      log.debug("Leaving Devices.byIndex(). Walked: " + !!walked);
      return walked;
    }
    const entry = this.store('deviceEntryByIndex', attribute, value);
    const found = entry ? Devices.fromEntry(entry) : null;
    log.debug("Leaving Devices.byIndex(). " + !!found);
    return found && test(found) ? found : null;
  }

  /**
   * Returns the device with this id.
   *
   * @param id - the device's id
   * @returns the device, or null
   */
  byId(id: unknown): Device | null {
    const { log } = this.deps;
    log.debug("Entering Devices.byId().");
    const wanted = String(id || '');
    const found = this.byIndex('cn', wanted, function (one) {
      return one.id === wanted;
    });
    log.debug("Leaving Devices.byId(). " + !!found);
    return found;
  }

  // The device a key thumbprint belongs to, or null — what phase 2's
  // recognition asks. `kind` narrows it where the caller knows it; without
  // it each kind's index value is asked in turn.
  /**
   * Returns the device a key thumbprint belongs to.
   *
   * @param thumbprint - the key's thumbprint
   * @param kind - the key's kind, where the caller knows it; otherwise each
   *   kind is asked in turn
   * @returns the device, or null
   */
  byKeyThumbprint(thumbprint: unknown, kind?: unknown): Device | null {
    const { log } = this.deps;
    log.debug("Entering Devices.byKeyThumbprint().");
    const wanted = String(thumbprint || '');
    const wantedKind = String(kind || '');
    const kinds = wantedKind ? [wantedKind] : KEY_KINDS;
    let found: Device | null = null;
    for (const one of kinds) {
      found = this.byIndex('stsDeviceKeyThumbprint', wanted ? one + ':' +
                           wanted : '', function (d) {
        return d.keys.some(function (k) {
          return k.thumbprint === wanted && k.kind === one;
        });
      });
      if (found) {
        break;
      }
    }
    log.debug("Leaving Devices.byKeyThumbprint(). " + !!found);
    return found;
  }

  // The device a linked WebAuthn credential id belongs to, or null — what
  // recognition asks at a sign-in, where the assertion names its credential
  // by id (phase 2).
  /**
   * Returns the device a linked WebAuthn credential id belongs to.
   *
   * @param credentialId - the credential id
   * @returns the device, or null
   */
  byCredentialId(credentialId: unknown): Device | null {
    const { log } = this.deps;
    log.debug("Entering Devices.byCredentialId().");
    const wanted = String(credentialId || '');
    // BY INDEX since phase 6 (it was the one lookup phase 3 left walking,
    // and it is asked at every WebAuthn sign-in): the derived
    // `stsDeviceCredentialId`, validated against the keys it came from.
    const found = this.byIndex('stsDeviceCredentialId', wanted,
      function (one) {
        return one.keys.some(function (k) {
          return k.kind === 'webauthn' && k.material &&
                 String(k.material.credentialId || '') === wanted;
        });
      });
    log.debug("Leaving Devices.byCredentialId(). " + !!found);
    return found;
  }

  // -------------------------------------------------------------------------
  // WHETHER A PERSON OWNS ANY DEVICE AT ALL (#164 phase 5) — what risk
  // scoring's `unregistered-device` signal asks at every sign-in, so it is
  // the owner index's ONE entry rather than `listFor()`'s walk: the question
  // is "at least one", and the index answers it with the first device that
  // still names this owner. A compromised device counts — the person still
  // registered one, and a sign-in from elsewhere is still not from it.
  // -------------------------------------------------------------------------
  /**
   * Says whether a person owns any device at all; a compromised device
   * counts.
   *
   * @param username - the person
   * @returns true when at least one device names them as owner
   */
  holdsAny(username: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering Devices.holdsAny().");
    const ownerDn = String(this.store('personDnOf', String(username || '')) ||
                           '');
    const found = ownerDn ? this.byIndex('owner', ownerDn, function (one) {
      return Devices.sameDn(one.owner, ownerDn);
    }) : null;
    log.debug("Leaving Devices.holdsAny(). " + !!found);
    return !!found;
  }

  // A RECOGNISED device (phase 2): its last use moves, and the application
  // it was recognised for is linked. Written at most once per
  // `devices.lastUsedResolutionSeconds` unless an application is new to it,
  // so a busy device is not a directory write on every token request.
  // Answers whether anything was written.
  /**
   * Moves a recognised device's last use and links the application it was
   * recognised for.
   *
   * Written at most once per `devices.lastUsedResolutionSeconds` unless the
   * application is new to the device.
   * @param device - the device
   * @param clientId - the application it was recognised for
   * @returns whether anything was written
   */
  noteRecognized(device: Device, clientId?: unknown): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Devices.noteRecognized(). id=" + device.id);
    const before = device.applications.length;
    this.linkApplication(device, clientId);
    const resolution = Number(config.value(
      'devices.lastUsedResolutionSeconds')) * 1000;
    const last = Date.parse(device.lastUsed || '') || 0;
    const stale = this.deps.now() - last >= resolution;
    if (!stale && device.applications.length === before) {
      log.debug("Leaving Devices.noteRecognized(). Recent enough.");
      return false;
    }
    device.lastUsed = this.nowIso();
    const written = this.write(device);
    log.debug("Leaving Devices.noteRecognized(). " + written);
    return written;
  }

  // The device a secret belongs to, or null — compared in constant time.
  /**
   * Returns the device a Native SSO device secret belongs to, compared in
   * constant time.
   *
   * @param secret - the device secret
   * @returns the device, or null
   */
  bySecret(secret: unknown): Device | null {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering Devices.bySecret().");
    const text = String(secret || '');
    if (!text) {
      log.debug("Leaving Devices.bySecret(). None given.");
      return null;
    }
    // Looked up by the HASH, which is what the entry holds: the index is a
    // Map keyed by it, so no secret is compared in the lookup, and the one
    // entry found is compared in constant time as before.
    const hash = Devices.hashOf(text);
    const found = this.byIndex('stsDeviceSecretHash', hash, function (one) {
      return !!one.secretHash &&
             stsCrypto.constantTimeEquals(one.secretHash, hash);
    });
    log.debug("Leaving Devices.bySecret(). " + !!found);
    return found;
  }

  // Who owns a DN: { kind, name, dn }, or null where the directory holds no
  // person or application entry there.
  /**
   * Says who owns a DN.
   *
   * @param dn - the owner's DN
   * @returns `{ kind, name, dn }`, or null where the directory holds no person
   *   or application entry there
   */
  ownerOf(dn: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.ownerOf().");
    const found = dn ? this.store('ownerOf', String(dn)) : null;
    log.debug("Leaving Devices.ownerOf(). " + !!found);
    return found || null;
  }

  // An owner's DN from what a caller typed: a DN (checked against the
  // directory), a username, or an application identifier. '' for nobody.
  private ownerDnFor(name: string, kind: string): string {
    const { log } = this.deps;
    log.debug("Entering Devices.ownerDnFor(). kind=" + kind);
    let dn = '';
    if (name.indexOf('=') >= 0) {
      const found = this.ownerOf(name);
      dn = found && (!kind || found.kind === kind) ? String(found.dn) : '';
    } else if (kind === 'application') {
      dn = String(this.store('applicationDnOf', name) || '');
    } else {
      dn = String(this.store('personDnOf', name) || '');
    }
    log.debug("Leaving Devices.ownerDnFor(). " + (dn ? 'Found.' : 'None.'));
    return dn;
  }

  // The application DN a client id is linked by, added to a device.
  private linkApplication(device: Device, clientId: unknown): void {
    const { log } = this.deps;
    log.debug("Entering Devices.linkApplication().");
    const dn = String(this.store('applicationDnOf', String(clientId || '')) ||
                      '');
    if (dn && !device.applications.some(function (one) {
      return Devices.sameDn(one, dn);
    })) {
      device.applications.push(dn);
    }
    log.debug("Leaving Devices.linkApplication(). " + (dn ? 'Linked.' :
                                                        'No entry.'));
  }

  private capFor(kind: string): number {
    const { log, config } = this.deps;
    log.debug("Entering Devices.capFor(). " + kind);
    log.debug("Leaving Devices.capFor().");
    return Number(config.value(kind === 'application'
      ? 'devices.maxPerApplication' : 'devices.maxPerPerson'));
  }

  private recordAudit(action: string, actor: string, device: Device,
                      summary: string, detail?: Json): void {
    const { log, audit } = this.deps;
    log.debug("Entering Devices.recordAudit(). " + action);
    audit.audit({ action: action, actor: actor || '', target: device.owner,
                  outcome: 'success', summary: summary,
                  detail: Object.assign({ id: device.id,
                                          ownerKind: device.ownerKind },
                                        detail || {}) });
    log.debug("Leaving Devices.recordAudit().");
  }

  // =========================================================================
  // WHAT A CHANGE SAYS AND CAUSES (header, "WHAT AN ACT HERE CAUSES").
  // =========================================================================

  // CAEP section 2's four words; anything else is the fallback.
  private static entityOf(opts: ActOptions | undefined,
                          fallback: string): string {
    helpers.log.debug("Entering Devices.entityOf().");
    const asked = String((opts && opts.initiatingEntity) || '');
    helpers.log.debug("Leaving Devices.entityOf().");
    return ['admin', 'user', 'policy', 'system'].indexOf(asked) >= 0
      ? asked : fallback;
  }

  // The owner's username where the owner is a PERSON, else '' — an
  // application has no CAEP user subject and no RISC account here.
  private personOf(device: Device): string {
    const { log } = this.deps;
    log.debug("Entering Devices.personOf().");
    const owner = device.ownerKind === 'person' ? this.ownerOf(device.owner)
                                                : null;
    log.debug("Leaving Devices.personOf().");
    return owner && owner.kind === 'person' ? String(owner.name || '') : '';
  }

  // The owner's identifier where the owner is an APPLICATION, else '' — the
  // `application` member of the device's Shared Signals subject (#221, the
  // gap P5 left: until then an application's device was sent with no owner
  // at all).
  private applicationOf(device: Device): string {
    const { log } = this.deps;
    log.debug("Entering Devices.applicationOf().");
    const owner = device.ownerKind === 'application'
      ? this.ownerOf(device.owner) : null;
    log.debug("Leaving Devices.applicationOf().");
    return owner && owner.kind === 'application' ? String(owner.name || '')
                                                 : '';
  }

  // One call to `ssf/account_signals.ts`, fired and forgotten: it never
  // throws and never rejects by contract, and this is belt and braces so a
  // defect there cannot undo a change already written here.
  private signal(method: string, notice: Json): void {
    const { log, signals, errorCodes } = this.deps;
    log.debug("Entering Devices.signal(). " + method);
    try {
      const emit = (signals as Json)[method];
      const answer = typeof emit === 'function' ? emit(notice) : null;
      if (answer && typeof answer.catch === 'function') {
        answer.catch(function (e: Json): void {
          log.debug("Caught in a callback in Devices.signal(): " +
                    ((e && e.message) || e));
        });
      }
    } catch (e) {
      log.warn(errorCodes.tag('STS-DEVICE-0030') + 'devices: the ' + method +
               ' signal for device ' + String(notice.deviceId || '') +
               ' could not be sent: ' + ((e && e.message) || e));
    }
    log.debug("Leaving Devices.signal().");
  }

  // The members every device signal carries: the device, and its owner.
  private deviceNotice(device: Device, extra: Json): Json {
    this.deps.log.debug("Entering Devices.deviceNotice().");
    this.deps.log.debug("Leaving Devices.deviceNotice().");
    return Object.assign({ deviceId: device.id, username: this.personOf(device),
                           application: this.applicationOf(device),
                           ownerKind: device.ownerKind,
                           deviceLabel: device.label }, extra);
  }

  // A key's CAEP credential-change members: its type and what identifies it.
  /**
   * Returns a key's CAEP credential-change members: its credential type and
   * what identifies it.
   *
   * @param key - the device key
   * @returns the members
   */
  static credentialOf(key: DeviceKey): Json {
    helpers.log.debug("Entering Devices.credentialOf(). " + key.kind);
    const m = key.material || {};
    const out: Json = { credentialType: DEVICE_KEY_CREDENTIAL_TYPE,
                        friendlyName: key.label || key.kind + ' key' };
    if (key.kind === 'x509') {
      out.credentialType = 'x509';
      out.x509Issuer = String(m.issuer || '');
      out.x509Serial = String(m.serial || '');
    } else if (key.kind === 'webauthn') {
      out.credentialType = accountSignals.keyCredentialType({
        attachment: String(m.attachment || '') });
      out.fido2Aaguid = /^0{8}-0{4}-0{4}-0{4}-0{12}$/.test(String(m.aaguid))
        ? '' : String(m.aaguid || '');
    }
    helpers.log.debug("Leaving Devices.credentialOf().");
    return out;
  }

  // =========================================================================
  // ANDROID ATTESTATION REVOKED AFTER THE FACT (#256). `attestation_revocation
  // .ts`'s recheck asks for every key that is attested by an Android chain
  // whose serials were kept, and downgrades one a newer status list revokes
  // or suspends: rcbj's decision 2 — the key is self-asserted with the
  // reason, the device's level follows its keys, an audit row, and a CAEP
  // credential-change (`update`) about the key. The device's STATUS is not
  // touched: a leaked batch key says the attestation proves nothing, not
  // that this device was compromised.
  // =========================================================================
  /**
   * Lists every key in the realm attested by an Android chain whose serials
   * were kept, for the status list's recheck.
   *
   * @returns `[{ deviceId, keyId, chainSerials }]`
   */
  androidAttestedKeys(): Json[] {
    const { log } = this.deps;
    log.debug("Entering Devices.androidAttestedKeys().");
    const out: Json[] = [];
    this.all().forEach(function (device: Device): void {
      device.keys.forEach(function (key: DeviceKey): void {
        if (Devices.isAndroidRecheckable(key)) {
          out.push({ deviceId: device.id, keyId: key.id,
                     chainSerials: (key.attestation.chainSerials || [])
                       .slice() });
        }
      });
    });
    log.debug("Leaving Devices.androidAttestedKeys(). " + out.length + ".");
    return out;
  }

  /**
   * Says whether a key is one the Android attestation recheck asks about:
   * attested by an Android chain whose serials were kept.
   *
   * @param key - the key
   * @returns true for such a key
   */
  static isAndroidRecheckable(key: DeviceKey): boolean {
    helpers.log.debug("Entering Devices.isAndroidRecheckable().");
    const att = key && key.attestation;
    const out = !!(att && att.level === 'attested' &&
      // A key linked from an android-key passkey (#903) is rechecked too.
      (att.format === 'android-key-attestation' ||
       att.format === 'android-key') &&
      Array.isArray(att.chainSerials) && att.chainSerials.length);
    helpers.log.debug("Leaving Devices.isAndroidRecheckable(). " + out);
    return out;
  }

  /**
   * The ids of a device's keys the Android attestation recheck asks about,
   * sorted: `stsDeviceAndroidKey`, derived on every write (#615).
   *
   * @param keys - the device's keys
   * @returns the key ids, sorted
   */
  static androidMarkerOf(keys: DeviceKey[]): string[] {
    helpers.log.debug("Entering Devices.androidMarkerOf().");
    const out = (keys || []).filter(function (key) {
      return Devices.isAndroidRecheckable(key);
    }).map(function (key) {
      return String(key.id);
    }).sort();
    helpers.log.debug("Leaving Devices.androidMarkerOf(). " + out.length +
                      ".");
    return out;
  }

  // ===========================================================================
  // THE RECHECK'S DEVICES, READ FROM THE HOLDERS ONLY (#615, 2026-10-13).
  //
  // `androidAttestedKeys()` above reads `all()` — every device entry in the
  // realm copied and parsed — which in a windowed process pages the whole of
  // `ou=devices` through the synchronous bridge on the front process. This
  // asks the directory's `holdersAsync()` for the devices carrying
  // `stsDeviceAndroidKey` — the store's `attr_names` index, a page at a
  // time, the event loop given back between pages — parses only those
  // with `fromEntry()`, the register's own reading, and asks
  // `isAndroidRecheckable()` of each key, as the walk does. Where the
  // directory offers no `holdersAsync()` the walk answers, as before.
  // ===========================================================================
  /**
   * Lists every key in the realm attested by an Android chain whose serials
   * were kept, reading only the devices that carry the Android marker.
   *
   * @returns a promise of `{ rows: [{ deviceId, keyId, chainSerials }],
   *   holders, viaHolders }`
   */
  async androidAttestedKeysAsync(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Devices.androidAttestedKeysAsync().");
    if (!this.store('hasHook', 'holdersAsync')) {
      const walked = this.androidAttestedKeys();
      log.debug("Leaving Devices.androidAttestedKeysAsync(). Walked: no " +
                "holder query.");
      return { rows: walked, holders: null, viaHolders: false };
    }
    const holders: Json[] = await this.store('holdersAsync', 'device',
      ANDROID_MARKER_ATTRIBUTE, ANDROID_READ_ATTRIBUTES) || [];
    const rows: Json[] = [];
    holders.forEach(function (holder: Json): void {
      const device = Devices.fromEntry({ dn: holder.dn,
                                         attributes: holder.attributes });
      device.keys.forEach(function (key: DeviceKey): void {
        if (Devices.isAndroidRecheckable(key)) {
          rows.push({ deviceId: device.id, keyId: key.id,
                      chainSerials: (key.attestation.chainSerials || [])
                        .slice() });
        }
      });
    });
    log.debug("Leaving Devices.androidAttestedKeysAsync(). " + rows.length +
              " key(s) of " + holders.length + " device(s).");
    return { rows: rows, holders: holders.length, viaHolders: true };
  }

  // ---------------------------------------------------------------------------
  // THE MARKER'S BACKFILL (#615): a device written before the marker existed
  // carries none. The devices HOLDING A KEY (`stsDeviceKey`) are read — the
  // population the marker is a subset of — and each whose marker is not
  // what its keys say is read again by id and written, in the same tick, so
  // `write()` derives it from what the device holds now rather than from
  // the page the holder query answered.
  // ---------------------------------------------------------------------------
  /**
   * Puts `stsDeviceAndroidKey` on every device whose keys say it belongs
   * there and takes it off where they do not.
   *
   * @param stillOwner - asked between batches; false stops the backfill
   * @returns a promise of `{ available, holders, written, failed, stopped }`
   */
  async backfillAndroidMarkers(stillOwner?: () => boolean): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Devices.backfillAndroidMarkers().");
    const out = { available: false, holders: 0, written: 0, failed: 0,
                  stopped: false };
    if (!this.store('hasHook', 'holdersAsync')) {
      log.debug("Leaving Devices.backfillAndroidMarkers(). No holder query.");
      return out;
    }
    out.available = true;
    const holders: Json[] = await this.store('holdersAsync', 'device',
      'stsDeviceKey', ANDROID_READ_ATTRIBUTES) || [];
    out.holders = holders.length;
    for (let i = 0; i < holders.length; i += 1) {
      const holder = holders[i];
      const concept = Devices.conceptOf(holder);
      const read = Devices.fromConcept({ dn: holder.dn,
                                         attributes: holder.attributes },
                                       concept);
      const want = Devices.androidMarkerOf(read.keys);
      const have = (concept.androidKey || []).slice().sort();
      if (want.join('\n') !== have.join('\n')) {
        const fresh = this.byId(read.id);
        if (fresh && this.write(fresh)) {
          out.written += 1;
        } else if (fresh) {
          out.failed += 1;
          log.warn(this.deps.errorCodes.tag('STS-DEVICE-0052') + 'devices: ' +
                   'the Android marker of device ' + read.id + ' could not ' +
                   'be written.');
        }
      }
      if ((i + 1) % ANDROID_BATCH === 0) {
        if (stillOwner && !stillOwner()) {
          out.stopped = true;
          break;
        }
        await new Promise<void>(function (resolve) {
          setImmediate(resolve);
        });
      }
    }
    log.debug("Leaving Devices.backfillAndroidMarkers(). " + out.written +
              " written of " + out.holders + ".");
    return out;
  }

  /**
   * Downgrades one key's Android attestation to self-asserted because
   * Google's status list revokes or suspends a certificate of its chain,
   * recomputes the device's level, audits it and sends CAEP
   * credential-change.
   *
   * @param deviceId - the device
   * @param keyId - the key
   * @param revocation - `attestation_revocation.consult()`'s answer
   * @returns `{ ok, changed, level }`, or a refusal
   */
  downgradeKeyAttestation(deviceId: unknown, keyId: unknown,
                          revocation: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.downgradeKeyAttestation().");
    const device = this.byId(deviceId);
    const key = device ? device.keys.filter(function (one: DeviceKey) {
      return one.id === String(keyId || '');
    })[0] : null;
    if (!device || !key) {
      log.debug("Leaving Devices.downgradeKeyAttestation(). Gone.");
      return this.refuse('STS-DEVICE-0007', 'There is no device "' +
        String(deviceId || '') + '" with the key "' + String(keyId || '') +
        '".');
    }
    if (!key.attestation || key.attestation.level !== 'attested') {
      log.debug("Leaving Devices.downgradeKeyAttestation(). Not attested.");
      return { ok: true, changed: false, level: device.attestation };
    }
    const r = revocation || {};
    const why = 'Google\'s Android attestation status list ' +
      String(r.listVersion || '') + ' marks certificate ' +
      String(r.serial || '?') + ' of its chain ' +
      String(r.status || 'revoked').toUpperCase() +
      (r.reason ? ' (' + String(r.reason) + ')' : '');
    key.attestation = Object.assign({}, key.attestation, {
      level: 'self-asserted', verifiedAt: '',
      summary: (String(key.attestation.summary || '') + ' DOWNGRADED: ' +
                why + '.').slice(0, 500),
      revocation: r });
    const before = device.attestation;
    device.attestation = Devices.levelOf(device.keys);
    if (!this.write(device)) {
      log.debug("Leaving Devices.downgradeKeyAttestation(). Not written.");
      return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                         'device ' + device.id + '.');
    }
    log.warn(this.deps.errorCodes.tag('STS-DEVICE-0047') + 'devices: the ' +
             'key ' + key.id + ' of device ' + device.id + ' is no longer ' +
             'attested: ' + why + '.');
    this.recordAudit('device.attestation-revoked', 'system', device,
      'the key ' + key.id + ' of device ' + device.id + ' is self-asserted ' +
      'now: ' + why, { keyId: key.id, levelBefore: before,
                       level: device.attestation,
                       errorCode: 'STS-DEVICE-0047' });
    this.credentialChanged(device, 'update', key, undefined, 'system',
                           'Its attestation was revoked: ' + why + '.');
    log.debug("Leaving Devices.downgradeKeyAttestation(). " +
              device.attestation + ".");
    return { ok: true, changed: true, level: device.attestation };
  }

  // CAEP credential-change about one of a device's credentials — a key
  // (`key`) or, with none, its Native SSO secret.
  private credentialChanged(device: Device, changeType: string,
                            key: DeviceKey | null, opts: ActOptions | undefined,
                            fallback: string, why: string): void {
    const { log } = this.deps;
    log.debug("Entering Devices.credentialChanged(). " + changeType);
    const cred: Json = key ? Devices.credentialOf(key)
      : { credentialType: DEVICE_SECRET_CREDENTIAL_TYPE,
          friendlyName: 'Native SSO device_secret' };
    this.signal('deviceEvent', this.deviceNotice(device, {
      type: 'credential-change', act: 'credential',
      values: { credential_type: cred.credentialType,
                change_type: changeType,
                friendly_name: String(cred.friendlyName || ''),
                x509_issuer: String(cred.x509Issuer || ''),
                x509_serial: String(cred.x509Serial || ''),
                fido2_aaguid: String(cred.fido2Aaguid || '') },
      initiatingEntity: Devices.entityOf(opts, fallback),
      via: String((opts && opts.via) || ''),
      reasonAdmin: why,
      reasonUser: 'A credential of your device "' + device.label + '" ' +
                  (changeType === 'create' ? 'was added'
                    : changeType === 'update' ? 'was renewed'
                      : changeType === 'revoke' ? 'was revoked'
                        : 'was removed') + '.' }));
    log.debug("Leaving Devices.credentialChanged().");
  }

  // EVERY SIGN-ON SESSION ONE OF THIS DEVICE'S KEYS AUTHENTICATED, ENDED:
  // those whose authentication events name the device as `registeredDevice`
  // (`authn.authenticationEvent()`). Each goes through `dropSession()`, so
  // it is an audit row, a CAEP session-revoked (with the device in its
  // subject) and its relying parties' back-channel Logout Tokens, with the
  // caller's `entity` as CAEP's `initiating_entity` (#242). Answers how many
  // ended.
  private endSessionsFrom(device: Device, via: string,
                          entity: string): number {
    const { log, findAuthn, errorCodes } = this.deps;
    log.debug("Entering Devices.endSessionsFrom(). " + device.id);
    const authn = findAuthn();
    if (!authn || typeof authn.sessionsMatching !== 'function') {
      log.debug("Leaving Devices.endSessionsFrom(). No sessions here.");
      return 0;
    }
    let ended = 0;
    let unread = false;
    try {
      const matched = authn.sessionsMatching(function (session: Json):
                                              boolean {
        return Array.isArray(session && session.events) &&
          session.events.some(function (e: Json): boolean {
            return !!(e && e.registeredDevice &&
                      e.registeredDevice.id === device.id);
          });
      });
      // Null is an unread page. Ending nobody and then logging that
      // zero sessions were ended would say the walk finished.
      if (matched == null) {
        throw new Error('the sessions could not be read');
      }
      const ids = matched.map(function (session: Json): string {
        return String(session.id || '');
      }).filter(Boolean);
      ids.forEach(function (id: string): void {
        if (authn.endSessionById(id, via, entity)) {
          ended += 1;
        }
      });
    } catch (e) {
      log.error(errorCodes.tag('STS-DEVICE-0031') + 'devices: the sessions ' +
                'device ' + device.id + ' authenticated could not all be ' +
                'ended: ' + ((e && e.message) || e));
      unread = true;
    }
    if (unread) {
      log.debug("Leaving Devices.endSessionsFrom(). Unread.");
      return ended;
    }
    log.info('devices: ' + ended + ' sign-on session(s) device ' +
             device.id + ' authenticated were ended (' + via + ').');
    log.debug("Leaving Devices.endSessionsFrom(). " + ended);
    return ended;
  }

  // EVERY CERTIFICATE THIS SERVICE ISSUED THE DEVICE, REVOKED for `reason`
  // (an RFC 5280 reason) by the Issuing CA that issued it —
  // `cert_enrollment.revokeDeviceCertificates()`, the enrolment core, which
  // owns what EST and SCEP issue. Answers what was revoked.
  private revokeCertificates(device: Device, reason: string,
                             actor: string, keys?: DeviceKey[]): Json[] {
    const { log, loadEnrollment, errorCodes } = this.deps;
    log.debug("Entering Devices.revokeCertificates(). " + reason);
    let out: Json[] = [];
    try {
      out = loadEnrollment().revokeDeviceCertificates(
        { id: device.id, keys: keys || device.keys }, reason, actor) || [];
    } catch (e) {
      log.error(errorCodes.tag('STS-DEVICE-0032') + 'devices: the ' +
                'certificates of device ' + device.id + ' could not be ' +
                'revoked (' + reason + '): ' + ((e && e.message) || e));
      out = [];
    }
    log.debug("Leaving Devices.revokeCertificates(). " + out.length);
    return out;
  }

  // WHAT A REMOVAL (or an eviction) CAUSES, after the entry is gone: its
  // certificates revoked, the sessions it authenticated ended, a CAEP
  // credential-change `delete` for each key and its secret, and — for a
  // person's device — RISC sessions-revoked naming the person and the
  // device. `ended` is what a compromise already ended, so it is not asked
  // twice.
  private afterRemoval(device: Device, opts: ActOptions | undefined,
                       fallback: string, actor: string, why: string): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.afterRemoval(). " + device.id);
    const entity = Devices.entityOf(opts, fallback);
    const revoked = this.revokeCertificates(device,
      device.status === 'compromised' ? 'keyCompromise'
                                      : 'cessationOfOperation', actor);
    const ended = this.endSessionsFrom(device, entity === 'admin'
      ? 'an administrator removing device ' + device.id
      : (entity === 'user' ? 'the owner removing device ' + device.id
                           : 'the removal of device ' + device.id), entity);
    device.keys.forEach((key) => {
      this.credentialChanged(device, 'delete', key, opts, fallback, why);
    });
    if (device.secretHash) {
      this.credentialChanged(device, 'delete', null, opts, fallback, why);
    }
    this.sessionsRevoked(device, entity, why);
    log.debug("Leaving Devices.afterRemoval().");
    return { revoked: revoked.length, sessionsEnded: ended };
  }

  // RISC sessions-revoked for a PERSON's device: every session of theirs ON
  // THIS DEVICE — the complex subject's `device` member is what makes the
  // deprecated event's "all the sessions for the account" true of what was
  // done (ssf/CLAUDE.md argues it).
  private sessionsRevoked(device: Device, entity: string, why: string): void {
    const { log } = this.deps;
    log.debug("Entering Devices.sessionsRevoked().");
    const username = this.personOf(device);
    if (username) {
      this.signal('sessionsRevoked', this.deviceNotice(device, {
        initiatingEntity: entity, reasonAdmin: why,
        reasonUser: 'Your sessions on the device "' + device.label +
                    '" were ended.' }));
    }
    log.debug("Leaving Devices.sessionsRevoked(). " + (username || 'none'));
  }

  // =========================================================================
  // THE RISK LEVEL (#164 decision 4, phase 4) — what phase 5's risk scoring
  // calls with its assessment of a device, and what a compromise raises.
  //
  //   setRiskLevel(id, level, reason, options?)
  //     level    LOW | MEDIUM | HIGH (CAEP section 3.8.1), or '' to forget
  //              the assessment (sends nothing: CAEP has no "unknown" level)
  //     reason   CAEP's risk_reason — the signal that moved it
  //     options  { source: risk (default) | compromise | admin, actor,
  //                initiatingEntity (system by default) }
  //
  // It answers `{ ok, device, previous, level, changed }` or a refusal, and
  // sends CAEP risk-level-change with principal DEVICE when the level MOVED
  // — `previous_level` the stored one where there was one, omitted where
  // there was none ("the Receiver MUST assume that the previous risk level
  // is unknown").
  // =========================================================================
  /**
   * Sets a device's risk level, sending CAEP risk-level-change with
   * principal DEVICE when the level moved.
   *
   * @param id - the device's id
   * @param level - `LOW`, `MEDIUM` or `HIGH`, or empty to forget the
   *   assessment (which sends nothing)
   * @param reason - CAEP's `risk_reason`
   * @param options - `source` (`risk` by default, `compromise` or `admin`),
   *   `actor` and `initiatingEntity`
   * @returns `{ ok, device, previous, level, changed }`, or a refusal
   */
  setRiskLevel(id: unknown, level: unknown, reason?: unknown,
               options?: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.setRiskLevel().");
    const o = options || {};
    const wanted = String(level || '').toUpperCase();
    const source = String(o.source || 'risk');
    if ((wanted && RISK_LEVELS.indexOf(wanted) < 0) ||
        RISK_SOURCES.indexOf(source) < 0) {
      log.debug("Leaving Devices.setRiskLevel(). Vocabulary.");
      return this.refuse('STS-DEVICE-0033', 'A device\'s risk level is one ' +
        'of ' + Devices.sentence(RISK_LEVELS) + ' (or empty, to forget ' +
        'it), set by one of ' + Devices.sentence(RISK_SOURCES) + '.');
    }
    const device = this.byId(id);
    if (!device) {
      log.debug("Leaving Devices.setRiskLevel(). No device.");
      return this.refuse('STS-DEVICE-0007', 'There is no device "' +
                         String(id || '') + '" in this realm.');
    }
    // RISK SCORING NEVER MOVES A COMPROMISED DEVICE (#164 phase 5): the
    // compromise raised it to HIGH and only a restore puts the level back
    // (`setStatus()`). An assessment of a sign-in the device took part in
    // is evidence about that sign-in; it cannot say the device is no longer
    // compromised.
    if (source === 'risk' && device.status === 'compromised') {
      log.debug("Leaving Devices.setRiskLevel(). Compromised: held.");
      return { ok: true, device: device, previous: device.riskLevel,
               level: device.riskLevel, changed: false, held: true };
    }
    const previous = device.riskLevel;
    const changed = previous !== wanted;
    if (changed) {
      device.riskLevel = wanted;
      device.riskChange = { level: wanted, previous: previous,
        at: this.nowIso(), source: source, actor: String(o.actor || ''),
        reason: String(reason || '').slice(0, 500) };
      if (o.beforeCompromise !== undefined) {
        device.riskChange.beforeCompromise = String(o.beforeCompromise);
      }
      if (!this.write(device)) {
        log.debug("Leaving Devices.setRiskLevel(). Not stored.");
        return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                           'the change.');
      }
      this.recordAudit('device.risk', String(o.actor || source), device,
                       'device ' + device.id + '\'s risk level is ' +
                       (wanted || 'unassessed') + ' (was ' +
                       (previous || 'unassessed') + ', by ' + source + ')',
                       { previous: previous, level: wanted, source: source });
    }
    if (changed && wanted) {
      const values: Json = { principal: 'DEVICE', current_level: wanted };
      if (previous) {
        values.previous_level = previous;
      }
      if (reason) {
        values.risk_reason = String(reason).slice(0, 500);
      }
      this.signal('deviceEvent', this.deviceNotice(device, {
        type: 'risk-level-change', act: 'risk', values: values,
        initiatingEntity: Devices.entityOf(o, source === 'admin' ? 'admin'
                                                                 : 'system'),
        reasonAdmin: 'Device ' + device.id + '\'s risk level went from ' +
                     (previous || 'unassessed') + ' to ' + wanted +
                     (reason ? ' (' + String(reason) + ')' : '') + '.',
        reasonUser: 'The risk this service sees in your device "' +
                    device.label + '" changed.' }));
    }
    log.debug("Leaving Devices.setRiskLevel(). " + (changed ? 'Changed.'
                                                           : 'Unchanged.'));
    return { ok: true, device: device, previous: previous, level: wanted,
             changed: changed };
  }

  // -------------------------------------------------------------------------
  // THE FIRST APP'S GRANT (Native SSO section 3.3). `spec` is { username,
  // clientId, sessionId, presented, label, isLive(sessionId) }. Returns
  // { ok, secret, device, reused } or { ok: false, error }.
  // -------------------------------------------------------------------------
  /**
   * Issues the first app's device secret for a Native SSO grant, binding a
   * device to the session.
   *
   * @param spec - `username`, `clientId`, `sessionId`, `presented`, `label`
   *   and `isLive(sessionId)`
   * @returns `{ ok, secret, device, reused }`, or `{ ok: false, error }`
   */
  issueForSession(spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.issueForSession(). user=" + spec.username);
    const ownerDn = String(this.store('personDnOf',
                                      String(spec.username || '')) || '');
    if (!ownerDn || !spec.sessionId) {
      log.debug("Leaving Devices.issueForSession(). No person or session.");
      return { ok: false, error: !ownerDn
        ? 'there is no directory entry for "' + spec.username + '"'
        : 'the grant names no sign-on session' };
    }
    const now = this.nowIso();
    const presented = String(spec.presented || '');
    const known = presented ? this.bySecret(presented) : null;
    if (known && Devices.sameDn(known.owner, ownerDn)) {
      // THE SAME DEVICE, SIGNED IN AGAIN: re-bound to this session, and the
      // secret it already holds stays the secret (never rotated).
      known.session = String(spec.sessionId);
      known.lastUsed = now;
      this.linkApplication(known, spec.clientId);
      if (!this.write(known)) {
        log.debug("Leaving Devices.issueForSession(). Not stored.");
        return { ok: false, error: 'the directory did not store the device' };
      }
      log.debug("Leaving Devices.issueForSession(). Re-bound " + known.id);
      return { ok: true, secret: presented, device: known, reused: true };
    }
    // A NEW DEVICE, after making room: the person's least recently used
    // device whose session has ended, and failing that their least recently
    // used one.
    const max = this.capFor('person');
    const held = this.listForOwner(ownerDn);
    if (held.length >= max) {
      const isLive = typeof spec.isLive === 'function' ? spec.isLive :
        function (): boolean {
          return false;
        };
      const byAge = held.slice(0).reverse();
      const victim = byAge.filter(function (one) {
        return !one.session || !isLive(one.session);
      })[0] || byAge[0];
      if (this.store('deleteDeviceEntry', victim.id)) {
        this.noteEvent('evicted', victim, 'devices.maxPerPerson');
        this.recordAudit('device.evict', String(spec.username || ''), victim,
                         'device ' + victim.id + ' removed at ' +
                         'devices.maxPerPerson to make room for a new one');
        // An eviction is a removal a POLICY made (#164 phase 4).
        this.afterRemoval(victim, { initiatingEntity: 'policy' }, 'policy',
                          String(spec.username || ''), 'Device ' + victim.id +
                          ' was removed at devices.maxPerPerson to make room ' +
                          'for a new one.');
      }
      log.info('devices: ' + spec.username + ' holds ' + held.length +
               ' devices (devices.maxPerPerson); ' + victim.id +
               ', last used ' + victim.lastUsed + ', was removed to make ' +
               'room for a new one.');
    }
    const secret = stsCrypto.randomBytes(32).toString('base64url');
    const device = Devices.blank(ownerDn, 'person',
      String(spec.label || '').slice(0, MAX_LABEL) || 'a device',
      { method: 'native-sso', at: now, actor: String(spec.username || '') });
    device.secretHash = Devices.hashOf(secret);
    device.session = String(spec.sessionId);
    this.linkApplication(device, spec.clientId);
    if (!this.write(device)) {
      log.debug("Leaving Devices.issueForSession(). Not stored.");
      return { ok: false, error: 'the directory did not store the device' };
    }
    this.noteEvent('created', device);
    this.credentialChanged(device, 'create', null,
                           { initiatingEntity: 'user' }, 'user',
                           'A Native SSO device_secret was issued for new ' +
                           'device ' + device.id + ' to ' +
                           String(spec.clientId || 'a client') + '.');
    log.debug("Leaving Devices.issueForSession(). New " + device.id);
    return { ok: true, secret: secret, device: device, reused: false };
  }

  private static blank(ownerDn: string, ownerKind: string, label: string,
                       enrolment: Enrolment): Device {
    helpers.log.debug("Entering Devices.blank().");
    helpers.log.debug("Leaving Devices.blank().");
    return {
      id: stsCrypto.randomUuid(), dn: '', owner: ownerDn,
      ownerKind: ownerKind, label: label, applications: [], keys: [],
      attestation: 'self-asserted', compliance: 'unknown',
      complianceChange: null, status: 'active', statusChange: null,
      riskLevel: '', riskChange: null, platform: '', model: '', os: '',
      enrolment: enrolment,
      secretHash: '', session: '', lastUsed: enrolment.at,
      created: enrolment.at, browser: null
    };
  }

  // -------------------------------------------------------------------------
  // A REMEMBERED BROWSER'S STATE (#265), written by `browser_devices.ts`
  // every time the token it holds is issued again. Nothing here interprets
  // it; that module owns what a generation means.
  // -------------------------------------------------------------------------
  /**
   * Writes a remembered browser's state, as `browser_devices.ts` gives it.
   *
   * @param id - the device's id
   * @param state - the state, uninterpreted here
   * @returns whether it was written
   */
  setBrowserState(id: unknown, state: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering Devices.setBrowserState().");
    const device = this.byId(id);
    if (!device || !device.browser || !state || typeof state !== 'object') {
      log.debug("Leaving Devices.setBrowserState(). Not a browser.");
      return false;
    }
    device.browser = JSON.parse(JSON.stringify(state));
    device.lastUsed = this.nowIso();
    const written = this.write(device);
    log.debug("Leaving Devices.setBrowserState(). " + written);
    return written;
  }

  // A device a second app has used (the Native SSO exchange).
  /**
   * Records that a second app used a device (the Native SSO exchange).
   *
   * @param device - the device
   * @param clientId - the application that used it
   */
  noteUse(device: Device, clientId: unknown): void {
    const { log } = this.deps;
    log.debug("Entering Devices.noteUse().");
    device.lastUsed = this.nowIso();
    this.linkApplication(device, clientId);
    this.write(device);
    log.debug("Leaving Devices.noteUse().");
  }

  // RFC 7009 for a device_secret (#130): the secret stops being accepted;
  // the device stays. True when there was one to revoke.
  /**
   * Revokes a device secret (RFC 7009): the secret stops being accepted and
   * the device stays.
   *
   * @param secret - the device secret
   * @param options - who acted, for the audit row and signals
   * @returns true when there was one to revoke
   */
  revokeSecret(secret: unknown, options?: ActOptions): boolean {
    const { log } = this.deps;
    log.debug("Entering Devices.revokeSecret().");
    const device = this.bySecret(secret);
    if (!device) {
      log.debug("Leaving Devices.revokeSecret(). No such secret.");
      return false;
    }
    device.secretHash = '';
    device.session = '';
    const written = this.write(device);
    if (written) {
      this.credentialChanged(device, 'revoke', null, options, 'user',
                             'The Native SSO device_secret of device ' +
                             device.id + ' was revoked (RFC 7009).');
    }
    log.debug("Leaving Devices.revokeSecret(). " + written);
    return written;
  }

  // One line of text of at most `max` characters, or a refusal.
  private checkedText(name: string, value: unknown, max: number): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.checkedText(). " + name);
    const text = String(value === undefined || value === null ? ''
                                                            : value).trim();
    if (text.length > max || /[\u0000-\u001f\u007f]/.test(text)) {
      log.debug("Leaving Devices.checkedText(). Refused.");
      return this.refuse('STS-DEVICE-0010', 'A device\'s ' + name + ' is at ' +
                         'most ' + max + ' characters of text on one line.');
    }
    log.debug("Leaving Devices.checkedText().");
    return { ok: true, value: text };
  }

  // The descriptive fields a spec carries, applied to `device`. Answers null
  // when every one was acceptable, or the refusal.
  private applyDescription(device: Device, spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.applyDescription().");
    if (spec.label !== undefined) {
      const label = this.checkedText('label', spec.label, MAX_LABEL);
      if (!label.ok) {
        log.debug("Leaving Devices.applyDescription(). label.");
        return label;
      }
      device.label = label.value || 'a device';
    }
    if (spec.platform !== undefined) {
      const platform = String(spec.platform || '').trim().toLowerCase();
      if (platform && PLATFORMS.indexOf(platform) < 0) {
        log.debug("Leaving Devices.applyDescription(). platform.");
        return this.refuse('STS-DEVICE-0010', 'Unknown platform "' +
          platform + '". The ' + PLATFORMS.length + ' are: ' +
          Devices.sentence(PLATFORMS) + ' — or none.');
      }
      device.platform = platform;
    }
    const fields: Array<[string, string]> = [['model', 'model'],
                                             ['os', 'operating system']];
    for (const pair of fields) {
      if (spec[pair[0]] !== undefined) {
        const checked = this.checkedText(pair[1], spec[pair[0]], MAX_LABEL);
        if (!checked.ok) {
          log.debug("Leaving Devices.applyDescription(). " + pair[0]);
          return checked;
        }
        (device as Json)[pair[0]] = checked.value;
      }
    }
    log.debug("Leaving Devices.applyDescription().");
    return null;
  }

  // "a, b and c" — the list shape the parity tests read out of a refusal.
  /**
   * Joins a list as "a, b and c".
   *
   * @param list - the items
   * @returns the sentence
   */
  static sentence(list: string[]): string {
    helpers.log.debug("Entering Devices.sentence().");
    helpers.log.debug("Leaving Devices.sentence().");
    return list.length < 2 ? list.join('')
      : list.slice(0, -1).join(', ') + ' and ' + list[list.length - 1];
  }

  // The applications a spec names (client ids, identifiers or DNs), as DNs.
  private applicationDns(names: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.applicationDns().");
    const list = (Array.isArray(names) ? names : String(names || '')
      .split(/[\s,]+/)).map(function (n) {
        return String(n || '').trim();
      }).filter(Boolean);
    const out: string[] = [];
    for (const name of list) {
      const found = name.indexOf('=') >= 0 ? this.ownerOf(name) : null;
      const dn = name.indexOf('=') >= 0
        ? (found && found.kind === 'application' ? String(found.dn) : '')
        : String(this.store('applicationDnOf', name) || '');
      if (!dn) {
        log.debug("Leaving Devices.applicationDns(). Unknown " + name);
        return this.refuse('STS-DEVICE-0012', 'There is no application "' +
                           name + '" in this realm\'s directory.');
      }
      if (!out.some(function (one) {
        return Devices.sameDn(one, dn);
      })) {
        out.push(dn);
      }
    }
    log.debug("Leaving Devices.applicationDns(). " + out.length + ".");
    return { ok: true, value: out };
  }

  // The owner a spec names, resolved: { ok, dn, kind } or a refusal.
  private resolveOwner(spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.resolveOwner().");
    const kind = String(spec.ownerKind || 'person').trim();
    const name = String(spec.owner || '').trim();
    if (OWNER_KINDS.indexOf(kind) < 0) {
      log.debug("Leaving Devices.resolveOwner(). Kind.");
      return this.refuse('STS-DEVICE-0001', 'Unknown owner kind "' + kind +
        '". The two are: person and application.');
    }
    if (!name) {
      log.debug("Leaving Devices.resolveOwner(). Nobody.");
      return this.refuse('STS-DEVICE-0001', 'Name the device\'s owner in ' +
        '`owner` — a username, or with `ownerKind` application an ' +
        'application\'s identifier.');
    }
    const dn = this.ownerDnFor(name, kind);
    if (!dn) {
      log.debug("Leaving Devices.resolveOwner(). Not found.");
      return this.refuse('STS-DEVICE-0001', 'There is no ' + kind + ' "' +
                         name + '" in this realm\'s directory to own a ' +
                         'device.');
    }
    log.debug("Leaving Devices.resolveOwner().");
    return { ok: true, dn: dn, kind: kind };
  }

  private underCap(ownerDn: string, kind: string, except?: string): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.underCap().");
    const cap = this.capFor(kind);
    const held = this.listForOwner(ownerDn).filter(function (d) {
      return d.id !== except;
    }).length;
    if (held >= cap) {
      const code = kind === 'application' ? 'STS-DEVICE-0003'
                                          : 'STS-DEVICE-0002';
      log.debug("Leaving Devices.underCap(). Full.");
      return this.refuse(code, 'That ' + kind + ' already owns ' + held +
        ' device(s), which is the most this realm allows (' +
        (kind === 'application' ? 'devices.maxPerApplication'
                                : 'devices.maxPerPerson') +
        '). Remove one first.');
    }
    log.debug("Leaving Devices.underCap().");
    return null;
  }

  // The x509 half of prepareKey(): the SPKI thumbprint and the names.
  private x509Material(pem: string): Json {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering Devices.x509Material().");
    const thumbprint = stsCrypto.certificateSpkiThumbprint(pem);
    const ids = stsCrypto.certificateIdentifiers(pem);
    let notAfter = '';
    try {
      notAfter = new Date(stsCrypto.parseCertificate(pem).validTo)
        .toISOString();
    } catch (e) {
      // A post-quantum certificate node cannot load: its key and its names
      // were still read above; only the expiry goes unreported.
      log.debug("Caught in Devices.x509Material(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving Devices.x509Material().");
    return { thumbprint: thumbprint,
             material: { certificate: pem, subject: ids.subject,
                         issuer: ids.issuer, serial: ids.serial,
                         notAfter: notAfter } };
  }

  // The jwk half: public members only, and never a symmetric key.
  private jwkMaterial(value: unknown): Json {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering Devices.jwkMaterial().");
    const jwk: Json = typeof value === 'string' ? JSON.parse(value) : value;
    if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) {
      log.debug("Leaving Devices.jwkMaterial(). Not an object.");
      throw new Error('a JWK is a JSON object');
    }
    const secretMembers = PRIVATE_JWK_MEMBERS.filter(function (m) {
      return jwk[m] !== undefined;
    });
    if (jwk.kty === 'oct' || secretMembers.length) {
      log.debug("Leaving Devices.jwkMaterial(). Private.");
      return this.refuse('STS-DEVICE-0004', 'A device key is PUBLIC ' +
        'material: this JWK ' + (jwk.kty === 'oct'
          ? 'is a symmetric key' : 'carries the private member(s) ' +
            secretMembers.join(', ')) + ', and nothing was stored.');
    }
    const thumbprint = stsCrypto.jwkThumbprint(jwk);
    log.debug("Leaving Devices.jwkMaterial().");
    return { thumbprint: thumbprint,
             material: { jwk: Devices.publicJwkMembers(jwk) } };
  }

  // The webauthn half: a credential the OWNER already enrolled, linked to
  // the device by its id; its public key is the one the registration
  // ceremony verified.
  private webauthnMaterial(credentialId: string,
                           owner: { dn: string; kind: string }): Json {
    const { log, stsCrypto, credentials } = this.deps;
    log.debug("Entering Devices.webauthnMaterial().");
    const username = owner.kind === 'person'
      ? String((this.ownerOf(owner.dn) || {}).name || '') : '';
    const held: Json = username ? (credentials.keysOf(username) || [])
      .filter(function (k: Json) {
        return String(k.credentialId) === credentialId;
      })[0] : null;
    if (!held) {
      log.debug("Leaving Devices.webauthnMaterial(). Not the owner's.");
      return this.refuse('STS-DEVICE-0015', 'No security key with ' +
        'credential id "' + credentialId + '" is enrolled by this device\'s ' +
        'owner' + (owner.kind === 'person' ? '' : ' — a WebAuthn ' +
          'credential belongs to a person, and this device\'s owner is an ' +
          'application') + '.');
    }
    log.debug("Leaving Devices.webauthnMaterial().");
    return { thumbprint: stsCrypto.jwkThumbprint(held.publicKeyJwk),
             material: { credentialId: credentialId,
                         aaguid: String(held.aaguid || ''),
                         attachment: String(held.attachment || '') } };
  }

  // -------------------------------------------------------------------------
  // A KEY, CHECKED AND MADE INTO THE VALUE THAT IS STORED. `spec` is
  // { kind, certificate | jwk | credentialId (or `value`), label, proof,
  // attestation }.
  //
  // `proof` and `attestation` are what the CALLER proved and verified: the
  // console and the API pass `admin` and nothing, which is recorded as
  // self-asserted — they must never forward a body's claim to either. Phase
  // 2's enrolment doors pass what their ceremony established.
  // -------------------------------------------------------------------------
  private prepareKey(spec: Json, owner: { dn: string; kind: string },
                     actor: string): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.prepareKey().");
    const s = spec || {};
    const kind = String(s.kind || '').trim();
    if (KEY_KINDS.indexOf(kind) < 0) {
      log.debug("Leaving Devices.prepareKey(). Kind.");
      return this.refuse('STS-DEVICE-0004', 'Unknown key kind "' + kind +
        '". The three are: ' + Devices.sentence(KEY_KINDS) + '.');
    }
    const label = this.checkedText('key label', s.label, MAX_LABEL);
    if (!label.ok) {
      log.debug("Leaving Devices.prepareKey(). Label.");
      return label;
    }
    const proof = String(s.proof || 'admin');
    const att = s.attestation || {};
    const format = String(att.format || 'none');
    if (KEY_PROOFS.indexOf(proof) < 0 ||
        ATTESTATION_FORMATS.indexOf(format) < 0) {
      log.debug("Leaving Devices.prepareKey(). Proof or format.");
      return this.refuse('STS-DEVICE-0004', 'Unknown proof "' + proof +
                         '" or attestation format "' + format + '".');
    }
    const level = att.level === 'attested' ? 'attested' : 'self-asserted';
    let read: Json = null;
    try {
      if (kind === 'x509') {
        read = this.x509Material(String(s.certificate || s.value || '')
          .trim());
      } else if (kind === 'jwk') {
        read = this.jwkMaterial(s.jwk !== undefined ? s.jwk : s.value);
      } else {
        read = this.webauthnMaterial(String(s.credentialId || s.value || '')
          .trim(), owner);
      }
    } catch (e) {
      log.debug("Caught in Devices.prepareKey(): " + ((e && e.message) || e));
      log.debug("Leaving Devices.prepareKey(). Unreadable.");
      return this.refuse('STS-DEVICE-0004', 'That ' + kind + ' key could ' +
        'not be read: ' + String((e && e.message) || e));
    }
    if (read.ok === false) {
      log.debug("Leaving Devices.prepareKey(). Refused.");
      return read;
    }
    const now = this.nowIso();
    const key: DeviceKey = {
      id: 'k-' + stsCrypto.randomBytes(9).toString('base64url'),
      kind: kind, thumbprint: read.thumbprint,
      label: label.value || kind + ' key', added: now,
      addedBy: String(actor || ''), proof: proof,
      attestation: Object.assign({ level: level, format: format,
                     summary: String(att.summary || '').slice(0, 500),
                     verifiedAt: level === 'attested'
                       ? String(att.verifiedAt || now) : '' },
                     // #256: an Android chain's serials and what Google's
                     // status list said of them, as the verifier recorded.
                     Array.isArray(att.chainSerials)
                       ? { chainSerials: att.chainSerials.map(String)
                             .slice(0, 10) } : {},
                     att.revocation && typeof att.revocation === 'object'
                       ? { revocation: att.revocation } : {},
                     // #257: a TPM statement's freshness, as the enrolment
                     // core decided it.
                     att.freshness && typeof att.freshness === 'object'
                       ? { freshness: {
                             status: String(att.freshness.status || ''),
                             detail: String(att.freshness.detail || '')
                               .slice(0, 300) } } : {}),
      material: read.material
    };
    log.debug("Leaving Devices.prepareKey(). " + kind);
    return { ok: true, key: key };
  }

  // -------------------------------------------------------------------------
  // A KEY IDENTIFIES ONE DEVICE ON EVERY NODE. `create()` and `addKey()` look
  // for the key, count what the owner and the device hold, and write the whole
  // entry; between the look and the write nothing else runs in this process,
  // and another node may do the same. So each door registers under a lock of
  // the key, the owner and the device: a second registration waits, reads
  // what the first one stored, and is refused for it.
  // -------------------------------------------------------------------------
  /**
   * Runs a registration under the locks of what it reads and writes.
   *
   * @param about - `thumbprints`, `owner` (a DN) and `device` (an id), each
   *   optional
   * @param act - the registration
   * @returns a promise of its answer, or a refusal with `status`
   */
  async underLock(about: Json, act: () => any): Promise<any> {
    const { log } = this.deps;
    log.debug("Entering Devices.underLock().");
    const a = about || {};
    // Taken in one order by everybody, so two registrations never each wait
    // for the other.
    const names = Array.from(new Set<string>(
      (a.owner ? ['1 owner ' + a.owner] : [])
        .concat(a.device ? ['2 device ' + a.device] : [])
        .concat((a.thumbprints || []).map(function (one: unknown): string {
          return '3 key ' + String(one);
        })))).sort();
    const held: Json[] = [];
    try {
      for (const name of names) {
        const lock = await this.deps.keyLock.acquire({ kind: 'device',
          purpose: 'register', holderKind: 'device', holder: name,
          noun: 'device key' });
        if (!lock.ok) {
          log.debug("Leaving Devices.underLock(). Not taken.");
          const why = String(lock.refusal.errors[0]);
          return Object.assign(lock.refusal, { error: why, why: why });
        }
        held.push(lock);
      }
      const answer = await act();
      log.debug("Leaving Devices.underLock().");
      return answer;
    } finally {
      for (const lock of held.reverse()) {
        await this.deps.keyLock.release(lock);
      }
    }
  }

  // The thumbprints of the keys a registration names; a key that cannot be
  // read is refused by the registration itself.
  private thumbprintsOf(specs: Json[], owner: Json): string[] {
    const { log } = this.deps;
    log.debug("Entering Devices.thumbprintsOf().");
    const out: string[] = [];
    specs.slice(0, CommonProperties.DEVICE_LOCK_KEYS).forEach((one) => {
      const read = this.prepareKey(one, owner as any, '');
      if (read.ok) {
        out.push(read.key.thumbprint);
      }
    });
    log.debug("Leaving Devices.thumbprintsOf(). " + out.length);
    return out;
  }

  /**
   * `create()` under the locks of its owner and its keys: what a door calls.
   *
   * @param spec - as `create()` takes it
   * @param actor - who did it
   * @param options - as `create()` takes them
   * @returns a promise of `create()`'s answer, or the lock's refusal
   */
  createAsync(spec: Json, actor?: unknown,
              options?: ActOptions): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Devices.createAsync().");
    log.debug("Leaving Devices.createAsync().");
    return this.underLock(this.lockedByCreate(spec),
                          () => this.create(spec, actor, options));
  }

  /**
   * What `underLock()` locks for a `create()`.
   *
   * @param spec - as `create()` takes it
   * @returns `{ owner, thumbprints }`, empty when the owner does not resolve
   */
  lockedByCreate(spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.lockedByCreate().");
    const s = spec || {};
    const owner = this.resolveOwner(s);
    log.debug("Leaving Devices.lockedByCreate().");
    return owner.ok ? { owner: owner.dn,
      thumbprints: this.thumbprintsOf(Array.isArray(s.keys) ? s.keys : [],
                                      owner) } : {};
  }

  /**
   * What `underLock()` locks for an `addKey()`.
   *
   * @param id - the device's id
   * @param spec - as `addKey()` takes it
   * @returns `{ device, thumbprints }`, empty when there is no such device
   */
  lockedByAddKey(id: unknown, spec: Json): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.lockedByAddKey().");
    const device = this.byId(id);
    log.debug("Leaving Devices.lockedByAddKey().");
    return device ? { device: device.id,
      thumbprints: this.thumbprintsOf([spec], { dn: device.owner,
                                                kind: device.ownerKind }) }
      : {};
  }

  /**
   * `addKey()` under the locks of the device and the key: what a door calls.
   *
   * @param id - the device's id
   * @param spec - as `addKey()` takes it
   * @param actor - who did it
   * @param options - as `addKey()` takes them
   * @returns a promise of `addKey()`'s answer, or the lock's refusal
   */
  addKeyAsync(id: unknown, spec: Json, actor?: unknown,
              options?: ActOptions): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Devices.addKeyAsync().");
    log.debug("Leaving Devices.addKeyAsync().");
    return this.underLock(this.lockedByAddKey(id, spec),
                          () => this.addKey(id, spec, actor, options));
  }

  // A key another device already holds cannot be added (header, THE KEYS).
  private keyTaken(key: DeviceKey, exceptDevice: string): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.keyTaken().");
    const holder = this.byKeyThumbprint(key.thumbprint);
    if (holder && holder.id !== exceptDevice) {
      log.debug("Leaving Devices.keyTaken(). Taken.");
      return this.refuse('STS-DEVICE-0005', 'That key (' + key.kind + ' ' +
        key.thumbprint + ') is already registered to device ' + holder.id +
        ': a key identifies ONE device.');
    }
    log.debug("Leaving Devices.keyTaken().");
    return null;
  }

  // -------------------------------------------------------------------------
  // CREATE (decision 6a, and phase 2's portal and EST/SCEP through `method`).
  // `spec` is { label, ownerKind, owner, platform, model, os, applications,
  // keys: [keySpec], method }. Answers { ok, device } or a refusal.
  // -------------------------------------------------------------------------
  /**
   * Registers a device.
   *
   * @param spec - `label`, `ownerKind`, `owner`, `platform`, `model`, `os`,
   *   `applications`, `keys` and `method`
   * @param actor - who did it
   * @param options - who acted, for the audit row and signals
   * @returns `{ ok, device }`, or a refusal
   */
  create(spec: Json, actor?: unknown, options?: ActOptions): Json {
    const { log, config } = this.deps;
    log.debug("Entering Devices.create().");
    const s = spec || {};
    const who = String(actor || '');
    const method = String(s.method || 'admin');
    if (ENROLMENT_METHODS.indexOf(method) < 0 || method === 'native-sso') {
      log.debug("Leaving Devices.create(). Method.");
      return this.refuse('STS-DEVICE-0010', 'Unknown enrolment method "' +
                         method + '".');
    }
    const owner = this.resolveOwner(s);
    if (!owner.ok) {
      log.debug("Leaving Devices.create(). Owner.");
      return owner;
    }
    const full = this.underCap(owner.dn, owner.kind);
    if (full) {
      log.debug("Leaving Devices.create(). Full.");
      return full;
    }
    const now = this.nowIso();
    const device = Devices.blank(owner.dn, owner.kind, 'a device',
                                 { method: method, at: now, actor: who });
    // A REMEMBERED BROWSER (#265) arrives with its state and no keys; no
    // other method may carry one, so a browser's bearer level cannot be
    // written onto a device registered some other way.
    if (method === 'browser') {
      if (!s.browser || typeof s.browser !== 'object' ||
          (Array.isArray(s.keys) && s.keys.length)) {
        log.debug("Leaving Devices.create(). Browser state.");
        return this.refuse('STS-DEVICE-0044', 'A remembered browser is ' +
                           'registered with its state and no keys.');
      }
      device.browser = JSON.parse(JSON.stringify(s.browser));
      device.attestation = 'bearer';
    }
    const described = this.applyDescription(device, s);
    if (described) {
      log.debug("Leaving Devices.create(). Description.");
      return described;
    }
    if (s.applications !== undefined) {
      const apps = this.applicationDns(s.applications);
      if (!apps.ok) {
        log.debug("Leaving Devices.create(). Applications.");
        return apps;
      }
      device.applications = apps.value;
    }
    const specs = Array.isArray(s.keys) ? s.keys : [];
    const maxKeys = Number(config.value('devices.maxKeysPerDevice'));
    if (specs.length > maxKeys) {
      log.debug("Leaving Devices.create(). Too many keys.");
      return this.refuse('STS-DEVICE-0006', 'A device holds at most ' +
        maxKeys + ' keys (devices.maxKeysPerDevice).');
    }
    for (const one of specs) {
      const prepared = this.prepareKey(one, owner, who);
      if (!prepared.ok) {
        log.debug("Leaving Devices.create(). Key.");
        return prepared;
      }
      const twice = device.keys.some(function (k) {
        return k.thumbprint === prepared.key.thumbprint;
      });
      const taken = twice
        ? this.refuse('STS-DEVICE-0005', 'The same key is named twice.')
        : this.keyTaken(prepared.key, '');
      if (taken) {
        log.debug("Leaving Devices.create(). Key taken.");
        return taken;
      }
      device.keys.push(prepared.key);
    }
    if (!this.write(device)) {
      log.debug("Leaving Devices.create(). Not stored.");
      return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                         'the device (it may hold its maximum of entries).');
    }
    this.noteEvent('created', device);
    if (Devices.androidMarkerOf(device.keys).length) {
      credentials.noteAndroidRegistration('device ' + device.id);
    }
    this.recordAudit('device.create', who, device, 'device ' + device.id +
                     ' registered (' + method + ') for ' + device.owner,
                     { method: method, keys: device.keys.length });
    if (!(options && options.quiet)) {
      device.keys.forEach((key) => {
        this.credentialChanged(device, 'create', key, options,
                               method === 'portal' ? 'user' : 'admin',
                               'Device ' + device.id + ' was registered (' +
                               method + ') holding this key.');
      });
    }
    log.debug("Leaving Devices.create(). " + device.id);
    return { ok: true, device: this.byId(device.id) || device,
             message: 'Device ' + device.id + ' is registered.' };
  }

  // -------------------------------------------------------------------------
  // UPDATE: label, owner (and its kind), platform, model, OS, applications.
  // A new owner is held to its own bound, and takes the device WITHOUT its
  // Native SSO secret (header).
  // -------------------------------------------------------------------------
  /**
   * Changes a device's label, owner, platform, model, OS or applications.
   *
   * A new owner is held to its own bound and takes the device without its
   * Native SSO secret.
   * @param id - the device's id
   * @param changes - the fields to change
   * @param actor - who did it
   * @returns `{ ok, device, … }`, or a refusal
   */
  update(id: unknown, changes: Json, actor?: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.update().");
    const c = changes || {};
    const device = this.byId(id);
    if (!device) {
      log.debug("Leaving Devices.update(). No device.");
      return this.refuse('STS-DEVICE-0007', 'There is no device "' +
                         String(id || '') + '" in this realm.');
    }
    const changed: string[] = [];
    if (c.owner !== undefined && String(c.owner).trim() !== '') {
      const owner = this.resolveOwner({ owner: c.owner,
        ownerKind: c.ownerKind || device.ownerKind });
      if (!owner.ok) {
        log.debug("Leaving Devices.update(). Owner.");
        return owner;
      }
      if (!Devices.sameDn(owner.dn, device.owner)) {
        const full = this.underCap(owner.dn, owner.kind, device.id);
        if (full) {
          log.debug("Leaving Devices.update(). Full.");
          return full;
        }
        // The secret the OLD owner's session held is revoked, and said to
        // that owner's receivers before the device changes hands.
        if (device.secretHash) {
          this.credentialChanged(Object.assign({}, device), 'revoke', null,
            { initiatingEntity: 'admin' }, 'admin', 'Device ' + device.id +
            ' was given to another owner, and its Native SSO device_secret ' +
            'went with the old owner\'s session.');
        }
        device.owner = owner.dn;
        device.ownerKind = owner.kind;
        device.secretHash = '';
        device.session = '';
        changed.push('owner');
      }
    }
    const before = JSON.stringify([device.label, device.platform,
                                   device.model, device.os]);
    const described = this.applyDescription(device, c);
    if (described) {
      log.debug("Leaving Devices.update(). Description.");
      return described;
    }
    if (before !== JSON.stringify([device.label, device.platform,
                                   device.model, device.os])) {
      changed.push('description');
    }
    if (c.applications !== undefined) {
      const apps = this.applicationDns(c.applications);
      if (!apps.ok) {
        log.debug("Leaving Devices.update(). Applications.");
        return apps;
      }
      device.applications = apps.value;
      changed.push('applications');
    }
    if (!this.write(device)) {
      log.debug("Leaving Devices.update(). Not stored.");
      return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                         'the change.');
    }
    this.recordAudit('device.update', String(actor || ''), device,
                     'device ' + device.id + ' changed: ' +
                     (changed.join(', ') || 'nothing'), { changed: changed });
    log.debug("Leaving Devices.update().");
    return { ok: true, device: this.byId(device.id) || device,
             changed: changed,
             message: 'Device ' + device.id + ' is saved' +
               (changed.indexOf('owner') >= 0 ? ' under its new owner, ' +
                'without the Native SSO secret the old owner\'s session ' +
                'held' : '') + '.' };
  }

  // Removes a device — the person's own, where `username` is given — and
  // everything that follows from it (`afterRemoval()`): its certificates
  // revoked, the sessions it authenticated ended, its credentials' CAEP
  // credential-change and, for a person's device, RISC sessions-revoked.
  // `options.quiet` removes it and nothing else (a device `cert_enrollment`
  // created for an issuance that then failed).
  /**
   * Removes a device and everything that follows from it: its certificates
   * revoked, the sessions it authenticated ended, and the CAEP and RISC
   * signals.
   *
   * @param id - the device's id
   * @param username - the owner, when a person removes their own
   * @param actor - who did it
   * @param options - `quiet` removes it and nothing else
   * @returns `{ ok, removed, … }`, or a refusal
   */
  remove(id: unknown, username?: unknown, actor?: unknown,
         options?: ActOptions): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.remove(). id=" + id);
    const device = this.byId(id);
    const ownerDn = username === undefined ? '' :
      String(this.store('personDnOf', String(username || '')) || '');
    if (!device || (username !== undefined &&
                    !Devices.sameDn(device.owner, ownerDn))) {
      log.debug("Leaving Devices.remove(). Not found.");
      return this.refuse('STS-DEVICE-0007', 'no device with that id' +
                         (username !== undefined ? ' is yours' : '') + '.');
    }
    if (!this.store('deleteDeviceEntry', device.id)) {
      log.debug("Leaving Devices.remove(). Not removed.");
      return this.refuse('STS-DEVICE-0009', 'the directory did not remove ' +
                         'it.');
    }
    this.noteEvent('removed', device);
    this.recordAudit('device.delete', String(actor || username || ''), device,
                     'device ' + device.id + ' removed');
    const after = options && options.quiet ? null
      : this.afterRemoval(device, options,
                          username !== undefined ? 'user' : 'admin',
                          String(actor || username || ''),
                          'Device ' + device.id + ' was removed from the ' +
                          'register.');
    log.debug("Leaving Devices.remove().");
    return { ok: true, removed: device.id,
             certificatesRevoked: after ? after.revoked : 0,
             sessionsEnded: after ? after.sessionsEnded : 0,
             message: 'Device ' + device.id + ' is removed' +
               (after && (after.revoked || after.sessionsEnded)
                 ? ': ' + after.sessionsEnded + ' sign-on session(s) it ' +
                   'authenticated were ended and ' + after.revoked +
                   ' certificate(s) issued to it were revoked' : '') + '.' };
  }

  // -------------------------------------------------------------------------
  // A DELETED PERSON'S DEVICES GO WITH THEM (2026-11-16, rcbj's rule on
  // #1612: a person deleted and made again under the same name inherits
  // nothing). A device's `owner` is the DN of its holder's entry, and a
  // person made again under the username has the SAME DN — so until now the
  // new entry owned every device the deleted one had: its `device_id` claim
  // (3bb), its recognition on the next sign-in with the old key (phase 2),
  // and every risk level and compliance state recorded on it (phase 5).
  //
  // REMOVED, NOT DETACHED. A device left with a rewritten owner (a
  // `urn:uuid:` nobody holds) would still be in the register, still
  // RECOGNISED by its keys and still holding valid certificates, for a
  // holder that no longer exists — and "a new owner takes the device" is an
  // administrator's act on a device somebody still uses, not a delete's.
  // So each one is removed as `remove()` removes it — the entry, the
  // `removed` event, the audit row — and every certificate issued to it is
  // revoked (`cessationOfOperation`, `keyCompromise` for a compromised one),
  // as `tls_client_certificates.forgetDeletedHolder()` revokes the person's
  // own. TWO THINGS `remove()` DOES ARE NOT DONE HERE: the sign-on sessions
  // the device authenticated are not looked for (the delete ends EVERYTHING
  // the person held, `common/account_state.ts`, and `endSessionsFrom()` walks
  // the session store), and no CAEP credential-change or RISC
  // sessions-revoked is sent about a holder whose entry is already gone —
  // RISC's `account-purged` is the one statement about it. A re-homing
  // (`cell_rehome.ts`) moves the devices and never comes here.
  //
  // FOUND BY THE OWNER INDEX (`ownedEntries()`, #636), at most
  // `devices.maxPerPerson`: the cost is the person's devices, never the
  // register's.
  // -------------------------------------------------------------------------
  /**
   * Removes every device a deleted person owned, revoking the certificates
   * issued to each; no session is looked for and no signal is sent.
   *
   * @param ownerDn - the deleted entry's DN
   * @param door - who deleted the person, for the audit rows
   * @returns `{ removed, revoked, failed }`, counts
   */
  forgetOwner(ownerDn: unknown, door?: unknown): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Devices.forgetOwner().");
    const out = { removed: 0, revoked: 0, failed: 0 };
    const dn = String(ownerDn || '');
    if (!dn) {
      log.debug("Leaving Devices.forgetOwner(). Nobody named.");
      return out;
    }
    const via = String(door || 'a directory delete');
    this.listForOwner(dn).forEach((device) => {
      if (!this.store('deleteDeviceEntry', device.id)) {
        out.failed += 1;
        log.error(errorCodes.tag('STS-DEVICE-0053') + 'devices: device ' +
                  device.id + ' of the deleted person ' + dn + ' was not ' +
                  'removed, so a person made again under the name owns it; ' +
                  'remove it on the Devices page.');
        return;
      }
      out.removed += 1;
      this.noteEvent('removed', device, 'owner deleted');
      this.recordAudit('device.delete', '', device, 'device ' + device.id +
                       ' removed: its owner ' + dn + ' was deleted (' + via +
                       ')');
      out.revoked += this.revokeCertificates(device,
        device.status === 'compromised' ? 'keyCompromise'
                                        : 'cessationOfOperation',
        'system').length;
    });
    if (out.removed || out.failed) {
      log.info('devices: ' + out.removed + ' device(s) of the deleted ' +
               'person ' + dn + ' were removed and ' + out.revoked +
               ' certificate(s) issued to them revoked (' + via + ').');
    }
    log.debug("Leaving Devices.forgetOwner(). " + out.removed + ".");
    return out;
  }

  // Adds one key to a device. `options.renewal` says the key replaces one
  // `removeKey()` just took off for a certificate re-issue, which is a
  // credential-change `update` rather than a `create`.
  /**
   * Adds one key to a device.
   *
   * @param id - the device's id
   * @param spec - the key
   * @param actor - who did it
   * @param options - `renewal` when the key replaces one just removed for a
   *   certificate re-issue
   * @returns `{ ok, key, device, … }`, or a refusal
   */
  addKey(id: unknown, spec: Json, actor?: unknown,
         options?: ActOptions): Json {
    const { log, config } = this.deps;
    log.debug("Entering Devices.addKey().");
    const device = this.byId(id);
    if (!device) {
      log.debug("Leaving Devices.addKey(). No device.");
      return this.refuse('STS-DEVICE-0007', 'There is no device "' +
                         String(id || '') + '" in this realm.');
    }
    const max = Number(config.value('devices.maxKeysPerDevice'));
    if (device.keys.length >= max) {
      log.debug("Leaving Devices.addKey(). Full.");
      return this.refuse('STS-DEVICE-0006', 'This device already holds ' +
        device.keys.length + ' keys, the most this realm allows ' +
        '(devices.maxKeysPerDevice). Remove one first.');
    }
    const prepared = this.prepareKey(spec, { dn: device.owner,
                                             kind: device.ownerKind },
                                     String(actor || ''));
    if (!prepared.ok) {
      log.debug("Leaving Devices.addKey(). Refused.");
      return prepared;
    }
    const taken = this.keyTaken(prepared.key, '');
    if (taken) {
      log.debug("Leaving Devices.addKey(). Taken.");
      return taken;
    }
    device.keys.push(prepared.key);
    if (!this.write(device)) {
      log.debug("Leaving Devices.addKey(). Not stored.");
      return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                         'the key.');
    }
    if (Devices.isAndroidRecheckable(prepared.key)) {
      credentials.noteAndroidRegistration('a key of device ' + device.id);
    }
    this.recordAudit('device.key-add', String(actor || ''), device,
                     'a ' + prepared.key.kind + ' key was added to device ' +
                     device.id, { key: prepared.key.id,
                                  thumbprint: prepared.key.thumbprint,
                                  proof: prepared.key.proof });
    const renewal = !!(options && options.renewal);
    this.credentialChanged(device, renewal ? 'update' : 'create',
                           prepared.key, options, 'admin',
                           'A ' + prepared.key.kind + ' key was ' +
                           (renewal ? 're-issued for' : 'added to') +
                           ' device ' + device.id + ' (' +
                           prepared.key.proof + ').');
    log.debug("Leaving Devices.addKey().");
    return { ok: true, key: prepared.key, device: device,
             message: 'The ' + prepared.key.kind + ' key is added.' };
  }

  // Removes one key from a device, by its id or its thumbprint. A
  // certificate this service issued for the key is revoked with it —
  // `superseded` for a re-issue (`options.renewal`, which also sends no
  // signal: `addKey()` sends the one `update`), cessationOfOperation
  // otherwise.
  /**
   * Removes one key from a device, by its id or thumbprint, revoking a
   * certificate this service issued for it.
   *
   * @param id - the device's id
   * @param keyId - the key's id or thumbprint
   * @param actor - who did it
   * @param options - `renewal` for a re-issue: revoked `superseded` and no
   *   signal sent
   * @returns `{ ok, device, removed, … }`, or a refusal
   */
  removeKey(id: unknown, keyId: unknown, actor?: unknown,
            options?: ActOptions): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.removeKey().");
    const device = this.byId(id);
    if (!device) {
      log.debug("Leaving Devices.removeKey(). No device.");
      return this.refuse('STS-DEVICE-0007', 'There is no device "' +
                         String(id || '') + '" in this realm.');
    }
    const wanted = String(keyId || '');
    const key = device.keys.filter(function (k) {
      return k.id === wanted || k.thumbprint === wanted;
    })[0];
    if (!key) {
      log.debug("Leaving Devices.removeKey(). No key.");
      return this.refuse('STS-DEVICE-0008', 'Device ' + device.id +
                         ' holds no key "' + wanted + '".');
    }
    device.keys = device.keys.filter(function (k) {
      return k !== key;
    });
    if (!this.write(device)) {
      log.debug("Leaving Devices.removeKey(). Not stored.");
      return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                         'the change.');
    }
    this.recordAudit('device.key-remove', String(actor || ''), device,
                     'a ' + key.kind + ' key was removed from device ' +
                     device.id, { key: key.id, thumbprint: key.thumbprint });
    const renewal = !!(options && options.renewal);
    this.revokeCertificates(device, renewal ? 'superseded'
      : (device.status === 'compromised' ? 'keyCompromise'
                                         : 'cessationOfOperation'),
      String(actor || ''), [key]);
    if (!renewal) {
      this.credentialChanged(device, 'delete', key, options, 'admin',
                             'A ' + key.kind + ' key was removed from ' +
                             'device ' + device.id + '.');
    }
    log.debug("Leaving Devices.removeKey().");
    return { ok: true, device: device, removed: key.id,
             message: 'The ' + key.kind + ' key is removed.' };
  }

  // -------------------------------------------------------------------------
  // COMPLIANCE (decision 2, phase 3). The doors that call this: the console
  // and `/admin-api` (`admin`), the MDM feed under `device:compliance`
  // (`mdm`), development's test control (`test-control`); a received CAEP
  // event (`caep`) from a federation partner's Shared Signals, as the
  // signal-response policy permits (`ssf/ssf_transmitters.ts`, #373, #374 —
  // an MDM being an `ssf` relationship). The register records the change and
  // its previous value, and a change counts in Monitoring → Devices by its
  // source.
  //
  // **WHAT GOES OUT IS CAEP's `device-compliance-change`, WHEN THE STATUS A
  // RECEIVER CAN BE TOLD ACTUALLY MOVED (phase 4).** CAEP section 3.5.1 makes
  // `previous_status` and `current_status` REQUIRED and allows exactly two
  // values, `compliant` and `not-compliant` — there is no `unknown` on the
  // wire. So `unknown` is sent as what it means to a relying party enforcing
  // compliance, `not-compliant`: a device nobody has vouched for is not one
  // anybody may treat as compliant, which is also what phase 6's policy will
  // read. Hence unknown → compliant goes out as not-compliant → compliant,
  // compliant → unknown (an administrator withdrawing a vouch) as compliant →
  // not-compliant, and unknown ↔ not-compliant sends NOTHING — a receiver
  // told not-compliant then not-compliant would read a change that did not
  // happen. `initiating_entity` is the source's (COMPLIANCE_INITIATORS);
  // `reason_admin` is the reason given, or a sentence naming the source.
  // -------------------------------------------------------------------------
  /**
   * Sets a device's compliance and sends CAEP device-compliance-change when
   * the status a receiver can be told moved (`unknown` is sent as
   * `not-compliant`).
   *
   * @param id - the device's id
   * @param status - `compliant`, `not-compliant` or `unknown`
   * @param source - `admin`, `mdm`, `test-control` or `caep`
   * @param actor - who did it
   * @param reason - why, for `reason_admin`
   * @returns `{ ok, device, previous, status, … }`, or a refusal
   */
  setCompliance(id: unknown, status: unknown, source: unknown,
                actor?: unknown, reason?: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.setCompliance().");
    const wanted = String(status || '');
    const from = String(source || '');
    if (COMPLIANCE_STATES.indexOf(wanted) < 0 ||
        COMPLIANCE_SOURCES.indexOf(from) < 0) {
      log.debug("Leaving Devices.setCompliance(). Vocabulary.");
      return this.refuse('STS-DEVICE-0011', 'A compliance status is one of ' +
        Devices.sentence(COMPLIANCE_STATES) + ', set by one of ' +
        Devices.sentence(COMPLIANCE_SOURCES) + '.');
    }
    const device = this.byId(id);
    if (!device) {
      log.debug("Leaving Devices.setCompliance(). No device.");
      return this.refuse('STS-DEVICE-0007', 'There is no device "' +
                         String(id || '') + '" in this realm.');
    }
    // A BEARER DEVICE IS NEVER COMPLIANT (#265): a remembered browser holds
    // no key an MDM could have inventoried, so nothing can say it is the
    // device the MDM checked, and "compliant" is what the policy's
    // requireCompliantDevice rule and the compliant-device acr rest on.
    if (wanted === 'compliant' && device.attestation === 'bearer') {
      log.debug("Leaving Devices.setCompliance(). Bearer.");
      return this.refuse('STS-DEVICE-0039', 'Device ' + device.id + ' is ' +
        'known only by a remembered browser\'s cookie, which proves no ' +
        'key, so it cannot be marked compliant.');
    }
    const previous = device.compliance;
    const why = String(reason || '').slice(0, 500);
    device.compliance = wanted;
    device.complianceChange = { status: wanted, previous: previous,
      at: this.nowIso(), source: from, actor: String(actor || ''),
      reason: why };
    if (!this.write(device)) {
      log.debug("Leaving Devices.setCompliance(). Not stored.");
      return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                         'the change.');
    }
    this.recordAudit('device.compliance', String(actor || ''), device,
                     'device ' + device.id + ' is ' + wanted + ' (was ' +
                     previous + ', by ' + from + ')',
                     { previous: previous, status: wanted, source: from });
    const changed = previous !== wanted;
    if (changed) {
      this.noteEvent('compliance', device, why, { source: from,
                     previous: previous, status: wanted });
    }
    const wire = function (state: string): string {
      log.debug("Entering wire().");
      log.debug("Leaving wire().");
      return state === 'compliant' ? 'compliant' : 'not-compliant';
    };
    const signalled = wire(previous) !== wire(wanted);
    if (signalled) {
      this.signal('deviceEvent', this.deviceNotice(device, {
        type: 'device-compliance-change', act: 'compliance',
        values: { previous_status: wire(previous),
                  current_status: wire(wanted) },
        initiatingEntity: COMPLIANCE_INITIATORS[from],
        reasonAdmin: why || ('Device ' + device.id + ' was reported ' +
                             wanted + ' by ' + (from === 'mdm'
                               ? 'the MDM feed' : from === 'test-control'
                                 ? 'the development test control'
                                 : from === 'caep' ? 'a received CAEP event'
                                                   : 'an administrator') +
                             '.'),
        reasonUser: wire(wanted) === 'compliant'
          ? 'Your device "' + device.label + '" meets this service\'s ' +
            'requirements.'
          : 'Your device "' + device.label + '" no longer meets this ' +
            'service\'s requirements.' }));
    }
    log.debug("Leaving Devices.setCompliance().");
    return { ok: true, device: device, previous: previous, status: wanted,
             changed: changed, signalled: signalled };
  }

  // -------------------------------------------------------------------------
  // THE DEVICE'S STATUS (decision 4, phase 4). `options` is ActOptions.
  //
  // **MARKING IT COMPROMISED IS THE STRONGEST ACT ON A DEVICE**, and what it
  // does is argued in the header: its Native SSO secret revoked (in the same
  // write), every certificate this service issued it revoked for
  // keyCompromise, every sign-on session one of its keys authenticated
  // ended, its risk level raised to HIGH (CAEP risk-level-change, principal
  // DEVICE: CAEP section 3.8 names exactly this — "Device's risk has
  // changed"), and for a person's device RISC credential-compromise for each
  // kind of credential it held and sessions-revoked, naming the person AND
  // the device. The device stays in the register, recognised and saying
  // `compromised` (`device_recognition.ts`), because the requests it makes
  // afterwards are the ones somebody needs to see.
  //
  // **RESTORING IT TO ACTIVE UNDOES ONLY THE RISK LEVEL**, and only when the
  // compromise set it: back to what it was, which goes out as a
  // risk-level-change, or — where it had never been assessed — forgotten
  // silently, because CAEP has no level for "unassessed" and inventing LOW
  // would tell receivers something nobody assessed. Nothing revoked comes
  // back: a revoked certificate is re-issued, a secret re-minted at the next
  // sign-in.
  // -------------------------------------------------------------------------
  /**
   * Marks a device compromised or restores it to active.
   *
   * Compromised revokes its secret and certificates, ends the sessions its
   * keys authenticated, raises its risk level to HIGH and sends CAEP and
   * RISC; the device stays in the register. Restoring undoes only the risk
   * level the compromise set.
   * @param id - the device's id
   * @param status - `active` or `compromised`
   * @param actor - who did it
   * @param reason - why
   * @param options - who acted, for the audit row and signals
   * @returns `{ ok, device, … }`, or a refusal
   */
  setStatus(id: unknown, status: unknown, actor?: unknown,
            reason?: unknown, options?: ActOptions): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.setStatus().");
    const wanted = String(status || '');
    if (STATUSES.indexOf(wanted) < 0) {
      log.debug("Leaving Devices.setStatus(). Vocabulary.");
      return this.refuse('STS-DEVICE-0011', 'A device\'s status is ' +
                         Devices.sentence(STATUSES) + '.');
    }
    const device = this.byId(id);
    if (!device) {
      log.debug("Leaving Devices.setStatus(). No device.");
      return this.refuse('STS-DEVICE-0007', 'There is no device "' +
                         String(id || '') + '" in this realm.');
    }
    const previous = device.status;
    const why = String(reason || '').slice(0, 500);
    const compromising = wanted === 'compromised' && previous !== 'compromised';
    const hadSecret = !!device.secretHash;
    device.status = wanted;
    device.statusChange = { status: wanted, previous: previous,
      at: this.nowIso(), actor: String(actor || ''), reason: why };
    if (compromising) {
      device.secretHash = '';
      device.session = '';
    }
    if (!this.write(device)) {
      log.debug("Leaving Devices.setStatus(). Not stored.");
      return this.refuse('STS-DEVICE-0009', 'The directory did not store ' +
                         'the change.');
    }
    this.recordAudit('device.update', String(actor || ''), device,
                     'device ' + device.id + ' is ' + wanted + ' (was ' +
                     previous + ')', { previous: previous, status: wanted });
    let after: Json = null;
    if (compromising) {
      after = this.compromised(device, hadSecret, String(actor || ''), why,
                               options);
    } else if (wanted === 'active' && previous === 'compromised' &&
               device.riskChange && device.riskChange.source === 'compromise') {
      this.setRiskLevel(device.id, device.riskChange.beforeCompromise || '',
                        'the device was restored to active',
                        { source: 'compromise', actor: String(actor || ''),
                          initiatingEntity: Devices.entityOf(options,
                                                             'admin') });
    }
    log.debug("Leaving Devices.setStatus().");
    return Object.assign({ ok: true, device: this.byId(device.id) || device,
                           previous: previous, status: wanted },
                         after || {});
  }

  // What a compromise causes, after the write (setStatus()'s header).
  private compromised(device: Device, hadSecret: boolean, actor: string,
                      why: string, options?: ActOptions): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.compromised(). " + device.id);
    const entity = Devices.entityOf(options, 'admin');
    const reasonAdmin = 'Device ' + device.id + ' was marked compromised' +
                        (why ? ': ' + why : '') + '.';
    if (hadSecret) {
      this.credentialChanged(device, 'revoke', null, options, 'admin',
                             reasonAdmin);
    }
    const revoked = this.revokeCertificates(device, 'keyCompromise', actor);
    const ended = this.endSessionsFrom(device, entity === 'admin'
      ? 'an administrator marking device ' + device.id + ' compromised'
      : 'device ' + device.id + ' being marked compromised', entity);
    const grants = this.endGrantsBoundTo(device, entity, actor, reasonAdmin);
    this.setRiskLevel(device.id, 'HIGH', 'DEVICE_COMPROMISED',
                      { source: 'compromise', actor: actor,
                        initiatingEntity: entity,
                        beforeCompromise: device.riskLevel });
    const username = this.personOf(device);
    if (username) {
      const types: string[] = [];
      device.keys.forEach(function (key) {
        const type = Devices.credentialOf(key).credentialType;
        if (types.indexOf(type) < 0) {
          types.push(type);
        }
      });
      if (hadSecret) {
        types.push(DEVICE_SECRET_CREDENTIAL_TYPE);
      }
      types.forEach((type) => {
        this.signal('credentialCompromised', this.deviceNotice(device, {
          credentialType: type, initiatingEntity: entity,
          reasonAdmin: reasonAdmin,
          reasonUser: 'A credential held by your device "' + device.label +
                      '" is no longer trusted.' }));
      });
      this.sessionsRevoked(device, entity, reasonAdmin);
    }
    log.warn('devices: device ' + device.id + ' was marked COMPROMISED by ' +
             (actor || 'an administrator') + '; ' + ended + ' session(s) ' +
             'ended, ' + grants.gnap + ' GNAP grant(s) and ' + grants.tokens +
             ' key-bound OAuth token(s) ended, ' + revoked.length +
             ' certificate(s) revoked' +
             (hadSecret ? ', its Native SSO secret revoked' : '') + '.');
    log.debug("Leaving Devices.compromised().");
    return { sessionsEnded: ended, certificatesRevoked: revoked.length,
             secretRevoked: hadSecret, gnapGrantsEnded: grants.gnap,
             oauthTokensRevoked: grants.tokens };
  }

  // -------------------------------------------------------------------------
  // WHAT A COMPROMISED DEVICE'S KEYS WERE TRUSTED WITH BEYOND A SESSION
  // (#432, phase 2). The register knows a device by its keys — a `jwk` key's
  // RFC 7638 thumbprint, an `x509` key's SubjectPublicKeyInfo digest and the
  // certificate it holds (`material.certificate`, which is also where a
  // certificate this service's EST or SCEP CA issued the device is kept) —
  // and three things here are bound to a key by those same digests:
  //
  //   * a GNAP grant whose CLIENT KEY is one of them (a device acting as a
  //     client instance, by a JWK or by mutual TLS with its certificate):
  //     ended as the client's own section 5.4 revocation, through
  //     `gnap_revocation.ts`;
  //   * an OAuth access or refresh token DPoP-bound (RFC 9449) to one of the
  //     JWK thumbprints — the `jkt` the token register keeps;
  //   * an OAuth token bound by mutual TLS (RFC 8705) to one of the device's
  //     certificates — the `x5t#S256` the register keeps, compared with each
  //     certificate's own thumbprint — or to ANY certificate over one of its
  //     keys: the register also keeps the bound certificate's
  //     SubjectPublicKeyInfo SHA-256 (`x5tSpki`), compared with the keys', so
  //     a certificate another CA issued, or a re-issue the register never
  //     held, is found by the key. A mutual-TLS GNAP client is matched the
  //     same way, by the key under the certificate it proved with
  //     (`client.certSpki`).
  //
  // Both kinds of token are revoked in the one revocation set, whose observer
  // reports the grant each ends (#239). A WebAuthn key binds no token. The
  // Native SSO secret, the certificates and the sessions are ended above.
  // -------------------------------------------------------------------------
  private endGrantsBoundTo(device: Device, entity: string, actor: string,
                           why: string): { gnap: number; tokens: number } {
    const { log, errorCodes, findGnapRevocation } = this.deps;
    log.debug("Entering Devices.endGrantsBoundTo(). " + device.id);
    const thumbprints = device.keys.filter(function (key) {
      return key.kind === 'jwk' || key.kind === 'x509';
    }).map(function (key) {
      return String(key.thumbprint || '');
    }).filter(Boolean);
    const jwkThumbprints = device.keys.filter(function (key) {
      return key.kind === 'jwk';
    }).map(function (key) {
      return String(key.thumbprint || '');
    }).filter(Boolean);
    // The x5t#S256 of every certificate the device's x509 keys hold.
    const certThumbprints: string[] = [];
    device.keys.forEach((key) => {
      const pem = key.kind === 'x509' && key.material
        ? String(key.material.certificate || '') : '';
      if (!pem) {
        return;
      }
      try {
        certThumbprints.push(this.deps.stsCrypto.certificateThumbprint(pem));
      } catch (e) {
        // A certificate that will not parse binds nothing that can be found.
        log.debug("Caught in Devices.endGrantsBoundTo(): " +
                  ((e && e.message) || e));
      }
    });
    // The SubjectPublicKeyInfo SHA-256 of every key the device holds — an
    // `x509` key's own thumbprint, and a `jwk` key's computed here — which a
    // certificate-bound token's `x5tSpki` and a mutual-TLS GNAP client's
    // `certSpki` are compared with: a certificate over the device's KEY that
    // the register never held (another CA's, a re-issue) is found by it.
    const spkiThumbprints: string[] = [];
    device.keys.forEach((key) => {
      if (key.kind === 'x509' && key.thumbprint) {
        spkiThumbprints.push(String(key.thumbprint));
      } else if (key.kind === 'jwk' && key.material && key.material.jwk) {
        try {
          spkiThumbprints.push(this.deps.stsCrypto.publicKeySpkiThumbprint(
            stsCrypto.publicKeyFromJwk(key.material.jwk)));
        } catch (e) {
          // A JWK node cannot import is matched by its RFC 7638 thumbprint
          // alone.
          log.debug("Caught in Devices.endGrantsBoundTo(): " +
                    ((e && e.message) || e));
        }
      }
    });
    const out = { gnap: 0, tokens: 0 };
    try {
      const gnap = findGnapRevocation();
      if (gnap && (thumbprints.length || certThumbprints.length)) {
        out.gnap = gnap.endForDeviceKeys(
          thumbprints.concat(certThumbprints, spkiThumbprints), {
          why: 'its client key belongs to device ' + device.id + ', marked ' +
               'compromised', actor: actor, via: 'the device register',
          initiatingEntity: entity });
      }
      if (jwkThumbprints.length || certThumbprints.length ||
          spkiThumbprints.length) {
        out.tokens = this.revokeBoundTo({ jkt: jwkThumbprints,
          x5t: certThumbprints, spki: spkiThumbprints }, device.id, entity,
        actor, why);
      }
    } catch (e) {
      log.error(errorCodes.tag('STS-DEVICE-0046') + 'devices: what the keys ' +
                'of device ' + device.id + ' were trusted with could not all ' +
                'be ended: ' + ((e && e.message) || e));
    }
    log.debug("Leaving Devices.endGrantsBoundTo(). " + out.gnap +
              " grant(s), " + out.tokens + " token(s).");
    return out;
  }

  // Revokes the tokens bound to a device's keys. What could not be read is
  // left to the job of `oauth-oidc/authorization_revocation.ts`.
  private revokeBoundTo(keys: BoundKeys, deviceId: string, entity: string,
                        actor: string, why: string): number {
    const { log, loadStats } = this.deps;
    log.debug("Entering Devices.revokeBoundTo(). " + deviceId);
    // Where tokens bound to those keys are filed (#820 part 3).
    const filed = keys.jkt.map(function (one: string): string {
      return 'jkt:' + one;
    }).concat(keys.x5t.map(function (one: string): string {
      return 'x5t:' + one;
    }), keys.spki.map(function (one: string): string {
      return 'spki:' + one;
    }));
    let revoked = 0;
    try {
      revoked = loadStats().revokeWhere(function (record: Json) {
        return Devices.isBoundTo(record, keys);
      }, why, { initiatingEntity: entity }, filed);
    } catch (e) {
      log.debug("Caught in Devices.revokeBoundTo(): " +
                ((e && e.message) || e));
      if (!e || e.unread !== true) {
        throw e;
      }
      revoked = Number(e.revoked) || 0;
      this.deps.leftovers().revocationLeft({
        change: 'device-compromised', target: deviceId, actor: actor,
        why: why, units: [{ index: filed, carried: {}, entity: entity,
                            bound: keys }] });
    }
    log.debug("Leaving Devices.revokeBoundTo(). " + revoked);
    return revoked;
  }

  /**
   * Whether a token is bound to one of a device's keys, by its thumbprint, a
   * certificate over it, or the key under any certificate.
   *
   * @param record - the token's record in the register
   * @param keys - the thumbprints of each kind
   * @returns true when it is
   */
  static isBoundTo(record: Json, keys: BoundKeys): boolean {
    // A hot path (once per token read): no Entering/Leaving pair.
    return (!!record.jkt && keys.jkt.indexOf(record.jkt) >= 0) ||
           (!!record.x5t && keys.x5t.indexOf(record.x5t) >= 0) ||
           (!!record.x5tSpki && keys.spki.indexOf(record.x5tSpki) >= 0);
  }

  // -------------------------------------------------------------------------
  // THE COUNTS Monitoring → Devices draws. `isLive(device)` says whether a
  // device's Native SSO secret is bound to a live session.
  // -------------------------------------------------------------------------
  /**
   * Returns the counts Monitoring → Devices draws.
   *
   * @param isLive - whether a device's Native SSO secret is bound to a live
   *   session
   * @returns the counts
   */
  counts(isLive?: (device: Device) => boolean): Json {
    const { log } = this.deps;
    log.debug("Entering Devices.counts().");
    const out = Devices.emptyCounts();
    this.all().forEach(function (d) {
      Devices.tallyInto(out, d, isLive);
    });
    log.debug("Leaving Devices.counts(). " + out.total + ".");
    return out;
  }

  // The counts with every table at zero, the shape `counts()` and
  // `countsAsync()` fill.
  private static emptyCounts(): Json {
    helpers.log.debug("Entering Devices.emptyCounts().");
    const zero = function (list: string[]): Json {
      helpers.log.debug("Entering zero().");
      const out: Json = {};
      list.forEach(function (k) {
        out[k] = 0;
      });
      helpers.log.debug("Leaving zero().");
      return out;
    };
    helpers.log.debug("Leaving Devices.emptyCounts().");
    return {
      total: 0,
      byOwnerKind: zero(OWNER_KINDS),
      byCompliance: zero(COMPLIANCE_STATES),
      byAttestation: zero(ATTESTATION_LEVELS),
      byKeyKind: zero(KEY_KIND_FILTERS),
      byEnrolment: zero(ENROLMENT_METHODS),
      byStatus: zero(STATUSES),
      byRiskLevel: zero(RISK_LEVELS.concat(['unassessed'])),
      // Keys by what verified them (#164 phase 2): the attestation format
      // of each key, `none` for an unattested one.
      byKeyAttestationFormat: {},
      keys: 0,
      nativeSso: { live: 0, ended: 0, none: 0 }
    };
  }

  // One device added to the counts.
  // A HOT PATH: once per device counted, so no Entering/Leaving pair.
  private static tallyInto(out: Json, d: Device,
                           isLive?: (device: Device) => boolean): void {
    const bump = function (table: Json, key: string): void {
      table[key] = (table[key] || 0) + 1;
    };
    out.total += 1;
    bump(out.byOwnerKind, d.ownerKind);
    bump(out.byCompliance, d.compliance);
    bump(out.byAttestation, d.attestation);
    bump(out.byStatus, d.status);
    bump(out.byRiskLevel, d.riskLevel || 'unassessed');
    bump(out.byEnrolment, d.enrolment.method);
    out.keys += d.keys.length;
    d.keys.forEach(function (k) {
      bump(out.byKeyAttestationFormat,
           (k.attestation && k.attestation.format) || 'none');
    });
    Devices.keyKindsOf(d).forEach(function (k) {
      bump(out.byKeyKind, k);
    });
    if (!d.secretHash) {
      out.nativeSso.none += 1;
    } else if (d.session && isLive && isLive(d)) {
      out.nativeSso.live += 1;
    } else {
      out.nativeSso.ended += 1;
    }
  }

  // THE COUNTS, ASKED OF THE STORE (2026-10-22, #820). `counts()` reads every
  // device, which in a windowed process is every row of `ou=devices` read
  // synchronously through the bridge: a request worker held while the
  // register grows, and through read-your-write every worker behind it.
  // Where the directory offers the two asynchronous hooks, the total is the
  // store's count of the container and the tables are tallied from ONE page
  // of devices (`options.limit`, at most 500, the first by key), with
  // `prepare(page)` run on that page before anything is tallied (the console
  // warms the page's sessions there), and liveness asked of that page's
  // devices only. The answer says so: `windowed`, `counted` (how many the
  // tables cover) and `complete` (whether they cover the whole register).
  // Where the hooks are not offered or answer nothing (the whole directory
  // in memory) it is `counts()`, `complete`, as before.
  /**
   * Returns the counts Monitoring → Devices draws, from the store's count and
   * one page of devices where the directory is a window onto the store.
   *
   * @param isLive - whether a device's Native SSO secret is bound to a live
   *   session
   * @param options - `limit` (the page, at most 500) and `prepare(page)`, a
   *   promise run on the page before it is tallied
   * @returns a promise of the counts
   */
  async countsAsync(isLive?: (device: Device) => boolean,
                    options?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering Devices.countsAsync().");
    const o = options || {};
    const asked = this.store('hasHook', 'deviceCountAsync') &&
      this.store('hasHook', 'deviceEntriesPageAsync')
      ? this.store('deviceCountAsync') : null;
    if (!asked) {
      const whole = this.counts(isLive);
      whole.windowed = false;
      whole.counted = whole.total;
      whole.complete = true;
      log.debug("Leaving Devices.countsAsync(). Read whole.");
      return whole;
    }
    const total = Number(await asked) || 0;
    const limit = Math.max(1, Math.min(500, Number(o.limit) || 500));
    const page = await this.store('deviceEntriesPageAsync', 0, limit);
    const listed: Device[] = ((page && page.entries) || [])
      .map(Devices.fromEntry);
    if (typeof o.prepare === 'function') {
      await o.prepare(listed);
    }
    const out = Devices.emptyCounts();
    listed.forEach(function (d) {
      Devices.tallyInto(out, d, isLive);
    });
    const counted = out.total;
    out.total = total;
    out.windowed = true;
    out.counted = counted;
    out.complete = counted >= total;
    log.debug("Leaving Devices.countsAsync(). " + counted + " of " + total +
              " tallied.");
    return out;
  }

  // What a page or the API shows of a device: never the hash, never the
  // session id. `isLive(session)` is asked about the secret's session.
  /**
   * Returns what a page or the API shows of a device: never the hash, never
   * the session id.
   *
   * @param device - the device
   * @param isLive - whether the secret's session is live
   * @returns the view
   */
  /**
   * A JWK's members as a device key keeps them: RFC 7517's parameters are
   * strings, numbers, booleans and lists of strings, and the person proving
   * the key wrote this object. An object under any member made the realm's
   * whole device list unanswerable (#1353), so it is left out at the write and
   * at the read, where a key stored before this still is one.
   *
   * @param jwk - the key
   * @returns its members, sorted, those of a JWK's kinds only
   */
  static publicJwkMembers(jwk: Json): Json {
    helpers.log.debug("Entering Devices.publicJwkMembers().");
    const pub: Json = {};
    Object.keys(jwk || {}).sort().forEach(function (m) {
      const value = jwk[m];
      const kept = typeof value === 'string' || typeof value === 'boolean' ||
        (typeof value === 'number' && Number.isFinite(value)) ||
        (Array.isArray(value) && value.every(function (one) {
          return typeof one === 'string';
        }));
      if (kept) {
        pub[m] = value;
      }
    });
    helpers.log.debug("Leaving Devices.publicJwkMembers().");
    return pub;
  }

  static view(device: Device, isLive?: (session: string) => boolean): Json {
    helpers.log.debug("Entering Devices.view().");
    const attestedBy = device.keys.filter(function (k) {
      return k.attestation && k.attestation.level === 'attested';
    })[0];
    helpers.log.debug("Leaving Devices.view().");
    return {
      id: device.id, dn: device.dn, owner: device.owner,
      ownerKind: device.ownerKind, label: device.label,
      applications: device.applications.slice(0),
      keys: device.keys.map(function (k) {
        const copy = JSON.parse(JSON.stringify(k));
        if (copy.material && copy.material.jwk) {
          copy.material.jwk = Devices.publicJwkMembers(copy.material.jwk);
        }
        return copy;
      }),
      keyKinds: Devices.keyKindsOf(device),
      attestation: {
        level: device.attestation,
        format: attestedBy ? attestedBy.attestation.format : 'none',
        summary: attestedBy ? attestedBy.attestation.summary : '',
        keyId: attestedBy ? attestedBy.id : ''
      },
      compliance: device.compliance,
      complianceChange: device.complianceChange,
      status: device.status,
      statusChange: device.statusChange,
      riskLevel: device.riskLevel || 'unassessed',
      riskChange: device.riskChange,
      platform: device.platform, model: device.model, os: device.os,
      enrolment: Object.assign({}, device.enrolment),
      nativeSso: !!device.secretHash,
      // A remembered browser (#265): whether it is one, and what its state
      // says a page may show — never the token, which this service keeps no
      // copy of.
      rememberedBrowser: device.browser ? {
        generation: Number(device.browser.gen) || 0,
        issuedAt: String(device.browser.issuedAt || ''),
        browser: String((device.browser.context &&
                         device.browser.context.ua) || ''),
        secondFactorAt: String(device.browser.mfaAt || '')
      } : null,
      sessionLive: !!(device.secretHash && device.session && isLive &&
                      isLive(device.session)),
      lastUsed: device.lastUsed, created: device.created
    };
  }

  // -------------------------------------------------------------------------
  // THE SCHEMA, for `/admin/ldap/devices` — the object classes and every
  // attribute, as the other container pages publish theirs.
  // -------------------------------------------------------------------------
  /**
   * The object classes and attributes of a device entry, for
   * `/admin/ldap/devices`.
   */
  // The table is written in models/directory/device.tsp (#1390).
  static readonly SCHEMA = ModelTables.schema('device');

  /**
   * The `/admin-api` route whose answer carries this module's prose (#543
   * phase 2b): `/admin/ldap/devices`, which publishes SCHEMA. No other
   * answer carries it.
   */
  static readonly PROSE_ROUTES: readonly string[] =
    Object.freeze(['/admin-api/ldap/devices']);

  /**
   * Extracts this module's console prose (#543 phase 2b): each object
   * class's and attribute's `what` in SCHEMA.
   *
   * @returns key → English
   */
  static prose(): Record<string, string> {
    helpers.log.debug("Entering Devices.prose().");
    // Lazily, which is safe wherever this module sits in the require order;
    // the extractor is the only caller.
    const serverProse: typeof import('./server_prose') =
      require('./server_prose');
    const out = serverProse.harvest('devices.schema', Devices.SCHEMA,
                                    ['what']);
    helpers.log.debug("Leaving Devices.prose(). " + Object.keys(out).length);
    return out;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2) — see
// `common/instance_slot.ts`.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<Devices>(
  'common/devices',
  () => new Devices(Devices.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The device register: devices as directory entries under `ou=devices`.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  Devices: Devices,
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: Devices): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  hashOf: Devices.hashOf,
  view: Devices.view,
  levelOf: Devices.levelOf,
  keyKindsOf: Devices.keyKindsOf,
  sentence: Devices.sentence,
  SCHEMA: Devices.SCHEMA,
  // #543 phase 2b: the routes whose answers carry this module's prose, and
  // the prose by key.
  PROSE_ROUTES: Devices.PROSE_ROUTES,
  prose: Devices.prose,
  OWNER_KINDS: OWNER_KINDS,
  KEY_KINDS: KEY_KINDS,
  KEY_KIND_FILTERS: KEY_KIND_FILTERS,
  KEY_PROOFS: KEY_PROOFS,
  ATTESTATION_LEVELS: ATTESTATION_LEVELS,
  ATTESTATION_FORMATS: ATTESTATION_FORMATS,
  COMPLIANCE_STATES: COMPLIANCE_STATES,
  COMPLIANCE_SOURCES: COMPLIANCE_SOURCES,
  ENROLMENT_METHODS: ENROLMENT_METHODS,
  STATUSES: STATUSES,
  PLATFORMS: PLATFORMS,
  EVENT_KINDS: EVENT_KINDS,
  RISK_LEVELS: RISK_LEVELS,
  RISK_SOURCES: RISK_SOURCES,
  DEVICE_KEY_CREDENTIAL_TYPE: DEVICE_KEY_CREDENTIAL_TYPE,
  DEVICE_SECRET_CREDENTIAL_TYPE: DEVICE_SECRET_CREDENTIAL_TYPE,
  credentialOf: Devices.credentialOf,
  all: slot.forward('all'),
  count: slot.forward('count'),
  list: slot.forward('list'),
  page: slot.forward('page'),
  listFor: slot.forward('listFor'),
  listForOwner: slot.forward('listForOwner'),
  byId: slot.forward('byId'),
  androidAttestedKeys: slot.forward('androidAttestedKeys'),
  androidAttestedKeysAsync: slot.forward('androidAttestedKeysAsync'),
  backfillAndroidMarkers: slot.forward('backfillAndroidMarkers'),
  isAndroidRecheckable: Devices.isAndroidRecheckable,
  androidMarkerOf: Devices.androidMarkerOf,
  ANDROID_MARKER_ATTRIBUTE: ANDROID_MARKER_ATTRIBUTE,
  downgradeKeyAttestation: slot.forward('downgradeKeyAttestation'),
  bySecret: slot.forward('bySecret'),
  byCredentialId: slot.forward('byCredentialId'),
  holdsAny: slot.forward('holdsAny'),
  noteRecognized: slot.forward('noteRecognized'),
  byKeyThumbprint: slot.forward('byKeyThumbprint'),
  ownerOf: slot.forward('ownerOf'),
  issueForSession: slot.forward('issueForSession'),
  noteUse: slot.forward('noteUse'),
  revokeSecret: slot.forward('revokeSecret'),
  create: slot.forward('create'),
  update: slot.forward('update'),
  remove: slot.forward('remove'),
  forgetOwner: slot.forward('forgetOwner'),
  addKey: slot.forward('addKey'),
  createAsync: slot.forward('createAsync'),
  addKeyAsync: slot.forward('addKeyAsync'),
  underLock: slot.forward('underLock'),
  lockedByCreate: slot.forward('lockedByCreate'),
  lockedByAddKey: slot.forward('lockedByAddKey'),
  removeKey: slot.forward('removeKey'),
  setCompliance: slot.forward('setCompliance'),
  setStatus: slot.forward('setStatus'),
  // THE RISK LEVEL PHASE 5 SETS (#164): setRiskLevel(id, level, reason,
  // { source, actor, initiatingEntity }).
  setRiskLevel: slot.forward('setRiskLevel'),
  setBrowserState: slot.forward('setBrowserState'),
  counts: slot.forward('counts'),
  countsAsync: slot.forward('countsAsync'),
  events: slot.forward('events'),
  timeline: slot.forward('timeline')
};
