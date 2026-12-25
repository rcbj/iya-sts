// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: credentials.ts
//
// ---------------------------------------------------------------------------
// THE ONE PLACE A PRESENTED PASSWORD IS VERIFIED (2026-09-06).
//
// Four doors took a password and none of them checked one until product mode:
// the sign-in screen (`authn.js`), an LDAP bind (`ldap_server.js`), a
// WS-Security UsernameToken (`wstrust.ts`) and SCIM Basic (`scim_auth.js`).
// More have joined since — the OAuth password grant, EST Basic, the portal's
// password forms (see *A PASSWORD THAT MUST BE CHANGED* below for the list).
// They all ask here now, and that is the whole point — four verifications is
// four chances to write the comparison differently, and the one written with
// `===` is a timing oracle nobody notices because it looks like every other
// string compare in the file.
//
// ---------------------------------------------------------------------------
// PERMISSIVENESS IS AN IMPLEMENTATION HERE, NOT AN ABSENCE, AND THAT IS THE
// ARCHITECTURAL POINT OF THE FILE.
//
// Before this, development-mode behaviour was that no code ran. There was
// nothing to swap: to make the service verify a password you had to ADD a check
// at four call sites and remember all four. Now `verify()` is always called and
// always answers; what the mode changes is what it answers with. A policy point
// with a permissive implementation can be swapped, extended, logged and tested.
// An absence can only be found by reading everything.
//
// **AND A PASSWORD ALONE IS NOT ALWAYS ENOUGH (#101, 2026-09-22).** In product
// a person who holds or must hold a second factor is refused their own right
// password at the five doors that cannot ask for one — `secondFactorRefusal()`
// below, refuse by default, answered as a wrong password — and an APP PASSWORD
// scoped to the door is accepted there instead (the records are here, what one
// IS is `common/app_passwords.ts`). A door names itself with `opts.door`; a
// caller that asks for the second factor itself declares `opts.secondFactor`.
// `common/CLAUDE.md` rule 3ax, and `authn/CLAUDE.md` owns the rule.
//
// **A NEW DOOR THAT TAKES A CREDENTIAL CALLS THIS.** If it needs a decision
// this does not offer, the decision belongs here beside the others rather than
// at the call site — see common/mode.js, which this file is the credential half
// of.
//
// ---------------------------------------------------------------------------
// WHAT DEVELOPMENT MODE STILL REFUSES, which surprises people.
//
// It is not "everything passes". The reserved password `invalid` is refused in
// both modes, and it predates this file: `wstrust.ts` and `scim_auth.js` both
// carry it, because a mock that cannot be made to say NO cannot be used to test
// what a client does when it is told no. That convention is honoured here so
// that it means the same thing at all four doors instead of two.
//
// ---------------------------------------------------------------------------
// THE DIRECTORY ARRIVES THROUGH `setDirectory()`, filled by
// `ldap/ldap_server.js` at require time, and it is an INVERTED HOOK for the
// reason every other one on this path is (rule 3e): this file is required by
// `authn.js` at 8 and the directory is at 21, so a require in the obvious
// direction would drag every `/ldap` route to the front of the router. It
// carries TWO functions and is validated whole — a filler that installed the
// read and not the write would leave a service that can verify a password and
// can never set one, which is a product-mode deployment nobody can get into.
//
// A LIBRARY (rule 3): it registers no route. It requires `config`, `crypto`,
// `mode` and the further leaves each argued beside its require below, none of
// which requires it back.
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16).
//
//   * **`Credentials` TAKES WHAT IT USES THROUGH ITS CONSTRUCTOR**
//     (`CredentialsDeps`): the logger, the modules required below, and two
//     LAZY loaders — node's own `crypto`, which this file has always required
//     inline rather than at the top (see `beginBackupCodes()`), and
//     `persistence/persistence.js`, which must not be pulled ahead of #4a (see
//     `sharedStore()`). Nothing inside the class reaches for a module itself.
//   * **THE DIRECTORY SLOT AND THE PASSWORD OBSERVER ARE INSTANCE FIELDS**,
//     filled through `setDirectory()` and `setPasswordObserver()` exactly as
//     before; the constants are static members.
//   * **THE THREE PENDING STORES STAY MODULE-LEVEL `realms.map()`s**, declared
//     at load as they always were, because a store becomes per realm (and
//     persisted) at its declaration.
//   * **THE MODULE STILL EXPORTS EVERY NAME IT DID**. Since #50's R2 the
//     composition root builds the instance (`Credentials.defaultDeps()`) and
//     installs it; the module's old export names are FACADES that forward to
//     it, for the JavaScript callers, and a process without the root builds a
//     default when this module finishes loading. Its `wire()` declares the
//     three cluster capabilities, still at require time: the root installs the
//     instance as it loads the stack. `Credentials` is exported beside them for
//     that root.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
// A refusal a person reads, as a catalog sentence (#2006).
import Sentence = require('./sentence');
import config = require('./config');
import crypto = require('./crypto');
import mode = require('./mode');
// The three the authenticator-app section below needs, and none of them can
// require this file back: `realms` holds the pending enrolment (per realm, like
// every other pending record here), `keystore` seals the shared secret where
// the key-encryption key outlives the process, and `totp` is the mechanism
// itself. `keystore` requires `config`, `crypto`, `mode`, `realms`, `secrets`
// and a few other leaves; `totp` requires `config`, `crypto`, `helpers`,
// `realms` and `error_codes`. So this file stays a LEAF of the same shape it
// was.
import realms = require('./realms');
import keystore = require('./keystore');

// The label a person's identity verifications are sealed under, which
// /admin/encryption counts by.
const IDA_SEAL_LABEL = 'identity-verifications';
import totp = require('./totp');
// THE THIRD SECOND FACTOR (2026-09-10), and it is on this list for the same
// reason `totp` is: it owns what a recovery code IS and this file owns where
// the set lives. It requires `config`, `crypto`, `helpers` and `error_codes`
// and nothing else, so it cannot reach back here and this file stays the leaf
// it was.
import backupCodes = require('./backup_codes');
// APP PASSWORDS (#101, 2026-09-22), for `backup_codes`'s reason: that module
// owns what an app password IS — its shape, its scope, its hash — and this
// file owns where the records live and when one is accepted. It requires
// `config`, `crypto` and `helpers` and nothing else.
import appPasswords = require('./app_passwords');
// THE PASSWORD POLICY (2026-09-12). What a password here must look like, which
// of a person's old ones it may not be, and how one is made up. A LEAF that
// requires `helpers`, `mode`, `error_codes` and an npm package, so it cannot
// reach back here;
// its directory arrives through a slot `ldap_server.js` fills, like this
// file's.
import passwordPolicy = require('./password_policy');
// THE AUTHENTICATION POLICY (#64): which mechanisms are first and second
// factors, and when a second is required. A LEAF, like the password policy.
import authnPolicy = require('./authn_policy');
// SERVICE ACCOUNTS AND THEIR POLICY (#221): which doors a service account may
// use, whether it is exempt from the second factor, and the previous password
// a rotation keeps for its overlap. Two LEAVES, like the policies above.
import serviceAccounts = require('./service_accounts');
import serviceAccountPolicy = require('./service_account_policy');
// THE SECURITY KEY'S POLICY, AND IT IS THE ONE REQUIRE IN THIS FILE THAT
// POINTS OUT OF `common/` (2026-09-10).
//
// It is a LIBRARY (rule 3): it registers no route, so requiring it moves
// nothing in the route order, and it requires only `config`, `helpers` and
// `authn/webauthn.js` (and `error_codes`) — none of which can reach back
// here — so it cannot join
// a cycle. What it carries is the answer to *may a key be enrolled in this
// role, and how many may one person hold*, which is a question about the
// MECHANISM and belongs beside the mechanism. The alternative was a second
// copy of `webauthn.*` in this file, and a second copy of a policy is a second
// answer: `/portal/keys` would have refused an eleventh key while
// `/admin-api` allowed it, or the other way round, with nothing failing.
import webauthnPolicy = require('../authn/webauthn_policy');
// The passkey policy (#527, #528): a leaf over the directory, which
// `webauthn_policy` above already requires.
import passkeyPolicy = require('./passkey_policy');
// THE VERIFIER, for the two-step key enrolment below. A LEAF on the same terms
// as the policy module beside it — it registers nothing and requires only npm
// packages, `common/crypto` and `common/helpers`, so it can neither move a
// route nor close a cycle. It is required HERE for the reason the RFC 6238
// pair is here: **a two-step enrolment is a credential-store question**, and
// this file is the credential store. It already verifies a password and a
// one-time code; verifying the registration ceremony that produces a key is
// the same act on the third mechanism.
import webauthnVerifier = require('../authn/webauthn');
// The attestation statement's verifier (#105): a library that requires
// `webauthn_policy`, `crypto`, `pki` and `error_codes`, and the FIDO metadata
// and revocation lazily — none of which requires this file.
import webauthnAttestation = require('../authn/webauthn_attestation');
// EVERY CEREMONY'S AUDIT ROW (#943): `confirmKeyEnrolment()` is where
// /portal/keys and an activation link verify a registration. A library over
// the audit log and the passkey policy; it requires nothing back here.
import webauthnCeremonies = require('../authn/webauthn_ceremonies');
// THE CLIENTS A REGISTRATION OFFERS NO ML-DSA (#1112), asked where an
// enrolment is armed. A library over the passkey policy and its own store,
// requiring nothing that requires this module.
import passkeyClients = require('./passkey_clients');
// THE ERROR CODES (2026-09-12). A LEAF that requires nothing, so it cannot
// close a cycle from here — which is why it is this and not `audit.js`, which
// this file must not reach. Every refusal below RETURNS a verdict to a caller
// that sends the response (the sign-in screen, the portal, an LDAP bind, a
// SCIM Basic header, the console), so the code rides ON the verdict:
// `coded()` attaches it under the Symbol `errorCodes.mark()` uses, NON-
// ENUMERABLY, so `errorCodes.codeOf(verdict)` reads it and a verdict handed
// whole to `/admin-api` as JSON carries no trace of it.
import errorCodes = require('./error_codes');
// Pending registration is not a disabled account (#1395). Asked beside
// accountDisabled(), and not folded into it. A leaf over the policy.
import RegistrationGate = require('./registration_gate');
// SEVERAL NODES AGAINST ONE STORE (2026-09-14, #46 section 2). Every
// single-use credential this file holds — a TOTP step, a recovery code, a
// WebAuthn signature counter and ceremony, an activation or reset link, the
// bootstrap password — was spent by reading the directory entry and writing it
// back, which on one node is atomic and across nodes is two nodes both
// accepting inside the change log's window. The claims module spends a value
// ONCE in the store; the counters module advances a value that may only go
// UP. Both are LIBRARIES that require `config`, `realms`, `error_codes` and
// the capability table and reach `persistence.js` lazily, so neither can close
// a cycle from here, and on a memory or ldif store each is this process's own
// map — exactly as atomic as the entry check it sits behind.
import claims = require('../cluster/cluster_claims');
import counters = require('../cluster/cluster_counters');
import capabilities = require('../cluster/cluster_capabilities');
import InstanceSlot = require('./instance_slot');
import DomainMap = require('./domain_map');
// THE CACHE REGISTRY (#74, rule 3ap), for the one cache this file keeps — the
// TOTP verdicts below (#352). A LEAF in JavaScript that requires `config` and
// `error_codes`, so it can close no cycle from here.
import cacheRegistry = require('./cache_registry');

// ===========================================================================
// WHETHER A SEALED AUTHENTICATOR SECRET OPENS HERE, REMEMBERED (#352,
// 2026-09-29).
//
// **`/admin/users` UNSEALED EVERY ENROLLED PERSON'S TOTP SECRET ON EVERY
// REQUEST**, to report a tile. `mechanismsFor()` asked `totpOf()`, which
// opens the secret, and the page asked `mechanismsFor()` of everybody in the
// realm to count who holds an authenticator and whose enrolment cannot be
// read — one `keystore.open()` per enrolled person, per page view, whatever
// the page number. Nothing on that page, and nothing `mechanismsFor()`
// reports, needs the secret: it needs the VERDICT, *does it open under this
// process's key-encryption key*, which is what `totpUsable` and the
// *unreadable* tile are.
//
// **A VERDICT IS A PURE FUNCTION OF THE CIPHERTEXT AND THE KEYS**, so it may
// be remembered, keyed by the ciphertext and stamped with
// `keystore.kekEpoch()`, which moves whenever the keys `open()` would try
// change. A new enrolment is a new ciphertext (a fresh IV), so it is a miss;
// a verdict about keys this process no longer holds carries a stale stamp,
// so it is a miss. Nothing else can make one wrong, so there is no lifetime
// and no sweep (root CLAUDE.md, *Anything periodic is a scheduler job*): an
// entry goes only to make room.
//
// **IT HOLDS NO SECRET.** The key is the SEALED text, which every directory
// dump already carries; the value is a boolean. The one reader that needs the
// secret itself — `verifyTotp()`, through `totpOf()` — still opens it every
// time and never consults this.
//
// **PER PROCESS, AND THAT IS CORRECT RATHER THAN MERELY ACCEPTABLE**: the
// verdict is about THIS process's keys, so another process's answer would be
// the wrong one to share, and no write anywhere can change it.
// ===========================================================================
import CommonProperties = require('./properties');
const TOTP_VERDICTS_MAX = CommonProperties.TOTP_VERDICTS_MAX;
const totpVerdicts = new Map<string, { epoch: number; opens: boolean }>();
const totpVerdictCount = cacheRegistry.register({
  name: 'credentials.totp-verdicts',
  title: 'Authenticator secret verdicts',
  description: 'Whether each sealed authenticator (TOTP) secret this process ' +
    'has been asked about opens under its key-encryption key (#352), so the ' +
    'users list and the second-factor roster can report an enrolment as ' +
    'readable or not without unsealing it on every request. Keyed by the ' +
    'sealed text; the value is yes or no, never the secret.',
  owner: 'common/credentials.ts',
  scope: 'process', kind: 'cache', persisted: false,
  hitMeaning: 'a sealed secret whose verdict was already known, so it was ' +
    'not opened',
  settings: [],
  maxEntries: function (): number {
    return TOTP_VERDICTS_MAX;
  },
  bound: 'Enforced: ' + TOTP_VERDICTS_MAX + ' verdicts; full, the oldest is ' +
    'dropped and that secret is opened again when next asked about.',
  lifetime: function (): string {
    return 'Until the key-encryption keys change, or it is dropped to make ' +
      'room. A new enrolment is a new sealed text and is asked afresh.';
  },
  entries: function (): unknown[] {
    const epoch = keystore.kekEpoch();
    const out: Array<Record<string, unknown>> = [];
    totpVerdicts.forEach(function (row, key): void {
      out.push({ key: cacheRegistry.digestKey(key), validUntil: null,
                 valid: row.epoch === epoch,
                 basis: row.opens ? 'opens' : 'will not open' });
    });
    return out;
  }
});

// What `Credentials` needs from the rest of the service: the modules this file
// used to reach for itself, passed in so that the composition root can build
// one and a test can build one with stubs.
interface CredentialsDeps {
  log: typeof helpers.log;
  config: typeof config;
  crypto: typeof crypto;
  mode: typeof mode;
  realms: typeof realms;
  keystore: typeof keystore;
  totp: typeof totp;
  backupCodes: typeof backupCodes;
  appPasswords: typeof appPasswords;
  passwordPolicy: typeof passwordPolicy;
  authnPolicy: typeof authnPolicy;
  serviceAccounts: typeof serviceAccounts;
  serviceAccountPolicy: typeof serviceAccountPolicy;
  webauthnPolicy: typeof webauthnPolicy;
  passkeyPolicy: typeof passkeyPolicy;
  webauthnVerifier: typeof webauthnVerifier;
  webauthnAttestation: typeof webauthnAttestation;
  errorCodes: typeof errorCodes;
  claims: typeof claims;
  counters: typeof counters;
  capabilities: typeof capabilities;
  // `persistence/persistence.js`, loaded where it is used — see
  // `sharedStore()`.
  loadPersistence(): typeof import('../persistence/persistence');
  // Lazily (#3149): `cert_enrollment.ts` requires this module.
  loadEnrollment(): {
    enrolledOf(entry: { kind: string; id: string }): any[];
    normalSerial(serial: unknown): string;
  };
  // #246: the console roles a person holds (`admin-ui/admin_rbac.ts`), loaded
  // where it is used — the console is built at 18, long after this module,
  // and requiring it here would close a cycle through the directory.
  consoleRolesOf(username: string): { read: boolean; write: boolean };
}

// ===========================================================================
// THE PENDING STORES, declared here at load and read by `Credentials` below.
// Each one's argument is the comment above it, moved here from the section of
// the class that reads it.
// ===========================================================================

// The secret that has been SHOWN and not yet proved. Per realm, for the reason
// every other pending record here is: a realm is a logical copy of this
// service, and an enrolment begun in one is not an enrolment in another.
//
// ~~IT CARRIES NO `persist:` NAME~~ — **REVERSED 2026-09-14 (#46), BECAUSE
// THE PREMISE WAS AFFINITY AND A CLUSTER HAS NONE.** Until that day the
// argument was that the row is an UNCONFIRMED SHARED SECRET for an enrolment
// that is usually abandoned, and that nothing lost by keeping it in one
// process's memory, because "the only surfaces that read it hold worker
// affinity". Across NODES behind a balancer they do not: `POST /portal/mfa`
// answered by node A redirects to `GET /portal/mfa`, the balancer hands that
// to node B, and B had no pending secret to draw — no QR code, no secret, no
// way to confirm. The suite's `cluster` mode measured it in five jobs
// (`sts_portal_totp`, `sts_portal_backup_codes`,
// `sts_portal_directory_attributes`, `sts_step_up`, and the security-key
// page's twin below in `sts_portal_backup_keys`). A person pressing *Set up*
// again does not converge either: every retry has the same odds of landing
// on the node that did not make it.
//
// **WHAT THE ORIGINAL WORRY WAS ABOUT IS STILL ANSWERED, BY THE ROW'S SEAL AND
// ITS LIFETIME RATHER THAN BY ITS ABSENCE.** A persisted row is written only
// where minted state is (`persistence_minted.js`'s `enabled()`: product mode,
// a dispatched container, a cluster node — never a single development
// process, never memory or ldif), every body is `keystore.seal()`ed under the
// key-encryption key before it reaches the table, and the row goes the moment
// the enrolment is confirmed, abandoned or found expired by any process's
// sweep (`sweepPendingTotp()`), each a journalled delete. Its value is never
// edited in place — `beginTotpEnrolment()` sets a whole new record — so it
// owes no `touch()`. And it carries no `tombstone`: it is keyed by a NAME,
// which a person legitimately writes again every time they start over.
const pendingTotp = realms.map({ persist: 'credentials.pendingTotp',
                                 retain: 'age',
                                 // #333: the enrolment's `expires`, ms.
                                 expiresAt: realms.expiryField('expires', 1) });

// THE PENDING SETS. `realms.map()` for the reason every store in this service
// is: a set begun in one realm must not be confirmable in another, and the
// partition is a property of the declaration rather than of anybody
// remembering. Keyed by a handle rather than by username, so that two tabs
// cannot confirm each other's set — the handle is what the form carries back.
//
// **PERSISTED SINCE 2026-09-14 (#46)**, for `pendingTotp`'s reason read one
// door along: the page that shows the set and the form that confirms it can be
// answered by two nodes, and a confirm that lands on the node which did not
// generate the set stores nothing. The codes are in the clear in the RECORD —
// they have to be, the page shows them — and sealed in the ROW, which is gone
// when the set is confirmed, discarded, replaced or swept.
//
// **KEYED BY `credentialDigest(handle)` (#614).** The handle is what lets a
// form confirm the set, and the store only looks it up and spends it, so it
// holds the digest — hashed when the handle is minted and when the form
// brings it back (`pendingCodesKey()`). The CODES stay whole in the record,
// because the page shows them again until they are confirmed.
const pendingBackupCodes = realms.map({
  persist: 'credentials.pendingBackupCodes', retain: 'age',
  // #333: the pending set's `expires`, ms.
  expiresAt: realms.expiryField('expires', 1) });

// The key a pending set's handle is held under (#614).
function pendingCodesKey(handle: unknown): string {
  helpers.log.debug("Entering pendingCodesKey().");
  helpers.log.debug("Leaving pendingCodesKey().");
  return crypto.credentialDigest(String(handle || ''));
}

// The attribute is the same one `addKey()` writes; this register holds only
// what has been ASKED FOR and not yet proved. Per realm, like every other
// pending record here, and ~~carrying no `persist:` name~~ — **PERSISTED SINCE
// 2026-09-14 (#46)**. The old reason was "replicated to every process for no
// reader"; behind a balancer the reader is the node the ceremony's next
// request lands on, which drew `/portal/keys` with no challenge
// (`sts_portal_backup_keys`) because another node minted it. A challenge is
// not a credential, so the row leaks nothing, and it is sealed anyway like
// every minted row.
const pendingKeys = realms.map({ persist: 'credentials.pendingKeys',
                                 retain: 'age',
                                 // #333: the ceremony's `expires`, ms.
                                 expiresAt: realms.expiryField('expires', 1) });

// AN ADMINISTRATOR'S PENDING ENROLMENTS ON SOMEBODY'S BEHALF (#945), a store
// of their own and NOT `pendingKeys`: that one is keyed by the person, so an
// administrator beginning a ceremony for alice would have replaced the one
// alice had armed on `/portal/keys` herself, and alice's `finish` would have
// answered the administrator's challenge. Keyed by the ADMINISTRATOR AND THE
// PERSON (`adminEnrolmentKey()`), so the challenge is bound to both, and
// carrying the lane, so it is bound to that too. Persisted for
// `pendingKeys`' reason: the begin and the finish can land on two nodes.
const pendingAdminKeys = realms.map({
  persist: 'credentials.pendingAdminKeys', retain: 'age',
  // #333: the ceremony's `expires`, ms.
  expiresAt: realms.expiryField('expires', 1) });

// The key an administrator's pending enrolment for a person is held under
// (#945): both names, lower case, joined by a character neither may hold.
function adminEnrolmentKey(admin: unknown, username: unknown): string {
  helpers.log.debug("Entering adminEnrolmentKey().");
  helpers.log.debug("Leaving adminEnrolmentKey().");
  return String(admin || '').trim().toLowerCase() + '\n' +
         String(username || '').trim().toLowerCase();
}

/**
 * The one place a presented password is verified, and the store of every
 * credential a person holds on their own entry: the password, security
 * keys, the authenticator app, recovery codes, app passwords, and the
 * activation and password-reset links.
 *
 * Reached through the directory's slot. In development mode a password is
 * accepted unchecked; product mode verifies every one.
 */
class Credentials {
  /**
   * The minimum PIN length a registration's authenticator reported (#529),
   * CTAP 2.1 section 12.4's `minPinLength` extension output, or null where it
   * reported none.
   *
   * @param verdict - `authn/webauthn.js`'s registration verdict
   * @returns a whole number from 0 to 255, or null
   */
  static reportedMinPinLength(verdict: any): number | null {
    helpers.log.debug("Entering Credentials.reportedMinPinLength().");
    const ext = verdict && verdict.extensions;
    const value = ext && typeof ext === 'object' ? ext.minPinLength : null;
    helpers.log.debug("Leaving Credentials.reportedMinPinLength().");
    return typeof value === 'number' && Number.isInteger(value) &&
           value >= 0 && value <= 255 ? value : null;
  }

  /**
   * The credProtect level a registration's authenticator reported (#1955
   * P7), CTAP 2.1 section 12.1's `credProtect` extension output, or null
   * where it reported none.
   *
   * @param verdict - `authn/webauthn.js`'s registration verdict
   * @returns 1, 2 or 3, or null
   */
  static reportedCredProtect(verdict: any): number | null {
    helpers.log.debug("Entering Credentials.reportedCredProtect().");
    helpers.log.debug("Leaving Credentials.reportedCredProtect().");
    return passkeyPolicy.reportedCredProtect(verdict && verdict.extensions);
  }

  /**
   * The U2F AppID a stored key was imported under (#1955 P7), or `''` for a
   * key registered through WebAuthn, which is every other key.
   *
   * @param key - a stored key
   * @returns the AppID, or `''`
   */
  static appIdOf(key: any): string {
    helpers.log.debug("Entering Credentials.appIdOf().");
    // The one reading, `webauthn_policy.ts`'s.
    const out = webauthnPolicy.keyAppId(key);
    helpers.log.debug("Leaving Credentials.appIdOf().");
    return out;
  }

  // An AAGUID as the UUID string CAEP and the FIDO metadata service write
  // (`01020304-0506-...`), from the 32 hex digits `authn/webauthn.js` parses
  // out of the attested credential data. All zeros — an authenticator that
  // declines to name its model, or attestation "none" — is no AAGUID, and ''
  // is returned for it as for anything unparseable.
  /**
   * Formats an AAGUID as the UUID string CAEP and the FIDO metadata write.
   *
   * @param value - the 32 hex digits parsed from the attested credential data
   * @returns the UUID string, or empty for all zeros or anything unparseable
   */
  static aaguidString(value: unknown): string {
    helpers.log.debug("Entering Credentials.aaguidString().");
    const hex = String(value || '').toLowerCase().replace(/-/g, '');
    if (!/^[0-9a-f]{32}$/.test(hex) || /^0+$/.test(hex)) {
      helpers.log.debug("Leaving Credentials.aaguidString(). None.");
      return '';
    }
    helpers.log.debug("Leaving Credentials.aaguidString().");
    return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' +
      hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20);
  }

  // WHAT THE BROWSER SAID ABOUT A NEW CREDENTIAL (#470), read off the JSON the
  // ceremony script posts: the transports `getTransports()` reported
  // (WebAuthn Level 3 section 5.2.1) and whether the credProps extension
  // says it is discoverable (section 10.1.3). Both are the CLIENT's claims,
  // unsigned, and used only to describe a key — never to decide anything.
  /**
   * Reads the transports a registration response reported.
   *
   * @param credential - the posted registration response
   * @returns the transport names, or []
   */
  static transportsOf(credential: any): string[] {
    helpers.log.debug("Entering Credentials.transportsOf().");
    const said = credential && credential.response &&
                 credential.response.transports;
    const out = Array.isArray(said)
      ? said.map(String).filter(function (t) {
        return /^[a-z-]{1,20}$/.test(t);
      }).slice(0, 8)
      : [];
    helpers.log.debug("Leaving Credentials.transportsOf(). " + out.length);
    return out;
  }

  /**
   * Reads whether a registration response's credProps says the credential
   * is discoverable.
   *
   * @param credential - the posted registration response
   * @returns true or false, or null where the browser did not say
   */
  static discoverableOf(credential: any): boolean | null {
    helpers.log.debug("Entering Credentials.discoverableOf().");
    const ext = (credential && credential.clientExtensionResults) || {};
    const rk = ext.credProps && ext.credProps.rk;
    helpers.log.debug("Leaving Credentials.discoverableOf().");
    return typeof rk === 'boolean' ? rk : null;
  }

  // WHICH SIGNATURE ALGORITHM ONE STORED KEY USES (2026-10-01, rcbj:
  // "record the algorithm that was actually used ... display it on the
  // passkey list"). The key's own `algorithm` and `coseAlg`, written at
  // enrolment since that day; for a key written before, the `alg` its stored
  // JWK has carried since #105; and for one older still, what the verifier
  // checks it with by key type (`coseAlgOfJwk()`), which is the algorithm
  // that key has actually been verified with all along. `postQuantum` is
  // RFC 9964's ML-DSA; `insecure` the verifier's broken list (RS1).
  /**
   * Says which COSE signature algorithm one stored key uses.
   *
   * @param key - the stored WebAuthn key
   * @returns `{ name, coseAlg, text, postQuantum, insecure, lane }`, where
   *   `lane` (#643) is the lane the key was created in (`keyLane()`), carried
   *   here so that every page and answer that shows the algorithm shows it
   */
  static keyAlgorithm(key: any): { name: string; coseAlg: number;
                                   text: string; postQuantum: boolean;
                                   insecure: boolean; lane: string } {
    helpers.log.debug("Entering Credentials.keyAlgorithm().");
    const k = key || {};
    const coseAlg = Number(k.coseAlg) ||
      webauthnVerifier.coseAlgOfJwk(k.publicKeyJwk || {});
    const name = String(k.algorithm ||
      webauthnVerifier.COSE_ALGS[String(coseAlg)] || ('COSE ' + coseAlg));
    helpers.log.debug("Leaving Credentials.keyAlgorithm(). " + name);
    return { name: name, coseAlg: coseAlg, text: name + ' (' + coseAlg + ')',
             postQuantum: /^ML-DSA-/.test(name),
             insecure: webauthnVerifier.INSECURE_COSE_ALGS
               .indexOf(coseAlg) >= 0,
             lane: Credentials.keyLane(k) };
  }

  // THE ALGORITHMS ONE STORED KEY'S ATTESTATION WAS SIGNED WITH (#941), in
  // the one shape every reader takes: the console's key rows, `GET
  // /admin-api/users`, the passkey policy's `attestation-algorithm`
  // facts, and a realm-wide report of how strong a realm's attestations
  // are. The record `authn/webauthn_attestation.ts` wrote is the source
  // (`attestation.algorithms`, its header argues the fields); this is
  // `recordedAlgorithms()`'s reading of it — `verified`, `trusted`,
  // `recorded` (false for a key registered before #941, or by a door that
  // verified nothing), the `statement` algorithm, every `statements` and
  // `certificates` entry (leaf first, the anchor last, a compound's
  // members flattened) and `postQuantum`, true only where every one of
  // them is. A key with no attestation record answers `recorded: false`.
  /**
   * Reads the algorithms one stored key's attestation was signed with
   * (#941).
   *
   * @param key - the stored WebAuthn key
   * @returns `{ verified, trusted, recorded, statement, statements,
   *   certificates, postQuantum }`
   */
  static attestationAlgorithms(key: any): any {
    helpers.log.debug("Entering Credentials.attestationAlgorithms().");
    const out = webauthnAttestation.recordedAlgorithms(
      (key || {}).attestation);
    helpers.log.debug("Leaving Credentials.attestationAlgorithms(). " +
                      (out.recorded ? 'recorded' : 'none'));
    return out;
  }

  /** Renews due RFC 4998 passkey evidence records for one directory entry. */
  async renewAttestationEvidence(username: string,
                                 targetAlgorithm?: string): Promise<number> {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const name = String(username || '').trim();
    log.debug('Entering Credentials.renewAttestationEvidence().');
    if (!directory || typeof directory.readWebauthn !== 'function' ||
        typeof directory.replaceWebauthn !== 'function') {
      log.debug('Leaving Credentials.renewAttestationEvidence(). No store.');
      return 0;
    }
    const raw = directory.readWebauthn(name) || [];
    const evidence = require('./passkey_evidence');
    let changed = 0;
    const kept: string[] = [];
    const rank: { [key: string]: number } = {
      sha256: 1, sha384: 2, sha512: 3
    };
    for (let i = 0; i < raw.length; i += 1) {
      let one: any;
      try {
        one = JSON.parse(raw[i]);
      } catch (e) {
        log.debug("Caught in Credentials.renewAttestationEvidence(): " +
                  ((e && e.message) || e));
        // A value this service cannot parse is outside evidence renewal's
        // ownership. Preserve it exactly, as keysOfValues() does for reads.
        kept.push(raw[i]);
        continue;
      }
      const evidenceRecord = one && one.attestation &&
        one.attestation.evidence;
      const current = evidenceRecord &&
        (evidenceRecord.hashAlgorithm || 'sha256');
      const migrate = !!targetAlgorithm && rank[targetAlgorithm] >
        (rank[current] || 1);
      if (one && one.credentialId && evidenceRecord &&
          (Number(evidenceRecord.renewAfter || 0) <= Date.now() || migrate)) {
        one.attestation.evidence = migrate
          ? await evidence.renewHashTree(evidenceRecord, targetAlgorithm)
          : await evidence.renew(evidenceRecord, Date.now());
        kept.push(JSON.stringify(one));
        changed += 1;
      } else {
        kept.push(raw[i]);
      }
    }
    if (changed) {
      try {
        if (!directory.replaceWebauthn(name, kept)) {
          throw new Error('The person no longer has a directory entry.');
        }
      } catch (e) {
        log.error(errorCodes.tag('STS-AUTHN-0419') + 'credentials: renewed ' +
                  'passkey evidence for ' + name + ' could not be stored: ' +
                  ((e && e.message) || e));
        throw e;
      }
    }
    log.debug('Leaving Credentials.renewAttestationEvidence(). ' + changed);
    return changed;
  }

  // WHAT KIND OF AUTHENTICATOR ONE STORED KEY IS, IN A PERSON'S WORDS
  // (2026-09-26). `/portal/keys` draws it beside each key and
  // `/portal/devices` says with it why a key cannot be linked to a device.
  // Until then neither page said so: every key enrolled on the portal is
  // labelled "security key", and a person holding only a YubiKey found the
  // link form missing with nothing naming the key it had passed over.
  //
  // `kind` is `platform`, `roaming` or `unreported`, from the attachment the
  // browser reported at enrolment (WebAuthn Level 3 section 5.1); a key
  // enrolled before 2026-09-10, or on a browser that does not say, is
  // `unreported`. `linkable` is `/portal/devices`' rule: only a ROAMING key
  // is refused, because it is carried between devices and identifies none —
  // `device_enrolment.ts`'s `beginLink()` asks this rather than repeating
  // the test. `name` is the label, with the model the FIDO metadata named
  // where the attestation chained to it, so a "security key" is findable.
  /**
   * Says what kind of authenticator one stored key is, in a person's words.
   *
   * @param key - the stored WebAuthn key
   * @returns `{ kind, linkable, text, name }`, where only a roaming key is not
   *   `linkable` to a device
   */
  static keyKind(key: any): { kind: string; linkable: boolean;
                              text: string; name: string } {
    helpers.log.debug("Entering Credentials.keyKind().");
    const k = key || {};
    const att = k.attestation || {};
    const label = String(k.label || 'security key');
    const name = att.model && att.trusted
      ? label + ' (' + String(att.model) + ')'
      : label;
    const attachment = String(k.attachment || '');
    if (attachment === 'platform') {
      helpers.log.debug("Leaving Credentials.keyKind(). Platform.");
      return { kind: 'platform', linkable: true, name: name,
               text: 'built into a device' };
    }
    if (attachment === 'cross-platform') {
      helpers.log.debug("Leaving Credentials.keyKind(). Roaming.");
      return { kind: 'roaming', linkable: false, name: name,
               text: 'roaming — carried between devices (USB, NFC, ' +
                     'Bluetooth or another phone)' };
    }
    helpers.log.debug("Leaving Credentials.keyKind(). Unreported.");
    return { kind: 'unreported', linkable: true, name: name,
             text: 'not reported by your browser' };
  }

  // WHICH OF THE TWO GROUPS A PASSKEY IS LISTED UNDER (#470, 2026-10-06).
  //
  // The passkey management guidelines #470 follows put every kind of passkey
  // under one heading and split it in two, in a person's words: *passkeys on
  // your devices* and *passkeys on security keys* — never "synced" and
  // "device-bound", which are the specification's words and not a reader's.
  //
  // **THE BACKUP ELIGIBILITY FLAG DECIDES FIRST** (WebAuthn Level 3 section
  // 6.1, BE): a credential that may be backed up lives in a credential
  // manager, and that is "on your devices" even when it was reached over
  // hybrid from a phone, which the browser reports as `cross-platform`.
  // Otherwise the attachment decides — a `platform` credential is on this
  // device whether or not it syncs (Windows Hello is device-bound, and the
  // guideline lists it with the devices) — and a `cross-platform` one that
  // cannot be backed up is a security key. A key enrolled before BE was kept
  // and whose browser reported no attachment is classified by its transports
  // when they were kept, and is "on your devices" when nothing says
  // otherwise: that is the commoner case, and the row still names its
  // provider and kind.
  /**
   * Says which group a stored key is listed under on the passkey pages.
   *
   * @param key - the stored WebAuthn key
   * @returns `device` (passkeys on your devices) or `security-key`
   */
  static keyGroup(key: any): 'device' | 'security-key' {
    helpers.log.debug("Entering Credentials.keyGroup().");
    const k = key || {};
    if (k.backupEligible === true) {
      helpers.log.debug("Leaving Credentials.keyGroup(). Backup eligible.");
      return 'device';
    }
    const attachment = String(k.attachment || '');
    if (attachment === 'platform') {
      helpers.log.debug("Leaving Credentials.keyGroup(). Platform.");
      return 'device';
    }
    if (attachment === 'cross-platform') {
      helpers.log.debug("Leaving Credentials.keyGroup(). Roaming.");
      return 'security-key';
    }
    const transports = Array.isArray(k.transports) ? k.transports : [];
    const roaming = transports.length > 0 &&
      transports.every(function (t) {
        return t === 'usb' || t === 'nfc' || t === 'ble' ||
               t === 'smart-card';
      });
    helpers.log.debug("Leaving Credentials.keyGroup(). Unreported, " +
                      (roaming ? 'roaming transports.' : 'so a device.'));
    return roaming ? 'security-key' : 'device';
  }

  // WHO MADE OR HOLDS A PASSKEY, in a person's words (#470).
  //
  // **THE FIDO METADATA SERVICE FIRST, AND ALONE WHERE IT IS LOADED** (rcbj,
  // #470): when the realm holds a usable MDS3 BLOB (`risk/risk_datasets.ts`,
  // the `fido.mds3` dataset), the name is the description MDS lists for the
  // key's AAGUID and nothing else — a model MDS does not list is named by its
  // group. Only where no BLOB is loaded does `authn/passkey_providers.ts`'s
  // short table of credential managers name it. Which source answered is
  // decided ONCE, at enrolment (`keyProviderFor()`), and kept on the key as
  // `provider` and `providerSource`, because a page is drawn synchronously
  // and an MDS lookup is a query.
  //
  // A NAME AND NOT A PROOF: for an attestation that did not chain to an
  // anchor the AAGUID is the authenticator's say-so, and a name only helps
  // its owner tell their own passkeys apart — nothing that decides reads it.
  // A key enrolled before #470 kept neither field, and is named by the model
  // its attestation recorded (MDS's, looked up at the time), else the table.
  /**
   * Names the credential manager or authenticator model behind a stored key.
   *
   * @param key - the stored WebAuthn key
   * @returns the provider's name, or ''
   */
  static keyProvider(key: any): string {
    helpers.log.debug("Entering Credentials.keyProvider().");
    const k = key || {};
    if (k.providerSource === 'mds' || k.providerSource === 'table' ||
        k.providerSource === '') {
      helpers.log.debug("Leaving Credentials.keyProvider(). Recorded (" +
                        (k.providerSource || 'none') + ").");
      return String(k.provider || '');
    }
    const att = k.attestation || {};
    if (att.model) {
      helpers.log.debug("Leaving Credentials.keyProvider(). By MDS.");
      return String(att.model);
    }
    // LAZILY, which kept this data module out of the parent project's
    // Kerberos COPY closure that carried this file (an obligation until
    // #1280; the arrangement stands).
    const providers = require('../authn/passkey_providers');
    const named = providers.nameOf(k.aaguid);
    helpers.log.debug("Leaving Credentials.keyProvider(). " +
                      (named ? 'By the table.' : 'Unknown.'));
    return named;
  }

  // Which source names a key being enrolled, and what it says: the rule
  // `keyProvider()` describes, asked once at enrolment by each door that
  // writes a key. Never refuses — a lookup that fails names nothing.
  /**
   * Resolves the provider's name for a key being enrolled: MDS where a
   * usable BLOB is loaded, else the credential-manager table.
   *
   * @param aaguid - the key's AAGUID
   * @param attestation - what the attestation assessment recorded, if any
   * @returns a promise of `{ provider, providerSource }`
   */
  static async keyProviderFor(aaguid: unknown, attestation: any):
      Promise<{ provider: string; providerSource: string }> {
    helpers.log.debug("Entering Credentials.keyProviderFor().");
    const id = Credentials.aaguidString(aaguid);
    let mds = null;
    try {
      // Lazily: the risk store is no business of this file's load.
      const datasets = require('../risk/risk_datasets');
      const state = await datasets.mdsState();
      if (state && state.active && !state.stale) {
        mds = datasets;
      }
    } catch (e) {
      helpers.log.debug("Caught in Credentials.keyProviderFor(): " +
                        ((e && e.message) || e));
      // No usable BLOB as far as this enrolment can tell; the table names it.
      mds = null;
    }
    if (mds) {
      let model = String((attestation && attestation.model) || '');
      if (!model && id) {
        try {
          const listed = await mds.lookupAuthenticator(id);
          model = String((listed && listed.model &&
                          listed.model.description) || '');
        } catch (e) {
          helpers.log.debug("Caught in Credentials.keyProviderFor(): " +
                            ((e && e.message) || e));
          // A failed query names nothing; the group names the key.
          model = '';
        }
      }
      helpers.log.debug("Leaving Credentials.keyProviderFor(). MDS: " +
                        (model || 'not listed') + ".");
      return { provider: model, providerSource: 'mds' };
    }
    const providers = require('../authn/passkey_providers');
    const named = providers.nameOf(id);
    helpers.log.debug("Leaving Credentials.keyProviderFor(). Table: " +
                      (named || 'not listed') + ".");
    return { provider: named, providerSource: named ? 'table' : '' };
  }

  // THE NAME A NEW PASSKEY IS GIVEN until its owner gives it another (#470):
  // its provider's, else its group's. The guideline asks for a nickname
  // AFTER enrolment rather than a box before it, so this is what the row
  // says in the meantime — and what it goes back to when a rename is empty.
  /**
   * Answers the name a key is given when nobody named it.
   *
   * @param key - the stored WebAuthn key, or what its ceremony produced
   * @returns the provider's name, "Passkey" or "Security key"
   */
  static defaultKeyName(key: any): string {
    helpers.log.debug("Entering Credentials.defaultKeyName().");
    const provider = Credentials.keyProvider(key);
    const name = provider ||
      (Credentials.keyGroup(key) === 'security-key' ? 'Security key'
                                                    : 'Passkey');
    helpers.log.debug("Leaving Credentials.defaultKeyName(). " + name);
    return name;
  }

  // A KEY'S NAME AS A PAGE DRAWS IT (#470): the label its owner gave it, and
  // the default for a key written before labels defaulted to the provider —
  // every one of those says "security key", or "this device" from the
  // sign-in screen's enrolment, which named nothing.
  /**
   * Answers the name a page draws for a stored key.
   *
   * @param key - the stored WebAuthn key
   * @returns its label, or its default name
   */
  static keyName(key: any): string {
    helpers.log.debug("Entering Credentials.keyName().");
    const label = String((key && key.label) || '').trim();
    const legacy = !label || label === 'security key' ||
                   label === 'this device' ||
                   /^security key \(.*\)$/.test(label);
    helpers.log.debug("Leaving Credentials.keyName().");
    return legacy ? Credentials.defaultKeyName(key) : label;
  }

  /**
   * Builds the credential store over the given dependencies.
   *
   * @param deps - the logger, settings, mode, `crypto`, the keystore, the
   *   password policy, the TOTP, recovery-code and app-password libraries, the
   *   cluster's claims and counters, and lazy loaders
   */
  constructor(private readonly deps: CredentialsDeps) {
    deps.log.debug("Entering Credentials.constructor().");
    deps.log.debug("Leaving Credentials.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): CredentialsDeps {
    helpers.log.debug("Entering Credentials.defaultDeps().");
    helpers.log.debug("Leaving Credentials.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      crypto: crypto,
      mode: mode,
      realms: realms,
      keystore: keystore,
      totp: totp,
      backupCodes: backupCodes,
      appPasswords: appPasswords,
      passwordPolicy: passwordPolicy,
      authnPolicy: authnPolicy,
      serviceAccounts: serviceAccounts,
      serviceAccountPolicy: serviceAccountPolicy,
      webauthnPolicy: webauthnPolicy,
      passkeyPolicy: passkeyPolicy,
      webauthnVerifier: webauthnVerifier,
      webauthnAttestation: webauthnAttestation,
      errorCodes: errorCodes,
      claims: claims,
      counters: counters,
      capabilities: capabilities,
      consoleRolesOf: function consoleRolesOf(username: string) {
        helpers.log.debug("Entering consoleRolesOf().");
        let held = { read: false, write: false };
        try {
          const rbac = require('../admin-ui/admin_rbac');
          // THE ROSTER OF THE REALM THE PERSON SIGNS IN TO, named (#2236).
          // `mfaRequirementFor()` asks it of a person of the ambient realm,
          // under that realm's own `requireSecondFactorForAdministrators`;
          // unnamed, `rolesOf()` read the DEFAULT realm's roster, so a trust
          // realm's own administrators were never asked for one, and a
          // person of the same name on the default roster was. Not the
          // service roster on purpose: a default-realm administrator signs
          // in through the default realm, which is the realm named here then.
          const roles = rbac.rolesOf(username, realms.currentId()) || {};
          // MEMBERSHIP OF THE ROSTER'S GROUPS, not `read`/`write`: those are
          // also true for EVERYBODY while the roster is empty (the console's
          // open-console rule), and nobody is an administrator for #246 by
          // a rule that makes everybody one.
          const groups = Array.isArray(roles.groups) ? roles.groups : [];
          held = {
            read: groups.some(function (g: any) {
              return g.role === 'read' || g.role === 'write';
            }),
            write: groups.some(function (g: any) {
              return g.role === 'write';
            })
          };
        } catch (e) {
          // No console in this process (a test that loads only this module),
          // or a directory that cannot answer: nobody is an administrator.
          helpers.log.debug("Caught in consoleRolesOf(): " +
                            ((e && e.message) || e));
        }
        helpers.log.debug("Leaving consoleRolesOf().");
        return held;
      },
      loadPersistence: function () {
        return require('../persistence/persistence');
      },
      loadEnrollment: function () {
        return require('./cert_enrollment');
      }
    };
  }

  // What loading this module did with its instance before R2, run once
  // for whichever instance is installed (#50, R2).
  /**
   * Runs, once for whichever instance is installed, what loading this module
   * did before the composition root: it declares the cluster capabilities.
   *
   * @param instance - the installed instance
   */
  static wire(instance: Credentials): void {
    helpers.log.debug("Entering Credentials.wire().");
    instance.provideCapabilities();
    helpers.log.debug("Leaving Credentials.wire().");
  }

  private coded(code, verdict) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Credentials.coded().");
    log.debug("Leaving Credentials.coded().");
    return errorCodes.mark(verdict, code);
  }

  // ---------------------------------------------------------------------------
  // WHAT A PERSON'S SEALED SECRET IS BOUND TO (2026-12-02).
  //
  // A sealed TOTP, HOTP or YubiKey OTP secret, recovery-code vault or set of
  // identity verifications is sealed BOUND to its record: the realm, the
  // person's entryUUID and the kind of secret (`keystore.seal()`'s
  // `binding`), and opened only for that record (`keystore.open()`'s
  // `binding` and `realm`). The entryUUID and not the name, because a rename
  // (`modifyDN`) keeps the entryUUID and changes the name, and a re-homing
  // carries it (`ldap/CLAUDE.md`). Every value the entry is known by — its
  // entryUUID and any alias a create race left (`stsEntryUuidAlias`) — is
  // accepted on a read; the first is what a write binds to.
  //
  // **A VALUE SEALED BEFORE THIS DATE IS UNBOUND AND STILL OPENS**, and is
  // sealed bound the next time its record is written — which for the three
  // one-time-code secrets is every successful use (the counter is written
  // back), and for recovery codes every code spent.
  //
  // Null where the directory cannot say (an older directory without
  // `entryUuidsOf`, or no entry): the value is then sealed and opened as it
  // was before, bound to nothing but its data key.
  // ---------------------------------------------------------------------------
  private secretBindings(username, purpose): string[] | null {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.secretBindings().");
    if (!directory || typeof directory.entryUuidsOf !== 'function') {
      log.debug("Leaving Credentials.secretBindings(). No directory.");
      return null;
    }
    let uuids = [];
    try {
      uuids = directory.entryUuidsOf(String(username || '').trim()) || [];
    } catch (e) {
      log.debug("Caught in Credentials.secretBindings(): " +
                ((e && e.message) || e));
      uuids = [];
    }
    if (!uuids.length) {
      log.debug("Leaving Credentials.secretBindings(). No entry.");
      return null;
    }
    const realm = this.secretRealm();
    log.debug("Leaving Credentials.secretBindings().");
    return uuids.map(function (uuid) {
      return 'person|' + realm + '|' + String(uuid).toLowerCase() + '|' +
             String(purpose);
    });
  }

  // The realm a person's secret is sealed in: the ambient one, as
  // `keystore.seal()` chooses it, named as the keystore names a data key's.
  private secretRealm(): string {
    const { log, realms } = this.deps;
    log.debug("Entering Credentials.secretRealm().");
    const id = realms && typeof realms.currentId === 'function'
      ? String(realms.currentId() || '') : '';
    log.debug("Leaving Credentials.secretRealm().");
    return id || 'default';
  }

  // `keystore.seal()`'s options for a person's secret: bound where the
  // directory can name the record.
  private sealOptions(username, purpose) {
    const { log } = this.deps;
    log.debug("Entering Credentials.sealOptions().");
    const bindings = this.secretBindings(username, purpose);
    log.debug("Leaving Credentials.sealOptions().");
    return bindings ? { binding: bindings[0] } : undefined;
  }

  // `keystore.open()`'s options for a person's secret: the record's bindings
  // and its realm, where the directory can name the record.
  private openOptions(username, purpose) {
    const { log } = this.deps;
    log.debug("Entering Credentials.openOptions().");
    const bindings = this.secretBindings(username, purpose);
    log.debug("Leaving Credentials.openOptions().");
    return bindings ? { binding: bindings, realm: this.secretRealm() }
                    : undefined;
  }

  // The attribute. RFC 4519 section 2.41 — the standard name, so an entry this
  // service writes is one an ordinary LDAP client recognises, and one written
  // by an ordinary LDAP client is one this service can read.
  /** The password attribute: RFC 4519's `userPassword`. */
  static readonly PASSWORD_ATTRIBUTE = 'userPassword';

  // ---------------------------------------------------------------------------
  // THE SECURITY KEY, ON THE PERSON'S OWN ENTRY (2026-09-06).
  //
  // **IT WAS AN IN-MEMORY MAP IN `authn.js` AND THAT WAS THE WRONG PLACE.**
  // `webauthnCredentials` is a `realms.map()` keyed by username, which means a
  // key somebody enrolled did not survive a restart, could not be provisioned,
  // could not be seen on any page, and could not be persisted by product mode.
  // For a PASSWORDLESS key that is the whole account: the credential is the
  // only one there is, so losing it on a restart loses the account.
  //
  // So it lives beside `userPassword`, on the entry, in the same store — one
  // object per person carrying everything about how they authenticate.
  //
  // ---------------------------------------------------------------------------
  // **AND FOR FOUR DAYS NOTHING WROTE TO IT (2026-09-06 to 2026-09-10).**
  //
  // The paragraph above describes the design and the design was right. What was
  // missing is that `addKey()` below — the ONLY writer — **had no caller
  // anywhere in this service.** `authn.js` went on setting its own map, so:
  //
  //   * `keysOf()` answered `[]` for everybody, so `mechanismsFor()` reported
  //     `mfaKeys: 0, primaryKeys: 0` for everybody, for ever;
  //   * `mfaRequired` could never become true from a key, so one enrolled at
  //     the sign-in screen was **never demanded again** — the next sign-in had
  //     the checkbox unticked and a password alone was accepted;
  //   * `GET /authn/webauthn`'s gate (*does this person hold an `mfa` key?*)
  //     refused everybody;
  //   * `/portal/keys` could list and remove keys that could not exist, and
  //     `/portal/activate`'s *a security key instead of a password* spent the
  //     activation link, said "your account is ready" and enrolled nothing.
  //
  // **THE WHOLE ROLE MODEL BELOW WAS THEREFORE UNREACHABLE**, which is worth
  // saying at the top of the thing it describes: `ROLES`, the last-way-in
  // refusal, the per-person cap and `webauthn.primaryAllowed` were all correct
  // and all decided nothing, because the state they decide about could not be
  // created. A store with no writer looks exactly like a store nobody uses.
  //
  // `authn/authn.ts` writes here now — its own header carries the argument —
  // and `tests/protocol/sts_webauthn_second_factor.js` drives a real ceremony
  // and reads the key back out of `GET /admin-api/users`, which is the
  // assertion that would have caught it.
  //
  // **THE VALUE IS JSON AND THE ATTRIBUTE IS MULTI-VALUED**, because a person
  // may hold several keys (a laptop and a phone, which is the ordinary case and
  // the reason WebAuthn has a credential id at all). None carries a role
  // (#1135, below).
  //
  // **THE PUBLIC KEY IS NOT A SECRET AND IS NOT HASHED**, which is the one
  // place this file departs from what it does with a password. A WebAuthn
  // public key is published by design — the whole point of the scheme is that
  // the verifier holds something useless to an attacker — so hashing it would
  // make it unusable for the only thing it is for. What must never be stored is
  // a PASSWORD, and this is not one.
  /** The attribute that holds a person's security keys. */
  static readonly WEBAUTHN_ATTRIBUTE = 'stsWebauthnCredential';

  // THE ANDROID MARKER (#615): the credential id of every key on the entry
  // whose trusted `android-key` attestation kept its chain's serials — the
  // keys the Android attestation recheck asks about. DERIVED, never written
  // by hand: `ldap_server.js` recomputes it from `androidMarkerOf()` on every
  // write of `stsWebauthnCredential`, so a removal and an untrusting take it
  // off as surely as a registration puts it on. It exists so that the
  // recheck's question is "who holds this attribute" — one statement against
  // the store's `attr_names` index — rather than "read everybody's keys".
  /** The derived attribute naming a person's Android-attested keys. */
  static readonly ANDROID_MARKER_ATTRIBUTE = 'stsAndroidAttestedCredential';

  // WHAT A KEY IS FOR: NOTHING THE KEY SAYS (#1135, rcbj's decision). Until
  // then every key carried a ROLE, `primary` (it signed somebody in on its
  // own) or `mfa` (a second factor beside a password), the person chose it at
  // every enrolment, and the sign-in offered a step only the keys of its role.
  // That was one question too many for a person registering a passkey, and it
  // kept one key from serving both purposes. Now a key has no role: every key
  // a person holds may sign them in passwordless and may be their second
  // factor, as the REALM allows — `webauthnPolicy.useAllowed()`, which reads
  // `webauthn.primaryAllowed`, `webauthn.mfaAllowed` and the authentication
  // policy at the sign-in. A row stored with a `role` keeps it on disk until
  // it is next rewritten, and nothing reads it (`keysFromValues()` drops it).
  //
  // What a role still names is a USE — the step a key answers in one
  // ceremony, `primary` or `mfa` — and that is a fact of the ceremony,
  // recorded on its row (`webauthnCeremonies`), never of the key.
  /** The two uses a key may answer: `primary` (passwordless) and `mfa`. */
  static readonly USES = ['primary', 'mfa'];

  // THE RESERVED REFUSAL, honoured in BOTH modes. See the header.
  /** The password refused in both modes: `invalid`. */
  static readonly RESERVED_REFUSAL = 'invalid';

  private directory = null;

  // The realms whose bootstrap password file this process wrote. Each realm
  // has a file of its own (#1969), so this guards only a second bootstrap of
  // the SAME realm in one start, which must not delete the copy it just made.
  private bootstrapPasswordWritten = new Set<string>();

  /**
   * Fills the directory slot. Refused whole unless it carries at least
   * `readPassword` and `writePassword`; every other hook is checked where it
   * is used.
   *
   * @param hooks - the directory's credential functions
   * @returns true when installed, false when refused
   */
  setDirectory(hooks) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.setDirectory().');
    // The two the verifier cannot work without. The security-key and activation
    // functions are checked WHERE THEY ARE USED rather than here, so an older
    // `ldap_server.js` that offers only the password pair still gives a working
    // password sign-in instead of refusing the whole slot — which is the
    // difference between a version skew and an outage. `readTotp` and
    // `writeTotp` are NOT on this list, for the reason the comment above gives
    // about the security-key functions: they are checked where they are used,
    // so an older `ldap_server.js` that knows nothing about authenticator apps
    // still gives a working password sign-in rather than having the whole slot
    // refused.
    const needed = ['readPassword', 'writePassword'];
    const missing = needed.filter((name) => {
      return !hooks || typeof hooks[name] !== 'function';
    });
    if (missing.length) {
      log.error(errorCodes.tag('STS-AUTHN-0047') +
                'credentials: setDirectory() was given something without ' +
                missing.join(', ') + ', so it was refused whole. Half of it ' +
                'would be a service that can check a password and never set ' +
                'one — which in product mode is a deployment nobody can sign ' +
                'in to.');
      log.debug('Leaving Credentials.setDirectory(). Refused.');
      return false;
    }
    this.directory = hooks;
    log.debug('Leaving Credentials.setDirectory(). Credentials are backed ' +
              'by the directory.');
    return true;
  }

  /**
   * The directory hooks the slot holds, so a test that wraps one function
   * can put that same function back. Nothing in the service calls this:
   * the slot is filled once, at the directory's require.
   *
   * @returns the hooks, or null when none are installed
   */
  directoryInstalled() {
    const { log } = this.deps;
    log.debug("Entering Credentials.directoryInstalled().");
    log.debug("Leaving Credentials.directoryInstalled().");
    return this.directory;
  }

  // ---------------------------------------------------------------------------
  // THE POPULATION HOOKS (#352, 2026-09-29): two more functions of the SAME
  // directory, offered after `setDirectory()` rather than inside it.
  //
  //   * `credentialCensus(names)` — for each name, the RAW values of the
  //     credential attributes this file reads, off the entry it names; see
  //     `factorCensus()` for what it replaced and why it is raw. And
  //     `credentialCensusAsync(names)` (#621), the same answer with the
  //     store read asynchronously, for `factorCensusAsync()`.
  //   * `applicationMatcher()` — a function that says whether a key names an
  //     application registered in this realm, built from one listing, for the
  //     people list's *an application is not a person* rule.
  //   * `personCount()` and `personNamesUpTo(limit)` (#610) — how many people
  //     the realm defines, COUNTED (the store's `count(*)` in a windowed
  //     process), and the first `limit` names with whether there were more,
  //     so the roster neither lists everybody to cap the list nor reports
  //     the length of a capped list as the size of the directory.
  //     `personCountAsync()` (#798) is that count for a caller that can wait.
  //
  // **THEY ARE REMEMBERED AGAINST THE DIRECTORY THEY CAME WITH.** A test that
  // installs a stub directory with `setDirectory()` and no census must not be
  // answered by the real directory's census about people the stub holds — so
  // the hooks are used only while `this.directory` is the object they were
  // offered beside, and otherwise the old one-name-at-a-time path answers.
  // Checked where they are used, like every other optional hook here.
  // ---------------------------------------------------------------------------
  private directoryExtras = null;

  /**
   * Adds the population hooks to the directory slot already filled.
   *
   * @param hooks - `credentialCensus`, `applicationMatcher`, `personCount`,
   *   `personCountAsync` and `personNamesUpTo`
   * @returns true when added, false when no directory is installed
   */
  addDirectoryHooks(hooks) {
    const { log } = this.deps;
    log.debug('Entering Credentials.addDirectoryHooks().');
    if (!this.directory || !hooks) {
      log.debug('Leaving Credentials.addDirectoryHooks(). No directory.');
      return false;
    }
    this.directoryExtras = { forDirectory: this.directory, hooks: hooks };
    log.debug('Leaving Credentials.addDirectoryHooks().');
    return true;
  }

  // The population hook named, or null where it is absent or was offered
  // beside a different directory than the one installed now.
  private directoryHook(name) {
    const { log } = this.deps;
    log.debug('Entering Credentials.directoryHook(). ' + name);
    const extras = this.directoryExtras;
    const hook = extras && extras.forDirectory === this.directory &&
                 typeof extras.hooks[name] === 'function'
      ? extras.hooks[name] : null;
    log.debug('Leaving Credentials.directoryHook(). ' + !!hook);
    return hook;
  }

  // Is there a store at all? Read by the console and by the mode report, which
  // say so rather than letting somebody switch to product mode and discover at
  // the sign-in screen that nothing can be verified.
  /**
   * Says whether there is a store at all.
   *
   * @returns true when the directory slot is filled
   */
  storable() {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.storable().");
    log.debug("Leaving Credentials.storable().");
    return !!directory;
  }

  // ---------------------------------------------------------------------------
  // THE PASSWORD OBSERVER (2026-09-12): THE ONE MOMENT A PLAINTEXT PASSWORD IS
  // IN HAND, OFFERED TO WHOEVER NEEDS TO DERIVE SOMETHING FROM IT.
  //
  // A product-mode KDC needs a person's Kerberos long-term keys, and those are
  // derived from the PASSWORD — RFC 3961 string-to-key over the plaintext and a
  // salt. What this file stores is a scrypt hash, and no key can be derived
  // from a hash. So the keys have to be made at the two moments this file holds
  // the plaintext: when `setPassword()` has written one, and when `verify()` or
  // `verifyAsync()` has just confirmed one. Those are exactly the two places
  // the observer is called, and nowhere else.
  //
  // **AN INVERTED HOOK, AND RULE 3e's TEST IS PASSED ON A LAYERING CLAUSE AS
  // WELL AS THE USUAL TWO.** The filler is `kerberos/krb5_person_keys.ts`. A
  // require from here to it would be `common/` reaching into `kerberos/`, which
  // `common/CLAUDE.md` names as the layering inversion this directory's entry
  // test exists to prevent; it would also drag the principal database and the
  // Kerberos codec into every process that verifies a password (the parent
  // project's in-process jobs, `npm test`); and that module requires THIS file,
  // so the require would close a cycle. Nothing here knows what Kerberos is.
  //
  // **ONE FUNCTION, AND IT MAY NOT KEEP THE PASSWORD.** It is handed the
  // plaintext synchronously and must not retain it past the work it starts —
  // which for Kerberos is one asynchronous derivation. The call is WRAPPED: an
  // observer that throws is logged and the set or the verification it was
  // observing answers exactly what it would have answered without it. A
  // password change or a sign-in that failed because a key could not be derived
  // is the one outcome this hook must never cause.
  //
  // It is called only with a password this file has VERIFIED or WRITTEN — never
  // on a development-mode verification, which checked nothing, and never on a
  // refusal.
  // ---------------------------------------------------------------------------
  private passwordObserver = null;

  /**
   * Installs or clears the observer told of a password this file has just
   * verified or written, which derives the person's Kerberos keys.
   *
   * The observer may not keep the password, and one that throws is logged
   * without changing the answer.
   * @param fn - the observer, or null to clear it
   * @returns true when installed or cleared, false when refused
   */
  setPasswordObserver(fn) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.setPasswordObserver().');
    if (fn !== null && typeof fn !== 'function') {
      log.error(errorCodes.tag('STS-AUTHN-0047') +
                'credentials: setPasswordObserver() was given something that ' +
                'is not a function, so it was refused.');
      log.debug('Leaving Credentials.setPasswordObserver(). Refused.');
      return false;
    }
    this.passwordObserver = fn;
    log.debug('Leaving Credentials.setPasswordObserver(). ' +
              (fn ? 'Installed.' : 'Cleared.'));
    return true;
  }

  // A password WRITTEN BY A DOOR THAT DOES NOT GO THROUGH setPassword() — the
  // LDAP add and modify handlers, which ask `preparePassword()` for the hash
  // and commit it into an atomic working copy of their own. Without this, a
  // password changed over the socket derived no Kerberos keys until the next
  // verified sign-in, and the old keys were refused in between. Called by the
  // handler AFTER it has committed, for setPassword()'s reason.
  /**
   * Tells the password observer of a password written by a door that does
   * not go through `setPassword()`: the LDAP add and modify handlers, after
   * they commit.
   *
   * @param name - the person
   * @param password - the plaintext just written
   */
  passwordWritten(name, password) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.passwordWritten().");
    // The hash is read back rather than handed in: the handler committed it
    // a line ago with no await between, so this is the one it wrote.
    let hash = null;
    try {
      hash = directory && directory.readPassword(name) || null;
    } catch (e) {
      log.debug('Caught in Credentials.passwordWritten(): ' +
                ((e && e.message) || e));
      // No hash to bind the derivation to; the observer then derives as it
      // did before the hash was passed, which is the old behaviour.
    }
    this.notifyPassword(name, password, 'set', hash);
    log.debug("Leaving Credentials.passwordWritten().");
  }

  // `hash` is the stored value this plaintext was VERIFIED against or has
  // just been WRITTEN as. An observer that works asynchronously must bind
  // its result to it, not to whatever the entry holds when it gets round to
  // the work: a derivation queued for the old password and started after a
  // reset landed would otherwise stamp the old password's keys as the new
  // one's (seen on the cluster stack, 2026-09-24 — sts_kerberos_keytab).
  //
  // WHO ACTED, AND WHEN (#2236). What the observer derives is a CONSEQUENCE
  // of this act, and the Kerberos keys' own credential-change carries the
  // act's initiating entity and instant rather than its own: they were
  // derived after it, asynchronously, and a `system` change dated after a
  // sign-in revoked the console token the person had just been issued (the
  // hosted surfaces act on every change not the person's own). A
  // verification is always the person's own password, so `user`; a set says
  // who made it where its caller knows (`setPassword()`'s
  // `opts.initiatingEntity`), and nothing where it does not.
  private notifyPassword(name, password, event, hash?, retainPreviousMs?,
                         previousHash?, initiatingEntity?) {
    const { log } = this.deps;
    log.debug("Entering Credentials.notifyPassword().");
    if (!this.passwordObserver || !name || !password) {
      log.debug("Leaving Credentials.notifyPassword().");
      return;
    }
    const initiator = initiatingEntity
      ? String(initiatingEntity) : (event === 'set' ? '' : 'user');
    try {
      // `retainPreviousMs` (#221): a service account's rotation overlap, for
      // which the KDC holds the retired key version at least as long.
      this.passwordObserver(name, String(password),
                            { event: event, hash: hash || null,
                              retainPreviousMs: Number(retainPreviousMs) ||
                                                0,
                              previousHash: previousHash || null,
                              initiatingEntity: initiator,
                              atMs: Date.now() });
    } catch (e) {
      // Swallowed with a reason: see the header. What is lost is whatever the
      // observer derives, and the log says so; the credential act it observed
      // has already happened and must answer as though nothing was watching.
      log.warn('credentials: the password observer threw while observing a ' +
               event + ' for ' + name + ', and the ' + event +
               ' is unaffected: ' +
               e.message);
    }
    log.debug("Leaving Credentials.notifyPassword().");
  }

  // ---------------------------------------------------------------------------
  // THE VERIFICATION. One answer, always with a REASON, because the caller is a
  // sign-in screen that has to say something and "no" on its own sends people
  // to debug the wrong half.
  //
  // The reason is for the LOG and for the console, and deliberately NOT for the
  // response body at a protocol endpoint: telling a caller "that person exists
  // but the password is wrong" is the account-enumeration answer, and every
  // door here already answers with its own protocol's single failure.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // VERIFICATION IS TWO FUNCTIONS AND A DERIVATION BETWEEN THEM, and the split
  // is what lets `verify()` and `verifyAsync()` be one policy with two doors.
  //
  // EVERYTHING that can be decided without computing scrypt is decided in
  // `verifyPrepare()` — the reserved refusal, development mode, a missing name,
  // a missing store, a store that threw, nobody by that name, a stored form
  // this service did not write. Those are the overwhelming majority of refusals
  // and none of them NEEDS a derivation — though since #2136 the ones that
  // would otherwise tell a guesser an account exists PAY for one anyway
  // (`decoy`; `spendDecoy()` below). What comes back is either a finished
  // answer or the stored value to compare against, and the two doors differ
  // only in which process runs the comparison.
  //
  // The alternative — an async door with its own copy of those seven refusals —
  // is the shape this file exists to avoid: `verify()` is the one place a
  // presented password is checked, and two copies of "when do we say no" would
  // eventually say it in two different sets of circumstances.
  // ---------------------------------------------------------------------------
  private verifyPrepare(username, password, opts) {
    const { log, crypto, mode, errorCodes } = this.deps;
    const { RESERVED_REFUSAL, PASSWORD_ATTRIBUTE } = Credentials;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.verifyPrepare().");
    const name = String(username == null ? '' : username).trim();
    log.debug('Entering Credentials.verifyPrepare(). username=' + name);
    const via = (opts && opts.via) || 'unstated';

    // BOTH MODES. A mock that cannot be made to say no is not a test fixture.
    if (String(password) === RESERVED_REFUSAL) {
      log.debug('Leaving Credentials.verifyPrepare(). The reserved refusal ' +
                'password was presented.');
      return { done: coded('STS-AUTHN-0048',
                           { ok: false, reason: 'reserved-refusal',
               detail: 'the password "' + RESERVED_REFUSAL + '" is reserved ' +
                       'and is refused in every mode, so that a client can ' +
                       'be tested against a refusal without anything being ' +
                       'configured' }) };
    }

    // BOTH MODES, AND BEFORE THE DEVELOPMENT-MODE PASS (2026-09-17): a
    // disabled account is an administrator's act, not a credential check, so a
    // mode that checks no password still refuses it — at the sign-in screen,
    // an LDAP bind, the password grant, a UsernameToken, SCIM, SSF and EST
    // Basic, and the portal's password change, which are every door that
    // comes through here.
    if (name && this.accountDisabled(name)) {
      log.info('credentials: ' + name + ' is disabled and was refused (via ' +
               via + ').');
      log.debug('Leaving Credentials.verifyPrepare(). Disabled.');
      // #2136: in a mode that compares passwords, the refusal costs what a
      // wrong password does, so its timing does not say the name exists.
      return { name: name, decoy: mode.verifiesCredentials(),
               done: this.disabledRefusal(name, via) };
    }

    // A REGISTRATION STATUS THAT BLOCKS (#1395), beside the disability
    // test and not inside it. The public failure is the disabled door's:
    // the screen still says authentication failed. The code on the verdict
    // is STS-SREG-0014, which the door copies onto its audit row. This
    // file does not require audit.js (the header above error_codes).
    if (name && RegistrationGate.blocks(name)) {
      log.info(errorCodes.tag('STS-SREG-0014') + 'credentials: ' + name +
               ' has a registration status that blocks authentication ' +
               'and was refused (via ' + via + ').');
      log.debug('Leaving Credentials.verifyPrepare(). Registration ' +
                'status.');
      return { name: name, decoy: mode.verifiesCredentials(),
               done: coded('STS-SREG-0014', { ok: false,
                 reason: 'account-disabled',
                 detail: 'the account "' + name + '" has a registration ' +
                         'status that blocks authentication, so it is ' +
                         'refused at ' + (via || 'every door') +
                         ' until that status allows it' }) };
    }

    // A SERVICE ACCOUNT AT A DOOR ITS POLICY DOES NOT OPEN (#221), in BOTH
    // MODES and before the development-mode pass, for the disabled account's
    // reason: it is the realm's policy about the account, not a check of the
    // password — and so it is asked before the password is, which tells a
    // guesser nothing.
    const accountRefused = name ? this.serviceAccountDoorRefusal(name, opts)
                                : null;
    if (accountRefused) {
      log.debug('Leaving Credentials.verifyPrepare(). A service account at ' +
                'a door its policy closes.');
      return { name: name, decoy: mode.verifiesCredentials(),
               done: accountRefused };
    }

    if (!mode.verifiesCredentials()) {
      log.debug('Leaving Credentials.verifyPrepare(). Development mode: ' +
                'nothing is checked.');
      return { done: { ok: true, reason: 'development-mode',
               detail: 'development mode checks no password in any protocol; ' +
                       'what was proved is that somebody typed a name' } };
    }

    if (!name) {
      log.debug('Leaving Credentials.verifyPrepare(). No username.');
      return { done: coded('STS-AUTHN-0049', { ok: false, reason: 'no-username',
               detail: 'no username was presented' }) };
    }
    if (!directory) {
      // FAIL CLOSED, and this is the one place in this file where that matters.
      // Product mode with no store is a misconfiguration, and the permissive
      // answer to a misconfigured gate is how a service ends up authenticating
      // everybody while reporting that it authenticates nobody.
      log.error(errorCodes.tag('STS-AUTHN-0050') +
                'credentials: product mode is in force and no credential ' +
                'store is installed, so every verification is REFUSED. ' +
                'ldap_server.js fills setDirectory() at require time; a ' +
                'process without it cannot verify anybody.');
      log.debug('Leaving Credentials.verifyPrepare(). No store.');
      return { done: coded('STS-AUTHN-0050', { ok: false, reason: 'no-store',
               detail: 'product mode is in force and no credential store is ' +
                       'installed, so nothing can be verified' }) };
    }

    let stored = '';
    try {
      stored = directory.readPassword(name) || '';
    } catch (e) {
      // A store that threw. Refused rather than passed, for the reason above,
      // and logged because it is a fault rather than a wrong password.
      log.error(errorCodes.tag('STS-AUTHN-0051') +
                'credentials: reading the stored password for ' + name +
                ' threw and the verification is being REFUSED: ' + e.message);
      log.debug('Leaving Credentials.verifyPrepare(). The store threw.');
      return { done: coded('STS-AUTHN-0051', { ok: false, reason: 'store-error',
               detail: 'the credential store could not be read' }) };
    }

    if (!stored) {
      log.debug('Leaving Credentials.verifyPrepare(). Nobody by that name ' +
                'holds a password.');
      // `name` rides beside the refusal: a person with no password may still
      // hold an app password, and `verify()` asks about that first (#101).
      // `decoy` (#2136): THE ACCOUNT-EXISTENCE TIMING. This refusal used to
      // cost nothing where a wrong password costs a derivation, so the
      // response time named the accounts that exist. Both doors now verify
      // the presented password against `crypto.decoyPasswordHash()` and
      // discard the result; the refusal and its reason are unchanged.
      return { name: name, via: via, decoy: true,
               done: coded('STS-AUTHN-0052', { ok: false,
               reason: 'no-credential',
               detail: 'no ' + PASSWORD_ATTRIBUTE + ' is set for "' + name +
                       '". In product mode a person with no stored ' +
                       'credential cannot sign in — set one from ' +
                       '/admin/users, POST /admin-api/users/set-password, ' +
                       'SCIM, or an LDAP modify' }) };
    }

    if (!crypto.isHashedSecret(stored)) {
      // A value some other client wrote — RFC 4519 permits several forms and
      // plaintext is one of them. REFUSED rather than compared: comparing would
      // mean this service accepting a credential form it does not control, and
      // silently accepting a plaintext password is how a store ends up full of
      // them.
      log.warn('credentials: ' + name + ' holds a ' + PASSWORD_ATTRIBUTE +
               ' that this service did not write and cannot read. It is ' +
               'being REFUSED rather than compared as plaintext.');
      log.debug('Leaving Credentials.verifyPrepare(). Unreadable stored form.');
      return { name: name, via: via, decoy: true,
               done: coded('STS-AUTHN-0053',
                           { ok: false, reason: 'unreadable-credential',
               detail: 'the stored ' + PASSWORD_ATTRIBUTE + ' is not in the ' +
                       'form this service writes, so it cannot be ' +
                       'verified' }) };
    }

    log.debug('Leaving Credentials.verifyPrepare(). A comparison is needed.');
    return { stored: stored, name: name, via: via };
  }

  // ---------------------------------------------------------------------------
  // THE DECOY DERIVATION (#2136, ASVS 5.0.0 6.3.8 and 11.2.4). A refusal
  // `verifyPrepare()` decided without a comparison — nobody by that name, a
  // stored value this service cannot read, a disabled account, a service
  // account at a door its policy closes — still costs one derivation: the
  // presented password verified against `crypto.decoyPasswordHash()` at the
  // hash spec the person's password policy would write, and the result
  // DISCARDED. Without it the response time said which accounts exist,
  // whatever the response said. Only in a mode that compares passwords
  // (`verifyPrepare()` sets `decoy` there and nowhere else): development
  // compares none, so every answer there is equally cheap already.
  //
  // It never throws and never changes the answer: a spec that cannot be
  // read falls back to the default one, and a hash that cannot be made is
  // logged and skipped, because a refusal that failed to cost enough is
  // still the right refusal.
  // ---------------------------------------------------------------------------
  private decoyHash(name) {
    const { log, crypto, passwordPolicy } = this.deps;
    log.debug('Entering Credentials.decoyHash().');
    let spec = null;
    try {
      spec = passwordPolicy.hashSpec(passwordPolicy.profileFor(name));
    } catch (e) {
      log.debug('Caught in Credentials.decoyHash(): ' +
                ((e && e.message) || e));
      spec = null;
    }
    let hash = '';
    try {
      hash = crypto.decoyPasswordHash(spec);
    } catch (e) {
      log.debug('Caught in Credentials.decoyHash(): ' +
                ((e && e.message) || e));
      log.warn('credentials: no decoy password hash could be made, so a ' +
               'refusal that needed no comparison costs less than a wrong ' +
               'password this time: ' + ((e && e.message) || e));
      hash = '';
    }
    log.debug('Leaving Credentials.decoyHash().');
    return hash;
  }

  // On this thread, as `verify()` runs its comparison.
  private spendDecoy(name, password) {
    const { log, crypto } = this.deps;
    log.debug('Entering Credentials.spendDecoy().');
    const hash = this.decoyHash(name);
    if (hash) {
      crypto.verifySecret(String(password == null ? '' : password), hash);
    }
    log.debug('Leaving Credentials.spendDecoy().');
  }

  // On libuv's thread pool, as `verifyAsync()` runs its comparison. Never
  // rejects: `verifySecretAsync()` does not either.
  private spendDecoyAsync(name, password) {
    const { log, crypto } = this.deps;
    log.debug('Entering Credentials.spendDecoyAsync().');
    const hash = this.decoyHash(name);
    if (!hash) {
      log.debug('Leaving Credentials.spendDecoyAsync(). No decoy.');
      return Promise.resolve(false);
    }
    log.debug('Leaving Credentials.spendDecoyAsync(). On libuv.');
    return crypto.verifySecretAsync(String(password == null ? '' : password),
                                    hash)
      .then(() => {
        return false;
      }, (e) => {
        log.debug('Caught in Credentials.spendDecoyAsync(): ' +
                  ((e && e.message) || e));
        return false;
      });
  }

  // The answer, once the comparison has been made in whichever process made it.
  // ---------------------------------------------------------------------------
  // A SERVICE ACCOUNT AND THE DOOR IT CAME THROUGH (#221). The door is what
  // the caller declared: `door` for the password-only doors (`ldap`,
  // `wstrust`, `scim`, `ssf`, `est`) and the password grant (`ropc`), and a
  // `secondFactor` exemption for a BROWSER — the sign-in screen and its
  // password-factor step say `asked-next`, the portal says `session-held`.
  // A caller that declares NOTHING is refused for a service account: refuse
  // by default, `secondFactorRefusal()`'s rule, so a door added tomorrow
  // that says nothing is not a way round the policy. The answer is a wrong
  // password's, with the code beside it.
  // ---------------------------------------------------------------------------
  private serviceAccountDoorOf(opts) {
    const { log } = this.deps;
    log.debug('Entering Credentials.serviceAccountDoorOf().');
    const options = opts || {};
    const door = options.secondFactor === 'asked-next' ||
                 options.secondFactor === 'session-held'
      ? 'browser' : String(options.door || '');
    log.debug('Leaving Credentials.serviceAccountDoorOf(). ' + door);
    return door;
  }

  /**
   * Says whether a service account's policy closes a door to it.
   *
   * @param username - the account (any key the directory locates)
   * @param door - `browser`, a password door's id, or `kerberos`
   * @returns true when the name is a service account and ITS
   *   service-account policy (#1240: the profile it names, else `default`)
   *   does not open that door
   */
  serviceAccountRefusesDoor(username, door) {
    const { log, serviceAccounts, serviceAccountPolicy } = this.deps;
    log.debug('Entering Credentials.serviceAccountRefusesDoor(). ' + door);
    const name = String(username == null ? '' : username).trim();
    if (!name || !serviceAccounts.isServiceAccountName(name)) {
      log.debug('Leaving Credentials.serviceAccountRefusesDoor(). Not one.');
      return false;
    }
    const out = !serviceAccountPolicy.allowsDoor(String(door || ''),
      serviceAccountPolicy.profileFor(name));
    log.debug('Leaving Credentials.serviceAccountRefusesDoor(). ' + out);
    return out;
  }

  private serviceAccountDoorRefusal(name, opts) {
    const { log } = this.deps;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.serviceAccountDoorRefusal().');
    const door = this.serviceAccountDoorOf(opts);
    if (!this.serviceAccountRefusesDoor(name, door)) {
      log.debug('Leaving Credentials.serviceAccountDoorRefusal(). Open.');
      return null;
    }
    const via = (opts && opts.via) || 'unstated';
    const browser = door === 'browser';
    log.info('credentials: ' + name + ' is a SERVICE ACCOUNT and was refused ' +
             'at ' + via + ': this realm\'s service-account policy ' +
             (browser ? 'refuses it every browser sign-in'
                      : (door ? 'does not open the "' + door + '" door to it'
                              : 'opens no door that says nothing of itself')) +
             '.');
    log.debug('Leaving Credentials.serviceAccountDoorRefusal(). Refused.');
    return coded(browser ? 'STS-SVCACCT-0010' : 'STS-SVCACCT-0011',
      { ok: false, reason: 'service-account-door',
        detail: name + ' is a service account, and this realm\'s ' +
                'service-account policy does not let it in at ' + via +
                ' (Directory → Policies)' });
  }

  // The previous password's hash while a rotation's overlap lasts, or ''.
  private previousPasswordHash(name) {
    const { log, serviceAccounts } = this.deps;
    log.debug('Entering Credentials.previousPasswordHash().');
    let out = '';
    try {
      const held = name ? serviceAccounts.previousPassword(name) : null;
      out = held ? held.hash : '';
    } catch (e) {
      log.debug('Caught in Credentials.previousPasswordHash(): ' +
                ((e && e.message) || e));
      out = '';
    }
    log.debug('Leaving Credentials.previousPasswordHash(). ' + !!out);
    return out;
  }

  // A match on the previous password is logged: it is the signal that a
  // consumer has not picked the new one up yet.
  private notePrevious(name, via, matched) {
    const { log } = this.deps;
    log.debug('Entering Credentials.notePrevious().');
    if (matched) {
      log.info('credentials: ' + name + ' presented its PREVIOUS password at ' +
               (via || 'unstated') + ', inside the rotation\'s overlap; ' +
               'accepted. Whatever sent it has not read the new one yet.');
    }
    log.debug('Leaving Credentials.notePrevious(). ' + !!matched);
    return !!matched;
  }

  private verifyFinish(ok, name, via) {
    const { log } = this.deps;
    const { PASSWORD_ATTRIBUTE } = Credentials;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.verifyFinish(). ' +
              (ok ? 'It matches.' : 'It does not.'));
    if (!ok) {
      // At INFO rather than WARN: a wrong password is an ordinary event and a
      // log that treats it as a fault is a log nobody reads.
      log.info('credentials: ' + name + ' presented a password that does not ' +
               'match (via ' + via + ').');
    }
    log.debug('Leaving Credentials.verifyFinish().');
    return ok
      ? { ok: true, reason: 'verified',
          detail: 'the presented password matched the stored ' +
                  PASSWORD_ATTRIBUTE }
      : coded('STS-AUTHN-0054', { ok: false, reason: 'wrong-password',
          detail: 'the presented password does not match' });
  }

  // ---------------------------------------------------------------------------
  // A PASSWORD THAT MUST BE CHANGED BEFORE IT IS USED (2026-09-13).
  //
  // `pwdReset: TRUE` on the person's entry —
  // draft-behera-ldap-password-policy's name for exactly this — says the
  // password in force was not chosen by the person, and the bootstrap
  // administrator is created with it: in product mode its first password is the
  // generated one printed in the log.
  //
  // **THE SIGN-IN SCREEN IS THE ONE DOOR THAT CAN ASK FOR A NEW ONE**, so it
  // passes `allowPasswordReset: true`, checks `passwordResetRequired()` itself
  // and draws the change step (`authn/authn.ts`). Every other door that takes a
  // password — an LDAP bind, the OAuth password grant, a WS-Trust
  // UsernameToken, SCIM and EST Basic — has nowhere to put that question, so in
  // product mode a VERIFIED password flagged this way is refused there, and the
  // log says why. Otherwise the log's password would go on working at those
  // doors forever without ever being changed.
  //
  // **DEVELOPMENT MODE CHECKS NO PASSWORD AT THOSE DOORS**, so there is nothing
  // there to refuse; the sign-in screen still forces the change in both modes.
  // ---------------------------------------------------------------------------
  /**
   * Says whether the person's password must be changed before it is used
   * (`pwdReset: TRUE`).
   *
   * @param username - the person
   * @returns true when a change is required
   */
  passwordResetRequired(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.passwordResetRequired().');
    const name = String(username == null ? '' : username).trim();
    if (!name || !directory ||
        typeof directory.readPasswordReset !== 'function') {
      log.debug('Leaving Credentials.passwordResetRequired(). Nothing to ask.');
      return false;
    }
    let flagged = false;
    try {
      flagged = !!directory.readPasswordReset(name);
    } catch (e) {
      log.debug('Caught in Credentials.passwordResetRequired(): ' +
                ((e && e.message) || e));
      flagged = false;
    }
    log.debug('Leaving Credentials.passwordResetRequired(). ' + flagged);
    return flagged;
  }

  /**
   * Sets or clears `pwdReset` on the person's entry.
   *
   * @param username - the person
   * @param required - whether the password must be changed
   * @returns what the directory write answered, or false with no store
   */
  setPasswordResetRequired(username, required) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.setPasswordResetRequired(). required=' +
              !!required);
    const name = String(username == null ? '' : username).trim();
    if (!name || !directory ||
        typeof directory.writePasswordReset !== 'function') {
      log.debug('Leaving Credentials.setPasswordResetRequired(). No store.');
      return false;
    }
    let written = false;
    try {
      written = !!directory.writePasswordReset(name, !!required);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0143') + 'credentials: pwdReset ' +
                'for ' + name + ' could not be written: ' + e.message);
      written = false;
    }
    log.debug('Leaving Credentials.setPasswordResetRequired(). written=' +
              written);
    return written;
  }

  // The refusal a non-interactive door gets for a verified password that must
  // be changed first. Null where the answer stands as it is.
  private resetRefusal(answer, name, opts) {
    const { log } = this.deps;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.resetRefusal().');
    if (!answer || !answer.ok || answer.reason !== 'verified' ||
        (opts && opts.allowPasswordReset === true) ||
        !this.passwordResetRequired(name)) {
      log.debug('Leaving Credentials.resetRefusal(). The answer stands.');
      return null;
    }
    log.info('credentials: ' + name + ' presented the right password, and it ' +
             'must be changed at the sign-in screen before it can be used ' +
             'here (via ' + ((opts && opts.via) || 'unstated') + ').');
    log.debug('Leaving Credentials.resetRefusal(). Refused.');
    return coded('STS-AUTHN-0142', { ok: false,
      reason: 'password-reset-required',
      detail: 'the password is right and must be changed first: pwdReset is ' +
              'TRUE on this entry, so sign in at the sign-in screen, which ' +
              'asks for a new one' });
  }

  // ---------------------------------------------------------------------------
  // A REFUSED PASSWORD IS RECORDED FOR RISK SCORING (#62 P1, 2026-09-22), from
  // here because every password door in this service meets here — see
  // `risk/risk_failures.ts`. Not awaited and never throws: the record is
  // evidence about the refusal, and must not be the reason it is late.
  //
  // Two refusals are NOT a failure of the person's and are left out: the
  // store could not be asked (`no-store`, `store-error`) — the service
  // failed, nobody guessed wrong — and `password-reset-required`, where the
  // password was RIGHT. Required LAZILY, because this file loads long before
  // the composition root builds the risk modules.
  // ---------------------------------------------------------------------------
  private noteRefusal(username, opts, answer) {
    const { log } = this.deps;
    log.debug('Entering Credentials.noteRefusal().');
    const reason = String((answer && answer.reason) || '');
    if (!answer || answer.ok || reason === 'no-store' ||
        reason === 'store-error' || reason === 'password-reset-required' ||
        reason === 'service-account-door') {
      log.debug('Leaving Credentials.noteRefusal(). Not a failure to record.');
      return;
    }
    try {
      require('../risk/risk_failures').recordFailure(
        String(username == null ? '' : username),
        (opts && opts.via) || 'unstated',
        errorCodes.codeOf(answer) || 'STS-AUTHN-0054');
    } catch (e) {
      log.debug('Caught in Credentials.noteRefusal(): ' +
                ((e && e.message) || e));
      // The risk modules are not loaded in this process (a test that loads
      // this file alone): nothing to record into, and the refusal stands.
    }
    log.debug('Leaving Credentials.noteRefusal().');
  }

  /**
   * Verifies a presented password, holding the event loop for the scrypt
   * comparison.
   *
   * In development mode any password but the reserved one is accepted
   * unchecked. An app password is tried first where the value has one's
   * shape. A refused password is recorded for risk scoring.
   * @param username - the name as presented
   * @param password - the password
   * @param opts - `via` (the door, for the log and risk), and
   *   `allowPasswordReset` for the sign-in screen
   * @returns `{ ok, reason, … }`; the reason is for the log, never for a
   *   protocol response
   */
  verify(username, password, opts?) {
    const { log, crypto } = this.deps;
    log.debug('Entering Credentials.verify().');
    const ready = this.verifyPrepare(username, password, opts);
    // AN APP PASSWORD FIRST (#101), and only where the presented value has
    // an app password's shape AND names one of this person's by its id —
    // so an ordinary password costs nothing more than it did.
    const candidate = this.appPasswordCandidate(ready, password);
    if (candidate) {
      const matched = this.deps.appPasswords.matchesHash(password,
                                                         candidate.hash);
      const answered = this.appPasswordAnswer(ready, candidate, matched, opts);
      if (answered) {
        this.noteRefusal(username, opts, answered);
        log.debug('Leaving Credentials.verify(). An app password.');
        return answered;
      }
    }
    if (ready.done) {
      if (ready.decoy) {
        this.spendDecoy(ready.name, password);
      }
      this.noteRefusal(username, opts, ready.done);
      log.debug('Leaving Credentials.verify(). Decided without a derivation.');
      return ready.done;
    }
    // A ROTATED SERVICE ACCOUNT'S PREVIOUS PASSWORD (#221), during the
    // overlap only, and only where the current one did not match.
    const previous = this.previousPasswordHash(ready.name);
    const current = crypto.verifySecret(password, ready.stored);
    const byPrevious = !current && !!previous &&
      this.notePrevious(ready.name, ready.via,
                        crypto.verifySecret(password, previous));
    const finished = this.verifyFinish(current || byPrevious, ready.name,
                                       ready.via);
    const answer = this.resetRefusal(finished, ready.name, opts) ||
      this.secondFactorRefusal(finished, ready.name, opts) || finished;
    // The plaintext was just CONFIRMED — see the password observer above —
    // but NEVER the previous one (#221): the observer derives the KDC's
    // keys from what it is handed against the CURRENT hash, and the old
    // password would be stored as the new one's keys.
    if (answer.ok && answer.reason === 'verified' && !byPrevious) {
      this.notifyPassword(ready.name, password, 'verified', ready.stored);
      // #847: the stored hash brought up to the policy's form, on this
      // thread, as everything else this door does.
      this.upgradeHash(ready.name, password, ready.stored);
    }
    this.noteRefusal(username, opts, answer);
    log.debug('Leaving Credentials.verify().');
    return answer;
  }

  // ---------------------------------------------------------------------------
  // THE UPGRADE ON SIGN-IN (2026-10-22, #847).
  //
  // A password that has just VERIFIED against the stored hash is hashed again
  // under the policy and written back when the stored hash is a different
  // algorithm, or the same algorithm at a strictly lower cost (#872). rcbj's
  // decision 4 on #847 still holds for an algorithm change and for a cost
  // that goes up. A same-algorithm hash that is already at least the policy's
  // cost is left, so a stronger stored hash is not rewritten down onto the
  // new default. It is the only way an old hash can move — there is no bulk
  // rehash, because the plaintext exists only at a sign-in. The one-time
  // extra hash of each weaker password is still on this sign-in: the Kerberos
  // keys are re-stamped inside the write, and the new hash has to be the one
  // the caller sees when the promise resolves.
  //
  // Five rules, each a way to get it wrong:
  //
  //   * ONLY A VERIFIED PASSWORD, and only one the CURRENT hash verified —
  //     never development mode's unchecked "yes" (that would replace a
  //     person's hash with whatever was typed) and never a service account's
  //     previous password during its rotation overlap.
  //   * COMPARE AND SET. The write happens only while the entry still holds
  //     the hash that verified, read with no await between it and the
  //     write: a password changed in the meantime in THIS process is never
  //     overwritten by a rehash of the old one. One changed in another
  //     request worker or on another node is not in this process's copy
  //     yet, so the compare is finished by the store (#2503): the write is
  //     guarded on `userPassword` (`guardWrite`, `persistence.js`'s *A
  //     guarded directory write*), and where the stored hash had moved the
  //     upgrade does not hold, the newer password stands here too, and the
  //     Kerberos keys are not re-stamped.
  //   * THE HASH ALONE. `writePassword()` without a history: `pwdHistory` and
  //     `pwdChangedTime` are untouched, because the password did not change.
  //     No credential-change signal and no "your password was changed"
  //     message, for the same reason.
  //   * THE KERBEROS KEYS FOLLOW THE STAMP. They are bound to the stored hash
  //     (`kerberos/krb5_person_keys.ts`), so the observer is told of a
  //     `rehash`, which re-stamps them at the SAME kvno: the password, and so
  //     every key, is the one it was.
  //   * A FAILED UPGRADE NEVER COSTS THE SIGN-IN. A hash or a write that
  //     fails is logged (STS-AUTHN-0409) and the person is signed in as they
  //     would have been; the next verified sign-in tries again. A successful
  //     one is awaited, for the reason above.
  // ---------------------------------------------------------------------------
  private rehashSpecFor(name, stored) {
    const { log, crypto, passwordPolicy } = this.deps;
    log.debug('Entering Credentials.rehashSpecFor().');
    if (!this.directory || typeof this.directory.writePassword !== 'function' ||
        !crypto.isHashedSecret(stored)) {
      log.debug('Leaving Credentials.rehashSpecFor(). Nothing to upgrade.');
      return null;
    }
    const spec = passwordPolicy.hashSpec(passwordPolicy.profileFor(name));
    if (crypto.storedSecretMatchesSpec(stored, spec)) {
      log.debug('Leaving Credentials.rehashSpecFor(). Already in force.');
      return null;
    }
    // Same algorithm and not strictly weaker (#872): left as stored. A
    // different algorithm is weaker here, so it is still upgraded.
    if (!crypto.storedSecretIsWeaker(stored, spec)) {
      log.debug('Leaving Credentials.rehashSpecFor(). Not weaker.');
      return null;
    }
    log.debug('Leaving Credentials.rehashSpecFor(). Out of date.');
    return spec;
  }

  // The compare-and-set write, with no await between the read and the write;
  // answers null when nothing was written, or a promise of whether the store
  // let it stand (#2503) — the Kerberos re-stamp waits for that answer.
  private rehashWrite(name, password, stored, hash): Promise<boolean> | null {
    const { log, crypto, errorCodes } = this.deps;
    log.debug('Entering Credentials.rehashWrite().');
    let decided: Promise<any> | null = null;
    try {
      const now = String(this.directory.readPassword(name) || '');
      if (now !== String(stored)) {
        log.info('credentials: the stored password hash for ' + name +
                 ' changed while it was being upgraded, so the upgrade was ' +
                 'dropped; the newer password stands.');
        log.debug('Leaving Credentials.rehashWrite(). Superseded.');
        return null;
      }
      if (!this.directory.writePassword(name, hash)) {
        log.warn(errorCodes.tag('STS-AUTHN-0409') +
                 'credentials: the upgraded password hash for ' + name +
                 ' could not be written (no entry); the sign-in stands.');
        log.debug('Leaving Credentials.rehashWrite(). Not written.');
        return null;
      }
      // IN THE SAME TURN AS THE WRITE (#2503): the store decides whether
      // the hash compared above was still the stored one everywhere.
      if (typeof this.directory.guardWrite === 'function') {
        decided = this.directory.guardWrite(name, ['userPassword']);
      }
    } catch (e) {
      log.debug('Caught in Credentials.rehashWrite(): ' +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHN-0409') +
                'credentials: writing the upgraded password hash for ' + name +
                ' threw, and the sign-in stands: ' +
                ((e && e.message) || e));
      log.debug('Leaving Credentials.rehashWrite(). The store threw.');
      return null;
    }
    const from = crypto.storedSecretParameters(stored);
    const to = crypto.storedSecretParameters(hash);
    log.debug('Leaving Credentials.rehashWrite(). Written, decided at the ' +
              'commit.');
    return Promise.resolve(decided || { held: true }).then((verdict) => {
      if (!verdict || !verdict.held) {
        log.info('credentials: the upgraded password hash for ' + name +
                 ' did not hold: another process changed the password ' +
                 'while it was being upgraded, and the newer password ' +
                 'stands (#2503).');
        return false;
      }
      log.info('credentials: the stored password hash for ' + name + ' was ' +
               'upgraded at a verified sign-in, from ' +
               (from ? from.algorithm : 'an unknown form') + ' to ' +
               (to ? to.algorithm : 'an unknown form') + ' at the password ' +
               'policy\'s parameters.');
      // THE HASH IT REPLACED GOES WITH IT (2026-10-22, #820): the Kerberos
      // keys were stamped with that one, and are the same keys under the new
      // one, since the password did not change. krb5_person_keys.ts re-stamps
      // them instead of deriving them again.
      this.notifyPassword(name, password, 'rehash', hash, 0, stored);
      return true;
    }, (e) => {
      log.debug('Caught in Credentials.rehashWrite(): ' +
                ((e && e.message) || e));
      return false;
    });
  }

  /**
   * Hashes a just-verified password again under the password policy and
   * writes it back where the stored hash is another algorithm, or the same
   * one at a strictly lower cost (#847, #872). On this thread; never throws.
   *
   * @param name - the person
   * @param password - the password the stored hash just verified
   * @param stored - that stored hash
   * @returns true when a new hash was written
   */
  upgradeHash(name, password, stored) {
    const { log, crypto, errorCodes } = this.deps;
    log.debug('Entering Credentials.upgradeHash().');
    const spec = this.rehashSpecFor(name, stored);
    if (!spec) {
      log.debug('Leaving Credentials.upgradeHash(). Nothing to do.');
      return false;
    }
    let hash;
    try {
      hash = crypto.hashPassword(password, spec);
    } catch (e) {
      log.debug('Caught in Credentials.upgradeHash(): ' +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-AUTHN-0409') +
               'credentials: the password hash for ' + name + ' could not ' +
               'be upgraded, and the sign-in stands: ' +
               ((e && e.message) || e));
      log.debug('Leaving Credentials.upgradeHash(). The hash failed.');
      return false;
    }
    // WRITTEN NOW; whether it stands is the store's answer (#2503), which
    // this synchronous door does not wait for: the re-stamp of the Kerberos
    // keys follows that answer on its own.
    const written = this.rehashWrite(name, password, stored, hash) !== null;
    log.debug('Leaving Credentials.upgradeHash(). ' + written);
    return written;
  }

  /**
   * As `upgradeHash()`, with the new hash made on libuv's thread pool. Never
   * rejects.
   *
   * @param name - the person
   * @param password - the password the stored hash just verified
   * @param stored - that stored hash
   * @returns a promise of true when a new hash was written
   */
  upgradeHashAsync(name, password, stored) {
    const { log, crypto, errorCodes } = this.deps;
    log.debug('Entering Credentials.upgradeHashAsync().');
    const spec = this.rehashSpecFor(name, stored);
    if (!spec) {
      log.debug('Leaving Credentials.upgradeHashAsync(). Nothing to do.');
      return Promise.resolve(false);
    }
    log.debug('Leaving Credentials.upgradeHashAsync(). On libuv.');
    return crypto.hashPasswordAsync(password, spec).then((hash) => {
      return this.rehashWrite(name, password, stored, hash) || false;
    }, (e) => {
      log.debug('Caught in Credentials.upgradeHashAsync(): ' +
                ((e && e.message) || e));
      log.warn(errorCodes.tag('STS-AUTHN-0409') +
               'credentials: the password hash for ' + name + ' could not ' +
               'be upgraded, and the sign-in stands: ' +
               ((e && e.message) || e));
      return false;
    });
  }

  // ---------------------------------------------------------------------------
  // THE SAME VERIFICATION WITHOUT HOLDING THE EVENT LOOP, and it is the door
  // every protocol surface here should be reaching for.
  //
  // scrypt at N=2^15 measured 68ms, and this process runs six listener families
  // on one thread — so a password check on the sign-in screen is 68ms in which
  // the KDC does not answer, the LDAP socket does not answer and every other
  // request waits. It is a smaller number than an SLH-DSA signature's 14.6
  // seconds and it is paid FAR more often: once per authentication, in five
  // protocols. So the comparison runs on libuv's thread pool, through
  // `crypto.verifySecretAsync()` (#363; a pool of forked processes until
  // then).
  // ---------------------------------------------------------------------------
  /**
   * Verifies a presented password as `verify()` does, with the scrypt
   * comparison on libuv's thread pool rather than the event loop.
   *
   * @param username - the name as presented
   * @param password - the password
   * @param opts - as for `verify()`
   * @returns a promise of `{ ok, reason, … }`
   */
  verifyAsync(username, password, opts?) {
    const { log, crypto } = this.deps;
    log.debug('Entering Credentials.verifyAsync().');
    const ready = this.verifyPrepare(username, password, opts);
    const candidate = this.appPasswordCandidate(ready, password);
    const passwordStep = () => {
      log.debug('Entering Credentials.verifyAsync() password step.');
      if (ready.done) {
        this.noteRefusal(username, opts, ready.done);
        if (ready.decoy) {
          log.debug('Leaving Credentials.verifyAsync() password step. ' +
                    'Decided without a derivation; a decoy one on libuv.');
          return this.spendDecoyAsync(ready.name, password).then(() => {
            return ready.done;
          });
        }
        log.debug('Leaving Credentials.verifyAsync() password step. ' +
                  'Decided without a derivation.');
        return Promise.resolve(ready.done);
      }
      log.debug('Leaving Credentials.verifyAsync() password step. On ' +
                'libuv.');
      const previous = this.previousPasswordHash(ready.name);
      let byPrevious = false;
      return crypto.verifySecretAsync(password, ready.stored)
        .then((current) => {
          // #221: the previous password during a rotation's overlap, as in
          // `verify()`.
          if (current || !previous) {
            return current;
          }
          return crypto.verifySecretAsync(password, previous)
            .then((matched) => {
              byPrevious = this.notePrevious(ready.name, ready.via, matched);
              return byPrevious;
            });
        })
        .then((ok) => {
          const finished = this.verifyFinish(ok, ready.name, ready.via);
          const answer = this.resetRefusal(finished, ready.name, opts) ||
            this.secondFactorRefusal(finished, ready.name, opts) || finished;
          // Never the previous password to the observer — see `verify()`.
          if (answer.ok && answer.reason === 'verified' && !byPrevious) {
            this.notifyPassword(ready.name, password, 'verified',
                                ready.stored);
            this.noteRefusal(username, opts, answer);
            // #847: the stored hash brought up to the policy's form before
            // the answer, which `upgradeHashAsync()` never fails.
            return this.upgradeHashAsync(ready.name, password, ready.stored)
              .then(() => {
                return answer;
              });
          }
          this.noteRefusal(username, opts, answer);
          return answer;
        });
    };
    if (!candidate) {
      log.debug('Leaving Credentials.verifyAsync(). No app password to try.');
      return passwordStep();
    }
    log.debug('Leaving Credentials.verifyAsync(). An app password first.');
    return this.deps.appPasswords.matchesHashAsync(password, candidate.hash)
      .then((matched) => {
        const answered = this.appPasswordAnswer(ready, candidate, matched,
                                                opts);
        if (answered) {
          this.noteRefusal(username, opts, answered);
          return answered;
        }
        return passwordStep();
      });
  }

  // ---------------------------------------------------------------------------
  // A SECOND FACTOR AT A DOOR THAT CANNOT ASK FOR ONE (#101, 2026-09-22).
  //
  // An LDAP simple bind, a WS-Security UsernameToken, SCIM and SSF HTTP Basic
  // and EST Basic authenticate with a password and nothing else, and no
  // specification behind any of them defines a second factor. So the rule is
  // the ACCOUNT's: in product mode a person who HOLDS a second factor (an
  // authenticator app, or any passkey where the realm lets one be a second
  // factor (#1135; until then a key in the `mfa` role) — what
  // `mechanismsFor().mfaRequired` means) or of whom one is REQUIRED
  // (`mfaRequirementFor()`: stsMfaRequired, or the authentication policy for
  // the
  // realm) is refused their own right password there. NIST SP 800-63B section
  // 4.2: an account bound to two factors is at AAL2, and a verifier that
  // accepts one of them alone brings it down to AAL1.
  //
  // **REFUSE BY DEFAULT.** A caller is exempt only by DECLARING itself:
  // `secondFactor: 'asked-next'` where the second factor is asked right after
  // (the sign-in screen, and the wallet's password-factor screen, where the
  // password IS the second factor), and `'session-held'` where a session that
  // already met the requirement is re-proving a password (the portal's
  // password change). A door added tomorrow that says nothing is covered.
  //
  // **THE ANSWER IS A WRONG PASSWORD'S.** Every door answers `ok: false` with
  // its own single failure, so "right password, second factor needed" tells
  // the caller nothing — otherwise this would be a password oracle. The code
  // (STS-AUTHN-0213) rides on the verdict for the audit row and the log, and
  // every door that rate-limits counts it as the failure it answers as.
  //
  // What such a person uses at those doors is an APP PASSWORD scoped to the
  // door (`common/app_passwords.ts`), and `authn.passwordAloneDoors` is the
  // documented weaker option. An APPLICATION's secret is untouched: the rule
  // is about a PERSON's account, and the entry's kind — never its name — says
  // which it is.
  // ---------------------------------------------------------------------------
  private secondFactorRefusal(answer, name, opts) {
    const { log, mode, appPasswords } = this.deps;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.secondFactorRefusal().');
    const options = opts || {};
    if (!answer || !answer.ok || answer.reason !== 'verified' ||
        mode.acceptsPasswordAloneFromSecondFactorAccounts() ||
        options.secondFactor === 'asked-next' ||
        options.secondFactor === 'session-held') {
      log.debug('Leaving Credentials.secondFactorRefusal(). The answer ' +
                'stands.');
      return null;
    }
    const demand = this.secondFactorDemand(name);
    if (!demand.person) {
      log.debug('Leaving Credentials.secondFactorRefusal(). Not a person.');
      return null;
    }
    const holds = demand.holds;
    const requirement = { required: demand.required, byUser: demand.byUser };
    if (!demand.needed) {
      log.debug('Leaving Credentials.secondFactorRefusal(). No second ' +
                'factor held or required.');
      return null;
    }
    const door = String(options.door || '');
    const via = options.via || 'unstated';
    if (door && appPasswords.passwordAloneDoors().indexOf(door) >= 0) {
      log.warn('credentials: ' + name + ' signed in with a password ALONE ' +
               'at ' + via + ' though ' + (holds ? 'they hold' : 'they are ' +
               'required to use') + ' a second factor, because ' +
               'authn.passwordAloneDoors lists "' + door + '". That door ' +
               'is one factor for them.');
      log.debug('Leaving Credentials.secondFactorRefusal(). The door is ' +
                'listed in authn.passwordAloneDoors.');
      return null;
    }
    const why = holds ? 'they hold a second factor'
      : (requirement.byUser ? 'a second factor is required of them on their ' +
                              'entry (stsMfaRequired)'
                            : 'the realm requires a second factor of ' +
                              'everybody (the authentication policy)');
    log.info('credentials: ' + name + ' presented the right password at ' +
             via + ', which cannot ask for a second factor, and ' + why +
             '. Refused as a wrong password is; an app password scoped to ' +
             'this door is what they use here.');
    log.debug('Leaving Credentials.secondFactorRefusal(). Refused.');
    return coded('STS-AUTHN-0213', { ok: false,
      reason: 'second-factor-required',
      detail: 'the password is right and ' + why + ', and ' + via + ' ' +
              'cannot ask for one: make an app password for this door on ' +
              '/portal/app-passwords' });
  }

  // ---------------------------------------------------------------------------
  // DOES THIS PERSON HOLD, OR OWE, A SECOND FACTOR? (#173, 2026-09-22)
  //
  // The question `secondFactorRefusal()` asks at the five password-only doors,
  // answered on its own for a door that asks it WITHOUT a password in hand:
  // the KDC, which verifies the password as a Kerberos key and never calls
  // `verify()` (`kerberos/krb5_person_keys.ts` asks this through the key
  // source). One answer for both, so the two doors cannot come to disagree
  // about who is a two-factor account.
  //
  //   person    the entry is a PERSON (`isPersonEntry()`), not an application
  //   totp      they hold an authenticator app — the second factor the KDC
  //             can ASK for, as RFC 6560 OTP pre-authentication
  //   key       they hold a security key in the `mfa` role
  //   holds     totp or key
  //   required  one is required of them (`mfaRequirementFor()`), and
  //             `byUser` says whether by their entry or by the realm
  //   needed    person, and holds or required
  //
  // Mode-free: whether `needed` REFUSES anything is each door's predicate.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a person holds, or owes, a second factor. Mode-free.
   *
   * @param username - the person
   * @returns `{ person, holds, required, byUser, needed, … }`
   */
  secondFactorDemand(username) {
    const { log } = this.deps;
    log.debug('Entering Credentials.secondFactorDemand().');
    const name = String(username || '').trim();
    const none = { person: false, totp: false, key: false, holds: false,
                   required: false, byUser: false, needed: false };
    if (!name || !this.isPersonEntry(name)) {
      log.debug('Leaving Credentials.secondFactorDemand(). Not a person.');
      return none;
    }
    // ANY KEY IS A HELD SECOND FACTOR (#1135, rcbj's decision 3) where the
    // realm lets a key be one: a key has no role, and every key may answer
    // the second step.
    const key = this.keyUses(this.keysOf(name).length).mfa > 0;
    // `totp` HERE MEANS "A ONE-TIME CODE THE DOOR CAN ASK FOR" (#1955 P4):
    // the authenticator app's or an HOTP token's, which the KDC's OTP
    // pre-authentication and `verifyTotpAsync()` accept alike. `hotp` says
    // which, for a door that words its prompt.
    const hotp = !!this.hotpStatusOf(name);
    // A YubiKey OTP is a code the door can ask for, the same way an HOTP
    // token is. It is not added to the `none` object above: that object is
    // compared as a whole by callers that have no person.
    const yubi = !!this.yubiStatusOf(name);
    const totp = !!this.totpOf(name) || hotp || yubi;
    const requirement = this.mfaRequirementFor(name);
    const holds = key || totp;
    // AN EXEMPT SERVICE ACCOUNT (#221) is asked for nothing at a door that
    // cannot ask: the realm's service-account policy took it out of the
    // second-factor rules, and a factor it happens to hold does not put it
    // back in. Its `amr` is still `pwd` alone.
    const exempt = !!requirement.exemptServiceAccount;
    const answer = { person: true, totp: totp, hotp: hotp, yubi: yubi,
                     key: key,
                     holds: holds,
                     required: !!requirement.required,
                     byUser: !!requirement.byUser,
                     exemptServiceAccount: exempt,
                     needed: !exempt && (holds || !!requirement.required) };
    log.debug('Leaving Credentials.secondFactorDemand(). needed=' +
              answer.needed);
    return answer;
  }

  // Is this entry a PERSON? The directory decides, by placement, never by
  // name. Where the hook is missing the answer is YES — refuse by default:
  // an older `ldap_server.js` must not turn the rule off.
  private isPersonEntry(name) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.isPersonEntry().');
    if (!directory || typeof directory.isPerson !== 'function') {
      log.debug('Leaving Credentials.isPersonEntry(). No hook; assumed.');
      return true;
    }
    let person = true;
    try {
      person = !!directory.isPerson(name);
    } catch (e) {
      log.debug('Caught in Credentials.isPersonEntry(): ' +
                ((e && e.message) || e));
      person = true;
    }
    log.debug('Leaving Credentials.isPersonEntry(). ' + person);
    return person;
  }

  // ---------------------------------------------------------------------------
  // MAKING ONE UP. The one place this service invents a password, which is the
  // same rule the header above states about hashing one.
  //
  // **IT IS DRAWN AGAINST THE PASSWORD POLICY SINCE 2026-09-12**, by
  // `common/password_policy.ts` over `crypto.js`'s `randomString()` (the
  // `generate-password` package until #65). Until
  // then it was 32 bytes of `randomBytes` as base64url — 43 characters of
  // letters, digits, `-` and `_`, which is a perfectly strong password and one
  // a profile requiring an uppercase letter refuses about one time in a few
  // hundred and a profile requiring two symbols refuses often. A generator that
  // sometimes makes up passwords its own service rejects is the one outcome
  // worse than no generator, so it draws until the profile is satisfied and
  // every draw is uniform over the passwords that satisfy it.
  //
  // Not derived from the username, not a word list: this is handed to somebody
  // once and then pasted, and a generated credential guessable from anything on
  // the screen it was shown on is worse than no generator at all.
  //
  // Its callers are the same act at different moments — `bootstrap()` below, a
  // new user created from the console or `/admin-api` (where it is the DEFAULT
  // credential since the same day), and an operator's Generate on somebody's
  // row. All SHOW IT ONCE and never again, because what is stored is a scrypt
  // hash: this service cannot produce the value a second time, only replace it.
  // ---------------------------------------------------------------------------
  /**
   * Makes up a password under the profile in force for the person; the one
   * place this service invents one.
   *
   * @param username - the person
   * @returns the password, to be shown once
   */
  generatePassword(username) {
    const { log, passwordPolicy } = this.deps;
    log.debug("Entering Credentials.generatePassword().");
    log.debug("Leaving Credentials.generatePassword().");
    return passwordPolicy.generate(passwordPolicy.profileFor(username));
  }

  // ---------------------------------------------------------------------------
  // THE PASSWORD POLICY (2026-09-12), AND WHERE IT IS ASKED.
  //
  // **THE RULES LIVE IN `common/password_policy.ts`**: a profile under
  // `ou=passwordPolicies` with a minimum length, a number of previous passwords
  // that may not be reused, a symbol count, an uppercase letter and a digit.
  // **THEY ARE ASKED HERE**, for the reason this file exists: `setPassword()`
  // is the one door behind the console, `/admin-api`, the portal's password
  // form and an activation link, and `preparePassword()` beside it is what the
  // LDAP add and modify handlers use for a `userPassword` written over the
  // socket — so five ways of setting a password meet one rule, and none of them
  // is `>=` where the others are `>`.
  //
  // **IT REPLACED A LENGTH-ONLY RULE THAT WAS HOURS OLD**, read from
  // `security.passwordMinLength`, whose comment quoted NIST SP 800-63B section
  // 5.1.1.2 against composition rules. That reading of NIST is right and the
  // composition rules here are a deployment's choice rather than this file's
  // advice: every one of them can be turned off on /admin/policies.
  //
  // **ENFORCED ONLY WHERE A PASSWORD IS VERIFIED**, which is
  // `mode.verifiesCredentials()`. Development checks no password at any door,
  // so refusing one there would be a policy about a credential nothing reads —
  // and it would break every fixture that sets `secret`. The HISTORY is
  // recorded in both modes, because recording it costs nothing: the previous
  // hash moves, and no new hash is computed.
  // ---------------------------------------------------------------------------

  // What is wrong with this password's SHAPE under the profile in force, as one
  // sentence, or '' where nothing is — or where nothing is checked. The
  // contract the length-only rule had, kept so that a caller written against it
  // reads the same answer. It does not look at the history, which needs a
  // person.
  /**
   * Says what is wrong with a password's shape under the profile in force.
   * It does not look at the history.
   *
   * @param password - the password
   * @param username - the person
   * @param application - the application the password is set for, where
   *   one is known (#1236): it may name the profile
   * @returns the problem as one sentence, or empty when there is none or
   *   nothing is checked
   */
  passwordProblem(password, username, application?) {
    const { log, mode, passwordPolicy } = this.deps;
    log.debug("Entering Credentials.passwordProblem().");
    if (!mode.verifiesCredentials()) {
      log.debug("Leaving Credentials.passwordProblem().");
      return '';
    }
    const profile = passwordPolicy.profileFor(username, application);
    // The policy's own sentence (#2006): `problemsWith()`'s phrases, as a
    // catalog message the page draws in its language.
    const said = passwordPolicy.refusalFor(password, profile);
    log.debug("Leaving Credentials.passwordProblem().");
    return said || '';
  }

  // The rules as a person reads them, and whether they are being enforced — for
  // the forms that ask somebody for a password, so a page says what it will
  // refuse BEFORE it refuses it.
  /**
   * Returns the password rules as a person reads them, and whether they are
   * enforced, for a form to print before it refuses anything.
   *
   * @param username - the person; the profile is the one their groups name
   *   (#1236), `default` for nobody
   * @param application - the application, where one is known: it may name
   *   the profile too
   * @returns `{ enforced, … }`
   */
  passwordRules(username, application?) {
    const { log, mode, passwordPolicy } = this.deps;
    log.debug("Entering Credentials.passwordRules().");
    const profile = passwordPolicy.profileFor(username, application);
    log.debug("Leaving Credentials.passwordRules().");
    return { enforced: mode.verifiesCredentials(),
             profile: profile.name,
             rules: passwordPolicy.describe(profile) };
  }

  // Was this password one of the person's last N? Compared against the CURRENT
  // value and the remembered ones, each through the constant-time scrypt
  // comparison every other secret here goes through. A stored value that is not
  // a scrypt hash — something an `ldapmodify` wrote before the socket learnt to
  // hash one — is compared as the string it is, in constant time, because a
  // person whose current password is stored in the clear is still reusing it.
  private reusedPassword(password, current, historyHashes, depth) {
    const { log, crypto } = this.deps;
    log.debug("Entering Credentials.reusedPassword().");
    const candidates = [current].concat(historyHashes.slice(0, depth))
      .filter((one) => { return !!one; });
    for (let i = 0; i < candidates.length; i++) {
      const stored = String(candidates[i]);
      // Each remembered hash verified by its OWN form (#847): scrypt or
      // argon2id, at the parameters it names.
      const same = crypto.isHashedSecret(stored)
        ? crypto.verifySecret(password, stored)
        : crypto.constantTimeEquals(password, stored);
      if (same) {
        log.debug("Leaving Credentials.reusedPassword().");
        return true;
      }
    }
    log.debug("Leaving Credentials.reusedPassword().");
    return false;
  }

  // What the door's Pwned Passwords screen said about this password (#62
  // P6): 'breached', 'clean', 'unanswered' (the range API did not answer,
  // #3040), 'unscreened' (no screen at all; logged), or 'off'. A password on
  // the bundled list of common passwords is 'breached' whether or not the
  // door screened it (#3040). Required
  // LAZILY — `breached_passwords.ts` is built by the root long after this
  // file — and a process without it screens nothing.
  private breachVerdictOf(password, via) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Credentials.breachVerdictOf().");
    let breached = null;
    try {
      breached = require('./breached_passwords');
    } catch (e) {
      log.debug("Caught in Credentials.breachVerdictOf(): " +
                ((e && e.message) || e));
      // Not loaded here: nothing screens.
      breached = null;
    }
    if (!breached || !breached.enabled()) {
      log.debug("Leaving Credentials.breachVerdictOf(). Off.");
      return 'off';
    }
    if (breached.listed(password)) {
      log.debug("Leaving Credentials.breachVerdictOf(). Listed.");
      return 'breached';
    }
    const verdict = breached.verdictOf(password);
    if (!verdict) {
      log.warn(errorCodes.tag('STS-AUTHN-0223') + 'credentials: a password ' +
               'was set through ' + String(via || 'a door that did not say ' +
               'which') + ' without being screened against Pwned Passwords ' +
               'first.');
      log.debug("Leaving Credentials.breachVerdictOf(). Unscreened.");
      return 'unscreened';
    }
    if (verdict.unanswered) {
      log.debug("Leaving Credentials.breachVerdictOf(). Unanswered.");
      return 'unanswered';
    }
    log.debug("Leaving Credentials.breachVerdictOf().");
    return verdict.breached ? 'breached' : 'clean';
  }

  // ---------------------------------------------------------------------------
  // PREPARING ONE: everything setting a password decides, and nothing it
  // writes.
  //
  // Answers `{ ok: true, hash, history }` — the scrypt hash to store and the
  // WHOLE history to leave on the entry — or `{ ok: false, reason, errors }`.
  // Split out of `setPassword()` for the LDAP handlers, which must apply a
  // password change inside a modify that is atomic across several changes (RFC
  // 4511 section 4.6) and so cannot have it written for them half way through;
  // and so that the two doors cannot disagree about a single rule.
  //
  // `opts.current` and `opts.history` let a caller that already holds the entry
  // supply both, which is what a modify in flight does. Otherwise they are read
  // from the store. `opts.generated` says the password was made up by this
  // service a moment ago, which skips the history comparison — twenty random
  // characters are not a previous password, and the comparison is up to six
  // scrypt derivations on the one thread every socket is answered from.
  // ---------------------------------------------------------------------------
  /**
   * Decides everything setting a password decides, and writes nothing: the
   * policy, the breach check, the history, and the hash.
   *
   * @param username - the person
   * @param password - the new password
   * @param opts - `current` and `history` from an entry the caller holds,
   *   `generated` for a password this service just made up, and
   *   `hashOfThisPassword`, a hash of exactly this password the caller
   *   already made with `crypto.hashSecretAsync()` (#756), and
   *   `application`, the application the password is set for where the door
   *   knows one, which may name the profile (#1236)
   * @returns `{ ok: true, hash, history, … }`, or a refusal with its reason
   *   and code
   */
  /**
   * Says whether a person is a service account whose password the realm
   * rotates through a push destination (#221, #2556): a destination named
   * on the account. The profile's rotation switch does not decide it.
   *
   * @param username - the person
   * @returns true when only the rotation may set its password
   */
  rotatesThroughDestination(username) {
    const { log, serviceAccounts } = this.deps;
    log.debug('Entering Credentials.rotatesThroughDestination().');
    const facts = username ? serviceAccounts.of(username) : null;
    const out = !!facts && !!facts.destination;
    log.debug('Leaving Credentials.rotatesThroughDestination(). ' + out);
    return out;
  }

  preparePassword(username, password, opts?) {
    const { log, crypto, mode, passwordPolicy } = this.deps;
    const { PASSWORD_ATTRIBUTE } = Credentials;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.preparePassword().");
    const options = opts || {};
    const name = String(username == null ? '' : username).trim();
    log.debug('Entering Credentials.preparePassword(). username=' + name);
    if (!password) {
      log.debug('Leaving Credentials.preparePassword(). No password.');
      return coded('STS-AUTHN-0055', { ok: false, errors: [Sentence.say(
        'refusals.password.missing', { attribute: PASSWORD_ATTRIBUTE })] });
    }
    // A SERVICE ACCOUNT THAT NAMES A DESTINATION HAS ITS PASSWORD SET BY
    // ITS ROTATION ONLY (#221, #2556), at every door that sets a password —
    // the console, the API, an LDAP modify — in both modes: the push
    // destination is the source of truth, and a password set by hand would
    // never reach it, so whatever reads it there would be refused at once.
    // The profile's switch does not decide it.
    if (!options.rotation && this.rotatesThroughDestination(name)) {
      log.info('credentials: a password for ' + name + ' was refused: it ' +
               'is a service account whose password rotates through its ' +
               'push destination.');
      log.debug('Leaving Credentials.preparePassword(). A rotating service ' +
                'account.');
      return coded('STS-SVCACCT-0013', { ok: false,
        reason: 'service-account-rotates',
        errors: [Sentence.say('refusals.password.rotates',
                              { account: name })] });
    }
    // THE PERSON'S PROFILE (#1236): the one their groups name, or the
    // application's where the door knows one (`opts.application`, the
    // sign-in's forced change), ranked; `default` where nothing names one.
    const profile = passwordPolicy.profileFor(name, options.application);
    const enforced = mode.verifiesCredentials();
    if (enforced) {
      const problems = passwordPolicy.problemsWith(password, profile);
      if (problems.length) {
        const said = this.passwordProblem(password, name,
                                          options.application);
        log.info('credentials: a password for ' + name + ' was refused by ' +
                 'the password policy: ' + problems.join('; ') + '.');
        log.debug('Leaving Credentials.preparePassword(). It breaks the ' +
                  'policy.');
        return coded('STS-AUTHN-0056', { ok: false, reason: 'password-policy',
                                         problems: problems, errors: [said] });
      }
    }
    // -----------------------------------------------------------------------
    // A PASSWORD KNOWN FROM A DATA BREACH IS REFUSED (#62 P6, NIST SP
    // 800-63B section 3.1.1.2). The door screened it a moment ago
    // (`breached_passwords.ts`'s `screen()` is asynchronous, and this is
    // not), and the verdict is read here, beside the policy it sits with. A
    // door that did not screen is named in the log (STS-AUTHN-0223) and the
    // password is set: an unreachable breach service is not a reason nobody
    // can change their password — UNLESS the operator turned on
    // `risk.breachCheckFailClosed` (#3040, off by default in every mode),
    // when a password the range API could not be asked about is refused
    // with a sentence saying to try again (STS-AUTHN-0646). The bundled list
    // of common passwords is checked here whatever the API did. A generated
    // password is not asked about.
    // -----------------------------------------------------------------------
    if (enforced && !options.generated) {
      const { config } = this.deps;
      const breach = this.breachVerdictOf(password, options.via);
      if (breach === 'breached') {
        log.info('credentials: a password for ' + name + ' was refused: it ' +
                 'has appeared in a data breach.');
        log.debug('Leaving Credentials.preparePassword(). Breached.');
        return coded('STS-AUTHN-0222', { ok: false, reason: 'breached',
          errors: [Sentence.say('refusals.password.breached')] });
      }
      if (breach === 'unanswered' &&
          config.value('risk.breachCheckFailClosed') === true) {
        log.info('credentials: a password for ' + name + ' was refused: ' +
                 'the breached-password service did not answer, and ' +
                 'risk.breachCheckFailClosed is on.');
        log.debug('Leaving Credentials.preparePassword(). Unscreened.');
        return coded('STS-AUTHN-0646', { ok: false,
          reason: 'breach-unscreened',
          errors: [Sentence.say('refusals.password.breachUnscreened')] });
      }
    }
    const current = options.current !== undefined
      ? String(options.current || '')
      : (directory ? String(directory.readPassword(name) || '') : '');
    const storedHistory = (options.history !== undefined ? options.history
      : (directory && typeof directory.readPasswordHistory === 'function'
         ? directory.readPasswordHistory(name) : [])).map(String);
    const remembered = storedHistory
      .map(passwordPolicy.hashOfHistoryValue)
      .filter((one) => { return !!one; });
    if (enforced && profile.history > 0 && !options.generated &&
        this.reusedPassword(password, current, remembered, profile.history)) {
      // ONE SENTENCE FOR ALL OF THEM, deliberately. Saying WHICH previous
      // password it matched — the current one, or the third back — tells
      // whoever is typing something about a password that is not the one on
      // the screen, and the person it would help already knows.
      log.info('credentials: a password for ' + name + ' was refused: it is ' +
               'the current password or one of the last ' + profile.history +
               ' before it.');
      log.debug('Leaving Credentials.preparePassword(). Reused.');
      return coded('STS-AUTHN-0057', { ok: false, reason: 'password-history',
               errors: [Sentence.say('refusals.password.reused', {
                 history: profile.history, profile: String(profile.name) })]
             });
    }
    // THE HISTORY TO LEAVE: the value being replaced goes on the front, the
    // oldest fall off the back. The CURRENT value is only remembered when it is
    // a hash — a clear value an older `ldapmodify` left behind is not written
    // into a second attribute where it would outlive the password it was.
    const next = [];
    // A hash of either form (#847): a remembered password keeps the form it
    // was stored in, and the history check verifies each by its own.
    if (current && crypto.isHashedSecret(current)) {
      next.push(passwordPolicy.historyValue(current));
    }
    const history = next.concat(storedHistory).slice(0, profile.history);
    log.debug('Leaving Credentials.preparePassword(). Prepared; ' +
              history.length + ' remembered.');
    // HASHED AS THE POLICY SAYS (#847): argon2id or scrypt, at the profile's
    // parameters — `password_policy.ts`'s `hashSpec()`. Every other secret
    // this file hashes stays `hashSecret()`'s scrypt.
    const spec = passwordPolicy.hashSpec(profile);
    // A HASH THE CALLER ALREADY MADE OFF THE EVENT LOOP (#756): an LDAP
    // write hashes its clear password on libuv's thread pool before this
    // synchronous body runs. It is only ever a hash of this same plaintext
    // (the caller looks it up by the value), and it must be one of ours in
    // the policy's form now; anything else is ignored and the hash is made
    // here.
    const given = options.hashOfThisPassword;
    const hash = typeof given === 'string' && crypto.isHashedSecret(given) &&
                 crypto.storedSecretMatchesSpec(given, spec)
      ? given : crypto.hashPassword(password, spec);
    return { ok: true, hash: hash, history: history,
             profile: profile.name };
  }

  // ---------------------------------------------------------------------------
  // SETTING ONE. Hashed HERE rather than by the caller, so that no call site
  // ever holds the decision about how — which is the same rule that keeps
  // `crypto.js` the one place this service signs.
  //
  // `opts.generated` is passed by a caller that made the password up with
  // `generatePassword()`; see `preparePassword()` for what it skips.
  // ---------------------------------------------------------------------------
  /**
   * Sets a person's password, hashed here, and tells the password observer.
   *
   * @param username - the person
   * @param password - the new password
   * @param opts - `generated` for a password from `generatePassword()`,
   *   `application`, the application it is set for where known (#1236), and
   *   `initiatingEntity`, CAEP's word for who set it where the caller knows
   *   (`user` for the person's own choice, #2236)
   * @returns `{ ok: true, username, … }`, or a refusal `{ ok: false, errors }`
   */
  setPassword(username, password, opts?) {
    const { log, errorCodes } = this.deps;
    const { PASSWORD_ATTRIBUTE } = Credentials;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.setPassword().");
    const name = String(username == null ? '' : username).trim();
    log.debug('Entering Credentials.setPassword(). username=' + name);
    if (!name) {
      log.debug('Leaving Credentials.setPassword(). No username.');
      return coded('STS-AUTHN-0058', { ok: false, errors: ['Name the person ' +
          'whose password to set.'] });
    }
    if (!directory) {
      // Before the policy, not after it: a policy read with no directory
      // answers the built-in defaults, and a refusal naming a rule would send
      // somebody to fix a password that could not have been stored whatever it
      // was.
      if (!password) {
        log.debug('Leaving Credentials.setPassword(). No password.');
        return coded('STS-AUTHN-0055', { ok: false,
                                         errors: ['Give a password. ' +
                                     'To take one away, remove ' +
                                     'the ' + PASSWORD_ATTRIBUTE + ' ' +
                                     'attribute from the entry.'] });
      }
      log.debug('Leaving Credentials.setPassword(). No store.');
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed in this process, so a ' +
                                   'password cannot be set.'] });
    }
    const prepared = this.preparePassword(name, password, opts);
    if (!prepared.ok) {
      log.debug('Leaving Credentials.setPassword(). Refused.');
      return prepared;
    }
    // A ROTATION (#221) keeps the hash it replaces for its overlap: read
    // here, with no await before the write below.
    const rotation = opts && opts.rotation ? opts.rotation : null;
    let replaced = '';
    if (rotation) {
      try {
        replaced = directory.readPassword(name) || '';
      } catch (e) {
        log.debug('Caught in Credentials.setPassword(): ' +
                  ((e && e.message) || e));
        replaced = '';
      }
    }
    let written = false;
    try {
      written = directory.writePassword(name, prepared.hash,
                                        { history: prepared.history });
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0060') +
                'credentials: writing the password for ' + name + ' threw: ' +
                e.message);
      log.debug('Leaving Credentials.setPassword(). The store threw.');
      return coded('STS-AUTHN-0060', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    if (!written) {
      log.debug('Leaving Credentials.setPassword(). Nobody by that name.');
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" ' +
                                   'in this realm\'s directory. In product ' +
                                   'mode every referenced object must be ' +
                                   'created ahead of time.'] });
    }
    log.info('credentials: a password was set for ' + name + '. It is stored ' +
             'as a hash and CANNOT BE READ BACK — this service can ' +
             'never show it again, which is why the caller is given it once ' +
             'and only at the moment it is created.');
    const overlapMs = rotation ? Math.max(0, Number(rotation.overlapMs) || 0)
                               : 0;
    if (rotation) {
      // THE PREVIOUS PASSWORD, accepted until the overlap ends, and the
      // rotation's time — `service_accounts.ts` keeps both on the entry.
      this.deps.serviceAccounts.recordRotated(name, replaced,
        Date.now() + overlapMs, this.deps.passwordPolicy.generalizedTime());
    }
    // The plaintext was just WRITTEN — see the password observer above. After
    // the write and not before it, so an observer reading the stored hash back
    // reads the one this password produced.
    // `opts.initiatingEntity` (#2236): who set it, for what the observer
    // derives from it; see `notifyPassword()`.
    this.notifyPassword(name, password, 'set', prepared.hash, overlapMs,
                        null, (opts && opts.initiatingEntity) || '');
    log.debug('Leaving Credentials.setPassword(). Written.');
    return { ok: true, username: name,
             message: 'The password for ' + name + ' is set. It is stored as ' +
                      'a hash and cannot be shown again.' };
  }

  // Is there an entry for them at all, credential or not? Asked only by the
  // bootstrap, which has to tell "nobody has a password" from "nobody exists".
  private hasEntry(_username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.hasEntry().");
    if (!directory || typeof directory.readPassword !== 'function') {
      log.debug("Leaving Credentials.hasEntry().");
      return false;
    }
    try {
      log.debug("Leaving Credentials.hasEntry().");
      // `readPassword()` answers '' both for an absent entry and for one with
      // no credential, so it cannot distinguish them — which is right for a
      // verification and useless here. The store's own creator is idempotent
      // (`createUser()` refuses a name already present), so the bootstrap asks
      // for creation and lets that refusal be the answer rather than testing
      // first. This returns false so the attempt is always made.
      return false;
    } catch (e) {
      log.debug("Caught in Credentials.hasEntry(): " + ((e && e.message) || e));
      log.debug("Leaving Credentials.hasEntry().");
      return false;
    }
  }

  // Does this person hold a credential at all? What /admin/users draws beside
  // them and what the mode report counts, so that switching to product mode is
  // a decision somebody makes knowing how many people it locks out.
  /**
   * Says whether a person holds a password at all.
   *
   * @param username - the person
   * @returns true when their entry holds one
   */
  hasPassword(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.hasPassword().");
    if (!directory) {
      log.debug("Leaving Credentials.hasPassword().");
      return false;
    }
    try {
      log.debug("Leaving Credentials.hasPassword().");
      return !!directory.readPassword(String(username || '').trim());
    } catch (e) {
      // Reported as "no credential" rather than thrown: this is drawn in a
      // table.
      log.debug('hasPassword(): the store threw: ' + e.message);
      log.debug("Leaving Credentials.hasPassword().");
      return false;
    }
  }

  // ---------------------------------------------------------------------------
  // THE BOOTSTRAP ACCOUNT (2026-09-06). How a fresh product-mode service is
  // reachable at all.
  //
  // **PRODUCT MODE CLOSES EVERY DOOR AT ONCE**, and that is the point of it —
  // but it means a service started in product mode against an empty directory
  // has no way in: the console needs a credential, `/admin-api` is gated behind
  // the same one, and nothing else can set a password. Without this, the only
  // way to deploy would be to start in development, provision, and restart —
  // which is a documented dance nobody would follow and a mode nobody would
  // use.
  //
  // So on the FIRST product-mode start where nobody holds a credential, one
  // account is given a generated password and it is logged ONCE. It is the
  // pattern Keycloak, Grafana and Jenkins all use, for the same reason, and it
  // has the same two properties: the secret is in the log (so the log is
  // sensitive), and it appears exactly once (so it cannot be recovered later —
  // only reset).
  //
  // **THREE THINGS MAKE IT SAFE ENOUGH TO DO.**
  //
  //   * IT ONLY RUNS WHEN NOBODY HAS A CREDENTIAL. An existing deployment, or
  //     one restored from a persistence store, has accounts already and this
  //     does nothing — so it cannot overwrite a password or resurrect a
  //     disabled administrator.
  //   * THE PASSWORD IS GENERATED — `generatePassword()`, drawn against the
  //     password policy since 2026-09-12 (it was 32 bytes of `randomBytes` as
  //     base64url before that). Not a fixed default and not derived from
  //     anything: a well-known bootstrap password is the single most reliable
  //     way into a product, and this service would ship one to every deployment
  //     at once.
  //   * IT IS ANNOUNCED LOUDLY AND SAYS TO CHANGE IT. A bootstrap credential
  //     that is not obviously temporary becomes permanent.
  //
  // **IT DOES NOT RUN IN DEVELOPMENT MODE.** There is nothing to bootstrap:
  // every password is accepted, so an account with a generated one would be an
  // account with a password that changes nothing and a log line that alarms
  // people.
  /**
   * Stores a password hash an operator supplied in `admin.bootstrapPassword`
   * as the bootstrap administrator's password, as it stands.
   *
   * @param username - the account
   * @param hash - a `$scrypt$` or argon2id hash
   * @returns `{ ok: true, username }`, or a refusal
   */
  writeSuppliedHash(username: string, hash: string): any {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.writeSuppliedHash().");
    let written = false;
    try {
      written = directory.writePassword(username, hash, { history: [] });
    } catch (e) {
      log.debug("Caught in Credentials.writeSuppliedHash(): " +
                ((e && e.message) || e));
    }
    if (!written) {
      log.debug("Leaving Credentials.writeSuppliedHash(). Not written.");
      return errorCodes.mark({ ok: false, errors: ['The bootstrap ' +
        'password hash could not be stored for ' + username + '.'] },
        'STS-AUTHN-0060');
    }
    log.debug("Leaving Credentials.writeSuppliedHash().");
    return { ok: true, username: username };
  }

  /**
   * The path of the ambient realm's generated bootstrap password, under
   * persistence.dataDir.
   *
   * ONE FILE PER REALM (#1969). A first product start bootstraps the default
   * realm and then every configured realm, and when they shared one name
   * each write replaced the last, so only the last realm's password
   * survived. The default realm keeps the name it always had,
   * `bootstrap-admin-password`, because the documentation, the deployment
   * scripts and every operator's notes name it; a trust realm's is
   * `bootstrap-admin-password-<realm id>`. A realm id is `[a-z0-9-]` only
   * (`realms.js`'s ID_PATTERN), so it cannot leave the directory.
   *
   * @returns the file's path
   */
  private bootstrapPasswordFile(): string {
    const { log, config, realms } = this.deps;
    log.debug("Entering Credentials.bootstrapPasswordFile().");
    const nodePath = require('path');
    const dir = nodePath.resolve(String(
      config.value('persistence.dataDir')));
    const realmId = String(realms.currentId() || realms.DEFAULT_ID);
    const name = realmId === realms.DEFAULT_ID
      ? 'bootstrap-admin-password'
      : 'bootstrap-admin-password-' + realmId;
    const file = nodePath.join(dir, name);
    log.debug("Leaving Credentials.bootstrapPasswordFile().");
    return file;
  }

  /**
   * Whether a bootstrap password file still opens the account it names.
   *
   * @param file - the file's path
   * @returns true when its `name:password` verifies against that account's
   *   stored password now
   */
  private bootstrapPasswordStillOpens(file: string): boolean {
    const { log, crypto } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.bootstrapPasswordStillOpens().");
    let text = '';
    try {
      text = String(require('fs').readFileSync(file, 'utf8'));
    } catch (e) {
      // Absent or unreadable: nothing in it opens anything, and the unlink
      // that follows reports what is wrong with it.
      log.debug("Caught in Credentials.bootstrapPasswordStillOpens(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.bootstrapPasswordStillOpens(). " +
                "Unreadable.");
      return false;
    }
    const line = text.replace(/\r?\n$/, '');
    const colon = line.indexOf(':');
    if (colon <= 0 || !directory ||
        typeof directory.readPassword !== 'function') {
      log.debug("Leaving Credentials.bootstrapPasswordStillOpens(). " +
                "Not a name and a password.");
      return false;
    }
    let stored = null;
    try {
      stored = directory.readPassword(line.slice(0, colon));
    } catch (e) {
      log.debug("Caught in Credentials.bootstrapPasswordStillOpens(): " +
                ((e && e.message) || e));
      stored = null;
    }
    const opens = !!stored && !!crypto.verifySecret(line.slice(colon + 1),
                                                    stored);
    log.debug("Leaving Credentials.bootstrapPasswordStillOpens(). " +
              (opens ? "Yes." : "No."));
    return opens;
  }

  /**
   * Writes a generated bootstrap password to a file only this user can read.
   *
   * @param username - the account
   * @param password - the generated password
   * @returns the file's path, or '' where the password is to be logged
   */
  writeBootstrapPassword(username: string, password: string): string {
    const { log, config } = this.deps;
    log.debug("Entering Credentials.writeBootstrapPassword().");
    if (config.value('admin.logBootstrapPassword') === true) {
      log.debug("Leaving Credentials.writeBootstrapPassword(). Logged.");
      return '';
    }
    const nodeFs = require('fs');
    const nodePath = require('path');
    const file = this.bootstrapPasswordFile();
    const dir = nodePath.dirname(file);
    try {
      nodeFs.mkdirSync(dir, { recursive: true });
      nodeFs.writeFileSync(file, username + ':' + password + '\n',
                           { mode: 0o600 });
      nodeFs.chmodSync(file, 0o600);
    } catch (e) {
      log.debug("Caught in Credentials.writeBootstrapPassword(): " +
                ((e && e.message) || e));
      // A service nobody can sign in to is worse than this line in its log.
      log.debug("Leaving Credentials.writeBootstrapPassword(). Not written.");
      return '';
    }
    log.debug("Leaving Credentials.writeBootstrapPassword().");
    return file;
  }

  /**
   * Removes the ambient realm's bootstrap password file a previous start
   * left behind, once the password in it no longer opens the account.
   *
   * Only this realm's own file is touched (#1969). A start that wrote it
   * itself leaves it. A file whose password still verifies is left too: see
   * the rule below. ENOENT is success. Any other failure is logged
   * (STS-AUTHN-0567) and the start continues.
   */
  private removeLeftoverBootstrapPassword(): void {
    const { log, errorCodes, realms } = this.deps;
    log.debug("Entering Credentials.removeLeftoverBootstrapPassword().");
    if (this.bootstrapPasswordWritten.has(String(realms.currentId()))) {
      log.debug("Leaving Credentials.removeLeftoverBootstrapPassword(). " +
                "Written this start.");
      return;
    }
    const nodeFs = require('fs');
    const file = this.bootstrapPasswordFile();
    // REMOVED ONLY ONCE IT IS STALE (#1969). `bootstrapOnce()` gives its
    // claim back as soon as the winner's writes commit, so a node that
    // starts a moment later wins the claim, finds the credential the winner
    // just made, and reaches this line. Where the nodes share
    // persistence.dataDir, deleting here would delete the only copy of a
    // password nobody has read yet, and nobody could sign in. So the rule
    // is the file's CONTENT rather than its age: the file is removed once
    // the password in it no longer opens the account it names — the account
    // was given a new password (its first sign-in forces one), lost its
    // password, or is gone — and is left while it still does. It is the
    // same file either way, so this never keeps a working password that
    // somebody could not already read there, and it asks no clock: a file's
    // mtime on a shared volume and a node's timestamp on the entry come
    // from different clocks, and comparing them would be right only as
    // often as they agree.
    if (this.bootstrapPasswordStillOpens(file)) {
      log.info('credentials: kept the bootstrap password file ' + file +
               ' because the password in it still opens its account; a ' +
               'start after that password is changed removes it.');
      log.debug("Leaving Credentials.removeLeftoverBootstrapPassword(). " +
                "Still opens.");
      return;
    }
    try {
      nodeFs.unlinkSync(file);
    } catch (e) {
      if (e && e.code === 'ENOENT') {
        log.debug("Caught in " +
                  "Credentials.removeLeftoverBootstrapPassword(): " +
                  "already absent.");
        log.debug("Leaving Credentials.removeLeftoverBootstrapPassword()." +
                  " Absent.");
        return;
      }
      log.debug("Caught in " +
                "Credentials.removeLeftoverBootstrapPassword(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHN-0567') +
                'credentials: the bootstrap password file ' + file +
                ' could not be removed: ' + ((e && e.message) || e));
      log.debug("Leaving Credentials.removeLeftoverBootstrapPassword()." +
                " Not removed.");
      return;
    }
    log.info('credentials: removed the bootstrap password file ' + file +
             ' because the password in it no longer opens its account.');
    log.debug("Leaving Credentials.removeLeftoverBootstrapPassword().");
  }

  /**
   * Creates the bootstrap administrator a fresh product-mode service is
   * reached through, with a generated password announced in the log.
   *
   * It does not run in development mode. A product start that finds a
   * credential already held removes this realm's password file a previous
   * start wrote, once the password in it no longer opens its account,
   * unless this process wrote that file itself.
   * @param opts - `username`, `admin` by default; the password is
   *   `admin.bootstrapPassword` or a generated one
   * @returns `{ ran, username, … }`, or `{ ran: false, why }`
   */
  bootstrap(opts?) {
    const { log, mode, errorCodes, config } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.bootstrap().');
    const options = opts || {};
    const username = String(options.username || 'admin').trim();
    if (!mode.isProduct()) {
      log.debug('Leaving Credentials.bootstrap(). Development mode needs ' +
                'no bootstrap.');
      return { ran: false, why: 'development mode accepts every password, so ' +
                                'there is nothing to bootstrap' };
    }
    if (!directory) {
      log.debug('Leaving Credentials.bootstrap(). No store.');
      return { ran: false, why: 'no credential store is installed' };
    }
    // ANYBODY AT ALL. `anyCredential` is asked of the store rather than of this
    // one name, because the question is "can somebody get in" and not "does the
    // admin account exist" — a deployment whose administrator is called
    // something else must not have a second one created beside them.
    let anybody = false;
    try {
      anybody = typeof directory.anyCredential === 'function'
        ? !!directory.anyCredential() : !!directory.readPassword(username);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0062') +
                'credentials: the store could not be asked whether anybody ' +
                'holds a credential, so no bootstrap was attempted: ' +
                e.message);
      log.debug('Leaving Credentials.bootstrap(). The store threw.');
      return { ran: false, why: 'the credential store could not be read' };
    }
    if (anybody) {
      // A LATER START. The file from the start that generated the password
      // is the plaintext, and this start did not generate one. It is this
      // realm's file only, and it is removed only once the password in it
      // no longer opens its account (#1969), so a node that wins the claim
      // just after another node bootstrapped does not delete the file that
      // node just wrote. A node that lost bootstrapOnce() never reaches here.
      this.removeLeftoverBootstrapPassword();
      log.debug('Leaving Credentials.bootstrap(). Somebody already holds a ' +
                'credential.');
      return { ran: false, why: 'somebody already holds a credential, so ' +
                                'this service is already reachable' };
    }
    // CREATE THE ACCOUNT IF IT IS NOT THERE. This is the one place anything is
    // created in product mode, and the exception is argued at the slot in
    // ldap_server.js: a fresh deployment has an empty directory, so requiring
    // the account to pre-exist would mean the bootstrap could never run in the
    // situation it exists for.
    if (!this.hasEntry(username) &&
        typeof directory.createPerson === 'function') {
      try {
        directory.createPerson(username);
      } catch (e) {
        log.error(errorCodes.tag('STS-AUTHN-0063') +
                  'credentials: the bootstrap account "' + username + '" ' +
                  'could not be created: ' + e.message);
      }
    }
    // A PASSWORD THE OPERATOR ALREADY PUT SOMEWHERE, IF THERE IS ONE
    // (2026-09-17). `admin.bootstrapPassword` exists so that the only way
    // into a fresh deployment is not in a log — the AWS deployment puts it in
    // Secrets Manager before the first node starts. Everything above this
    // line is unchanged and still decides WHETHER to bootstrap at all; this
    // decides only what the password is.
    const supplied = String(config.value('admin.bootstrapPassword') || '');
    const password = supplied || this.generatePassword(username);
    // A HASH IN PLACE OF THE PASSWORD (ASVS 5.0.0 13.3.1): a `$scrypt$` or
    // argon2id value is stored as it stands, so the plaintext need never be
    // in this service's configuration or its secret store. It is the
    // operator's to have made at the policy's strength; nothing derived from
    // the plaintext (a Kerberos key) exists for it until the password is
    // changed, which the bootstrap banner asks for anyway.
    const hashed = !!supplied && this.deps.crypto.isHashedSecret(supplied);
    // `generated` is TRUE only for one this service made up: it is what tells
    // `preparePassword()` to skip the checks that are about a person choosing
    // a password. A SUPPLIED one is somebody's choice and is held to the
    // policy, so that a value the policy refuses is found here rather than at
    // the first sign-in that cannot happen.
    const written = hashed
      ? this.writeSuppliedHash(username, supplied)
      : this.setPassword(username, password, { generated: !supplied });
    if (!written.ok && supplied) {
      // NOT REPLACED WITH A GENERATED ONE. Falling back would put a working
      // credential in the log of a deployment whose operator set this setting
      // precisely so that it would not be there, and would leave the value in
      // their secret store not working with nothing saying which.
      log.error(errorCodes.tag('STS-AUTHN-0205') +
                'credentials: PRODUCT MODE AND NOBODY CAN SIGN IN. The ' +
                'password given in admin.bootstrapPassword was refused by ' +
                'the password policy: ' + (written.errors || []).join(' ') +
                ' It was NOT replaced with a generated one. Put a password ' +
                'the policy accepts where that setting reads from and ' +
                'restart; /admin/policies is the policy in force.');
      log.debug('Leaving Credentials.bootstrap(). The supplied password was ' +
                'refused.');
      return { ran: false, why: (written.errors || []).join(' ') };
    }
    if (!written.ok) {
      log.error(errorCodes.tag('STS-AUTHN-0064') +
                'credentials: PRODUCT MODE AND NOBODY CAN SIGN IN. A ' +
                'bootstrap account could not be created: ' +
                (written.errors || []).join(' ') + ' There is no way into ' +
                'this service until a credential is set — start in ' +
                'development mode, provision one, and restart.');
      log.debug('Leaving Credentials.bootstrap(). The write failed.');
      return { ran: false, why: (written.errors || []).join(' ') };
    }
    // A PASSWORD CREATED, TOLD AS CAEP `credential-change` (#237) where the
    // realm has a stream that takes it. A realm with no streams — a fresh
    // deployment, the usual case — sends nothing, and says so at debug.
    this.noteBootstrapPassword(username, 'at startup');
    // TWO ANNOUNCEMENTS, AND THE DIFFERENCE IS THE ONE THING THAT MATTERS: a
    // generated password is printed because nothing else holds it, and a
    // supplied one is NOT, because the operator already has it and printing
    // it would undo the reason they set it.
    if (supplied) {
      log.warn('=======================================================\n' +
               'PRODUCT MODE BOOTSTRAP — an account was created.\n' +
               '\n' +
               '  username: ' + username + '\n' +
               '  password: from admin.bootstrapPassword — NOT PRINTED, and ' +
               'not printed anywhere else either.\n\nNobody in this ' +
               'realm\'s directory held a credential, so this account was ' +
               'given the password you configured. It is stored as a ' +
               'hash and CANNOT be read back — only reset.\n\nCHANGE IT. ' +
               'Sign in at /admin, or POST /admin-api/users/set-password.\n' +
               '=======================================================');
      log.debug('Leaving Credentials.bootstrap(). A configured password.');
      return { ran: true, username: username, supplied: true };
    }
    // NOT IN THE LOG (#1493, ASVS 5.0.0 16.2.5): the password goes to a file only
    // this service's user can read, unless an operator asked for the old way.
    const held = this.writeBootstrapPassword(username, password);
    if (held) {
      // A second bootstrap of this realm in this start must leave it.
      this.bootstrapPasswordWritten.add(
        String(this.deps.realms.currentId()));
    }
    log.warn('=======================================================\n' +
             'PRODUCT MODE BOOTSTRAP — THIS IS SHOWN ONCE AND NEVER AGAIN.\n' +
             '\n' +
             '  username: ' + username + '\n' +
             (held ? '  password: in the file ' + held + '\n' +
                     '  A start after this password is changed removes this ' +
                     'file.\n'
                   : '  password: ' + password + '\n') +
             '\nNobody in this realm\'s ' +
             'directory held a credential, so this one was generated so that ' +
             'the service is reachable. It is stored as a hash and ' +
             'CANNOT be recovered — only reset.\n\nCHANGE IT. Sign in at ' +
             '/admin, or POST ' +
             '/admin-api/users/set-password.\n' +
             '=======================================================');
    log.debug('Leaving Credentials.bootstrap(). An account was created.');
    return { ran: true, username: username };
  }

  // ---------------------------------------------------------------------------
  // ONE BOOTSTRAP FOR THE CLUSTER (2026-09-14, #46 section 8).
  //
  // **N NODES COLD-STARTED AGAINST AN EMPTY STORE PRINTED N PASSWORDS.** Each
  // restored the same empty directory, each asked "does anybody hold a
  // credential", each got no, and each generated, logged and wrote its own. The
  // entry is last writer wins, so exactly one of the N passwords in N logs
  // worked and nothing said which. Worse, the account ITSELF was made N times:
  // `seedBootstrapAdministrator()` creates the entry on every node, and a node
  // whose create committed after another node's password write replaced the
  // entry with one that has no password at all — N passwords and none working.
  //
  // **SO THE WHOLE STEP — SEED AND PASSWORD — IS ONE CLAIM PER REALM.** `work`
  // is the caller's (`server.js` seeds the administrator and then calls
  // `bootstrap()`; this file cannot require `admin_rbac.js`, which requires
  // it), and it runs only on the node that wins the claim, after that node has
  // caught up with the store — so a node whose claim was won because an earlier
  // winner's claim EXPIRED still sees the credential that winner wrote and does
  // nothing. The winner waits for its own writes to commit and then gives the
  // claim back, so a node starting afterwards asks the question again against a
  // directory that answers it.
  //
  // **WHAT A NODE THAT LOSES SEES**: one info line naming the node holding the
  // claim and when it took it, and NO password — it seeds nothing and writes
  // nothing, and it does not remove the password file, which the winner may
  // have just written on a data directory the nodes share. A node that wins
  // the claim AFTER the winner gave it back does reach the removal, which is
  // why that removal waits until the password in the file no longer opens its
  // account (`removeLeftoverBootstrapPassword()`, #1969). The password is in
  // the winner's file, or its log when admin.logBootstrapPassword is on. If
  // the winner died
  // before it wrote, the claim expires (`BOOTSTRAP_CLAIM_TTL_MS`) and the next
  // node to start runs the bootstrap; a service nobody can sign in to for that
  // long is the price of never printing a password that does not work.
  //
  // **A STORE THAT CANNOT BE ASKED RUNS NOTHING** (`STS-AUTHN-0185`), for the
  // same reason: a node that cannot prove it is the only one generating must
  // not print a credential that another node may be overwriting. On memory or
  // ldif the claim is this process's, always won, and this is exactly the old
  // step.
  // ---------------------------------------------------------------------------
  /** How long the cluster-wide bootstrap claim is held. */
  static readonly BOOTSTRAP_CLAIM_TTL_MS = 5 * 60 * 1000;

  /**
   * Runs the bootstrap once for the cluster, under a claim, giving the claim
   * back only once the writes have committed.
   *
   * A store that cannot be asked runs nothing (`STS-AUTHN-0185`).
   * @param realmId - the realm
   * @param work - the bootstrap to run
   * @returns a promise of what `work` answered, or `{ ran: false, … }` when
   *   another node holds the claim or the store could not be asked
   */
  bootstrapOnce(realmId, work) {
    const { log, errorCodes, claims } = this.deps;
    const { BOOTSTRAP_CLAIM_TTL_MS } = Credentials;
    log.debug("Entering Credentials.bootstrapOnce(). realm=" + realmId);
    const persistence = this.sharedStore();
    log.debug("Leaving Credentials.bootstrapOnce(). Claiming.");
    return claims.claim({ scope: 'ops.bootstrap', value: 'administrator',
                          ttlMs: BOOTSTRAP_CLAIM_TTL_MS,
                          realm: String(realmId || '') })
      .then((claimed) => {
        if (!claimed.ok && claimed.reason === 'used') {
          const holder = claimed.existing || {};
          // `existing` is null when the holder gave the claim back between this
          // node's INSERT and its look at the row — it has already finished.
          log.info('credentials: another node (' + (holder.origin
                     ? holder.origin + ', since ' +
                       new Date(Number(holder.claimedAt)).toISOString()
                     : 'which has just finished') + ') holds the ' +
                   'product-mode bootstrap for the "' +
                   (realmId || 'default') + '" realm. This node seeds ' +
                   'nothing and generates no password; if one is generated ' +
                   'it is in THAT node\'s log.');
          return { ran: false, lost: true, holder: holder };
        }
        if (!claimed.ok) {
          log.error(errorCodes.tag('STS-AUTHN-0185') + 'credentials: the ' +
                    'bootstrap for the "' + (realmId || 'default') + '" ' +
                    'realm was NOT attempted: this node could not ask the ' +
                    'store whether another node is running it (' +
                    (claimed.why || claimed.reason) + '). Restart once the ' +
                    'store answers.');
          return { ran: false, why: 'the store could not be asked' };
        }
        return Promise.resolve().then(() => {
          return persistence.clusterStore() &&
            typeof persistence.syncNow === 'function'
            ? persistence.syncNow() : null;
        }).catch((e) => {
          log.warn('credentials: catching up before the bootstrap failed (' +
                   ((e && e.message) || e) + '); it runs against what this ' +
                   'node restored.');
          return null;
        }).then(() => {
          return work();
        }).then((result) => {
          // THE CLAIM IS GIVEN BACK ONLY ONCE THE WRITES HAVE COMMITTED, so the
          // next node to take it reads a directory that already holds them.
          return Promise.resolve().then(() => {
            return persistence.clusterStore()
              ? Promise.all([persistence.flush(), persistence.flushMinted()])
              : null;
          }).catch((e) => {
            log.debug("Caught in Credentials.bootstrapOnce(): " +
                      ((e && e.message) || e));
            return null;
          }).then(() => {
            return claims.release(claimed.handle);
          }).then(() => {
            return result;
          });
        });
      });
  }

  // ---------------------------------------------------------------------------
  // THE KEYS SOMEBODY HOLDS, AND WHAT THEY ARE FOR.
  // ---------------------------------------------------------------------------
  /**
   * Returns the security keys a person holds, and what each is for.
   *
   * @param username - the person
   * @returns the keys
   */
  keysOf(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.keysOf(). username=' + username);
    if (!directory || typeof directory.readWebauthn !== 'function') {
      log.debug('Leaving Credentials.keysOf(). No store.');
      return [];
    }
    let raw = [];
    try {
      raw = directory.readWebauthn(String(username || '').trim()) || [];
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0065') +
                'credentials: reading the security keys for ' + username +
                ' threw: ' + e.message);
      log.debug("Leaving Credentials.keysOf().");
      return [];
    }
    const out = this.keysFromValues(raw, username);
    log.debug('Leaving Credentials.keysOf(). ' + out.length + ' key(s).');
    return out;
  }

  // WHAT A STORED VALUE IS AS A KEY, in one place (#352): `keysOf()` reads
  // the values for one person and `factorCensus()` is handed them for many,
  // and both must agree about which values are keys at all.
  private keysFromValues(raw, username) {
    const { log } = this.deps;
    log.debug('Entering Credentials.keysFromValues().');
    const out = Credentials.keysOfValues(raw, username);
    log.debug('Leaving Credentials.keysFromValues(). ' + out.length + '.');
    return out;
  }

  // THE SAME RULE FOR A CALLER WITH NO INSTANCE IN HAND (#942): the passkey
  // report (`common/passkey_report.ts`) is handed a person's raw values by
  // the directory, at the two doors that write them and a page at a time by
  // its recount, and must count exactly the values `keysOf()` calls keys —
  // a second parse there would be a second answer to "which values are
  // keys". `keysFromValues()` above is this, so the two cannot drift.
  /**
   * Reads a person's stored `stsWebauthnCredential` values as keys: each
   * value that is JSON this service wrote, with a credential id and a public
   * key. Anything else is skipped with a warning.
   *
   * @param raw - the attribute's values, as the directory holds them
   * @param username - whose they are, for the warning
   * @returns the parsed keys
   */
  static keysOfValues(raw: unknown, username: unknown): any[] {
    helpers.log.debug('Entering Credentials.keysOfValues().');
    const { WEBAUTHN_ATTRIBUTE } = Credentials;
    const out = [];
    (Array.isArray(raw) ? raw : []).forEach((value) => {
      try {
        const parsed = JSON.parse(value);
        if (parsed && parsed.credentialId && parsed.publicKeyJwk) {
          // A ROLE STORED BEFORE #1135 is dropped here, the one place a
          // value becomes a key, so no reader can decide on it and the next
          // rewrite of the attribute leaves it off.
          delete parsed.role;
          out.push(parsed);
        }
      } catch (e) {
        // A value some other client wrote. Skipped with a warning rather than
        // throwing: one malformed key must not stop the others being usable.
        helpers.log.warn('credentials: a ' + WEBAUTHN_ATTRIBUTE + ' value ' +
                         'on ' + String(username) + ' is not JSON this ' +
                         'service wrote and is being ignored: ' + e.message);
      }
    });
    helpers.log.debug('Leaving Credentials.keysOfValues(). ' + out.length +
                      '.');
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE USER HANDLE (#474, 2026-10-06): the `user.id` every credential this
  // person registers is created under, and what a DISCOVERABLE credential
  // hands back as `userHandle` to say whose it is.
  //
  // **IT WAS THE USERNAME'S BYTES**, at every door that registered a key and
  // in the Signal API's `userId`. WebAuthn Level 3 section 5.4.3 says the
  // handle MUST NOT carry personally identifying information and SHOULD be 64
  // random bytes, and it is the ONE thing a usernameless sign-in identifies
  // the account by: a name as the handle is a name stored on every
  // authenticator the person ever used, and a handle that stops matching the
  // day the account is renamed.
  //
  // **ONE PER PERSON, KEPT FOR GOOD**, on their entry as
  // `stsWebauthnUserHandle`: every key they register carries the same one,
  // so a credential manager groups them as one account, and removing the
  // last key does not remove it. Minted the first time a ceremony needs one.
  // Each key also records the handle IT was created under (`userHandle` on
  // the row), because that is what its authenticator will hand back.
  //
  // **A KEY REGISTERED BEFORE THIS HAS NO `userHandle` ON ITS ROW** and was
  // created under the username's bytes. rcbj's decision on #474: it goes on
  // working where the username is typed first (it is found by its credential
  // id, as always), and it NEVER identifies anybody in the usernameless
  // flow — a name is not a handle this service minted, and accepting one
  // would make the username the credential's identifier after all. No
  // migration: the person registers the key again to sign in without a name.
  // ---------------------------------------------------------------------------
  /** The attribute that holds a person's WebAuthn user handle. */
  static readonly WEBAUTHN_USER_HANDLE_ATTRIBUTE = 'stsWebauthnUserHandle';

  // ---------------------------------------------------------------------------
  // THE TWO LANES (#643, 2026-10-19): a classical passkey and a post-quantum
  // one, held by one person at once, on one authenticator if it can make both.
  // `authn/webauthn_policy.ts` argues why a lane needs its own handle, its own
  // algorithms and its own exclude list; this file keeps the person's half:
  //
  //   * A SECOND HANDLE, `stsWebauthnPqcUserHandle`, minted the first time a
  //     post-quantum ceremony needs one and kept for good, like the first —
  //     and only ever BESIDE the first, which the directory's owner index
  //     walks (`ldap_server.js`, `webauthnUserHandleHolder()`).
  //   * THE LANE ON THE KEY ROW (`lane`), chosen when the enrolment began and
  //     carried on the pending record like the role, never read back off the
  //     browser's answer. A row with none — every key enrolled before #643 —
  //     is CLASSICAL (`keyLane()`).
  //   * THE NAME A CREDENTIAL MANAGER SHOWS for the post-quantum lane NAMES
  //     ITS ALGORITHM (rcbj on #643): `<username>+ml-dsa` and a display name
  //     ending ` (ML-DSA)` at creation (`laneUser()`), when the algorithm the
  //     authenticator will pick is not yet known; and, once the rows record
  //     it, `<username>+ml-dsa-65` in the Signal API's
  //     `signalCurrentUserDetails` where every post-quantum key the person
  //     holds uses that one algorithm (`laneSignalUser()`) — the generic
  //     name again where they use more than one. **IT IS NEVER A SIGN-IN
  //     NAME**: nothing here strips the suffix, and the sign-in screen
  //     refuses a typed name ending in one (`isLaneName()`, STS-AUTHN-0354).
  //     The handle, not the name, is what an assertion is matched by.
  // ---------------------------------------------------------------------------
  /** The attribute that holds a person's post-quantum lane handle (#643). */
  static readonly WEBAUTHN_PQC_USER_HANDLE_ATTRIBUTE =
    'stsWebauthnPqcUserHandle';

  /**
   * The two lanes (#643), in the order a page offers them: `primary`, the
   * person's own handle (`classical` until #2444, still read as it through
   * `webauthnPolicy.laneOf()`), and `pqc`.
   */
  static readonly LANES: ReadonlyArray<string> = ['primary', 'pqc'];

  /**
   * What the post-quantum lane appends to `user.name` at creation (#643),
   * before the algorithm is known.
   */
  static readonly PQC_NAME_SUFFIX = '+ml-dsa';

  /** What it appends to `user.displayName` at creation (#643). */
  static readonly PQC_DISPLAY_SUFFIX = ' (ML-DSA)';

  // A NAME THAT ENDS IN A LANE'S SUFFIX (#643): `+ml-dsa`, `+ml-dsa-65` and
  // the like, and `+pqc`, the name the plan first carried. What a
  // credential manager shows for the post-quantum lane, so never a name
  // anybody signs in with.
  private static readonly LANE_NAME_SHAPE = /\+(ml-dsa(-[0-9]+)?|pqc)$/i;

  /**
   * Says whether a typed name has the shape of a post-quantum lane's
   * credential-manager name (#643): it ends `+ml-dsa`, `+ml-dsa-<n>` or
   * `+pqc`. The sign-in screen refuses such a name.
   *
   * @param name - the typed name
   * @returns true where it does
   */
  static isLaneName(name: unknown): boolean {
    helpers.log.debug("Entering Credentials.isLaneName().");
    const out = Credentials.LANE_NAME_SHAPE.test(String(name || '').trim());
    helpers.log.debug("Leaving Credentials.isLaneName(). " + out);
    return out;
  }

  /**
   * The lane a stored key was created in (#643): its row's `lane`, and
   * `primary` (#2444; `classical` until then) for a row with none — every
   * key in the person's own lane, and every key enrolled before the lanes.
   *
   * @param key - the stored key row
   * @returns `primary` or `pqc`
   */
  static keyLane(key: any): string {
    helpers.log.debug("Entering Credentials.keyLane().");
    const lane = key && key.lane === 'pqc' ? 'pqc' : 'primary';
    helpers.log.debug("Leaving Credentials.keyLane(). " + lane);
    return lane;
  }

  /**
   * The `user.name` and `user.displayName` a registration in a lane sends
   * (#643): as given for the primary lane; `<username>+ml-dsa` and the
   * display name with ` (ML-DSA)` for the post-quantum one, within the 64
   * characters the display name is held to.
   *
   * @param username - the person
   * @param display - the display name the door would send
   * @param lane - `primary` or `pqc` (`classical`, its name until #2444,
   *   is read as `primary`)
   * @returns `{ name, displayName }`
   */
  static laneUser(username: string, display: string,
                  lane?: string): { name: string; displayName: string } {
    helpers.log.debug("Entering Credentials.laneUser(). lane=" +
                      String(lane || ''));
    const name = String(username || '');
    const shown = String(display || name);
    if (String(lane || '') !== 'pqc') {
      helpers.log.debug("Leaving Credentials.laneUser(). Classical.");
      return { name: name, displayName: shown };
    }
    helpers.log.debug("Leaving Credentials.laneUser(). Post-quantum.");
    return Credentials.suffixed(name, shown, Credentials.PQC_NAME_SUFFIX,
                                Credentials.PQC_DISPLAY_SUFFIX);
  }

  /**
   * The name and display name the Signal API sends for a lane (#643): the
   * primary lane's as given; the post-quantum lane's naming its algorithm
   * — `<username>+ml-dsa-65`, `<display> (ML-DSA-65)` — where every key of
   * that lane the person holds uses one algorithm, and the creation name
   * (`laneUser()`) where they use more than one, or none is recorded.
   *
   * @param username - the person
   * @param display - the display name the door would send
   * @param lane - `primary` or `pqc` (`classical`, its name until #2444,
   *   is read as `primary`)
   * @param keys - the person's stored keys (every lane; filtered here)
   * @returns `{ name, displayName }`
   */
  static laneSignalUser(username: string, display: string, lane: string,
                        keys: any[]): { name: string; displayName: string } {
    helpers.log.debug("Entering Credentials.laneSignalUser(). lane=" + lane);
    if (String(lane || '') !== 'pqc') {
      helpers.log.debug("Leaving Credentials.laneSignalUser(). Classical.");
      return Credentials.laneUser(username, display, lane);
    }
    const names = (keys || []).filter(function (one) {
      return Credentials.keyLane(one) === 'pqc';
    }).map(function (one) {
      return Credentials.keyAlgorithm(one).name;
    }).filter(function (name, i, all) {
      return all.indexOf(name) === i;
    });
    if (names.length !== 1 || !/^ML-DSA-[0-9]+$/.test(names[0])) {
      helpers.log.debug("Leaving Credentials.laneSignalUser(). " +
                        names.length + " algorithm(s); the generic name.");
      return Credentials.laneUser(username, display, lane);
    }
    helpers.log.debug("Leaving Credentials.laneSignalUser(). " + names[0]);
    return Credentials.suffixed(String(username || ''),
                                String(display || username || ''),
                                '+' + names[0].toLowerCase(),
                                ' (' + names[0] + ')');
  }

  // A name and a display name with a lane's suffixes, the display name kept
  // within the 64 characters `passkeyPolicy.displayNameFor()` holds it to.
  private static suffixed(name: string, shown: string, nameSuffix: string,
                          displaySuffix: string) {
    helpers.log.debug("Entering Credentials.suffixed().");
    const room = 64 - displaySuffix.length;
    helpers.log.debug("Leaving Credentials.suffixed().");
    return { name: name + nameSuffix,
             displayName: Array.from(shown).slice(0, room).join('').trim() +
                          displaySuffix };
  }

  // A handle this service minted: 64 bytes (section 5.4.3), base64url, so
  // exactly 86 characters. Anything else on an entry or a key row is not one.
  private static readonly USER_HANDLE_SHAPE = /^[A-Za-z0-9_-]{86}$/;

  /**
   * Mints a WebAuthn user handle: 64 random bytes (WebAuthn Level 3 section
   * 5.4.3), base64url.
   *
   * @returns the handle
   */
  newUserHandle() {
    const { log, crypto } = this.deps;
    log.debug("Entering Credentials.newUserHandle().");
    const handle = crypto.randomToken(512);
    log.debug("Leaving Credentials.newUserHandle().");
    return handle;
  }

  /**
   * Says whether a value is a user handle this service minted.
   *
   * @param value - the value
   * @returns true for 64 bytes of base64url
   */
  static isUserHandle(value: unknown): boolean {
    helpers.log.debug("Entering Credentials.isUserHandle().");
    helpers.log.debug("Leaving Credentials.isUserHandle().");
    return typeof value === 'string' &&
      Credentials.USER_HANDLE_SHAPE.test(value);
  }

  /**
   * The handle a key registered before #474 was created under: the
   * username's UTF-8 bytes, base64url.
   *
   * @param username - the person
   * @returns the handle
   */
  static legacyUserHandle(username: string): string {
    helpers.log.debug("Entering Credentials.legacyUserHandle().");
    helpers.log.debug("Leaving Credentials.legacyUserHandle().");
    return Buffer.from(String(username || ''), 'utf8').toString('base64url');
  }

  // WHETHER A KEY CAN ANSWER THE USERNAMELESS SIGN-IN (#474), for the pages
  // that list keys: a PRIMARY key created under a minted handle, and not one
  // the browser said is not discoverable. `null` from credProps is "probably":
  // nothing signed says, and the setting asks the authenticator for one.
  /**
   * Says whether a stored key can sign its owner in with no username, and
   * why not, in a person's words.
   *
   * @param key - the stored key row
   * @returns `{ ready, text }`
   */
  static withoutUsername(key: any): { ready: boolean; text: string } {
    helpers.log.debug("Entering Credentials.withoutUsername().");
    const one = key || {};
    // Every key may sign its owner in on its own since #1135, so what is
    // left to say is whether the browser can find it.
    const out = !Credentials.isUserHandle(one.userHandle)
        ? { ready: false, text: 'no — it was created before passkeys could ' +
            'sign in without a username; create it again to use it that way' }
        : (one.discoverable === false
          ? { ready: false, text: 'no — it is not stored on the ' +
              'authenticator, so the browser cannot find it by itself' }
          : { ready: true, text: one.discoverable === true ? 'yes'
              : 'probably — the browser did not say whether it is stored on ' +
                'the authenticator' });
    helpers.log.debug("Leaving Credentials.withoutUsername(). " + out.ready);
    return out;
  }

  /**
   * Returns a person's WebAuthn user handle, minting and storing one where
   * `mint` is asked and their entry holds none.
   *
   * @param username - the person
   * @param opts - `mint`: store a new handle on an entry that holds none;
   *   `lane` (#643): `pqc` for the post-quantum lane's handle, which is
   *   minted only beside the classical one (minted first where `mint` is
   *   asked)
   * @returns the handle, or '' where there is none (no entry, no store, or
   *   none held and none asked for)
   */
  userHandleOf(username, opts?: { mint?: boolean; lane?: string }) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const name = String(username || '').trim();
    const lane = opts && opts.lane === 'pqc' ? 'pqc' : 'primary';
    log.debug("Entering Credentials.userHandleOf(). username=" + name +
              ", lane=" + lane);
    if (!directory || typeof directory.readWebauthnUserHandle !== 'function') {
      log.debug("Leaving Credentials.userHandleOf(). No store.");
      return '';
    }
    // THE POST-QUANTUM HANDLE STANDS BESIDE THE CLASSICAL ONE (#643): the
    // directory refuses it otherwise, so a ceremony that mints the second
    // mints the first before it.
    const mint = !!(opts && opts.mint);
    if (lane === 'pqc' && !this.userHandleOf(name, { mint: mint })) {
      log.debug("Leaving Credentials.userHandleOf(). No classical handle " +
                "for the post-quantum one to stand beside.");
      return '';
    }
    let held = '';
    try {
      held = String(directory.readWebauthnUserHandle(name, lane) || '');
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0065') + 'credentials: reading ' +
                'the WebAuthn user handle of ' + name + ' threw: ' +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.userHandleOf(). The read threw.");
      return '';
    }
    if (Credentials.isUserHandle(held)) {
      log.debug("Leaving Credentials.userHandleOf(). Held.");
      return held;
    }
    if (!mint || typeof directory.writeWebauthnUserHandle !== 'function') {
      log.debug("Leaving Credentials.userHandleOf(). None held.");
      return '';
    }
    const minted = this.newUserHandle();
    let written = false;
    try {
      written = !!directory.writeWebauthnUserHandle(name, minted, lane);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0068') + 'credentials: storing ' +
                'a WebAuthn user handle for ' + name + ' threw: ' +
                ((e && e.message) || e));
    }
    log.debug("Leaving Credentials.userHandleOf(). " +
              (written ? 'Minted.' : 'No entry to hold one.'));
    return written ? minted : '';
  }

  /**
   * Finds the person whose entry holds a WebAuthn user handle, and the lane
   * it is the handle of (#643): either of a person's two handles names them.
   *
   * @param handle - the handle an assertion returned, base64url
   * @returns `{ username, lane }`, or null when nobody holds it (or it is
   *   not a handle this service mints)
   */
  userHandleHolder(handle): { username: string; lane: string } | null {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.userHandleHolder().");
    if (!Credentials.isUserHandle(handle) || !directory ||
        typeof directory.webauthnUserHandleHolder !== 'function') {
      log.debug("Leaving Credentials.userHandleHolder(). Not a handle, or " +
                "no store.");
      return null;
    }
    let found: any = null;
    try {
      found = directory.webauthnUserHandleHolder(String(handle));
    } catch (e) {
      log.debug("Caught in Credentials.userHandleHolder(): " +
                ((e && e.message) || e));
      found = null;
    }
    const out = found && found.owner
      ? { username: String(found.owner),
          lane: found.lane === 'pqc' ? 'pqc' : 'primary' }
      : null;
    log.debug("Leaving Credentials.userHandleHolder(). " +
              (out ? 'Found, ' + out.lane + '.' : 'Nobody.'));
    return out;
  }

  /**
   * Finds the person whose entry holds a WebAuthn user handle — in either
   * lane since #643.
   *
   * @param handle - the handle an assertion returned, base64url
   * @returns their username, or '' when nobody holds it (or it is not a
   *   handle this service mints)
   */
  ownerOfUserHandle(handle) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.ownerOfUserHandle().");
    if (!Credentials.isUserHandle(handle) || !directory ||
        typeof directory.webauthnUserHandleOwner !== 'function') {
      log.debug("Leaving Credentials.ownerOfUserHandle(). Not a handle, or " +
                "no store.");
      return '';
    }
    let owner = '';
    try {
      owner = String(directory.webauthnUserHandleOwner(String(handle)) || '');
    } catch (e) {
      log.debug("Caught in Credentials.ownerOfUserHandle(): " +
                ((e && e.message) || e));
      owner = '';
    }
    log.debug("Leaving Credentials.ownerOfUserHandle(). " +
              (owner ? 'Found.' : 'Nobody.'));
    return owner;
  }

  // ---------------------------------------------------------------------------
  // WEBAUTHN LEVEL 3 SECTION 7.2, STEP 6 (#474): an assertion's `userHandle`
  // must name the account that owns the credential. The browser has always
  // sent it; nothing here read it until now.
  //
  //   * ABSENT, where the person was named before the ceremony (the username
  //     was typed): allowed — the specification makes it optional there, and
  //     a non-discoverable credential has none to send.
  //   * ABSENT in a usernameless ceremony: refused by the caller, which has
  //     nobody to check it against (`requireHandle`).
  //   * PRESENT: it must be the handle the KEY was created under, which for a
  //     key registered since #474 is the person's own handle and for one
  //     registered before is the username's bytes. A legacy key's name
  //     handle is accepted ONLY where the username was typed
  //     (`requireHandle` false) — the decision in the header above.
  // ---------------------------------------------------------------------------
  /**
   * Checks an assertion's `userHandle` against the key it names (WebAuthn
   * Level 3 section 7.2 step 6).
   *
   * @param username - the person the key is enrolled for
   * @param key - the stored key row
   * @param presented - the `userHandle` the browser returned, base64url, or
   *   empty
   * @param requireHandle - true in a usernameless ceremony
   * @returns `{ ok: true }`, or `{ ok: false, why }` marked with its code
   */
  userHandleRefusal(username, key, presented, requireHandle) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Credentials.userHandleRefusal().");
    const given = String(presented || '');
    const own = String((key && key.userHandle) || '');
    if (!given) {
      log.debug("Leaving Credentials.userHandleRefusal(). None presented.");
      return requireHandle
        ? errorCodes.mark({ ok: false, why: 'the authenticator returned no ' +
                            'user handle, so the passkey names no account' },
                          'STS-AUTHN-0302')
        : { ok: true };
    }
    if (own) {
      // The KEY's handle, which is the person's own unless two ceremonies
      // minted one each before either was stored; the owner lookup of a
      // usernameless sign-in reads the ENTRY's, so such a key is simply not
      // found there and still works where the username is typed.
      const ok = given === own;
      log.debug("Leaving Credentials.userHandleRefusal(). " +
                (ok ? 'Matched.' : 'Does not match.'));
      return ok ? { ok: true }
        : errorCodes.mark({ ok: false, why: 'the user handle the ' +
                            'authenticator returned is not the one the key ' +
                            'was registered under' }, 'STS-AUTHN-0303');
    }
    if (requireHandle) {
      log.debug("Leaving Credentials.userHandleRefusal(). A key registered " +
                "before #474, in a usernameless ceremony.");
      return errorCodes.mark({ ok: false, why: 'this passkey was registered ' +
                               'before passkeys could sign in without a ' +
                               'username' }, 'STS-AUTHN-0304');
    }
    const ok = given === Credentials.legacyUserHandle(username);
    log.debug("Leaving Credentials.userHandleRefusal(). A key registered " +
              "before #474: " + (ok ? 'matched' : 'does not match') + ".");
    return ok ? { ok: true }
      : errorCodes.mark({ ok: false, why: 'the user handle the ' +
                          'authenticator returned is not the one the key ' +
                          'was registered under' }, 'STS-AUTHN-0303');
  }

  // Add one. The caller has already verified the registration ceremony — this
  // records what it produced.
  /**
   * Records a security key whose registration ceremony the caller has
   * already verified.
   *
   * @param username - the person
   * @param credential - what the ceremony produced
   * @param opts - `upgrade` (#939): `{ credentialId, mode }`, the classical
   *   passkey this key upgrades and what the write does to it — `replace`
   *   puts this key in its place, `alongside` keeps it beside this one
   * @returns `{ ok: true, username, credentialId, … }`, or a refusal
   */
  addKey(username, credential, opts?) {
    const { log, backupCodes, webauthnPolicy, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.addKey().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.addKey(). username=' + name);
    if (!directory || typeof directory.writeWebauthn !== 'function') {
      log.debug("Leaving Credentials.addKey().");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed, so a security key ' +
                                   'cannot be recorded.'] });
    }
    // ---------------------------------------------------------------------
    // THE `webauthn.*` POLICY, CHECKED AT THE ONE PLACE A KEY IS WRITTEN
    // (2026-09-10).
    //
    // HERE AND NOT AT EACH DOOR, which is the same argument `setPassword()`
    // makes about hashing: there are several ways to enrol a key — the sign-in
    // screen's ceremony, the portal's setup form, the portal's key page and an
    // activation link — and a check at each is one more chance for one of them
    // to be added without it. This is the
    // only function that puts a key on an entry, so a policy enforced here is a
    // policy enforced everywhere.
    //
    // **WHAT IT ASKS IS WHETHER A KEY MAY BE ENROLLED AT ALL** (#1135): a
    // key has no role, so how it is used is asked at the sign-in
    // (`webauthnPolicy.useAllowed()`), and here only whether WebAuthn is on
    // and the realm accepts a key in at least one use.
    const allowed = webauthnPolicy.enrolmentAllowed();
    if (!allowed.ok) {
      log.info('credentials: a passkey was NOT enrolled for ' +
               name + '. ' + allowed.why);
      log.debug("Leaving Credentials.addKey().");
      return coded(errorCodes.codeOf(allowed) || 'STS-AUTHN-0044',
                   { ok: false, errors: [allowed.why] });
    }
    // THE LANE (#643), asked here for the same reason: the enforcement is
    // at the one writer, so a switch turned off while somebody was touching
    // their key refuses the post-quantum one here whatever door began it. A
    // key written with no lane is in the primary lane, as every key before
    // #643 is; `classical`, its name until #2444, is read as it.
    const lane = webauthnPolicy.laneOf((credential || {}).lane) || 'primary';
    const laneAllowed = webauthnPolicy.laneRefusal(lane);
    if (!laneAllowed.ok) {
      log.info('credentials: a passkey in the "' + lane + '" lane was NOT ' +
               'enrolled for ' + name + '. ' + laneAllowed.why);
      log.debug("Leaving Credentials.addKey(). The lane is not offered.");
      return coded(errorCodes.codeOf(laneAllowed) || 'STS-AUTHN-0351',
                   { ok: false, reason: 'lane', errors: [laneAllowed.why] });
    }
    // A SYNCED PASSKEY WHERE THE REALM TAKES ONLY DEVICE-BOUND ONES (#528):
    // the passkey policy's `backupEligibility`, asked of the authenticator
    // data's BE flag, which both ceremony doors put on the record. Here for
    // the enrolment check's reason — the one writer — and ahead of the cap,
    // so the answer names the rule rather than a count.
    // THE PERSON'S PASSKEY POLICY (#535) where the door selected none.
    if (!this.deps.passkeyPolicy.hasSelection()) {
      this.deps.passkeyPolicy.select(name, '');
    }
    // AN ADMINISTRATOR'S ENROLMENT (#945), refused HERE, the one writer, while
    // the person's passkey policy does not allow it (`adminEnrolment` off,
    // the default) — whatever door began it and however long ago, so a
    // switch turned off while the administrator was touching the key
    // refuses it. Only a record `enrolledByOf()` accepts says an
    // administrator enrolled the key; anything else is no such claim.
    const enrolledBy = Credentials.enrolledByOf((credential || {}).enrolledBy);
    if (enrolledBy && !this.deps.passkeyPolicy.adminEnrolmentAllowed()) {
      log.info('credentials: a passkey ' + enrolledBy.username + ' enrolled ' +
               'for ' + name + ' was NOT written: the passkey policy does ' +
               'not let an administrator enrol one (adminEnrolment off).');
      log.debug("Leaving Credentials.addKey(). Administrator enrolment off.");
      return coded('STS-AUTHN-0440', { ok: false, reason: 'admin-enrolment',
               errors: [Credentials.ADMIN_ENROLMENT_OFF] });
    }
    // ONE QUESTION TO THE ISSUANCE POLICY (#536): the key's BE flag, the
    // minimum PIN length it reported (#529), the device serial its
    // trusted attestation named (#532), and its signature algorithm with
    // the lane it is being made in (#718) — the policy decides, in that
    // order, under the selected passkey policy's rows. A flag the ceremony
    // never read is not asked about. The algorithm is always known: the
    // ceremony's, else what `keyAlgorithm()` reads off the key itself, so
    // a key written by value is held to a post-quantum requirement too;
    // whether it IS post-quantum is the question's to say, not this door's.
    // The same fact holds it to the algorithms the person's passkey profile
    // offers at registration (#940, the `profile-algorithm` group), whichever
    // door made it.
    const given = credential || {};
    const facts: Record<string, any> = {
      username: name,
      minPinLength: given.minPinLength,
      serial: (given.attestation || {}).deviceSerial,
      algorithm: Credentials.keyAlgorithm({
        algorithm: given.algorithm, coseAlg: given.coseAlg,
        publicKeyJwk: given.publicKeyJwk }).name,
      lane: lane,
      // AND WHAT ITS ATTESTATION WAS SIGNED WITH (#941), as the verifier
      // recorded it: always carried, so a key written by value with no
      // attestation (an import, a test) is held to a profile's
      // attestationAlgorithms too — it recorded none, which satisfies no
      // list. Whether they satisfy it is the question's to say.
      attestationAlgorithms: webauthnAttestation.recordedAlgorithms(
        given.attestation)
    };
    if (typeof given.backupEligible === 'boolean') {
      facts.backupEligible = given.backupEligible;
    }
    // THE CREDPROTECT LEVEL THE KEY REPORTED (#1955 P7), asked only of a
    // ceremony that ran — a door that ran none (an import) is held to no
    // level it was never asked for. `undefined` is "not asked"; null is
    // "asked, reported nothing".
    // WHILE THE LEVEL IS ENFORCED IT MUST BE PROVEN (the #1955 review):
    // the level is in the authenticator data, which only a TRUSTED
    // attestation vouches for — under `none` it is the browser's word — so
    // an unattested report counts as none (level 1), and the rule refuses
    // it. And an imported U2F key ran no ceremony, reported no level and
    // can prove none, so an import is refused while the rule is enforced.
    const credRule = this.deps.passkeyPolicy.credProtectRule(
      this.deps.passkeyPolicy.profileFor(name));
    if (credRule.enforce && given.appid) {
      log.info('credentials: a U2F key was NOT imported for ' + name +
               ': the passkey policy enforces credProtect level ' +
               credRule.level + ', which an imported key cannot prove.');
      log.debug("Leaving Credentials.addKey(). An import under an " +
                "enforced credProtect.");
      return coded('STS-AUTHN-0580', { ok: false, reason: 'cred-protect',
               errors: [Sentence.say('refusals.passkey.importCredProtect',
                 { level: credRule.level })] });
    }
    if (given.credProtect !== undefined) {
      facts.credProtect = given.credProtect;
      const att = given.attestation || {};
      if (credRule.enforce &&
          !(att.verified === true && att.trusted === true)) {
        facts.credProtect = null;
        facts.credProtectUnattested = true;
      }
    }
    // AN UPGRADE (#939): the classical passkey it upgrades, looked up NOW
    // among this person's keys — the entry as it is at the write, not as
    // it was at the proof — and its algorithm sent to the policy beside
    // what the write will do. Gone since the proof, nothing is written:
    // the classical key it was to replace or annotate is not there to be
    // left untouched, and a key added "beside" a key nobody holds is an
    // ordinary registration nobody began.
    const upgrade = opts && opts.upgrade ? opts.upgrade : null;
    const upgrading = upgrade ? this.keysOf(name).filter(function (one) {
      return String(one.credentialId) === String(upgrade.credentialId);
    })[0] || null : null;
    if (upgrade && (!upgrading ||
                    Credentials.keyAlgorithm(upgrading).postQuantum ||
                    (upgrade.mode === 'alongside' &&
                     upgrading.upgradedTo &&
                     this.keysOf(name).some(function (one) {
                       return String(one.credentialId) ===
                              String(upgrading.upgradedTo);
                     })))) {
      log.info('credentials: the passkey upgrade of ' + name + ' found ' +
               'the classical passkey gone or already upgraded at the ' +
               'write; nothing was written.');
      log.debug("Leaving Credentials.addKey(). The upgraded key is gone.");
      return coded('STS-AUTHN-0457', { ok: false, reason: 'upgrade',
               errors: [Sentence.say('refusals.passkey.upgradeGone')] });
    }
    if (upgrading) {
      facts.upgrade = { mode: upgrade.mode,
                        previousAlgorithm:
                          Credentials.keyAlgorithm(upgrading).name };
    }
    // WHO ENROLLED IT (#945): an administrator, on the person's behalf, in
    // the administrator's browser — told to the issuance policy as a fact
    // (the `enrolment` group), so a realm can forbid it by its own rule.
    // The person's own enrolment carries none, as before.
    if (enrolledBy) {
      facts.enrolledBy = enrolledBy;
    }
    // A DEVICE OR PASSKEY REPORTED LOST OR STOLEN (#3147).
    const lostDevice = Credentials.lostDeviceRefusal(credential);
    if (lostDevice) {
      log.info('credentials: a passkey was NOT enrolled for ' + name + ': ' +
               'its device is blocked in this realm.');
      log.debug("Leaving Credentials.addKey(). A blocked device.");
      return lostDevice;
    }
    const synced = this.deps.passkeyPolicy.refusalFor('registration', facts);
    if (synced) {
      const reason = synced.reason === 'pin-length' ? 'pin-length'
        : (synced.reason === 'backup-eligible' ? 'backup-eligible'
          : (synced.reason === 'post-quantum' ? 'post-quantum'
            : (synced.reason === 'attestation-algorithm'
              ? 'attestation-algorithm'
              // #940: an algorithm the person's profile does not offer.
              : (synced.reason === 'profile-algorithm' ? 'profile-algorithm'
                // #1955 P7: a credProtect level below the enforced one.
                : (synced.reason === 'cred-protect' ? 'cred-protect'
                  : (/^serial-/.test(synced.reason) ? 'device-serial'
                                                    : 'passkey-policy'))))));
      log.info('credentials: a passkey was NOT enrolled for ' + name +
               ' (' + synced.code + ', ' + reason + '): ' + synced.why);
      log.debug("Leaving Credentials.addKey(). Refused by the passkey " +
                "policy.");
      return coded(synced.code, { ok: false, reason: reason,
                                  errors: [synced.why] });
    }
    // HOW MANY. Several keys is the ordinary case and the specification expects
    // it — an assertion NAMES the credential that produced it, so there is none
    // of the ambiguity two shared secrets would have. The cap is here so that
    // an enrolment loop cannot grow an unbounded attribute on a directory
    // entry, which is a page that stops rendering and a flush that gets slower
    // rather than anything security-shaped.
    const held = this.keysOf(name);
    // ONE ROW PER CREDENTIAL ID, WHICHEVER DOOR ASKS (2026-09-14). The two
    // ceremony doors checked `excludeCredentials` against the list as it was
    // when the ceremony BEGAN, so the same attestation posted twice — or a key
    // written by another request since — became a second row for one device.
    // Asked here, the one writer, against the entry as it is now;
    // `addKeyClaimed()` below closes the concurrent case between nodes.
    const wantedId = String((credential || {}).credentialId || '');
    if (wantedId && held.some((one) => {
      return String(one.credentialId) === wantedId;
    })) {
      log.info('credentials: ' + name + ' presented an authenticator that is ' +
               'already enrolled. Refused as a duplicate.');
      log.debug("Leaving Credentials.addKey(). Already enrolled.");
      return coded('STS-AUTHN-0095', { ok: false, reason: 'duplicate',
               errors: [Sentence.say('refusals.passkey.alreadyEnrolled')] });
    }
    const cap = webauthnPolicy.settings().maxKeysPerPerson;
    // AN UPGRADE IN PLACE (#939) ADDS NO KEY: the one it replaces is not
    // counted, so a person at the cap may still upgrade. Beside it, it is
    // one more key, and counted.
    const replacing = !!(upgrading && upgrade.mode === 'replace');
    if (held.length - (replacing ? 1 : 0) >= cap) {
      log.info('credentials: ' + name + ' already holds ' + held.length +
               ' passkey(s) and webauthn.maxKeysPerPerson is ' + cap +
               ', so another was not enrolled.');
      log.debug("Leaving Credentials.addKey().");
      return coded('STS-AUTHN-0067', { ok: false,
               errors: [name + ' already holds ' + held.length + ' security ' +
                        'key(s), which is the most this realm allows ' +
                        '(webauthn.maxKeysPerPerson). Remove one first.'] });
    }
    const record = {
      credentialId: String(credential.credentialId),
      publicKeyJwk: credential.publicKeyJwk,
      signCount: Number(credential.signCount || 0),
      enrolledAt: Date.now(),
      // A label so a person with three keys can tell them apart on the portal.
      // Theirs to set (`renameKey()`); the default is the provider's name or
      // the group's (#470), filled in below once the fields it reads exist.
      label: String(credential.label || '').trim().slice(0, 60),
      // WHAT KIND OF AUTHENTICATOR (#145, 2026-09-22), kept because CAEP's
      // credential-change names it: the attachment the browser reported
      // (`platform` or `cross-platform`, WebAuthn Level 3 section 5.1), which
      // decides `fido2-platform` against `fido2-roaming`, and the AAGUID from
      // the attested credential data, as a UUID string. Both were handed to
      // this function and dropped until then; a key enrolled before has
      // neither, and is reported as it always was.
      attachment: String(credential.attachment || ''),
      aaguid: Credentials.aaguidString(credential.aaguid),
      // THE SIGNATURE ALGORITHM (2026-10-01), as the ceremony reported it —
      // JOSE name and COSE identifier — so the key lists and the audit can
      // say it without re-deriving it. `keyAlgorithm()` reads it, and
      // derives it for a key written before.
      algorithm: String(credential.algorithm ||
                        (credential.publicKeyJwk || {}).alg || '') || null,
      coseAlg: Number(credential.coseAlg) || null,
      // WHAT THE ATTESTATION STATEMENT PROVED (#105): the format, the
      // attestation type, whether it was verified and whether it chained to
      // an anchor (the realm's or the FIDO Metadata Service's), the model MDS
      // names and its certification — `authn/webauthn_attestation.ts`'s
      // record, drawn beside the key on `/portal/keys`, `/admin/users` and
      // `GET /admin-api/users`. A key written by a door that verified nothing
      // (an operator's import, a test) has none, and is shown as claimed.
      attestation: credential.attestation || null,
      // WHAT THE PASSKEY PAGES GROUP AND DESCRIBE IT BY (#470, 2026-10-06).
      // The backup flags (WebAuthn Level 3 section 6.1, BE and BS) were
      // parsed and checked by `webauthn.js` and then dropped, so no page could
      // tell a passkey in a credential manager from one on a security key —
      // which is the one distinction the guideline's two groups draw.
      // `backupState` can change after enrolment, and `noteKeyUsed()` keeps
      // it current from each assertion. `transports` is the browser's
      // `getTransports()` (section 5.2.1), `discoverable` the credProps
      // extension's `rk` (section 10.1.3) — null where the browser did not
      // say — and `userVerified` the UV flag at enrolment, which the callers
      // handed in and this record dropped until now.
      backupEligible: typeof credential.backupEligible === 'boolean'
        ? credential.backupEligible : null,
      backupState: typeof credential.backupState === 'boolean'
        ? credential.backupState : null,
      transports: Array.isArray(credential.transports)
        ? credential.transports.map(String).filter(function (t) {
          return /^[a-z-]{1,20}$/.test(t);
        }).slice(0, 8)
        : [],
      discoverable: typeof credential.discoverable === 'boolean'
        ? credential.discoverable : null,
      userVerified: typeof credential.userVerified === 'boolean'
        ? credential.userVerified : null,
      // THE MINIMUM PIN LENGTH THE KEY REPORTED (#529), CTAP 2.1 section
      // 12.4, or null where it reported none: what the passkey policy holds
      // every later sign-in to while it enforces a PIN length.
      minPinLength: typeof credential.minPinLength === 'number'
        ? credential.minPinLength : null,
      // THE CREDPROTECT LEVEL THE KEY REPORTED (#1955 P7), CTAP 2.1 section
      // 12.1: 1, 2 or 3; absent where it reported none or no ceremony ran,
      // so a row is written as it was before unless a key reported one.
      credProtect: passkeyPolicy.reportedCredProtect(
        { credProtect: credential.credProtect }) || undefined,
      // THE LEGACY U2F APPID IT WAS IMPORTED UNDER (#1955 P7), and who
      // imported it and when — absent for every key registered here. An
      // assertion by it is checked against SHA-256 of this AppID only where
      // the client used the appid extension (`authn/webauthn.js`).
      appid: typeof credential.appid === 'string' && credential.appid
        ? String(credential.appid) : undefined,
      importedBy: credential.appid && credential.importedBy
        ? Credentials.enrolledByOf(credential.importedBy) || undefined
        : undefined,
      // THE USER HANDLE IT WAS CREATED UNDER (#474): what its authenticator
      // hands back, and what `userHandleRefusal()` holds an assertion to.
      // Only a handle this service mints; a key written without one (before
      // #474, or by a door that ran no ceremony) was made under the
      // username's bytes, and the field is absent.
      userHandle: Credentials.isUserHandle(credential.userHandle)
        ? String(credential.userHandle) : undefined,
      // THE LANE IT WAS CREATED IN (#643), as the enrolment was begun —
      // never the browser's say: `pqc` for the post-quantum lane, and absent
      // for the primary one, which is what every key before the lanes
      // records and what `keyLane()` reads as primary (#2444). So with the switch
      // off a row is written exactly as it was.
      lane: lane === 'pqc' ? 'pqc' : undefined,
      // WHO ENROLLED IT, WHERE AN ADMINISTRATOR DID (#945): `{ username,
      // sub, at }` — the administrator's name and token subject and when —
      // for the key lists to say "enrolled by an administrator" and the
      // audit to be read against. Absent for the person's own enrolment,
      // which is every key before #945.
      enrolledBy: enrolledBy || undefined,
      // Who made or holds it, and which source said so (`keyProvider()`).
      provider: String(credential.provider || '').slice(0, 120),
      providerSource: ['mds', 'table'].indexOf(
        String(credential.providerSource || '')) >= 0
        ? String(credential.providerSource) : ''
    };
    // THE UPGRADE'S HISTORY (#939), on the new key: when, from which
    // algorithm and which credential, and what the write did. In place the
    // key keeps the name and the enrolment date of the one it replaces —
    // it is that passkey, made stronger — and beside it, the name only.
    if (upgrading) {
      const before = Credentials.keyAlgorithm(upgrading);
      const extra: Record<string, any> = record;
      extra.upgradedAt = record.enrolledAt;
      extra.previousAlgorithm = before.name;
      extra.previousCoseAlg = before.coseAlg || null;
      extra.previousCredentialId = String(upgrading.credentialId);
      extra.upgradeMode = upgrade.mode === 'alongside' ? 'alongside'
                                                       : 'replace';
      record.label = String(Credentials.keyName(upgrading) || '')
        .slice(0, 60);
      if (replacing) {
        record.enrolledAt = Number(upgrading.enrolledAt) || record.enrolledAt;
        // ITS LAST USE STAYS ITS OWN: the proof was a use of the classical
        // key, and this one has not signed anybody in yet.
      }
    }
    if (!record.label) {
      // THE PASSKEY POLICY'S LABEL FIRST (#533), with {provider} and {kind}
      // filled in; else the provider's or the group's name, as before.
      record.label = this.deps.passkeyPolicy.credentialLabelFor(
        Credentials.keyProvider(record),
        Credentials.keyGroup(record) === 'security-key' ? 'Security key'
                                                        : 'Passkey') ||
        Credentials.defaultKeyName(record);
    }
    let written = false;
    try {
      // AN UPGRADE IS ONE WRITE OF THE WHOLE SET (#939), so the classical
      // key is changed in the same act that adds the new one and never
      // before it: in place, the new key where the old one was; beside it,
      // the old one marked with its successor and the new one appended.
      // Every other row is written back as it was read, at the write.
      written = upgrading
        ? directory.replaceWebauthn(name, this.keysOf(name).map(
            function (one) {
              if (String(one.credentialId) !==
                  String(upgrading.credentialId)) {
                return JSON.stringify(one);
              }
              if (replacing) {
                return JSON.stringify(record);
              }
              return JSON.stringify(Object.assign({}, one, {
                upgradedTo: record.credentialId,
                upgradedAt: (record as Record<string, any>).upgradedAt }));
            }).concat(replacing ? [] : [JSON.stringify(record)])) !== false
        : directory.writeWebauthn(name, JSON.stringify(record));
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0068') +
                'credentials: writing a security key for ' + name + ' threw: ' +
                e.message);
      log.debug("Leaving Credentials.addKey().");
      return coded('STS-AUTHN-0068', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    if (!written) {
      log.debug("Leaving Credentials.addKey().");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" ' +
                                   'in this realm\'s directory.'] });
    }
    log.info('credentials: a passkey was enrolled for ' + name + '.');
    // THE HARDWARE TOKEN IT IS ON (#1955 P1): a key whose trusted
    // enterprise attestation named a device serial is a credential on a
    // physical token, and the token register records it HERE, at the one
    // writer, so no enrolment door can miss it. Required at the moment of
    // use (it reaches this file lazily the other way); a failure there
    // never undoes the key.
    try {
      const noted = require('./hardware_tokens').noteFidoKey(name, record, {
        actor: enrolledBy ? enrolledBy.username : name,
        via: enrolledBy ? 'admin' : 'webauthn' });
      // REPORTED LOST BETWEEN THE CHECK ABOVE AND THE WRITE (#3147): the
      // report blocks the device first and then retires what it finds, so
      // it is asked again here; and the token's own record may refuse it
      // where the block register has no row. On another node, a report not
      // yet committed when this asks is caught later instead: the two writes
      // of the token's record are merged, and the entries job retires what
      // the loss has not dealt with.
      const since = require('./device_blocks').DeviceBlocks.isRefusal(noted)
        ? noted : Credentials.lostDeviceRefusal(record);
      if (since) {
        // Nobody is told of it: the notices are the doors', for a key that
        // was added, and `removeKey()` sends none.
        this.removeKey(name, record.credentialId, { lost: true });
        if (upgrading) {
          // The passkey it was to replace, or that was marked as upgraded,
          // is as it was, whatever the register says of ITS device, and not
          // as `openpgp_keys.ts`'s `putBack()` does: `lostDeviceRefusal()`
          // asks at every sign-in with it (`authn/authn.ts`) and refuses a
          // blocked device and one that cannot be told of.
          const rest = this.keysOf(name).filter(function (one) {
            return String(one.credentialId) !==
                   String(upgrading.credentialId);
          });
          // In the same turn as the write above, so nothing came between.
          if (!directory.replaceWebauthn(name, rest.concat([upgrading])
            .map(function (one) {
              return JSON.stringify(one);
            }))) {
            log.error(errorCodes.tag('STS-AUTHN-0068') + 'credentials: the ' +
                      'passkey an upgrade was to replace could not be put ' +
                      'back for ' + name + '.');
          }
        }
        log.debug("Leaving Credentials.addKey(). Blocked since.");
        return since;
      }
    } catch (e) {
      log.error(errorCodes.tag('STS-HWTOKEN-0011') +
                'credentials: the passkey of ' + name + ' was written and ' +
                'the hardware token it is on could not be recorded: ' +
                ((e && e.message) || e));
    }
    // A ROW THIS ONE MAY HAVE REPLACED ON ITS AUTHENTICATOR (#1101). Not
    // for an upgrade, whose write already replaced or marked the old row.
    if (!upgrading) {
      this.markPossiblyReplaced(name, record);
    }
    // AN ANDROID-ATTESTED KEY MOVES THE RECHECK'S REGISTRATION MARK (#615),
    // so the next recheck does not skip as "nothing changed". The key was
    // asked about at registration, so this is the belt to that brace; the
    // marker itself is derived by the directory on the write above.
    if (Credentials.androidMarkerOf([JSON.stringify(record)]).length) {
      Credentials.noteAndroidRegistration('a security key of ' + name);
    }
    // THE HANDLE ADOPTED (#474): a ceremony for somebody whose entry did not
    // exist yet (the sign-in screen's first use, in development) created the
    // key under a handle nobody stored. It becomes theirs if they hold none —
    // the LANE's handle (#643), the post-quantum one beside a classical one
    // minted now where none is held, as the directory requires.
    if (record.userHandle && !this.userHandleOf(name, { lane: lane }) &&
        typeof directory.writeWebauthnUserHandle === 'function' &&
        (lane !== 'pqc' || this.userHandleOf(name, { mint: true }))) {
      try {
        directory.writeWebauthnUserHandle(name, record.userHandle, lane);
      } catch (e) {
        log.warn(errorCodes.tag('STS-AUTHN-0068') + 'credentials: storing ' +
                 'the WebAuthn user handle of the key just enrolled for ' +
                 name + ' threw: ' + ((e && e.message) || e) + '. The key ' +
                 'works where the username is typed.');
      }
    }
    // ---------------------------------------------------------------------
    // THE RECOVERY CODES ARE ADVISED, NEVER ISSUED (2026-09-10, 2026-09-11).
    //
    // The other call site is `confirmTotpEnrolment()`. The recovery screen
    // stands in for a SECOND factor, so the advice is for a key that can be
    // one: since #1135 every key may answer the second step where the realm
    // allows a key there (`useAllowed('mfa')`), and it is that step only for
    // a person with a password to be the first. (Until #1135 the condition was
    // the key's `mfa` role; a `primary` key was a way IN, and its lost-key
    // story an operator and an activation link, which it still is for a
    // person with no password.)
    //
    // **NO SET IS ISSUED HERE (2026-09-11)**, and what replaces it is an
    // ADVICE flag rather than silence. The header on the recovery-codes
    // section carries the argument and what it costs; the short version is that
    // a set is hashed now, and a hash can only be made while the code is in the
    // clear — so issuing one here would store a credential the person never
    // saw. `recoveryAdvised` is what `/portal/mfa` draws its standing prompt
    // from.
    const advised = webauthnPolicy.useAllowed('mfa').ok &&
                    this.hasPassword(name) && backupCodes.offered() &&
                    !this.backupCodesOf(name);
    log.debug("Leaving Credentials.addKey().");
    return { ok: true, username: name,
             credentialId: record.credentialId,
             recoveryAdvised: advised,
             recoveryNote: advised
               ? 'This passkey can be your SECOND factor, and you hold no ' +
                 'recovery codes. Generate a set from your account page ' +
                 'before you need it — this service will not issue one for ' +
                 'you, and a set is shown once.'
               : '' };
  }

  // ---------------------------------------------------------------------------
  // AN ASSERTION, SPENT ACROSS THE CLUSTER (2026-09-14, #46 section 2).
  //
  // `noteKeyUsed()` below reads the entry's keys, sets one counter and writes
  // the whole attribute back. On one node that is the replay defence WebAuthn
  // asks for. Across nodes it was two defects:
  //
  //   * **THE COUNTER COULD GO BACKWARDS.** Node A accepts counter 11 and node
  //     B counter 10 at the same moment; whichever write lands last is the
  //     entry, so it can say 10 — and a CLONED authenticator presenting 11 is
  //     then accepted everywhere, which is exactly the thing WebAuthn Level 3
  //     section 6.1.1 has the counter for.
  //   * **ONE ASSERTION SIGNED IN TWICE.** Two nodes both checking against 10
  //     both accept the same 11.
  //
  // So an assertion that verified is SPENT here before the sign-in stands, in
  // two steps and in this order:
  //
  //   1. **THE CHALLENGE IS CLAIMED.** A ceremony's challenge is single-use by
  //      construction and this is the only defence at all for an authenticator
  //      whose counter is always 0 — which is every synced passkey. Two posts
  //      of one assertion to two nodes: one wins.
  //   2. **THE COUNTER IS ADVANCED** through `cluster/cluster_counters.js`,
  //      which refuses a value not above the highest ANY node has recorded for
  //      that credential. A counter of 0 against a stored 0 is accepted (no
  //      counter, section 6.1.1); 0 against a stored 7 is a counter that went
  //      backwards and is refused.
  //
  // A refused counter GIVES THE CHALLENGE BACK, so the person can try again
  // inside the same step rather than being sent to the start for somebody
  // else's clone. The entry is still written through `noteKeyUsed()`
  // afterwards, for the "last used" a page draws — the counter row, not the
  // entry, is what the next assertion is decided by across nodes; the entry
  // stays the first, free check `webauthn.js` makes.
  // ---------------------------------------------------------------------------
  /** The claim scope a WebAuthn challenge is spent under. */
  static readonly WEBAUTHN_CHALLENGE_SCOPE = 'authn.webauthn-challenge';
  /** The counter scope a key's signature count is advanced under. */
  static readonly WEBAUTHN_COUNTER_SCOPE = 'authn.webauthn-sign-count';
  // ---------------------------------------------------------------------------
  // A REGISTRATION CLAIMS ITS CREDENTIAL ID (2026-09-14, #46 follow-up).
  //
  // `addKey()` refuses a credential id already on the entry, and on several
  // nodes "already on the entry" is a question with a window: the same
  // attestation posted to two nodes at once passes both checks, both nodes
  // write a row, and the directory merge — which merges the key attribute BY
  // VALUE, and two rows for one key differ in `enrolledAt` — keeps both. So the
  // id is claimed in the store before the write, and a second registration of
  // it is refused (`STS-AUTHN-0193`; `STS-AUTHN-0194` when the store cannot be
  // asked — fail closed, `cluster_claims.js`'s rule).
  //
  // **HELD FOR ITS LIFETIME ON SUCCESS, GIVEN BACK ON A REFUSED WRITE.** A
  // credential id is minted by the authenticator per registration, so nothing
  // legitimate registers the same one again: the only second registration of an
  // id is a replay of one attestation, which the claim should refuse for as
  // long as that attestation's challenge could still be answered — and after
  // that the entry's own check above does. On memory or ldif the claim is this
  // process's map, as atomic as the check it backs.
  // ---------------------------------------------------------------------------
  /** The claim scope a registration's credential id is claimed under. */
  static readonly WEBAUTHN_REGISTRATION_SCOPE = 'authn.webauthn-registration';
  /** How long a registration's credential id claim is held. */
  static readonly WEBAUTHN_REGISTRATION_CLAIM_MS = 30 * 60 * 1000;

  /**
   * Records a security key as `addKey()` does, after claiming its credential
   * id across the cluster so one attestation cannot be registered twice.
   *
   * @param username - the person
   * @param credential - what the ceremony produced
   * @param opts - as `addKey()`'s: `upgrade` (#939)
   * @returns a promise of `addKey()`'s answer, or a refusal (`duplicate`,
   *   `store`)
   */
  addKeyClaimed(username, credential, opts?) {
    const { log, realms, errorCodes, claims } = this.deps;
    const {
      WEBAUTHN_REGISTRATION_SCOPE,
      WEBAUTHN_REGISTRATION_CLAIM_MS
    } = Credentials;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.addKeyClaimed().");
    const credentialId = String((credential || {}).credentialId || '');
    if (!credentialId) {
      log.debug("Leaving Credentials.addKeyClaimed(). No id to claim; " +
                "addKey() decides.");
      return Promise.resolve(this.addKey(username, credential, opts));
    }
    const name = String(username || '').trim();
    log.debug("Leaving Credentials.addKeyClaimed(). Claiming the " +
              "credential id.");
    return claims.claim({
      scope: WEBAUTHN_REGISTRATION_SCOPE, value: credentialId,
      ttlMs: WEBAUTHN_REGISTRATION_CLAIM_MS, realm: realms.currentId()
    }).then(async (claimed) => {
      if (!claimed.ok && claimed.reason === 'used') {
        log.warn('credentials: a security key registration for ' + name +
                 ' was REFUSED: its credential id is being registered, or ' +
                 'was just registered, by another request or node.');
        return coded('STS-AUTHN-0193', { ok: false, reason: 'duplicate',
          errors: [Sentence.say('refusals.passkey.justRegistered')] });
      }
      if (!claimed.ok) {
        log.error(errorCodes.tag('STS-AUTHN-0194') + 'credentials: whether ' +
                  'the credential id of a security key for ' + name + ' is ' +
                  'already registered elsewhere could not be asked (' +
                  (claimed.why || claimed.reason) + '), so it was not ' +
                  'enrolled.');
        return coded('STS-AUTHN-0194', { ok: false, reason: 'store',
          errors: [Sentence.say('refusals.passkey.notRegisteredNow')] });
      }
      // The device alone, where it may hold one person's credentials only
      // (#3168): `addKey()` records it, and takes the key back when the
      // register refuses it.
      const att = credential.attestation || {};
      const named = att.verified === true && att.trusted === true;
      const tokens = require('./hardware_tokens');
      const stored = await tokens.underDevice({ username: name,
        vendor: named ? tokens.HardwareTokens.fidoVendor(att) : '',
        serial: named ? String(att.deviceSerial || '') : '',
        aaguid: String(att.aaguid || credential.aaguid || '') }, () => {
        return this.addKey(username, credential, opts);
      });
      if (!stored.ok) {
        claims.release(claimed.handle);
      }
      return stored;
    });
  }

  /**
   * Spends a WebAuthn assertion across the cluster: the challenge claimed
   * once, the signature counter advanced.
   *
   * A refused counter gives the challenge back.
   * @param spec - `username`, `credentialId`, `challenge` and `signCount`,
   *   and optionally `flags` (the assertion's, whose backup state is kept)
   * @returns a promise of `{ ok: true, recorded, advanced }`, or a refusal
   *   (`replay`, `counter`, `store`)
   */
  spendAssertion(spec) {
    const { log, realms, errorCodes, claims, counters } = this.deps;
    const { WEBAUTHN_CHALLENGE_SCOPE, WEBAUTHN_COUNTER_SCOPE } = Credentials;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.spendAssertion().");
    const s = spec || {};
    const name = String(s.username || '').trim();
    const credentialId = String(s.credentialId || '');
    const realmId = realms.currentId();
    const signCount = Math.max(0, Math.floor(Number(s.signCount) || 0));
    if (!credentialId || !s.challenge) {
      log.debug("Leaving Credentials.spendAssertion(). Nothing to spend.");
      return Promise.resolve(coded('STS-AUTHN-0182', { ok: false,
        reason: 'store',
        detail: Sentence.say('refusals.passkey.assertionNothingToSpend') }));
    }
    log.debug("Leaving Credentials.spendAssertion(). Claiming the challenge.");
    return claims.claim({
      scope: WEBAUTHN_CHALLENGE_SCOPE, value: String(s.challenge),
      ttlMs: Math.max(60000, Number(s.ttlMs) || 0), realm: realmId
    }).then((claimed) => {
      if (!claimed.ok) {
        if (claimed.reason === 'used') {
          log.warn('credentials: a security-key assertion for ' + name +
                   ' verified and was REFUSED: its challenge had already ' +
                   'been answered, by another node or a request racing this ' +
                   'one.');
          return coded('STS-AUTHN-0181', { ok: false, reason: 'replay',
            detail: Sentence.say('refusals.passkey.assertionAnswered') });
        }
        log.error(errorCodes.tag('STS-AUTHN-0182') + 'credentials: a ' +
                  'security-key assertion for ' + name + ' could not be ' +
                  'proved unspent (' + (claimed.why || claimed.reason) +
                  '), so it was refused.');
        return coded('STS-AUTHN-0182', { ok: false, reason: 'store',
          detail: Sentence.say('refusals.passkey.assertionUnchecked') });
      }
      return counters.advance({
        scope: WEBAUTHN_COUNTER_SCOPE, key: credentialId, value: signCount,
        realm: realmId
      }).then((answer) => {
        if (!answer.ok) {
          claims.release(claimed.handle);
          if (answer.reason === 'behind') {
            log.warn('credentials: a security-key assertion for ' + name +
                     ' presented signature counter ' + signCount + ' and the ' +
                     'highest any node has recorded for that key is ' +
                     answer.highest + '. It was REFUSED — a counter that ' +
                     'does not go up is a replay or a CLONED authenticator ' +
                     '(WebAuthn Level 3 section 6.1.1).');
            this.noteKeyCloned(name, credentialId, 'signature counter ' +
                               signCount + ', highest recorded ' +
                               answer.highest);
            return coded('STS-AUTHN-0035', { ok: false, reason: 'counter',
              highest: answer.highest,
              detail: Sentence.say('refusals.passkey.counterBehind', {
                now: signCount, highest: String(answer.highest) }) });
          }
          log.error(errorCodes.tag('STS-AUTHN-0182') + 'credentials: the ' +
                    'signature counter for ' + name + ' could not be ' +
                    'advanced (' + (answer.why || answer.reason) + '), so ' +
                    'the assertion was refused.');
          return coded('STS-AUTHN-0182', { ok: false, reason: 'store',
            detail: Sentence.say('refusals.passkey.counterUnchecked') });
        }
        const recorded = this.noteKeyUsed(name, credentialId, signCount,
                                          s.flags);
        return { ok: true, recorded: !!recorded, advanced: answer.advanced };
      });
    });
  }

  // ---------------------------------------------------------------------------
  // ANDROID ATTESTATION REVOKED AFTER THE FACT (#256), for a person's WebAuthn
  // credential as `devices.ts` does it for a device key: the keys whose
  // `android-key` statement was TRUSTED and whose chain serials were kept,
  // and the one write that makes such a statement untrusted when a newer
  // status list revokes or suspends a certificate of it. The key stays and
  // signs the person in as before; what changes is what its attestation is
  // said to prove, which is what a policy reads.
  // ---------------------------------------------------------------------------
  /**
   * Lists every WebAuthn credential in the realm whose trusted `android-key`
   * attestation kept its chain's serials.
   *
   * @returns `[{ username, credentialId, chainSerials }]`
   */
  androidAttestedCredentials() {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.androidAttestedCredentials().');
    const out = [];
    let people = [];
    try {
      people = directory && typeof directory.persons === 'function'
        ? directory.persons() || [] : [];
    } catch (e) {
      log.debug('Caught in Credentials.androidAttestedCredentials(): ' +
                ((e && e.message) || e));
      people = [];
    }
    people.forEach((name) => {
      this.keysOf(name).forEach(function (key) {
        if (Credentials.isAndroidRecheckable(key)) {
          out.push({ username: String(name),
                     credentialId: String(key.credentialId),
                     chainSerials: key.attestation.androidRevocation
                       .chainSerials.slice() });
        }
      });
    });
    log.debug('Leaving Credentials.androidAttestedCredentials(). ' +
              out.length + '.');
    return out;
  }

  /**
   * Says whether a stored key is one the Android attestation recheck asks
   * about: a trusted `android-key` statement whose chain's serials were kept.
   *
   * @param key - a stored key row
   * @returns true for such a key
   */
  static isAndroidRecheckable(key: any): boolean {
    helpers.log.debug("Entering Credentials.isAndroidRecheckable().");
    const att = key && key.attestation;
    const out = !!(att && att.format === 'android-key' &&
      att.trusted === true && att.androidRevocation &&
      Array.isArray(att.androidRevocation.chainSerials) &&
      att.androidRevocation.chainSerials.length && key.credentialId);
    helpers.log.debug("Leaving Credentials.isAndroidRecheckable(). " + out);
    return out;
  }

  /**
   * The Android marker's values for a person's stored
   * `stsWebauthnCredential` values: the credential id of each key
   * `isAndroidRecheckable()` says yes to, sorted. What `ldap_server.js`
   * writes as `stsAndroidAttestedCredential` on every write of the keys
   * (#615); a value that is not JSON this service wrote is skipped, and
   * `keysOf()` is what warns about it.
   *
   * @param values - the stored values
   * @returns the credential ids, sorted; empty for none
   */
  static androidMarkerOf(values: unknown[]): string[] {
    helpers.log.debug("Entering Credentials.androidMarkerOf().");
    const out: string[] = [];
    (Array.isArray(values) ? values : []).forEach(function (value) {
      let parsed: any = null;
      try {
        parsed = JSON.parse(String(value));
      } catch (e) {
        helpers.log.debug("Caught in Credentials.androidMarkerOf(): " +
                          ((e && e.message) || e));
        // Not a key this service wrote: not a key the recheck can ask
        // about, and `keysOf()` reports it where it is read.
        parsed = null;
      }
      if (parsed && Credentials.isAndroidRecheckable(parsed)) {
        out.push(String(parsed.credentialId));
      }
    });
    out.sort();
    helpers.log.debug("Leaving Credentials.androidMarkerOf(). " + out.length +
                      ".");
    return out;
  }

  // ===========================================================================
  // THE RECHECK'S POPULATION, READ FROM THE HOLDERS ONLY (#615, 2026-10-13).
  //
  // `androidAttestedCredentials()` above asks `persons()` for every name in
  // the realm and then `keysOf()` for each — in a windowed process a
  // synchronous store read per person. At about 191,000 people on 8081 the
  // daily recheck held the front process's event loop for minutes, every
  // listener with it, to find the one person who held a security key.
  //
  // **THE DIRECTORY HANDS OVER RAW VALUES OF ITS HOLDERS AND THIS FILE
  // INTERPRETS THEM**, the census's rule (`factorCensus()`): the directory's
  // `holdersAsync()` answers the people holding the Android marker — one
  // statement a page against the store's `attr_names` index, asked on the
  // driver's read pool, the event loop given back between pages — with
  // their `stsWebauthnCredential` values, and `keysFromValues()` and
  // `isAndroidRecheckable()` decide which of those are the keys asked
  // about, exactly as for one person. The marker narrows WHO is read; it
  // never decides WHAT is rechecked — a marked id whose key no longer
  // qualifies is not rechecked, and every qualifying key of a marked
  // person is.
  //
  // **WHERE THE DIRECTORY OFFERS NO `holdersAsync()`** (a test's stub, an
  // older `ldap_server.js`) the old walk answers, which is the old cost and
  // the same answer; `viaHolders` says which happened.
  // ===========================================================================
  /**
   * Lists every WebAuthn credential in the realm whose trusted `android-key`
   * attestation kept its chain's serials, reading only the people the
   * directory says carry the Android marker.
   *
   * @returns a promise of `{ rows: [{ username, credentialId, chainSerials
   *   }], holders, viaHolders }`
   */
  async androidAttestedCredentialsAsync(): Promise<any> {
    const { log } = this.deps;
    const { WEBAUTHN_ATTRIBUTE, ANDROID_MARKER_ATTRIBUTE } = Credentials;
    const directory = this.directory;
    log.debug('Entering Credentials.androidAttestedCredentialsAsync().');
    if (!directory || typeof directory.holdersAsync !== 'function') {
      const walked = this.androidAttestedCredentials();
      log.debug('Leaving Credentials.androidAttestedCredentialsAsync(). ' +
                'Walked: no holder query.');
      return { rows: walked, holders: null, viaHolders: false };
    }
    const webauthn = WEBAUTHN_ATTRIBUTE.toLowerCase();
    const holders = await directory.holdersAsync('person',
      ANDROID_MARKER_ATTRIBUTE, [webauthn]) || [];
    const rows = [];
    for (let i = 0; i < holders.length; i += 1) {
      const holder = holders[i];
      const name = String(holder.id);
      // The holder query named the attribute; its values are read as the
      // Credential's passkeys (#1579).
      const raw = DomainMap.fieldOf('Credential', 'passkeys',
        holder.attributes || {}) || [];
      this.keysFromValues(raw, name).forEach(function (key) {
        if (Credentials.isAndroidRecheckable(key)) {
          rows.push({ username: name,
                      credentialId: String(key.credentialId),
                      chainSerials: key.attestation.androidRevocation
                        .chainSerials.slice() });
        }
      });
      if ((i + 1) % Credentials.HOLDER_BATCH === 0) {
        await Credentials.yieldToLoop();
      }
    }
    log.debug('Leaving Credentials.androidAttestedCredentialsAsync(). ' +
              rows.length + ' key(s) of ' + holders.length + ' holder(s).');
    return { rows: rows, holders: holders.length, viaHolders: true };
  }

  // How many holders are interpreted between two yields to the event loop.
  private static readonly HOLDER_BATCH = 200;

  // Tells `attestation_revocation.ts` an Android-attested key was registered
  // (#615). Reached lazily, as every other module here reaches it: it is
  // built later in the composition root, and a registration must not fail
  // because the recheck's bookkeeping could not be reached — the daily run
  // after a list change reaches the key regardless.
  /**
   * Moves the Android recheck's registration mark.
   *
   * @param what - what was registered, for the log
   */
  static noteAndroidRegistration(what: string): void {
    helpers.log.debug("Entering Credentials.noteAndroidRegistration().");
    try {
      const revocation = require('./attestation_revocation');
      if (typeof revocation.noteRegistration === 'function') {
        revocation.noteRegistration(what);
      }
    } catch (e) {
      helpers.log.warn(errorCodes.tag('STS-DEVICE-0051') + 'credentials: ' +
                       'the Android recheck was not told of ' + what + ': ' +
                       ((e && e.message) || e) + '. A recheck after the ' +
                       'next status list reaches it regardless.');
    }
    helpers.log.debug("Leaving Credentials.noteAndroidRegistration().");
  }

  // The event loop's turn, between two batches of a background job's work.
  private static yieldToLoop(): Promise<void> {
    helpers.log.debug("Entering Credentials.yieldToLoop().");
    helpers.log.debug("Leaving Credentials.yieldToLoop().");
    return new Promise(function (resolve) {
      setImmediate(resolve);
    });
  }

  // ---------------------------------------------------------------------------
  // THE MARKER'S BACKFILL (#615): a key registered before the marker existed
  // carries none, so the first recheck after the upgrade puts it where it
  // belongs. It reads the holders of `stsWebauthnCredential` itself — every
  // person with a security key, which is the population the marker is a
  // subset of, never everybody — and rewrites the keys of each whose marker
  // is not what `androidMarkerOf()` says, so `ldap_server.js` derives it.
  //
  // **THE REWRITE READS THE KEYS AGAIN, SYNCHRONOUSLY, IN THE SAME TICK AS
  // THE WRITE**, never the values the holder query answered: those are as
  // old as the page, and a sign-in between the two moves a key's signature
  // counter, which writing the old values back would undo. One lookup per
  // person whose marker is wrong, which after the first run is nobody.
  // ---------------------------------------------------------------------------
  /**
   * Puts the Android marker on every person whose security keys say it
   * belongs there and takes it off where they do not.
   *
   * @param stillOwner - asked between batches; false stops the backfill
   * @returns a promise of `{ available, holders, written, failed, stopped }`
   */
  async backfillAndroidMarkers(stillOwner?: () => boolean): Promise<any> {
    const { log, errorCodes } = this.deps;
    const { WEBAUTHN_ATTRIBUTE, ANDROID_MARKER_ATTRIBUTE } = Credentials;
    const directory = this.directory;
    log.debug('Entering Credentials.backfillAndroidMarkers().');
    const out = { available: false, holders: 0, written: 0, failed: 0,
                  stopped: false };
    if (!directory || typeof directory.holdersAsync !== 'function' ||
        typeof directory.readWebauthn !== 'function' ||
        typeof directory.replaceWebauthn !== 'function') {
      log.debug('Leaving Credentials.backfillAndroidMarkers(). No holder ' +
                'query.');
      return out;
    }
    out.available = true;
    const webauthn = WEBAUTHN_ATTRIBUTE.toLowerCase();
    const marker = ANDROID_MARKER_ATTRIBUTE.toLowerCase();
    const holders = await directory.holdersAsync('person', WEBAUTHN_ATTRIBUTE,
                                                 [webauthn, marker]) || [];
    out.holders = holders.length;
    for (let i = 0; i < holders.length; i += 1) {
      const holder = holders[i];
      const attrs = holder.attributes || {};
      const want = Credentials.androidMarkerOf(
        DomainMap.fieldOf('Credential', 'passkeys', attrs) || []);
      const have = (DomainMap.fieldOf('Credential',
        'androidAttestedCredential', attrs) || []).slice().sort();
      if (want.join('\n') !== have.join('\n')) {
        try {
          const name = String(holder.id);
          const fresh = directory.readWebauthn(name) || [];
          if (directory.replaceWebauthn(name, fresh)) {
            out.written += 1;
          } else {
            out.failed += 1;
          }
        } catch (e) {
          out.failed += 1;
          log.error(errorCodes.tag('STS-AUTHN-0336') + 'credentials: the ' +
                    'Android marker of ' + holder.id + ' could not be ' +
                    'written: ' + ((e && e.message) || e));
        }
      }
      if ((i + 1) % Credentials.HOLDER_BATCH === 0) {
        if (stillOwner && !stillOwner()) {
          out.stopped = true;
          break;
        }
        await Credentials.yieldToLoop();
      }
    }
    log.debug('Leaving Credentials.backfillAndroidMarkers(). ' +
              out.written + ' written of ' + out.holders + '.');
    return out;
  }

  // ONE WRITE OF ONE KEY (#929). The five writers below each used to read
  // the list, find the key, maybe change it and write every key back.
  // `noteKeyUsed()` runs on every passkey sign-in, so this adds no store
  // read: `keysOf()` once, with the username the caller passes (four of
  // them pass it raw; `renameKey()` has already trimmed), and
  // `replaceWebauthn` only when `mutate` says the row changed. A write of
  // a mark that was already there is what sent CAEP credential-change a
  // second time (#910). No store means the keys are not read. `mutate` is
  // handed the object already in the list, so the written values include
  // the change.
  /**
   * Rewrites one of a person's keys when `mutate` says it changed.
   *
   * @param username - as the caller passes it to `keysOf`
   * @param credentialId - the key's credential id
   * @param mutate - given the key already in the list; returns true when
   *   that object changed and should be written
   * @returns `{ reason }` of `no-store`, `missing` or `unchanged`, or
   *   `{ reason: 'written', result, found }`, or
   *   `{ reason: 'threw', error }`
   */
  private rewriteKey(username, credentialId, mutate) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.rewriteKey().');
    if (!directory || typeof directory.replaceWebauthn !== 'function') {
      log.debug('Leaving Credentials.rewriteKey(). No store.');
      return { reason: 'no-store' };
    }
    const keys = this.keysOf(username);
    const found = keys.filter((one) => {
      return one.credentialId === String(credentialId);
    })[0];
    if (!found) {
      log.debug('Leaving Credentials.rewriteKey(). No key.');
      return { reason: 'missing' };
    }
    // False, including a refusal to touch a mark already stored: the write
    // is what a second CAEP credential-change would follow (#910).
    if (!mutate(found)) {
      log.debug('Leaving Credentials.rewriteKey(). Nothing changed.');
      return { reason: 'unchanged' };
    }
    try {
      const result = directory.replaceWebauthn(
        String(username || '').trim(), keys.map((one) => {
          return JSON.stringify(one);
        }));
      log.debug('Leaving Credentials.rewriteKey(). Written.');
      return { reason: 'written', result: result, found: found };
    } catch (e) {
      log.debug('Caught in Credentials.rewriteKey(): ' +
                ((e && e.message) || e));
      // The writer logs its own code. A failed counter must not undo a
      // sign-in that already succeeded, and a failed mark must not look
      // like one that was recorded.
      log.debug('Leaving Credentials.rewriteKey(). Threw.');
      return { reason: 'threw', error: e };
    }
  }

  /**
   * Makes a WebAuthn credential's `android-key` attestation untrusted because
   * Google's status list revokes or suspends a certificate of its chain.
   *
   * @param username - the person
   * @param credentialId - the credential
   * @param revocation - `attestation_revocation.consult()`'s answer
   * @returns true when the record was rewritten
   */
  untrustKeyAttestation(username, credentialId, revocation) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.untrustKeyAttestation().');
    const outcome = this.rewriteKey(username, credentialId, (found) => {
      if (!found.attestation || found.attestation.trusted !== true) {
        return false;
      }
      found.attestation = Object.assign({}, found.attestation, {
        trusted: false, anchor: '',
        androidRevocation: Object.assign({},
          found.attestation.androidRevocation || {}, revocation || {}) });
      return true;
    });
    if (outcome.reason === 'no-store') {
      log.debug('Leaving Credentials.untrustKeyAttestation(). No store.');
      return false;
    }
    if (outcome.reason === 'threw') {
      log.error(errorCodes.tag('STS-AUTHN-0296') + 'credentials: the ' +
                'revoked attestation of a security key of ' + username +
                ' could not be recorded: ' + outcome.error.message);
      log.debug('Leaving Credentials.untrustKeyAttestation(). Threw.');
      return false;
    }
    if (outcome.reason !== 'written') {
      log.debug('Leaving Credentials.untrustKeyAttestation(). ' +
                'Nothing to do.');
      return false;
    }
    const written = !!outcome.result;
    log.debug('Leaving Credentials.untrustKeyAttestation(). ' + written);
    return written;
  }

  // A KEY THE ATTESTATION RULES NOW REFUSE AT SIGN-IN (#530): marked on its
  // row once, so the Shared Signals credential-change it causes is sent once
  // rather than at every attempt, and the key lists can say why it stopped.
  /**
   * Marks a key as refused at sign-in by the attestation rules in force.
   *
   * @param username - the person
   * @param credentialId - the key's credential id
   * @param code - the refusal's error code
   * @param why - the refusal's sentence
   * @returns true when the mark is new, false when it was already there or
   *   could not be written
   */
  noteKeyAttestationRefused(username, credentialId, code, why) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.noteKeyAttestationRefused().');
    const outcome = this.rewriteKey(username, credentialId, (found) => {
      // Compared as it is stored, truncated (#910): an untruncated reason
      // over 500 characters never matched, so every attempt rewrote the key
      // and sent CAEP credential-change again. Returning false is what
      // stops that second write.
      if (found.attestationRefused &&
          found.attestationRefused.why ===
            String(why || '').slice(0, 500)) {
        return false;
      }
      found.attestationRefused = { code: String(code || ''),
                                   why: String(why || '').slice(0, 500),
                                   at: Date.now() };
      return true;
    });
    if (outcome.reason === 'no-store') {
      log.debug('Leaving Credentials.noteKeyAttestationRefused(). No store.');
      return false;
    }
    if (outcome.reason === 'threw') {
      log.error(errorCodes.tag('STS-AUTHN-0318') + 'credentials: the ' +
                'refused attestation of a passkey of ' + username +
                ' could not be recorded: ' + outcome.error.message);
      log.debug('Leaving Credentials.noteKeyAttestationRefused(). Threw.');
      return false;
    }
    if (outcome.reason !== 'written') {
      log.debug('Leaving Credentials.noteKeyAttestationRefused(). ' +
                'Nothing new.');
      return false;
    }
    const written = !!outcome.result;
    log.debug('Leaving Credentials.noteKeyAttestationRefused(). ' + written);
    return written;
  }

  // A KEY THE ISSUANCE POLICY'S PASSKEY RULES NOW REFUSE AT SIGN-IN, BY
  // REASON (#718): #530's mark generalised, so a refusal that changes a
  // credential's standing — today the post-quantum requirement — sends its
  // Shared Signals credential-change ONCE per key and reason rather than at
  // every attempt. A map on the row (`policyRefused`, reason → `{ code,
  // why, at }`) rather than #530's single field, which the attestation
  // refusal keeps and the key lists draw as they did: two reasons for one
  // key are two first times. The same sentence again is nothing new.
  /**
   * Marks a key as refused at sign-in by the passkey rules for a reason.
   *
   * @param username - the person
   * @param credentialId - the key's credential id
   * @param reason - the rule's reason (`post-quantum`)
   * @param code - the refusal's error code
   * @param why - the refusal's sentence
   * @returns true when the mark is new, false when it was already there or
   *   could not be written
   */
  noteKeyPolicyRefused(username, credentialId, reason, code, why) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.noteKeyPolicyRefused(). ' + reason);
    const which = String(reason || '');
    const outcome = this.rewriteKey(username, credentialId, (found) => {
      // `&&` binds tighter than `?:`, which is the reading the old line
      // had: an object already stored, otherwise none. An empty reason is
      // nothing new, and the keys are still read — the old door read them
      // before it noticed the reason.
      const held = found.policyRefused &&
        typeof found.policyRefused === 'object' ? found.policyRefused : {};
      if (!which || (held[which] &&
                     held[which].why === String(why || '').slice(0, 500))) {
        return false;
      }
      found.policyRefused = Object.assign({}, held, {
        [which]: { code: String(code || ''),
                   why: String(why || '').slice(0, 500), at: Date.now() } });
      return true;
    });
    if (outcome.reason === 'no-store') {
      log.debug('Leaving Credentials.noteKeyPolicyRefused(). No store.');
      return false;
    }
    if (outcome.reason === 'threw') {
      log.error(errorCodes.tag('STS-AUTHN-0318') + 'credentials: the ' +
                'refusal of a passkey of ' + username + ' (' + which + ') ' +
                'could not be recorded: ' + outcome.error.message);
      log.debug('Leaving Credentials.noteKeyPolicyRefused(). Threw.');
      return false;
    }
    if (outcome.reason !== 'written') {
      log.debug('Leaving Credentials.noteKeyPolicyRefused(). Nothing new.');
      return false;
    }
    const written = !!outcome.result;
    log.debug('Leaving Credentials.noteKeyPolicyRefused(). ' + written);
    return written;
  }

  // Update the signature counter after a successful assertion. WebAuthn's
  // replay defence: an authenticator's counter only ever goes up, so a counter
  // that went backwards is a cloned key. `webauthn.js` performs the CHECK; this
  // records the new value so the next assertion has something to check against.
  /**
   * Records a key's new signature counter after a successful assertion.
   *
   * @param username - the person
   * @param credentialId - the key's credential id
   * @param signCount - the counter the assertion carried
   * @param flags - the assertion's authenticator data flags, when known; its
   *   backup state is kept (#470)
   * @returns what the directory write answered, or false
   */
  noteKeyUsed(username, credentialId, signCount, flags?) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.noteKeyUsed().');
    const outcome = this.rewriteKey(username, credentialId, (found) => {
      found.signCount = Number(signCount || 0);
      found.lastUsedAt = Date.now();
      // IT SIGNED SOMEBODY IN, SO IT WAS NOT REPLACED (#1101).
      delete found.possiblyReplacedBy;
      delete found.possiblyReplacedAt;
      // THE BACKUP STATE CAN CHANGE AFTER ENROLMENT (WebAuthn Level 3
      // section 6.1.3: BS "can change over time"), so each assertion's is
      // kept — and BE for a key enrolled before #470 kept it, since BE
      // never changes and an assertion carries it too.
      if (flags && typeof flags.bs === 'boolean') {
        found.backupState = flags.bs;
      }
      if (flags && typeof flags.be === 'boolean' &&
          typeof found.backupEligible !== 'boolean') {
        found.backupEligible = flags.be;
      }
      return true;
    });
    if (outcome.reason === 'threw') {
      // The assertion already succeeded; failing to record the counter
      // must not undo it. Logged, because a counter that stops advancing
      // is a replay defence that stops defending.
      log.error(errorCodes.tag('STS-AUTHN-0038') +
                'credentials: the signature counter for ' + username +
                ' could not be recorded: ' + outcome.error.message);
      log.debug("Leaving Credentials.noteKeyUsed().");
      return false;
    }
    if (outcome.reason === 'written') {
      // The directory's own answer, not `!!` of it: a caller that recorded
      // the counter reads whatever `replaceWebauthn` returned.
      log.debug("Leaving Credentials.noteKeyUsed().");
      return outcome.result;
    }
    log.debug("Leaving Credentials.noteKeyUsed().");
    return false;
  }

  // ---------------------------------------------------------------------------
  // A BOOTSTRAP ADMINISTRATOR'S PASSWORD (#237, 2026-09-26): the startup
  // bootstrap above, and a new realm's first administrator
  // (`admin_actions.ts`). Both set a password the service chose or was
  // given, and neither passed through a door that signals, so each is a CAEP
  // `credential-change` `create` initiated by `system` — delivered, like
  // every other, only to a stream that takes the type and covers the person.
  // Lazily required, never allowed to undo the write.
  // ---------------------------------------------------------------------------
  /**
   * Announces a bootstrap administrator's password as a CAEP
   * `credential-change` `create`, initiated by `system`.
   *
   * @param username - the person
   * @param when - when it was set
   */
  noteBootstrapPassword(username, when) {
    const { log } = this.deps;
    log.debug('Entering Credentials.noteBootstrapPassword().');
    try {
      require('../ssf/account_signals').credentialChanged({
        username: String(username || ''), credentialType: 'password',
        changeType: 'create', initiatingEntity: 'system', via: 'bootstrap',
        reasonAdmin: 'The bootstrap administrator ' + username + ' was ' +
                     'given a password ' + String(when || '') + '.',
        reasonUser: 'A password was set for your account.' });
    } catch (e) {
      log.debug('Caught in Credentials.noteBootstrapPassword(): ' +
                ((e && e.message) || e));
      // No Shared Signals facade in this process; the password is set.
    }
    log.debug('Leaving Credentials.noteBootstrapPassword().');
  }

  // ---------------------------------------------------------------------------
  // A SECURITY KEY FOUND CLONED (#231, 2026-09-26). An assertion whose every
  // other check passed — the signature over this ceremony's challenge
  // verified against the enrolled key — presented a signature counter that
  // did not go up: WebAuthn Level 3 section 6.1.1 says that "signals" a
  // cloned authenticator. It is refused either way (STS-AUTHN-0035); this
  // is what the refusal now TELLS:
  //
  //   * RISC `credential-compromise` with the key's CAEP type
  //     (`keyCredentialType()`: `fido2-platform` or `fido2-roaming`),
  //     through `ssf/account_signals.ts`, so `risc.autoEmitTypes` and the
  //     opt-out gate hold;
  //   * the risk engine, as `authenticator-compromised`: the person's
  //     standing goes to HIGH and the `risk-response` policy answers it.
  //
  // Called from `spendAssertion()` (the store's counter, every node's) and
  // by the doors whose in-ceremony check against the ENTRY's counter was the
  // only failure (`authn.ts`, `device_enrolment.ts`). The key stays
  // enrolled: removing it is the person's or an administrator's act, and a
  // receiver told of the compromise can ask for it. Both are LAZY requires
  // and neither is awaited; the refusal never waits for them.
  // ---------------------------------------------------------------------------
  // Whether an assertion's verdict is THAT evidence: the counter check the
  // only one that failed, so the signature verified. A counter that did not
  // go up beside a signature that did not verify says nothing about the key.
  /**
   * Says whether an assertion's verdict is evidence of a cloned key: the
   * counter check the only one that failed.
   *
   * @param verdict - the assertion's verdict
   * @returns true when only the counter check failed
   */
  static clonedKeyVerdict(verdict) {
    helpers.log.debug('Entering Credentials.clonedKeyVerdict().');
    const failed = (verdict && verdict.failed) || [];
    helpers.log.debug('Leaving Credentials.clonedKeyVerdict().');
    return !!verdict && verdict.ok === false && failed.length === 1 &&
           failed[0] === 'signature counter advanced';
  }

  /**
   * Reports a security key found cloned: a RISC credential-compromise and the
   * person's risk standing set to HIGH. Neither is awaited.
   *
   * @param username - the person
   * @param credentialId - the key's credential id
   * @param evidence - what the assertion showed
   */
  noteKeyCloned(username, credentialId, evidence) {
    const { log, realms } = this.deps;
    log.debug('Entering Credentials.noteKeyCloned().');
    const name = String(username || '').trim();
    const record = this.keysOf(name).filter((one) => {
      return one.credentialId === String(credentialId);
    })[0] || null;
    const label = record ? String(record.label || '') : '';
    // WHETHER THE DIRECT EVENT WENT TO THE FUNNEL (#294): the risk engine is
    // told, so the `risk-response` policy's own credential-compromise
    // reaction to the HIGH standing below does not send a second SET about
    // the same key. Both come from this one call in this one process, so
    // the fact travels on the change itself and needs no shared state.
    let announced = false;
    try {
      const signals = require('../ssf/account_signals');
      signals.credentialCompromised({ username: name,
        credentialType: signals.keyCredentialType(record),
        initiatingEntity: 'system', via: 'sign-in',
        reasonAdmin: 'A security key of ' + name + (label ? ' ("' + label +
                     '")' : '') + ' presented a signature counter that did ' +
                     'not go up (' + evidence + '): it may have been cloned.',
        reasonUser: 'A security key of yours may have been copied. Remove ' +
                    'it and enrol a new one.' });
      announced = true;
    } catch (e) {
      log.debug('Caught in Credentials.noteKeyCloned(): ' +
                ((e && e.message) || e));
      // No Shared Signals facade in this process; the refusal stands.
    }
    try {
      require('../risk/risk_engine').noteAuthenticatorCompromise({
        realm: realms.currentId(), username: name,
        subject: helpers.subjectForName(name) || '',
        evidence: evidence, compromiseAnnounced: announced })
        .catch(function (e) {
        log.debug('Caught in Credentials.noteKeyCloned(): ' +
                  ((e && e.message) || e));
        // noteAuthenticatorCompromise() never rejects; belt and braces.
      });
    } catch (e) {
      log.debug('Caught in Credentials.noteKeyCloned(): ' +
                ((e && e.message) || e));
      // No risk engine in this process (a test that loads this file alone).
    }
    log.info('credentials: a security key of ' + name + ' presented a ' +
             'counter that did not go up (' + evidence + '); RISC was told ' +
             'the key is compromised and risk scoring was given the evidence.');
    log.debug('Leaving Credentials.noteKeyCloned().');
  }

  // ---------------------------------------------------------------------------
  // A ONE-TIME CODE PRESENTED AGAIN (#231, 2026-09-26): its step had already
  // been accepted (RFC 6238 section 5.2), and it was refused (STS-AUTHN-0106).
  // rcbj's decision on #231 is that this is a RISK SIGNAL and not a Security
  // Event Token — a person who pressed submit twice looks exactly like
  // somebody replaying an observed code — so it is recorded in the failures
  // register under its own door, which `risk/risk_engine.ts` counts as
  // `totp-replay` and never as a refused password. Lazy and not awaited.
  // ---------------------------------------------------------------------------
  private noteTotpReplay(name) {
    const { log } = this.deps;
    log.debug('Entering Credentials.noteTotpReplay().');
    try {
      const failures = require('../risk/risk_failures');
      failures.recordFailure(String(name || ''), failures.TOTP_REPLAY_DOOR,
                             'STS-AUTHN-0106');
    } catch (e) {
      log.debug('Caught in Credentials.noteTotpReplay(): ' +
                ((e && e.message) || e));
      // The risk modules are not loaded in this process: nothing to record
      // into, and the refusal stands.
    }
    log.debug('Leaving Credentials.noteTotpReplay().');
  }

  /**
   * Removes one of a person's security keys, refusing one that would leave
   * them unable to sign in.
   *
   * @param username - the person
   * @param credentialId - the key's credential id
   * @param opts - `lost`: the key was reported lost (#1955), so the
   *   last-way-in guard does not keep it
   * @returns `{ ok: true, remaining }`, or a refusal
   */
  removeKey(username, credentialId, opts?) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.removeKey().');
    if (!directory || typeof directory.replaceWebauthn !== 'function') {
      log.debug("Leaving Credentials.removeKey().");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    const name = String(username || '').trim();
    const keys = this.keysOf(name);
    const kept = keys.filter((one) => {
      return one.credentialId !== String(credentialId);
    });
    if (kept.length === keys.length) {
      log.debug("Leaving Credentials.removeKey().");
      return coded('STS-AUTHN-0069', { ok: false, errors: ['No security key ' +
          'of that id is enrolled for ' +
                                   name + '.'] });
    }
    // ---------------------------------------------------------------------
    // **REFUSE TO REMOVE THE LAST WAY IN.**
    //
    // A person whose only credential is a key would be locked out by their own
    // click, and an identity provider that lets somebody do that has a support
    // queue rather than a security control.
    //
    // **SINCE #1135 EVERY KEY IS A WAY IN WHERE THE REALM LETS A KEY SIGN
    // SOMEBODY IN ON ITS OWN** (`useAllowed('primary')`), because a key has no
    // role. Until then only a `primary` key was, and removing an `mfa` key
    // could not reduce the ways in (2026-09-10, when the guard asked about a
    // second factor as though it were one, and `POST
    // /admin-api/users/clear-key` could not clear it). Where the realm does
    // NOT let a key sign anybody in on its own, no key is a way in, and the
    // removal is never refused here — the same reasoning, asked of the realm
    // rather than of the key.
    //
    // **THE PERSON MAY STILL BE UNABLE TO SIGN IN AFTERWARDS**, and that is not
    // this function's to fix: `usable: false` is what reports that, and an
    // activation link is what ends it.
    // ---------------------------------------------------------------------
    const removed = keys.filter((one) => {
      return one.credentialId === String(credentialId);
    })[0];
    // A ROW MARKED AS POSSIBLY REPLACED ON ITS AUTHENTICATOR (#1101) is not
    // counted as a way in: the credential it describes may be gone.
    const keyIsWayIn = this.deps.webauthnPolicy.useAllowed('primary').ok;
    const stillHasKey =
        kept.some((one) => {
          return !one.possiblyReplacedBy;
        });
    // A LOST KEY (#1955) IS NOT KEPT AS A WAY IN: its holder no longer has
    // it and whoever found it does. The person is left to an activation
    // link or the realm's recovery, which the lost-key act's answer says.
    const lost = !!(opts && opts.lost);
    if (removed && keyIsWayIn && !lost &&
        !this.hasPassword(name) && !stillHasKey) {
      log.debug("Leaving Credentials.removeKey().");
      return coded('STS-AUTHN-0070',
                   { ok: false, errors: ['That is the only way ' + name + ' ' +
                                   'can sign in — there is no password and ' +
                                   'no other passkey. Set a ' +
                                   'password first, or enrol another key.'] });
    }
    try {
      directory.replaceWebauthn(name, kept.map((one) => {
        return JSON.stringify(one);
      }));
    } catch (e) {
      log.debug("Leaving Credentials.removeKey().");
      return coded('STS-AUTHN-0068', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    log.info('credentials: a passkey was removed for ' + name + '.');
    // The hardware token that listed it (#1955) drops it, unless the
    // lost-key act is removing it — that act keeps it on the record as
    // retired. Lazily, and never undoing the removal.
    if (!lost) {
      try {
        require('./hardware_tokens').forgetCredential('fido',
                                                      String(credentialId));
      } catch (e) {
        log.debug('Caught in Credentials.removeKey(): ' +
                  ((e && e.message) || e));
        // The token page lists a removed passkey until the token is next
        // written; the key itself is gone either way.
      }
    }
    log.debug("Leaving Credentials.removeKey().");
    return { ok: true, remaining: kept.length };
  }

  // ---------------------------------------------------------------------------
  // A ROW A LATER REGISTRATION MAY HAVE REPLACED (#1101, 2026-10-28).
  //
  // A discoverable credential created on an authenticator under the same RP
  // ID and the same user handle as one it already holds REPLACES that one
  // on the device, while this service keeps both rows: the person and an
  // administrator see two passkeys where the authenticator holds one, and
  // the removal guard could count a row that signs nobody in. So when a key
  // is written under a handle another of the person's keys uses, with the
  // same AAGUID, the OLDER row is marked `possiblyReplacedBy` — a MARKER and
  // never a deletion, since an AAGUID names a model, not a device, and two
  // keys of one model are two devices. A row with no handle (from before
  // #474) or no AAGUID (attestation `none`) is not marked: nothing says it
  // was the same authenticator. The mark goes when the row signs somebody
  // in (`noteKeyUsed()`), and the removal guard does not count a marked row.
  // ---------------------------------------------------------------------------
  private markPossiblyReplaced(name: string, record: any): void {
    const { log } = this.deps;
    log.debug('Entering Credentials.markPossiblyReplaced().');
    const handle = String(record.userHandle || '');
    const aaguid = Credentials.aaguidString(record.aaguid);
    if (!handle || !aaguid || record.discoverable === false) {
      log.debug('Leaving Credentials.markPossiblyReplaced(). Not ' +
                'comparable.');
      return;
    }
    const older = this.keysOf(name).filter(function (one) {
      return String(one.credentialId) !== String(record.credentialId) &&
             String(one.userHandle || '') === handle &&
             Credentials.aaguidString(one.aaguid) === aaguid &&
             one.discoverable !== false && !one.possiblyReplacedBy;
    });
    older.forEach((one) => {
      const at = Date.now();
      const marked = this.rewriteKey(name, one.credentialId, (found) => {
        found.possiblyReplacedBy = String(record.credentialId);
        found.possiblyReplacedAt = at;
        return true;
      });
      if (marked.reason === 'written') {
        log.info('credentials: a passkey of ' + name + ' may have been ' +
                 'replaced on its authenticator by the one just registered ' +
                 '(same user handle, AAGUID ' + aaguid + '); marked.');
        webauthnCeremonies.possiblyReplaced({ username: name,
          credentialId: String(one.credentialId),
          by: String(record.credentialId), aaguid: aaguid });
      }
    });
    log.debug('Leaving Credentials.markPossiblyReplaced(). ' + older.length +
              ' marked.');
  }

  // ---------------------------------------------------------------------------
  // RENAMING A PASSKEY (#470, 2026-10-06).
  //
  // The guideline #470 follows asks for a nickname AFTER enrolment — "Give
  // your security key a nickname so you know which keys you registered" —
  // and for a rename on every row; there was neither, only a box before the
  // ceremony that most people left empty, so most rows said "security key".
  //
  // **ONE WRITER FOR BOTH DOORS**: the person on `/portal/keys` and an
  // administrator through `/admin-api` (rcbj's decision on #470) both come
  // here, and the id is looked up among THIS person's keys, which is
  // `removeKey()`'s A01 rule — an id belonging to somebody else matches
  // nothing.
  //
  // **A NAME IS NOT A CREDENTIAL**: nothing about what the key proves
  // changes, so no CAEP credential-change is sent for it (the caller audits
  // it). An EMPTY name puts the default back — the provider's or the group's
  // (`defaultKeyName()`) — rather than being refused, so a person can undo a
  // nickname. A control character is refused: the name is drawn on pages
  // and written to the audit, and nothing a person means by a nickname needs
  // one.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // A LEGACY FIDO U2F CREDENTIAL, IMPORTED BY VALUE (#1955 P7, rcbj's reversal
  // of the issue's D5).
  //
  // A U2F relying party kept, per registered key, the KEY HANDLE (the
  // credential id), the P-256 PUBLIC KEY as an uncompressed point (65 bytes,
  // 0x04 ‖ x ‖ y; FIDO U2F Raw Message Formats section 4.3), the COUNTER and
  // the APPID it was registered under. Those four, and the person, are the
  // import; nothing is verified about where they came from, because there is
  // no ceremony to verify — an administrator vouches for them, the console
  // says so, and the act is audited. What IS checked:
  //
  //   * the AppID is one `webauthn.u2fAppIds` lists (STS-AUTHN-0561): the
  //     switch is the setting, EMPTY by default, so nothing is importable
  //     until an operator names the legacy relying party;
  //   * the key handle is base64 or base64url of 1 to 255 bytes, U2F's own
  //     bound (a one-byte length, section 4.3) (STS-AUTHN-0562);
  //   * the public key is an uncompressed P-256 point `common/crypto.js`
  //     accepts as one (STS-AUTHN-0563);
  //   * the counter is a whole number from 0 to 2^32 - 1, the U2F counter's
  //     range (STS-AUTHN-0564), so the next assertion is held to it.
  //
  // THEN `addKey()`, THE ONE WRITER, like every other door: the duplicate
  // check, the cap, the lane, and the issuance policy's registration
  // question — the algorithm (ES256, which a profile's registration list
  // may exclude) and the attestation algorithms (none recorded, which a set
  // attestationAlgorithms list refuses). The key is recorded with its
  // `appid`, `importedBy`, no attestation, not discoverable and not
  // backup-eligible (a U2F key holds its credential), and `userVerified`
  // false: U2F has no user verification, which is why such a key answers
  // only a second-factor step (`authn.ts`).
  // ---------------------------------------------------------------------------
  /**
   * Imports a legacy U2F credential onto a person's entry (#1955 P7).
   *
   * @param username - the person
   * @param given - `{ keyHandle, publicKey, appId, counter, label }`; the
   *   key handle and the public key base64 or base64url
   * @param opts - `importedBy`: `{ username, sub, at }`, the administrator
   * @returns `addKey()`'s answer, or a refusal
   */
  importU2fKey(username, given, opts?) {
    const { log, webauthnPolicy, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.importU2fKey().");
    const name = String(username || '').trim();
    const body = given || {};
    const appid = String(body.appId || body.appid || '').trim();
    if (webauthnPolicy.legacyAppIds().indexOf(appid) < 0) {
      log.debug("Leaving Credentials.importU2fKey(). AppID not permitted.");
      return coded('STS-AUTHN-0561', { ok: false, reason: 'appid',
        errors: [webauthnPolicy.legacyAppIds().length
          ? 'The AppID "' + appid.slice(0, 200) + '" is not one this ' +
            'realm\'s webauthn.u2fAppIds lists, so a credential registered ' +
            'under it cannot be imported.'
          : 'This realm permits no legacy U2F AppID (webauthn.u2fAppIds ' +
            'is empty), so no U2F credential can be imported.'] });
    }
    const bytesOf = function (value: unknown): Buffer | null {
      log.debug("Entering importU2fKey() bytesOf().");
      const text = String(value == null ? '' : value).trim();
      log.debug("Leaving importU2fKey() bytesOf().");
      return /^[A-Za-z0-9+/_-]+={0,2}$/.test(text)
        ? Buffer.from(text, 'base64') : null;
    };
    const handle = bytesOf(body.keyHandle);
    if (!handle || handle.length < 1 || handle.length > 255) {
      log.debug("Leaving Credentials.importU2fKey(). Bad key handle.");
      return coded('STS-AUTHN-0562', { ok: false, reason: 'key-handle',
        errors: ['The key handle is not base64 or base64url of 1 to 255 ' +
                 'bytes, which is what a U2F key handle is.'] });
    }
    const point = bytesOf(body.publicKey);
    let jwk: Record<string, string> | null = null;
    if (point && point.length === 65 && point[0] === 0x04) {
      jwk = { kty: 'EC', crv: 'P-256',
              x: point.subarray(1, 33).toString('base64url'),
              y: point.subarray(33, 65).toString('base64url') };
      try {
        crypto.publicKeyFromJwk(jwk);
      } catch (e) {
        // NOT A POINT ON THE CURVE: refused below, by name.
        log.debug("Caught in Credentials.importU2fKey(): " +
                  ((e && e.message) || e));
        jwk = null;
      }
    }
    if (!jwk) {
      log.debug("Leaving Credentials.importU2fKey(). Bad public key.");
      return coded('STS-AUTHN-0563', { ok: false, reason: 'public-key',
        errors: ['The public key is not an uncompressed P-256 point (65 ' +
                 'bytes starting 0x04, base64 or base64url), which is ' +
                 'what a U2F registration recorded.'] });
    }
    const rawCounter = body.counter === undefined || body.counter === null ||
      String(body.counter).trim() === '' ? '0' : String(body.counter).trim();
    const counter = /^[0-9]{1,10}$/.test(rawCounter) ? Number(rawCounter)
                                                    : -1;
    if (counter < 0 || counter > 4294967295) {
      log.debug("Leaving Credentials.importU2fKey(). Bad counter.");
      return coded('STS-AUTHN-0564', { ok: false, reason: 'counter',
        errors: ['The counter is not a whole number from 0 to 4294967295, ' +
                 'the range of a U2F signature counter.'] });
    }
    jwk.alg = 'ES256';
    const out = this.addKey(name, {
      credentialId: handle.toString('base64url'),
      publicKeyJwk: jwk, signCount: counter,
      label: String(body.label || '').trim().slice(0, 60),
      attachment: 'cross-platform', aaguid: null,
      algorithm: 'ES256', coseAlg: -7, attestation: null,
      backupEligible: false, backupState: false, transports: [],
      discoverable: false, userVerified: false,
      appid: appid,
      importedBy: (opts && opts.importedBy) || { username: 'operator',
                                                  at: Date.now() }
    });
    if (out && out.ok === false) {
      log.debug("Leaving Credentials.importU2fKey(). The writer refused: " +
                (errorCodes.codeOf(out) || 'no code'));
      return out;
    }
    log.debug("Leaving Credentials.importU2fKey(). Imported.");
    return out;
  }

  /**
   * Renames one of a person's passkeys; an empty name restores the default.
   *
   * @param username - the person
   * @param credentialId - the key's credential id
   * @param label - the new name, at most 60 characters
   * @returns `{ ok: true, label, previous }`, or a refusal
   */
  renameKey(username, credentialId, label) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.renameKey().');
    // The store is asked before the label, as it always was: no store and
    // a label that is not a name is still "no store" (STS-AUTHN-0059).
    if (!directory || typeof directory.replaceWebauthn !== 'function') {
      log.debug("Leaving Credentials.renameKey(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    const wanted = String(label === undefined || label === null ? ''
                                                                : label)
      .trim();
    if (wanted.length > 60 || /[\u0000-\u001f\u007f]/.test(wanted)) {
      log.debug("Leaving Credentials.renameKey(). Not a name.");
      return coded('STS-AUTHN-0300', { ok: false, errors: ['A passkey\'s ' +
          'name is at most 60 characters, with no control characters.'] });
    }
    const name = String(username || '').trim();
    let previous = '';
    // The name is already trimmed, and that is what `keysOf` is given —
    // the other four writers pass the raw username. A found key is always
    // written, even when the label is the one already stored: the old door
    // wrote on every hit. An empty name puts the default back.
    const outcome = this.rewriteKey(name, credentialId, (found) => {
      previous = Credentials.keyName(found);
      found.label = wanted || Credentials.defaultKeyName(found);
      return true;
    });
    if (outcome.reason === 'missing') {
      log.debug("Leaving Credentials.renameKey(). Not theirs.");
      return coded('STS-AUTHN-0299', { ok: false, errors: ['No passkey of ' +
          'that id is registered for ' + name + '.'] });
    }
    if (outcome.reason === 'threw') {
      log.debug("Leaving Credentials.renameKey(). The store threw.");
      return coded('STS-AUTHN-0068', { ok: false, errors: ['The credential ' +
          'store refused the write: ' + outcome.error.message] });
    }
    if (outcome.reason === 'no-store') {
      // The store was present above. This is it having gone between the
      // check and the write: the same refusal. 'unchanged' is not this
      // answer — a found key's mutation returns true, so it always writes,
      // and a key that is theirs must not be reported as no store.
      log.debug("Leaving Credentials.renameKey(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    log.info('credentials: a passkey of ' + name + ' was renamed.');
    log.debug("Leaving Credentials.renameKey().");
    return { ok: true, label: outcome.found.label, previous: previous };
  }

  // ===========================================================================
  // THE AUTHENTICATOR APP (RFC 6238), ON THE SAME ENTRY AS EVERYTHING ELSE
  // (2026-09-10).
  //
  // The second second factor. `common/totp.ts` owns the arithmetic and the
  // policy; this section owns WHERE THE SECRET LIVES and the two-step enrolment
  // that gets it there, because those are credential-store questions and this
  // file is the credential store.
  //
  // ---------------------------------------------------------------------------
  // SINGLE-VALUED, WHERE THE SECURITY KEY IS MULTI-VALUED, AND THE REASON IS IN
  // THE PROTOCOL RATHER THAN IN A POLICY.
  //
  // A WebAuthn assertion NAMES THE CREDENTIAL that produced it, so several keys
  // are one lookup. A TOTP code is six digits and names nothing. Two secrets
  // would mean trying both — which doubles what a guess can hit, makes RFC 6238
  // section 5.2's "accept a code once" ambiguous about which counter was spent,
  // and leaves a person who has lost one of two apps with no way to say which.
  //
  // So enrolling replaces, and every surface that draws the enrolment says so
  // before it draws the QR code. Somebody who scans a second one and leaves the
  // first app configured has an authenticator that silently stopped working.
  //
  // ---------------------------------------------------------------------------
  // THE SECRET CANNOT BE HASHED, WHICH MAKES IT THE ONLY CREDENTIAL HERE THAT
  // IS STORED IN A FORM THIS SERVICE CAN READ BACK.
  //
  // A password is verified by hashing what was presented and comparing — so
  // `userPassword` holds scrypt output and a directory dump is no use to
  // anybody. **Verifying a TOTP code means COMPUTING it**, so the shared secret
  // has to be recoverable. That is not a weakness in RFC 6238; it is what
  // "shared secret" means, and it is exactly why this mechanism is a SECOND
  // factor here and can never be made a first one.
  //
  // It changes what a directory dump is worth, though, and
  // `/admin/ldap/directory` prints every attribute of every entry by design.
  // So:
  //
  //   * **IN PRODUCT MODE THE SECRET IS SEALED**, with `keystore.seal()` — the
  //     same AES-256-GCM under the same operator-supplied key-encryption key
  //     that protects the signing keys and every minted row. A dump then prints
  //     ciphertext, and an operator holding Admin Read cannot walk away able to
  //     generate somebody's codes.
  //   * **IN DEVELOPMENT MODE IT IS STORED AS THE BASE32 IT WAS SHOWN AS**, and
  //     that is deliberate rather than an omission. Development mode has an
  //     EPHEMERAL key-encryption key where it has one at all — generated per
  //     run and never written down — so sealing here would mean an
  //     authenticator that stops working at the next restart, silently, which
  //     is precisely the defect that moved the WebAuthn credentials out of an
  //     in-memory map and onto the entry. `keystore.persists()` is therefore
  //     the test, and not `keystore.sealed()`: the question is whether the KEY
  //     outlives the process, not whether there is one.
  //
  // **A RECORD SAYS WHICH IT IS** (`sealed`), so a store carried from one mode
  // to another is read correctly rather than being decoded as base32 and
  // producing codes that are wrong. A sealed secret that will not open is
  // reported as an unusable enrolment and never as a wrong code — see
  // `totpOf()`.
  //
  // ---------------------------------------------------------------------------
  // ENROLMENT IS TWO STEPS AND THE FIRST ONE WRITES NOTHING.
  //
  // `beginTotpEnrolment()` mints a secret and holds it in a PENDING record, not
  // on the entry (a sealed persisted row since 2026-09-14 — see `pendingTotp`);
  // `confirmTotpEnrolment()` takes a code, checks it against that secret, and
  // only then writes the attribute. **An unconfirmed secret on somebody's entry
  // would be a second factor they cannot produce** — a person who opens the
  // page, never scans the code and comes back tomorrow would be locked out of
  // their own account by a form they abandoned. The pending record expires
  // (`totp.enrolmentTtlMinutes`) and is per realm, like every other pending
  // record in this service.
  // ===========================================================================

  // RFC 4519 has no attribute for this and neither does any other schema worth
  // borrowing, so it is `sts`-prefixed like the security key beside it. The
  // value is one JSON object; `ldap/ldap_server.js` writes it single-valued.
  /** The attribute that holds a person's authenticator app enrolment. */
  static readonly TOTP_ATTRIBUTE = 'stsTotpCredential';


  private pendingKeyOf(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingKeyOf().");
    log.debug("Leaving Credentials.pendingKeyOf().");
    return String(username || '').trim().toLowerCase();
  }

  private sweepPendingTotp() {
    const { log } = this.deps;
    log.debug("Entering Credentials.sweepPendingTotp().");
    const now = Date.now();
    pendingTotp.forEach((value, key) => {
      if (!value || Number(value.expires || 0) < now) {
        pendingTotp.delete(key);
      }
    });
    log.debug("Leaving Credentials.sweepPendingTotp().");
  }

  // ---------------------------------------------------------------------------
  // READ THE ENROLMENT. Null where there is none, and null WITH A LOG LINE
  // where there is one this process cannot use — a secret sealed under a
  // key-encryption key that has since been rotated, most likely.
  //
  // **AN UNREADABLE ENROLMENT IS NOT "NO ENROLMENT"**, and the difference
  // reaches the sign-in screen: `mechanismsFor()` reports it separately so that
  // somebody is told their authenticator cannot be checked rather than being
  // signed in with one factor as though they had never enrolled one. That is
  // the same distinction `keystore.open()`'s comment draws about a session row,
  // with the opposite conclusion, because the consequences are opposite:
  // dropping an unreadable SESSION costs somebody a sign-in, and dropping an
  // unreadable SECOND FACTOR silently removes a security control.
  // ---------------------------------------------------------------------------
  /**
   * Reads a person's authenticator app enrolment.
   *
   * @param username - the person
   * @returns the enrolment, `{ unusable: true, why }` for one this process
   *   cannot use (logged), or null where there is none
   */
  totpOf(username) {
    const { log, keystore, errorCodes } = this.deps;
    const { TOTP_ATTRIBUTE } = Credentials;
    const directory = this.directory;
    log.debug("Entering Credentials.totpOf().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.totpOf(). username=' + name);
    if (!directory || typeof directory.readTotp !== 'function') {
      log.debug('Leaving Credentials.totpOf(). No store.');
      return null;
    }
    let raw = '';
    try {
      raw = directory.readTotp(name) || '';
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0071') +
                'credentials: reading the authenticator enrolment for ' + name +
                ' threw: ' + e.message);
      log.debug("Leaving Credentials.totpOf().");
      return null;
    }
    if (!raw) {
      log.debug('Leaving Credentials.totpOf(). None enrolled.');
      return null;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.warn('credentials: the ' + TOTP_ATTRIBUTE + ' value on ' + name +
               ' is not JSON this service wrote and is being reported as an ' +
               'unusable enrolment rather than ignored: ' + e.message);
      log.debug("Leaving Credentials.totpOf().");
      return { unusable: true, why: 'the stored value is not readable' };
    }
    if (parsed && parsed.sealed) {
      const opened = keystore.open(parsed.secret, 'totp-secret',
                                   this.openOptions(name, 'totp-secret'));
      if (!opened) {
        log.warn('credentials: the authenticator secret for ' + name + ' is ' +
                 'sealed and will not open under this process\'s ' +
                 'key-encryption key. It is reported as UNUSABLE rather than ' +
                 'as absent, because absent would sign them in with one ' +
                 'factor.');
        log.debug("Leaving Credentials.totpOf().");
        return { unusable: true,
                 why: 'the stored secret is sealed under a different ' +
                      'key-encryption key' };
      }
      parsed.secret = opened;
    }
    log.debug('Leaving Credentials.totpOf(). An authenticator is enrolled.');
    return parsed;
  }

  // ---------------------------------------------------------------------------
  // THE ENROLMENT WITHOUT ITS SECRET (#352, 2026-09-29): what every REPORT
  // asks — enrolled, when, how, and whether this process could check a code —
  // answered without unsealing anything whose verdict is already known. See
  // `totpVerdicts` at the top of this file.
  //
  // **THE SAME THREE ANSWERS `totpOf()` GIVES AND FOR THE SAME REASONS**: null
  // for none, `{ unusable, why }` for a value that is not JSON or a secret
  // that will not open — never "absent", because absent would sign somebody in
  // on one factor — and otherwise the record. The record comes back WITHOUT a
  // secret where it was sealed; `verifyTotp()` never reads this, so nothing
  // that needs the secret can be handed a record without one.
  // ---------------------------------------------------------------------------
  private totpStatusFromValue(raw, name) {
    const { log } = this.deps;
    const { TOTP_ATTRIBUTE } = Credentials;
    log.debug('Entering Credentials.totpStatusFromValue().');
    if (!raw) {
      log.debug('Leaving Credentials.totpStatusFromValue(). None enrolled.');
      return null;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.warn('credentials: the ' + TOTP_ATTRIBUTE + ' value on ' + name +
               ' is not JSON this service wrote and is being reported as an ' +
               'unusable enrolment rather than ignored: ' + e.message);
      log.debug('Leaving Credentials.totpStatusFromValue(). Not JSON.');
      return { unusable: true, why: 'the stored value is not readable' };
    }
    if (parsed && parsed.sealed) {
      const verdict = this.sealedSecretVerdict(parsed.secret, 'totp-secret',
                                               name);
      if (!verdict.opens) {
        // SAID ONCE PER SECRET AND KEY SET, when it is found — not on every
        // page view that counts it, which is the flood `totpOf()`'s own
        // warning would be if this path repeated it (a state, logged when it
        // is learned; the *unreadable* tile is where it stays visible).
        if (!verdict.remembered) {
          log.warn('credentials: the authenticator secret for ' + name +
                   ' is sealed and will not open under this process\'s ' +
                   'key-encryption key. It is reported as UNUSABLE rather ' +
                   'than as absent, because absent would sign them in with ' +
                   'one factor.');
        }
        log.debug('Leaving Credentials.totpStatusFromValue(). Unusable.');
        return { unusable: true,
                 why: 'the stored secret is sealed under a different ' +
                      'key-encryption key' };
      }
      const withoutSecret = Object.assign({}, parsed);
      delete withoutSecret.secret;
      log.debug('Leaving Credentials.totpStatusFromValue(). Sealed, opens.');
      return withoutSecret;
    }
    log.debug('Leaving Credentials.totpStatusFromValue(). Enrolled.');
    return parsed;
  }

  // One person's, read off the directory: `totpOf()`'s read, and
  // `totpStatusFromValue()`'s answer.
  private totpStatusOf(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const name = String(username || '').trim();
    log.debug('Entering Credentials.totpStatusOf(). username=' + name);
    if (!directory || typeof directory.readTotp !== 'function') {
      log.debug('Leaving Credentials.totpStatusOf(). No store.');
      return null;
    }
    let raw = '';
    try {
      raw = directory.readTotp(name) || '';
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0071') +
                'credentials: reading the authenticator enrolment for ' + name +
                ' threw: ' + e.message);
      log.debug('Leaving Credentials.totpStatusOf(). It threw.');
      return null;
    }
    const out = this.totpStatusFromValue(raw, name);
    log.debug('Leaving Credentials.totpStatusOf().');
    return out;
  }

  // Does this sealed secret open here? `keystore.open()` at most once per
  // sealed text and key set — see `totpVerdicts`. A keystore without
  // `kekEpoch()` (a test's stub) is asked every time, which is the old cost
  // and never a wrong answer. `remembered` says whether the verdict was
  // already known, so a caller reports a finding once.
  private sealedSecretVerdict(ciphertext, purpose?, username?) {
    const { log, keystore } = this.deps;
    log.debug('Entering Credentials.sealedSecretVerdict().');
    const epoch = typeof keystore.kekEpoch === 'function'
      ? keystore.kekEpoch() : -1;
    // The purpose the text was sealed under (`totp-secret`, or `hotp-secret`
    // since #1955 P4), which is part of what it opens under, so part of the
    // remembered key.
    const sealedFor = String(purpose || 'totp-secret');
    // The PERSON is part of the remembered key since a secret is bound to
    // its record (2026-12-02): one text opens for one person and not for
    // another. The binding is asked only on a miss.
    const who = username === undefined ? '' : String(username).trim();
    const key = (sealedFor === 'totp-secret' ? '' : sealedFor + '\n') +
                (who ? who + '\n' : '') + String(ciphertext);
    const held = epoch >= 0 ? totpVerdicts.get(key) : undefined;
    if (held && held.epoch === epoch) {
      totpVerdictCount.hit();
      log.debug('Leaving Credentials.sealedSecretVerdict(). Remembered.');
      return { opens: held.opens, remembered: true };
    }
    totpVerdictCount.miss();
    const opens = !!keystore.open(ciphertext, sealedFor,
                                  who ? this.openOptions(who, sealedFor)
                                      : undefined);
    if (epoch >= 0) {
      if (!held) {
        cacheRegistry.makeRoom(totpVerdicts, TOTP_VERDICTS_MAX,
                               { counter: totpVerdictCount });
      }
      totpVerdicts.set(key, { epoch: epoch, opens: opens });
    }
    log.debug('Leaving Credentials.sealedSecretVerdict(). ' + opens);
    return { opens: opens, remembered: false };
  }

  /**
   * Says whether a person has an authenticator app enrolled.
   *
   * @param username - the person
   * @returns true when enrolled
   */
  hasTotp(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.hasTotp().");
    const record = this.totpOf(username);
    log.debug("Leaving Credentials.hasTotp().");
    return !!record;
  }

  // Write it, sealing where the key outlives the process. One place, so that
  // the two callers — a confirmation and a counter advance — cannot disagree
  // about what is on the entry.
  private writeTotpRecord(username, record) {
    const { log, keystore, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.writeTotpRecord().');
    const name = String(username || '').trim();
    const out = Object.assign({}, record);
    // `keystore.persists()` and not `keystore.sealed()`. See the header: the
    // question is whether the KEY survives a restart, and in development it
    // does not even when there is one.
    if (keystore.persists()) {
      // Under the CELL's key where there is one (#98): a person's secret is
      // theirs and lives only in their home cell.
      const sealedSecret = keystore.seal(out.secret, 'totp-secret', 'cell',
                                         this.sealOptions(name,
                                                          'totp-secret'));
      if (!sealedSecret) {
        log.error(errorCodes.tag('STS-AUTHN-0072') +
                  'credentials: the authenticator secret for ' + name + ' ' +
                  'could not be sealed, so it was NOT written. Storing it in ' +
                  'the clear in product mode would put a working second ' +
                  'factor in every directory dump.');
        log.debug("Leaving Credentials.writeTotpRecord().");
        return coded('STS-AUTHN-0072', { ok: false, errors: ['The shared ' +
                                     'secret could not be encrypted, so it ' +
                                     'was not stored.'] });
      }
      out.secret = sealedSecret;
      out.sealed = true;
    } else {
      out.sealed = false;
    }
    let written = false;
    try {
      written = directory.writeTotp(name, JSON.stringify(out));
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0073') +
                'credentials: writing the authenticator enrolment for ' + name +
                ' threw: ' + e.message);
      log.debug("Leaving Credentials.writeTotpRecord().");
      return coded('STS-AUTHN-0073', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    if (!written) {
      log.debug("Leaving Credentials.writeTotpRecord().");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" ' +
                                   'in this realm\'s directory.'] });
    }
    log.debug('Leaving Credentials.writeTotpRecord(). Written.');
    return { ok: true };
  }

  // ---------------------------------------------------------------------------
  // STEP ONE: MINT A SECRET AND SHOW IT. Nothing is written to the directory.
  //
  // **IT REFUSES FOR SOMEBODY WHO DOES NOT EXIST IN PRODUCT MODE**, which is
  // requirement two applied where it belongs — the same refusal the WebAuthn
  // enrolment makes, for the same reason: a credential enrolled for an unknown
  // name would create that name, and creating objects because something
  // referenced them is what product mode removes.
  // ---------------------------------------------------------------------------
  /**
   * Mints an authenticator app secret and returns it to show; nothing is
   * written. Refused in product mode for somebody who does not exist.
   *
   * @param username - the person
   * @param opts - `base`, the base URL the issuer name is drawn from
   * @returns `{ ok: true, username, secret, issuer, uri, … }`, or a refusal
   */
  beginTotpEnrolment(username, opts?) {
    const { log, mode, totp } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.beginTotpEnrolment().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.beginTotpEnrolment(). username=' + name);
    const options = opts || {};
    if (!directory || typeof directory.writeTotp !== 'function') {
      log.debug("Leaving Credentials.beginTotpEnrolment().");
      return coded('STS-AUTHN-0059', { ok: false, errors: [Sentence.say(
        'refusals.factor.totpNoStore')] });
    }
    if (!totp.offered()) {
      log.debug("Leaving Credentials.beginTotpEnrolment().");
      return coded('STS-AUTHN-0074', { ok: false, errors: [Sentence.say(
        'refusals.factor.totpOff')] });
    }
    if (!name) {
      log.debug("Leaving Credentials.beginTotpEnrolment().");
      return coded('STS-AUTHN-0058', { ok: false, errors: [Sentence.say(
        'refusals.factor.totpNoName')] });
    }
    // A NAME NO PERSON CAN HAVE IS REFUSED BEFORE THE PENDING RECORD (run
    // 21's fuzz stage): it is the record's key, and PostgreSQL cannot store
    // a NUL (STS-STORE-0063). The passkey door's rule, STS-AUTHN-0556.
    if (/[\u0000-\u001f\u007f]/.test(name)) {
      log.debug("Leaving Credentials.beginTotpEnrolment(). A name no " +
                "person holds.");
      return coded('STS-AUTHN-0557', { ok: false, errors: [Sentence.say(
        'refusals.factor.nameControlCharacter')] });
    }
    // `entryExists()` AND NOT `hasEntry()` (2026-09-18). That one answers
    // false always — it is the bootstrap's, so the bootstrap always attempts
    // its create — and here it refused EVERY enrolment in product mode, for
    // people who plainly exist: found by the portal jobs run against a
    // product-mode deployment, which no development-mode run could reach.
    if (!mode.autoCreates() && !this.entryExists(name)) {
      log.info('credentials: product mode, so an authenticator was NOT ' +
               'enrolled for "' + name + '" — there is no entry for them.');
      log.debug("Leaving Credentials.beginTotpEnrolment().");
      return coded('STS-AUTHN-0024', { ok: false, errors: [Sentence.say(
        'refusals.account.nobodyCalled', { name: name })] });
    }
    const live = totp.settings();
    const secret = totp.generateSecret();
    this.sweepPendingTotp();
    pendingTotp.set(this.pendingKeyOf(name), {
      secret: secret,
      algorithm: live.algorithm,
      digits: live.digits,
      period: live.period,
      expires: Date.now() + live.enrolmentTtlMs
    });
    const issuer = totp.issuerFor(options.base);
    log.info('credentials: an authenticator enrolment was started for ' + name +
             '. Nothing is stored until a code confirms it.');
    log.debug('Leaving Credentials.beginTotpEnrolment(). Secret minted and ' +
              'held.');
    return {
      ok: true, username: name, secret: secret, issuer: issuer,
      grouped: totp.grouped(secret),
      algorithm: live.algorithm, digits: live.digits, period: live.period,
      uri: totp.otpauthUri({ issuer: issuer, account: name, secret: secret,
                             algorithm: live.algorithm, digits: live.digits,
                             period: live.period }),
      expiresAt: Date.now() + live.enrolmentTtlMs
    };
  }

  // What is waiting, if anything. Read by the page that redraws the QR code
  // after a wrong code was typed — regenerating the secret there would mean a
  // person who mistypes once has to scan again.
  /**
   * Returns the authenticator app enrolment waiting for a code, if any.
   *
   * @param username - the person
   * @returns the pending enrolment, or null
   */
  pendingTotpFor(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingTotpFor().");
    this.sweepPendingTotp();
    const held = pendingTotp.get(this.pendingKeyOf(username));
    log.debug("Leaving Credentials.pendingTotpFor().");
    return held || null;
  }

  /**
   * Forgets a pending authenticator app enrolment.
   *
   * @param username - the person
   */
  abandonTotpEnrolment(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.abandonTotpEnrolment().");
    // Only what is HELD is deleted (run 21's fuzz stage, STS-STORE-0063). A
    // delete of a key the map never held still journals a row, so
    // `/admin-api/mfa/clear-totp` sent a name holding a NUL character wrote
    // a key PostgreSQL cannot store, for an enrolment that never existed. A
    // name that was never pending can now reach the journal through nothing.
    const key = this.pendingKeyOf(username);
    if (pendingTotp.has(key)) {
      pendingTotp.delete(key);
    }
    log.debug("Leaving Credentials.abandonTotpEnrolment().");
  }

  // ---------------------------------------------------------------------------
  // STEP TWO: A CODE PROVES THE APP HAS IT, AND ONLY THEN IS IT STORED.
  //
  // The counter that was accepted is stored with it, so that the very code used
  // to confirm the enrolment cannot also be used to sign in — RFC 6238 section
  // 5.2 applied from the first moment rather than from the second.
  // ---------------------------------------------------------------------------
  /**
   * Stores a pending authenticator app enrolment once a code proves the app
   * holds it, with the accepted step spent.
   *
   * @param username - the person
   * @param code - the code the app shows
   * @returns `{ ok: true, username, … }`, or a refusal
   */
  confirmTotpEnrolment(username, code) {
    const { log, totp, backupCodes, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.confirmTotpEnrolment().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.confirmTotpEnrolment(). username=' + name);
    const held = this.pendingTotpFor(name);
    if (!held) {
      log.debug('Leaving Credentials.confirmTotpEnrolment(). Nothing pending.');
      return coded('STS-AUTHN-0075', { ok: false, reason: 'expired',
               errors: [Sentence.say('refusals.factor.totpEnrolExpired')] });
    }
    const verdict = totp.verify(held, code);
    // Narrowed by the tag: `totp.verify()` answers `ok` as a boolean always.
    if (verdict.ok === false) {
      log.info('credentials: an authenticator enrolment for ' + name +
               ' was not confirmed (' + verdict.reason + ').');
      log.debug('Leaving Credentials.confirmTotpEnrolment(). The code did ' +
                'not verify.');
      return coded(errorCodes.codeOf(verdict) || 'STS-AUTHN-0105',
                   { ok: false, reason: verdict.reason,
                     errors: [verdict.detail] });
    }
    const written = this.writeTotpRecord(name, {
      secret: held.secret,
      algorithm: held.algorithm, digits: held.digits, period: held.period,
      enrolledAt: Date.now(),
      // SPENT ALREADY. The confirmation code is a code, and a code is accepted
      // once.
      lastCounter: verdict.counter,
      lastUsedAt: Date.now(),
      label: 'authenticator app'
    });
    if (!written.ok) {
      log.debug("Leaving Credentials.confirmTotpEnrolment().");
      return written;
    }
    this.abandonTotpEnrolment(name);
    log.info('credentials: ' + name + ' enrolled an authenticator app as a ' +
             'second factor.');
    // ---------------------------------------------------------------------
    // THE RECOVERY CODES ARE NOT ISSUED HERE ANY MORE (2026-09-11), AND THAT IS
    // THE REVERSAL THE SECTION HEADER ARGUES.
    //
    // This was one of exactly two places a set was created, as a side effect of
    // an enrolment succeeding. It cannot be, now that a set is HASHED: the hash
    // has to be made while the code is in the clear, so an automatic issue
    // would write a credential at a moment nobody was looking at it — and the
    // person would hold ten strings they had never seen.
    //
    // **WHAT REPLACES IT IS AN ADVICE FLAG AND NOT SILENCE.** The old
    // arrangement protected a real population — the people who never think to
    // ask are the ones who need it — and dropping that protection outright
    // would be a worse service. `recoveryAdvised` is reported on this result
    // and by `mechanismsFor()`, and `/portal/mfa` draws a standing prompt from
    // it.
    const advised = backupCodes.offered() && !this.backupCodesOf(name);
    log.debug('Leaving Credentials.confirmTotpEnrolment(). Enrolled.');
    return { ok: true, username: name,
             recoveryAdvised: advised,
             recoveryNote: advised
               ? 'You now have a second factor and no recovery codes. ' +
                 'Generate a set from your account page before you need ' +
                 'it — this service will not issue one for you, and a set ' +
                 'is shown once.'
               : '' };
  }

  // ---------------------------------------------------------------------------
  // VERIFY A CODE AT A SIGN-IN, AND SPEND IT.
  //
  // **THE COUNTER IS ADVANCED HERE AND NOWHERE ELSE**, which is the same
  // arrangement `noteKeyUsed()` has with the WebAuthn signature counter — one
  // place records what was spent, so a second call site cannot forget to. A
  // failure to record it is LOGGED and does not undo the sign-in, for
  // `noteKeyUsed()`'s reason: the authentication has already succeeded, and the
  // cost is that one code could be replayed within its window rather than that
  // somebody is refused.
  //
  // **IT IS REAL IN BOTH MODES.** See `common/totp.ts`'s header — this is the
  // SPNEGO exception read a second time: when it was written, the only other
  // place in this service where a credential presented by an end user was
  // checked in development mode (recovery codes joined it the same day).
  // ---------------------------------------------------------------------------
  // PREPARE / FINISH, `backupPrepare()`'s shape: everything decided against the
  // entry is decided in the first half, so the synchronous door and the
  // asynchronous one below refuse in the same order and cannot drift apart.
  private totpPrepare(name, code, options) {
    const { log, totp, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.totpPrepare().");
    const record = this.totpOf(name);
    if (!record) {
      log.debug('Leaving Credentials.totpPrepare(). Nothing enrolled.');
      return { done: coded('STS-AUTHN-0076', { ok: false, reason: 'none',
               detail: Sentence.say('refusals.factor.totpNoneFor',
                                    { name: name }) }) };
    }
    if (record.unusable) {
      log.error(errorCodes.tag('STS-AUTHN-0077') +
                'credentials: ' + name + ' holds an authenticator enrolment ' +
                'this process cannot read (' + record.why + '), so the ' +
                'second factor cannot be checked. They are refused rather ' +
                'than let ' +
                'through on one factor.');
      log.debug('Leaving Credentials.totpPrepare(). The enrolment is ' +
                'unusable.');
      return { done: coded('STS-AUTHN-0077', { ok: false, reason: 'unusable',
               detail: Sentence.say('refusals.factor.totpUnreadable') }) };
    }
    // An imported token's serial; an authenticator app's record has none.
    const lost = this.lostTokenRefusal(record.vendor, record.serial);
    if (lost) {
      log.debug('Leaving Credentials.totpPrepare(). A lost token.');
      return { done: lost };
    }
    const verdict = totp.verify(record, code, options);
    // Narrowed by the tag, as in confirmTotpEnrolment().
    if (verdict.ok === false) {
      log.info('credentials: a code for ' + name + ' was refused (' +
               verdict.reason + ').');
      if (verdict.reason === 'replay') {
        this.noteTotpReplay(name);
      }
      log.debug('Leaving Credentials.totpPrepare(). Refused.');
      return { done: coded(errorCodes.codeOf(verdict) || 'STS-AUTHN-0105',
                   { ok: false, reason: verdict.reason,
                     detail: verdict.detail }) };
    }
    log.debug("Leaving Credentials.totpPrepare().");
    return { record: record, verdict: verdict };
  }

  private totpFinish(name, record, verdict) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Credentials.totpFinish().");
    record.lastCounter = verdict.counter;
    record.lastUsedAt = Date.now();
    const written = this.writeTotpRecord(name, record);
    if (!written.ok) {
      // NOT a refusal. See the header: the code verified, and failing to write
      // the counter is a defect in the store rather than a fact about the
      // person standing at the screen.
      log.error(errorCodes.tag('STS-AUTHN-0078') +
                'credentials: the accepted step for ' + name + ' could not ' +
                'be recorded, so that code could be replayed inside its ' +
                'window: ' +
                (written.errors || []).join(' '));
    }
    log.debug('Leaving Credentials.totpFinish(). Accepted at step ' +
              verdict.counter + '.');
    // The kind and the hardware evidence (#1955 P4): a code from a
    // vendor-provisioned TOTP token an administrator imported may earn
    // `hwk` (X3); an app's never does.
    return { ok: true, counter: verdict.counter, drift: verdict.drift,
             kind: 'totp', hardware: this.oathHardware('totp', record, name) };
  }

  // THE SYNCHRONOUS DOOR, KEPT FOR ITS CALLERS AND NOT CLUSTER-SAFE. It spends
  // the step on the entry only, which is the whole defence on one node and two
  // nodes' worth of acceptance across two. The sign-in screen uses
  // `verifyTotpAsync()` below; nothing in this service calls this one any more.
  /**
   * Verifies a one-time code, spending the step on the entry only; not
   * cluster-safe, and nothing in the service calls it any more.
   *
   * @param username - the person
   * @param code - the code
   * @param opts - handed to the TOTP verifier
   * @returns `{ ok: true, counter, drift }`, or a refusal
   */
  verifyTotp(username, code, opts?) {
    const { log } = this.deps;
    log.debug("Entering Credentials.verifyTotp().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.verifyTotp(). username=' + name);
    const ready = this.totpPrepare(name, code, opts || {});
    if (ready.done) {
      log.debug('Leaving Credentials.verifyTotp(). Refused.');
      return ready.done;
    }
    log.debug("Leaving Credentials.verifyTotp().");
    return this.totpFinish(name, ready.record, ready.verdict);
  }

  // ---------------------------------------------------------------------------
  // THE STEP, SPENT ACROSS THE CLUSTER (2026-09-14, #46 section 2).
  //
  // **RFC 6238 SECTION 5.2 WAS HELD ONCE PER NODE.** `lastCounter` is on the
  // entry, and two nodes reading "last step 41" at the same moment both
  // accepted step 42 — a code shoulder-surfed off a screen and typed at a
  // second node while its owner typed it at the first was two sign-ins. Worse,
  // the entry is last writer wins, so a node that accepted 42 after another
  // accepted 43 could write the counter BACKWARDS, and 43 would then verify
  // again anywhere.
  //
  // **A COUNTER AND NOT A CLAIM**, unlike every other single-use value in this
  // file. A claim on (person, step) stops the same step twice; `totp.verify()`
  // refuses every step AT OR BELOW the last one, and that is the property worth
  // keeping across nodes — so the step is advanced through
  // `cluster/cluster_counters.js`, which refuses anything not above the highest
  // step any node has accepted, in one statement. The entry's `lastCounter`
  // stays the FIRST check (no round trip for the ordinary repeat) and is still
  // written, so a page that draws "last used" is right.
  //
  // **THE KEY NAMES THE ENROLMENT, NOT ONLY THE PERSON**: `enrolledAt` is part
  // of it. Somebody who removes their authenticator and enrols a new one inside
  // the same thirty seconds has a new secret whose codes have nothing to do
  // with the old one's steps, and refusing their confirmation-adjacent sign-in
  // because the OLD enrolment spent that step would be a wrong answer for no
  // defence.
  //
  // **A STORE THAT CANNOT BE ASKED REFUSES** (`STS-AUTHN-0182`): a code this
  // service cannot prove unspent is not one it may accept. That is the opposite
  // of a failed ENTRY write after acceptance, which `totpFinish()` still logs
  // and lets stand — by then the step is spent in the counter, which is the
  // defence.
  // ---------------------------------------------------------------------------
  /** The counter scope a one-time code's step is advanced under. */
  static readonly TOTP_STEP_SCOPE = 'authn.totp-step';

  /**
   * Verifies a one-time code and spends its step across the cluster: a step
   * at or below the highest any node accepted is refused.
   *
   * A store that cannot be asked refuses (`STS-AUTHN-0182`). The
   * authenticator app's half of `verifyTotpAsync()` (#1955 P4).
   * @param username - the person
   * @param code - the code
   * @param opts - handed to the TOTP verifier
   * @returns a promise of `{ ok: true, … }`, or a refusal (`replay`, `store`)
   */
  verifyAppCodeAsync(username, code, opts?) {
    const { log, realms, errorCodes, counters } = this.deps;
    const { TOTP_STEP_SCOPE } = Credentials;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.verifyAppCodeAsync().");
    const name = String(username || '').trim();
    const realmId = realms.currentId();
    let ready;
    try {
      ready = this.totpPrepare(name, code, opts || {});
    } catch (e) {
      log.debug("Caught in Credentials.verifyAppCodeAsync(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.verifyAppCodeAsync(). It threw.");
      return Promise.reject(e);
    }
    if (ready.done) {
      log.debug('Leaving Credentials.verifyAppCodeAsync(). Refused before ' +
                'the store.');
      return Promise.resolve(ready.done);
    }
    log.debug("Leaving Credentials.verifyAppCodeAsync(). Advancing the " +
              "step.");
    return counters.advance({
      scope: TOTP_STEP_SCOPE,
      key: name + '\n' + String(ready.record.enrolledAt || 0),
      value: ready.verdict.counter,
      realm: realmId
    }).then((answer) => {
      if (answer.ok) {
        return this.totpFinish(name, ready.record, ready.verdict);
      }
      if (answer.reason === 'behind') {
        log.warn('credentials: a code for ' + name + ' verified at step ' +
                 ready.verdict.counter + ' and was REFUSED: step ' +
                 answer.highest + ' has already been accepted for this ' +
                 'enrolment, by another node or a request racing this one.');
        this.noteTotpReplay(name);
        return coded('STS-AUTHN-0106', { ok: false, reason: 'replay',
          counter: ready.verdict.counter,
          detail: Sentence.say('refusals.factor.totpReplay') });
      }
      log.error(errorCodes.tag('STS-AUTHN-0182') +
                'credentials: a code for ' + name + ' verified and could not ' +
                'be proved unspent (' + (answer.why || answer.reason) + '), ' +
                'so it was refused.');
      return coded('STS-AUTHN-0182', { ok: false, reason: 'store',
        detail: Sentence.say('refusals.factor.codeUncheckedNext') });
    });
  }

  // ===========================================================================
  // COUNTER-BASED CODES (RFC 4226), BESIDE THE AUTHENTICATOR APP (#1955 P4).
  //
  // A person may hold ONE HOTP credential (`stsHotpCredential`, single-valued
  // for `stsTotpCredential`'s reason: a code names nothing, so two secrets of
  // one kind would be tried against each other and the replay guard would not
  // know which counter was spent) — a YubiKey's OTP slot programmed from the
  // portal, or a vendor's pre-provisioned token an administrator imported
  // (`common/oath_tokens.ts`). It may sit BESIDE an authenticator app: the
  // two are different devices with different moving factors, and a person
  // who carries a phone and a key is entitled to either.
  //
  // **EVERY DOOR THAT TAKES "A ONE-TIME CODE" TAKES EITHER, BY KIND.**
  // `verifyTotpAsync()` is that door — the sign-in step, step-up and recent
  // sign-in through it, Kerberos FAST OTP (#173) — and it dispatches: the
  // authenticator app first where the person holds one, and the HOTP
  // credential when the app's code did not match (or was the wrong length,
  // which is how a six-digit app and an eight-digit token tell apart). A
  // person holding both therefore has two secrets a guess is tried against;
  // that is the cost of holding two devices, bounded by the same
  // `mfa-code` budget at every door (RFC 4226 section 7.3), and it is the
  // person's choice. A REPLAY of the app's code is answered as a replay and
  // the token is NOT then tried: "already used" is the true answer and
  // trying the second secret would only widen the guess.
  //
  // **THE COUNTER IS SPENT BY COMPARE-AND-SET IN THE STORE (design X5)**:
  // `cluster_counters.advance()` under `authn.hotp-counter`, keyed by the
  // CREDENTIAL'S id (an enrolment's random id, or `pskc:<token>` for an
  // imported token, so a token handed from one person to another cannot
  // replay a code the first person spent). The stored value is the NEXT
  // counter the token is expected to show, so it is never 0 after an
  // acceptance — `advance()` treats 0-to-0 as "a counter that is always
  // zero" (a WebAuthn rule), which must never apply to a code. Exactly one
  // of two concurrent verifications of one code gets the row; the other is
  // refused as a replay. The entry's own `counter` is the look-ahead's base
  // and is written after, so a page that draws "last used" is right — and
  // an entry behind the store (another node accepted, the change log has not
  // arrived) only makes the window start lower, never accepts a spent code.
  // ===========================================================================
  /** The attribute that holds a person's HOTP credential. */
  static readonly HOTP_ATTRIBUTE = 'stsHotpCredential';

  /** The counter scope an HOTP credential's next counter is advanced under. */
  static readonly HOTP_COUNTER_SCOPE = 'authn.hotp-counter';

  // The pending HOTP enrolment shares `pendingTotp`'s store under its own key
  // (a NUL cannot be in a name, so the prefix cannot collide with a person's).
  private pendingHotpKeyOf(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingHotpKeyOf().");
    log.debug("Leaving Credentials.pendingHotpKeyOf().");
    return 'hotp\u0000' + this.pendingKeyOf(username);
  }

  private hotpLib() {
    const { log } = this.deps;
    log.debug("Entering Credentials.hotpLib().");
    // `common/hotp.ts` requires `totp.ts` and the authentication policy,
    // both already in hand; it is reached here rather than taken through the
    // constructor so a test's stub deps need not name it.
    const lib = (this.deps as any).hotp || require('./hotp');
    log.debug("Leaving Credentials.hotpLib().");
    return lib;
  }

  // The raw value, read through the directory hook; '' for none or no hook.
  private readHotpValue(name) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.readHotpValue().");
    if (!directory || typeof directory.readHotp !== 'function') {
      log.debug("Leaving Credentials.readHotpValue(). No store.");
      return '';
    }
    try {
      const raw = directory.readHotp(name) || '';
      log.debug("Leaving Credentials.readHotpValue().");
      return raw;
    } catch (e) {
      log.error(errorCodes.tag('STS-OATH-0011') + 'credentials: reading the ' +
                'HOTP credential of ' + name + ' threw: ' +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.readHotpValue(). It threw.");
      return '';
    }
  }

  /**
   * Reads a person's HOTP credential, its secret opened. An unreadable one is
   * `{ unusable: true, why }` and never absent, for `totpOf()`'s reason.
   *
   * @param username - the person
   * @returns the record, `{ unusable, why }`, or null
   */
  hotpOf(username) {
    const { log, keystore } = this.deps;
    log.debug("Entering Credentials.hotpOf().");
    const name = String(username || '').trim();
    const raw = this.readHotpValue(name);
    if (!raw) {
      log.debug("Leaving Credentials.hotpOf(). None.");
      return null;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.warn('credentials: the stsHotpCredential value on ' + name +
               ' is not JSON this service wrote; it is reported unusable: ' +
               ((e && e.message) || e));
      log.debug("Leaving Credentials.hotpOf(). Not JSON.");
      return { unusable: true, why: 'the stored value is not readable' };
    }
    if (parsed && parsed.sealed) {
      const opened = keystore.open(parsed.secret, 'hotp-secret',
                                   this.openOptions(name, 'hotp-secret'));
      if (!opened) {
        log.warn('credentials: the HOTP secret of ' + name + ' will not ' +
                 'open under this process\'s key-encryption key; reported ' +
                 'UNUSABLE rather than absent.');
        log.debug("Leaving Credentials.hotpOf(). Will not open.");
        return { unusable: true, why: 'the stored secret is sealed under a ' +
                                      'different key-encryption key' };
      }
      parsed.secret = opened;
    }
    log.debug("Leaving Credentials.hotpOf().");
    return parsed;
  }

  // The record WITHOUT its secret, for every report (`totpStatusFromValue()`'s
  // reason): whether the sealed text opens is asked once per text and key
  // set (`sealedSecretVerdict()`).
  private hotpStatusOf(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.hotpStatusOf().");
    const name = String(username || '').trim();
    const raw = this.readHotpValue(name);
    if (!raw) {
      log.debug("Leaving Credentials.hotpStatusOf(). None.");
      return null;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in Credentials.hotpStatusOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.hotpStatusOf(). Not JSON.");
      return { unusable: true, why: 'the stored value is not readable' };
    }
    const out = Object.assign({}, parsed);
    if (parsed && parsed.sealed &&
        !this.sealedSecretVerdict(parsed.secret, 'hotp-secret',
                                  name).opens) {
      log.debug("Leaving Credentials.hotpStatusOf(). Unusable.");
      return { unusable: true, why: 'the stored secret is sealed under a ' +
                                    'different key-encryption key' };
    }
    delete out.secret;
    log.debug("Leaving Credentials.hotpStatusOf().");
    return out;
  }

  /**
   * Says whether a person holds an HOTP credential.
   *
   * @param username - the person
   * @returns true when they hold one (readable or not)
   */
  hasHotp(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.hasHotp().");
    log.debug("Leaving Credentials.hasHotp().");
    return !!this.hotpStatusOf(username);
  }

  // Sealed where the key outlives the process (`writeTotpRecord()`'s rule,
  // and its reason); under the cell's key where there is one (#98).
  private writeHotpRecord(username, record) {
    const { log, keystore, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.writeHotpRecord().");
    const name = String(username || '').trim();
    if (!directory || typeof directory.writeHotp !== 'function') {
      log.debug("Leaving Credentials.writeHotpRecord(). No store.");
      return coded('STS-OATH-0012', { ok: false, errors: ['No credential ' +
        'store is installed, so a one-time code token cannot be kept.'] });
    }
    const out = Object.assign({}, record);
    if (keystore.persists()) {
      const sealedSecret = keystore.seal(out.secret, 'hotp-secret', 'cell',
                                         this.sealOptions(name,
                                                          'hotp-secret'));
      if (!sealedSecret) {
        log.error(errorCodes.tag('STS-OATH-0010') + 'credentials: the HOTP ' +
                  'secret of ' + name + ' could not be sealed, so it was ' +
                  'NOT written.');
        log.debug("Leaving Credentials.writeHotpRecord(). Not sealed.");
        return coded('STS-OATH-0010', { ok: false, errors: ['The shared ' +
          'secret could not be encrypted, so it was not stored.'] });
      }
      out.secret = sealedSecret;
      out.sealed = true;
    } else {
      out.sealed = false;
    }
    let written = false;
    try {
      written = directory.writeHotp(name, JSON.stringify(out));
    } catch (e) {
      log.error(errorCodes.tag('STS-OATH-0011') + 'credentials: writing the ' +
                'HOTP credential of ' + name + ' threw: ' +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.writeHotpRecord(). It threw.");
      return coded('STS-OATH-0011', { ok: false, errors: ['The credential ' +
        'store refused the write.'] });
    }
    if (!written) {
      log.debug("Leaving Credentials.writeHotpRecord(). No entry.");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
        'called "' + name + '" in this realm\'s directory.'] });
    }
    log.debug("Leaving Credentials.writeHotpRecord(). Written.");
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // ENROLMENT, IN TWO STEPS AND THE FIRST WRITES NOTHING (TOTP's shape and
  // its reason). The pending record starts the counter at 0, which is where
  // a YubiKey slot programmed with `ykman otp hotp` and an app scanning
  // `counter=0` both start; the confirmation searches the look-ahead from
  // there, so a key pressed once or twice while being set up still confirms.
  // -------------------------------------------------------------------------
  /**
   * Mints an HOTP secret to show, holding it pending; nothing is written.
   *
   * @param username - the person
   * @param opts - `base`, the base URL the issuer name is drawn from
   * @returns `{ ok: true, secret, grouped, digits, counter, uri, ykman,
   *   expiresAt }`, or a refusal
   */
  beginHotpEnrolment(username, opts?) {
    const { log, mode, totp } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.beginHotpEnrolment().");
    const name = String(username || '').trim();
    const hotp = this.hotpLib();
    if (!directory || typeof directory.writeHotp !== 'function') {
      log.debug("Leaving Credentials.beginHotpEnrolment(). No store.");
      return coded('STS-OATH-0012', { ok: false, errors: ['No credential ' +
        'store is installed, so a one-time code token cannot be enrolled.'] });
    }
    if (!hotp.offered()) {
      log.debug("Leaving Credentials.beginHotpEnrolment(). Off.");
      return coded('STS-OATH-0008', { ok: false, errors: ['One-time code ' +
        'tokens (HOTP) are turned off on this service (the authentication ' +
        'policy).'] });
    }
    if (!name || /[\u0000-\u001f\u007f]/.test(name)) {
      log.debug("Leaving Credentials.beginHotpEnrolment(). No name.");
      return coded('STS-OATH-0013', { ok: false, errors: ['There is no ' +
        'person to enrol a token for.'] });
    }
    if (!mode.autoCreates() && !this.entryExists(name)) {
      log.debug("Leaving Credentials.beginHotpEnrolment(). No entry.");
      return coded('STS-OATH-0014', { ok: false, errors: ['There is nobody ' +
        'called "' + name + '" in this realm\'s directory. In product mode ' +
        'every referenced object must exist first.'] });
    }
    const live = hotp.settings();
    const secret = totp.generateSecret();
    const ttl = totp.settings().enrolmentTtlMs;
    this.sweepPendingTotp();
    pendingTotp.set(this.pendingHotpKeyOf(name), {
      kind: 'hotp', secret: secret, algorithm: 'SHA1', digits: live.digits,
      counter: 0, expires: Date.now() + ttl
    });
    const issuer = totp.issuerFor((opts || {}).base);
    log.info('credentials: an HOTP enrolment was started for ' + name +
             '. Nothing is stored until a code confirms it.');
    log.debug("Leaving Credentials.beginHotpEnrolment(). Minted.");
    return {
      ok: true, username: name, secret: secret, issuer: issuer,
      grouped: totp.grouped(secret), algorithm: 'SHA1',
      digits: live.digits, counter: 0,
      uri: hotp.otpauthUri({ issuer: issuer, account: name, secret: secret,
                             digits: live.digits, counter: 0 }),
      // What programs a YubiKey's second OTP slot with this secret: the
      // portal shows it beside the QR code (`ykman otp hotp --help`).
      ykman: 'ykman otp hotp ' + (live.digits === 8 ? '--digits 8 ' : '') +
             '2 ' + secret,
      expiresAt: Date.now() + ttl
    };
  }

  /**
   * The HOTP enrolment waiting for a code, if any.
   *
   * @param username - the person
   * @returns the pending enrolment, or null
   */
  pendingHotpFor(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingHotpFor().");
    this.sweepPendingTotp();
    const held = pendingTotp.get(this.pendingHotpKeyOf(username));
    log.debug("Leaving Credentials.pendingHotpFor().");
    return held || null;
  }

  /**
   * Forgets a pending HOTP enrolment.
   *
   * @param username - the person
   */
  abandonHotpEnrolment(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.abandonHotpEnrolment().");
    const key = this.pendingHotpKeyOf(username);
    if (pendingTotp.has(key)) {
      pendingTotp.delete(key);
    }
    log.debug("Leaving Credentials.abandonHotpEnrolment().");
  }

  // The credential's id, which is the cluster counter's key: random for an
  // enrolment, `pskc:<token>` for an imported token (section header).
  private hotpCounterKey(record) {
    const { log } = this.deps;
    log.debug("Entering Credentials.hotpCounterKey().");
    log.debug("Leaving Credentials.hotpCounterKey().");
    return String((record && record.id) || '');
  }

  /**
   * Stores a pending HOTP enrolment once a code proves the token holds it,
   * with the accepted counter spent in the store (X5).
   *
   * @param username - the person
   * @param code - the code the token shows
   * @returns a promise of `{ ok: true, username, … }`, or a refusal
   */
  async confirmHotpEnrolment(username, code) {
    const { log, crypto, counters, realms, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.confirmHotpEnrolment().");
    const name = String(username || '').trim();
    const held = this.pendingHotpFor(name);
    if (!held) {
      log.debug("Leaving Credentials.confirmHotpEnrolment(). Nothing.");
      return coded('STS-OATH-0009', { ok: false, reason: 'expired',
        errors: ['That enrolment has expired. Start again.'] });
    }
    const verdict = this.hotpLib().verify(held, code);
    if (!verdict.ok) {
      log.debug("Leaving Credentials.confirmHotpEnrolment(). Refused.");
      return coded(errorCodes.codeOf(verdict) || 'STS-OATH-0003',
                   { ok: false, reason: verdict.reason,
                     errors: [verdict.detail] });
    }
    const record = {
      id: 'hotp-' + crypto.randomBytes(16).toString('base64url'),
      secret: held.secret, algorithm: held.algorithm || 'SHA1',
      digits: held.digits, counter: verdict.next,
      enrolledAt: Date.now(), lastUsedAt: Date.now(),
      source: 'enrolled', label: 'one-time code token'
    };
    // The confirmation's counter is SPENT in the store before the record is
    // kept, so the code used to confirm cannot also sign anybody in.
    const answer = await counters.advance({
      scope: Credentials.HOTP_COUNTER_SCOPE, key: this.hotpCounterKey(record),
      value: verdict.next, realm: realms.currentId() });
    if (!answer.ok) {
      log.debug("Leaving Credentials.confirmHotpEnrolment(). Not spent.");
      return coded('STS-OATH-0006', { ok: false, reason: 'store',
        errors: ['That code could not be checked just now. Try the next ' +
                 'one in a moment.'] });
    }
    const written = this.writeHotpRecord(name, record);
    if (!written.ok) {
      log.debug("Leaving Credentials.confirmHotpEnrolment(). Not written.");
      return written;
    }
    this.abandonHotpEnrolment(name);
    log.info('credentials: ' + name + ' enrolled a one-time code token ' +
             '(HOTP) as a second factor.');
    log.debug("Leaving Credentials.confirmHotpEnrolment(). Enrolled.");
    return { ok: true, username: name, kind: 'hotp',
             recoveryAdvised: this.deps.backupCodes.offered() &&
                              !this.backupCodesOf(name) };
  }

  // -------------------------------------------------------------------------
  // AN IMPORTED TOKEN, ASSIGNED (`common/oath_tokens.ts`). The vendor's
  // secret, digits, algorithm and counter become the person's credential, of
  // the token's kind: an HOTP token is their `stsHotpCredential`, a TOTP token
  // their authenticator (REPLACING an app, as enrolling again always has —
  // one secret per kind). The record names its token, which is how the
  // sign-in knows the credential is hardware the vendor provisioned (X3) and
  // how the lost-key retirer knows it is still this token's.
  // -------------------------------------------------------------------------
  /**
   * Installs an imported OATH token as a person's credential of its kind.
   *
   * @param username - the person
   * @param token - `{ key, kind, secret (base32), algorithm, digits,
   *   counter?, period?, vendor, serial, model }`
   * @returns a promise of `{ ok: true }`, or a refusal
   */
  async installImportedOath(username, token) {
    const { log, counters, realms } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.installImportedOath().");
    const name = String(username || '').trim();
    const t = token || {};
    const common = { source: 'pskc-import', token: String(t.key || ''),
                     vendor: String(t.vendor || ''),
                     serial: String(t.serial || ''),
                     model: String(t.model || ''),
                     secret: String(t.secret || ''),
                     algorithm: String(t.algorithm || 'SHA1'),
                     digits: Number(t.digits || 6),
                     enrolledAt: Date.now(), lastUsedAt: 0,
                     label: 'hardware token ' + String(t.serial || '') };
    if (t.kind === 'totp') {
      const written = this.writeTotpRecord(name, Object.assign(common, {
        period: Number(t.period || 30),
        // A claim's code is spent (`oath_tokens.claim()`).
        lastCounter: Math.max(0, Math.floor(Number(t.lastCounter) || 0)) }));
      log.debug("Leaving Credentials.installImportedOath(). TOTP.");
      return written;
    }
    const record = Object.assign(common, {
      id: 'pskc:' + String(t.key || ''),
      counter: Math.max(0, Math.floor(Number(t.counter) || 0)) });
    // The stored value is the NEXT counter, so a token starting at counter C
    // has spent everything below C: recorded when C is above 0 (an advance
    // to 0 would mean nothing, see the section header). A token whose
    // counter the store already holds HIGHER (assigned before, its codes
    // spent) starts from the store's: a code spent under one holder is not
    // good under the next.
    if (record.counter > 0) {
      const answer = await counters.advance({
        scope: Credentials.HOTP_COUNTER_SCOPE, key: record.id,
        value: record.counter, realm: realms.currentId() });
      if (!answer.ok && answer.reason === 'store') {
        log.debug("Leaving Credentials.installImportedOath(). Store.");
        return coded('STS-OATH-0006', { ok: false, errors: ['The token\'s ' +
          'counter could not be recorded just now. Try again.'] });
      }
      // A CLAIM WHOSE CODE THE STORE IS ALREADY PAST IS REFUSED (the #1955
      // review): the code the person typed was spent by another request,
      // so it proves nothing about who holds the token now.
      if (!answer.ok && t.claim === true) {
        log.debug("Leaving Credentials.installImportedOath(). Behind.");
        return coded('STS-OATH-0051', { ok: false, errors: ['That code was ' +
          'already used. Press the token for a new code and claim it ' +
          'again.'] });
      }
      if (!answer.ok) {
        record.counter = Math.max(record.counter,
                                  Number(answer.highest || 0));
      }
    }
    const written = this.writeHotpRecord(name, record);
    log.debug("Leaving Credentials.installImportedOath(). HOTP.");
    return written;
  }

  /**
   * Removes a person's HOTP credential; like the authenticator app it can
   * never be the only way in, so it cannot lock anybody out.
   *
   * @param username - the person
   * @param opts - `onlyToken`: remove it only if it is that imported token's
   * @returns `{ ok: true, username }`, or a refusal
   */
  removeHotp(username, opts?) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.removeHotp().");
    const name = String(username || '').trim();
    this.abandonHotpEnrolment(name);
    const held = this.hotpStatusOf(name);
    if (!held || !directory || typeof directory.writeHotp !== 'function') {
      log.debug("Leaving Credentials.removeHotp(). None.");
      return coded('STS-OATH-0007', { ok: false, errors: ['No one-time code ' +
        'token is enrolled for ' + name + '.'] });
    }
    if (opts && opts.onlyToken && held.token !== String(opts.onlyToken)) {
      log.debug("Leaving Credentials.removeHotp(). Another token's.");
      return coded('STS-OATH-0007', { ok: false, errors: ['The one-time ' +
        'code credential of ' + name + ' is not that token\'s.'] });
    }
    try {
      directory.writeHotp(name, null);
    } catch (e) {
      log.debug("Caught in Credentials.removeHotp(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.removeHotp(). It threw.");
      return coded('STS-OATH-0011', { ok: false, errors: ['The credential ' +
        'store refused the write.'] });
    }
    log.info('credentials: the HOTP credential of ' + name + ' was removed.');
    log.debug("Leaving Credentials.removeHotp(). Removed.");
    return { ok: true, username: name };
  }

  // Everything decided against the entry, before the store: totpPrepare()'s
  // shape.
  // -------------------------------------------------------------------------
  // THE CODE CREDENTIAL AN IMPORTED TOKEN IS ABOUT TO REPLACE (#3147). A
  // person holds one of each kind, so an install writes over the one they
  // had; an assignment refused after the install puts it back.
  // -------------------------------------------------------------------------
  /**
   * Takes a copy of a person's one-time code credential of one kind.
   *
   * @param username - the person
   * @param kind - `totp`, `hotp` or `yubico-otp`
   * @param token - the token about to be installed, as its record names it
   * @returns a function that puts it back as it was, or removes what is
   *   there when there was none; it answers whether it could. It does
   *   nothing once the token is no longer what is there: somebody has reset
   *   or replaced it since, and that stands. A former token whose device is
   *   blocked is not put back. One that cannot be told IS: every sign-in with
   *   it asks again and refuses until it can, and dropping it would leave the
   *   person without their second step
   */
  codeCredentialCopy(username, kind, token) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.codeCredentialCopy(). " + kind);
    const name = String(username || '').trim();
    const doors = { totp: ['readTotp', 'writeTotp'],
                    hotp: ['readHotp', 'writeHotp'],
                    'yubico-otp': ['readYubi', 'writeYubi'] }[String(kind)];
    // The stored value, sealed as it is: it is written back and never opened.
    const raw = directory[doors[0]](name) || null;
    const prior = kind === 'yubico-otp' ? this.yubiStatusOf(name) : null;
    log.debug("Leaving Credentials.codeCredentialCopy().");
    return () => {
      const now = kind === 'yubico-otp' ? this.yubiStatusOf(name) : null;
      let blocked = false;
      try {
        const there = JSON.parse(directory[doors[0]](name) || 'null');
        if (!there || String(there.token || '') !== String(token)) {
          return true;
        }
        const old = JSON.parse(raw || 'null') || {};
        blocked = this.deps.errorCodes.codeOf(this.lostTokenRefusal(
          kind === 'yubico-otp' ? 'yubico' : old.vendor, old.serial)) ===
          'STS-HWTOKEN-0018';
        if (!directory[doors[1]](name, blocked ? null : raw)) {
          return false;
        }
      } catch (e) {
        log.debug("Caught in Credentials.codeCredentialCopy(): " +
                  ((e && e.message) || e));
        return false;
      }
      if (now && now.publicId) {
        this.yubiStore().dropPublicId(now.publicId, now.id || '');
      }
      if (prior && prior.publicId && !blocked) {
        this.yubiStore().indexPublicId(prior.publicId, { username: name,
          credentialId: prior.id || '', serial: prior.serial || '' });
      }
      return true;
    };
  }

  // WHY A CREDENTIAL ON A DEVICE REPORTED LOST OR STOLEN IS REFUSED (#3147),
  // or null: asked where one is registered and where one signs in, since a
  // report that could not retire a credential leaves it on the entry.
  static lostDeviceRefusal(key) {
    helpers.log.debug("Entering Credentials.lostDeviceRefusal().");
    const blocks = require('./device_blocks');
    const att = (key && key.attestation) || {};
    const attested = att.verified === true && att.trusted === true;
    helpers.log.debug("Leaving Credentials.lostDeviceRefusal().");
    return blocks.refusalFor({
      vendor: attested
        ? require('./hardware_tokens').HardwareTokens.fidoVendor(att) : '',
      serial: attested ? String(att.deviceSerial || '') : '',
      aaguid: String(att.aaguid || (key && key.aaguid) || ''),
      keys: blocks.DeviceBlocks.fidoKeys(key && key.credentialId) });
  }

  // The same for an imported one-time code token, by the serial its import
  // named; `{ done }` as a prepare step answers.
  private lostTokenRefusal(vendor, serial) {
    const { log } = this.deps;
    log.debug("Entering Credentials.lostTokenRefusal().");
    const refused = serial ? require('./device_blocks').refusalFor({
      vendor: String(vendor || 'unknown'), serial: String(serial) }) : null;
    log.debug("Leaving Credentials.lostTokenRefusal(). " + !!refused);
    return refused ? this.coded(this.deps.errorCodes.codeOf(refused),
      { ok: false, reason: refused.reason, detail: refused.why }) : null;
  }

  private hotpPrepare(name, code, options) {
    const { log, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.hotpPrepare().");
    const record = this.hotpOf(name);
    if (!record) {
      log.debug("Leaving Credentials.hotpPrepare(). None.");
      return { done: coded('STS-OATH-0007', { ok: false, reason: 'none',
        detail: Sentence.say('refusals.factor.hotpNoneFor', { name: name }) })
      };
    }
    if (record.unusable) {
      log.error(errorCodes.tag('STS-OATH-0002') + 'credentials: ' + name +
                ' holds an HOTP credential this process cannot read (' +
                record.why + '); refused rather than let through on one ' +
                'factor.');
      log.debug("Leaving Credentials.hotpPrepare(). Unusable.");
      return { done: coded('STS-OATH-0002', { ok: false, reason: 'unusable',
        detail: Sentence.say('refusals.factor.hotpUnreadable') }) };
    }
    const lost = this.lostTokenRefusal(record.vendor, record.serial);
    if (lost) {
      log.debug("Leaving Credentials.hotpPrepare(). A lost token.");
      return { done: lost };
    }
    const verdict = this.hotpLib().verify(record, code, options);
    if (!verdict.ok) {
      log.debug("Leaving Credentials.hotpPrepare(). Refused.");
      return { done: coded(errorCodes.codeOf(verdict) || 'STS-OATH-0003',
        { ok: false, reason: verdict.reason, detail: verdict.detail }) };
    }
    log.debug("Leaving Credentials.hotpPrepare().");
    return { record: record, verdict: verdict };
  }

  // Whether an imported token's credential is evidence of hardware (X3): it
  // names its token, and the register holds that token active with
  // `pskc-import` evidence, for this person: the reference is on their own
  // entry, so the register says whose it is. A QR-enrolled secret never is.
  private oathHardware(kind, record, username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.oathHardware().");
    if (!record || record.source !== 'pskc-import' || !record.token) {
      log.debug("Leaving Credentials.oathHardware(). Not imported.");
      return false;
    }
    let hardware = false;
    try {
      hardware = !!require('./hardware_tokens')
        .oathEvidence(kind, String(record.token), username).hardware;
    } catch (e) {
      log.debug("Caught in Credentials.oathHardware(): " +
                ((e && e.message) || e));
      // No register in this process: no evidence, so no claim.
      hardware = false;
    }
    log.debug("Leaving Credentials.oathHardware(). " + hardware);
    return hardware;
  }

  // Spends a verified counter (X5) and writes the entry: one place, for the
  // sign-in and the resynchronisation alike.
  private async hotpSpend(name, record, verdict, why) {
    const { log, counters, realms, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.hotpSpend().");
    const answer = await counters.advance({
      scope: Credentials.HOTP_COUNTER_SCOPE, key: this.hotpCounterKey(record),
      value: verdict.next, realm: realms.currentId() });
    if (!answer.ok && answer.reason === 'behind') {
      log.warn('credentials: an HOTP code for ' + name + ' matched counter ' +
               verdict.counter + ' and was REFUSED: counter ' +
               (Number(answer.highest || 0) - 1) + ' or later has already ' +
               'been accepted, by another node or a request racing this one.');
      this.noteTotpReplay(name);
      log.debug("Leaving Credentials.hotpSpend(). Replay.");
      return coded('STS-OATH-0005', { ok: false, reason: 'replay',
        detail: Sentence.say('refusals.factor.hotpReplay') });
    }
    if (!answer.ok) {
      log.error(errorCodes.tag('STS-OATH-0006') + 'credentials: an HOTP ' +
                'code for ' + name + ' matched and could not be proved ' +
                'unspent (' + (answer.why || answer.reason) + '), so it was ' +
                'refused.');
      log.debug("Leaving Credentials.hotpSpend(). Store.");
      return coded('STS-OATH-0006', { ok: false, reason: 'store',
        detail: Sentence.say('refusals.factor.codeUncheckedNext') });
    }
    const next = Object.assign({}, record, { counter: verdict.next,
                                             lastUsedAt: Date.now() });
    const written = this.writeHotpRecord(name, next);
    if (!written.ok) {
      // NOT a refusal (`totpFinish()`'s reason): the counter is spent in
      // the store, which is the defence; the entry is only behind.
      log.error(errorCodes.tag('STS-OATH-0011') + 'credentials: the HOTP ' +
                'counter of ' + name + ' was spent in the store and could ' +
                'not be written to the entry (' + why + ').');
    }
    log.debug("Leaving Credentials.hotpSpend(). Spent.");
    return { ok: true, kind: 'hotp', counter: verdict.counter,
             drift: verdict.ahead,
             hardware: this.oathHardware('hotp', record, name) };
  }

  /**
   * Verifies an HOTP code by look-ahead and spends its counter across the
   * cluster (X5): one of two concurrent verifications of a code wins.
   *
   * @param username - the person
   * @param code - the code
   * @param opts - `window`, overriding `hotp.window`
   * @returns a promise of `{ ok: true, kind: 'hotp', counter, drift,
   *   hardware }`, or a refusal (`none`, `shape`, `mismatch`, `replay`,
   *   `store`, `unusable`)
   */
  async verifyHotpAsync(username, code, opts?) {
    const { log } = this.deps;
    log.debug("Entering Credentials.verifyHotpAsync().");
    const name = String(username || '').trim();
    const ready = this.hotpPrepare(name, code, opts || {});
    if (ready.done) {
      log.debug("Leaving Credentials.verifyHotpAsync(). Refused.");
      return ready.done;
    }
    const out = await this.hotpSpend(name, ready.record, ready.verdict,
                                     'a sign-in');
    log.debug("Leaving Credentials.verifyHotpAsync().");
    return out;
  }

  /**
   * Resynchronises a person's HOTP token from two consecutive codes over
   * the resync window (RFC 4226 section 7.4), spending both.
   *
   * @param username - the person
   * @param first - the first code
   * @param second - the next code the token showed
   * @returns a promise of `{ ok: true, counter, drift }`, or a refusal
   */
  async resyncHotpAsync(username, first, second) {
    const { log, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.resyncHotpAsync().");
    const name = String(username || '').trim();
    const record = this.hotpOf(name);
    if (!record || record.unusable) {
      log.debug("Leaving Credentials.resyncHotpAsync(). None.");
      return coded(record ? 'STS-OATH-0002' : 'STS-OATH-0007',
        { ok: false, reason: record ? 'unusable' : 'none',
          detail: record
            ? Sentence.say('refusals.factor.hotpUnreadableShort')
            : Sentence.say('refusals.factor.hotpNoneFor', { name: name }) });
    }
    const verdict = this.hotpLib().resync(record, first, second);
    if (!verdict.ok) {
      log.debug("Leaving Credentials.resyncHotpAsync(). Refused.");
      return coded(errorCodes.codeOf(verdict) || 'STS-OATH-0004',
        { ok: false, reason: verdict.reason, detail: verdict.detail });
    }
    const out = await this.hotpSpend(name, record, verdict, 'a resync');
    if (out.ok) {
      log.info('credentials: the HOTP token of ' + name + ' was ' +
               'resynchronised ' + verdict.ahead + ' press(es) ahead.');
    }
    log.debug("Leaving Credentials.resyncHotpAsync().");
    return out;
  }

  /**
   * Verifies "a one-time code" at every door that takes one: the
   * authenticator app's (RFC 6238) or the HOTP token's (RFC 4226), by what
   * the person holds (section header). Each is spent across the cluster.
   *
   * @param username - the person
   * @param code - the code
   * @param opts - handed to the verifier
   * @returns a promise of `{ ok: true, kind, counter, drift, hardware }`,
   *   or a refusal
   */
  async verifyTotpAsync(username, code, opts?) {
    const { log } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.verifyTotpAsync().");
    const name = String(username || '').trim();
    // A YubiKey OTP is 32–48 modhex characters. When one is held and the
    // code has that shape, it is the only verifier: a 44-character string
    // is not an app code. A person who holds only that credential and types
    // anything else is told the shape, not that they have no authenticator.
    const yubiHeld = this.yubiStatusOf(name);
    if (yubiHeld && this.yubiLib().looksLike(code)) {
      log.debug("Leaving Credentials.verifyTotpAsync(). The YubiKey's.");
      return this.verifyYubiOtpAsync(name, code);
    }
    if (yubiHeld && !this.totpStatusOf(name) && !this.hotpStatusOf(name)) {
      log.debug("Leaving Credentials.verifyTotpAsync(). YubiKey shape.");
      return coded('STS-YUBIOTP-0001', { ok: false, reason: 'shape',
        detail: Sentence.say('refusals.factor.yubiShape') });
    }
    const token = this.hotpStatusOf(name);
    if (!token) {
      log.debug("Leaving Credentials.verifyTotpAsync(). The app's.");
      return this.verifyAppCodeAsync(name, code, opts);
    }
    if (!this.totpStatusOf(name)) {
      log.debug("Leaving Credentials.verifyTotpAsync(). The token's.");
      return this.verifyHotpAsync(name, code, opts);
    }
    const app = await this.verifyAppCodeAsync(name, code, opts);
    if (app.ok || (app.reason !== 'mismatch' && app.reason !== 'shape')) {
      log.debug("Leaving Credentials.verifyTotpAsync(). The app answered.");
      return app;
    }
    const hotp = await this.verifyHotpAsync(name, code, opts);
    // The token's refusal only where it says more than "not this one".
    const out = hotp.ok || (hotp.reason !== 'mismatch' &&
                            hotp.reason !== 'shape') ? hotp : app;
    log.debug("Leaving Credentials.verifyTotpAsync(). Both asked.");
    return out;
  }

  // ===========================================================================
  // YUBICO OTP (#1955 P5), BESIDE THE AUTHENTICATOR APP AND THE HOTP TOKEN.
  //
  // One credential per person (`stsYubiOtpCredential`). The public identity
  // stays in the clear so an LDAP bind can see which suffix is the OTP. The
  // AES key and the private identity are one sealed JSON value. The server
  // holds that key, so a successful check is `amr` `otp` and never `hwk`,
  // and `verifyYubiOtpAsync()` reports `hardware: false` even when the
  // hardware-token register has a row (that row exists so a lost CSV token
  // can be retired).
  //
  // The replay value is `use * 256 + session`, spent by compare-and-set
  // under `authn.yubiotp-counter` BEFORE the entry is written. The stored
  // value is the composite just accepted, so the next one must be strictly
  // greater. Zero is refused before the store is asked: `advance()` treats
  // 0-to-0 as "a counter that is always zero".
  // ===========================================================================
  /** The attribute that holds a person's YubiKey OTP credential. */
  static readonly YUBI_ATTRIBUTE = 'stsYubiOtpCredential';

  /** The counter scope a YubiKey OTP's composite is advanced under. */
  static readonly YUBI_COUNTER_SCOPE = 'authn.yubiotp-counter';

  private pendingYubiKeyOf(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingYubiKeyOf().");
    log.debug("Leaving Credentials.pendingYubiKeyOf().");
    return 'yubi\u0000' + this.pendingKeyOf(username);
  }

  private yubiLib() {
    const { log } = this.deps;
    log.debug("Entering Credentials.yubiLib().");
    const lib = (this.deps as any).yubiotp || require('./yubiotp');
    log.debug("Leaving Credentials.yubiLib().");
    return lib;
  }

  private yubiStore() {
    const { log } = this.deps;
    log.debug("Entering Credentials.yubiStore().");
    const store = (this.deps as any).yubiotpStore ||
                  require('./yubiotp_store');
    log.debug("Leaving Credentials.yubiStore().");
    return store;
  }

  private readYubiValue(name) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.readYubiValue().");
    if (!directory || typeof directory.readYubi !== 'function') {
      log.debug("Leaving Credentials.readYubiValue(). No store.");
      return '';
    }
    try {
      const raw = directory.readYubi(name) || '';
      log.debug("Leaving Credentials.readYubiValue().");
      return raw;
    } catch (e) {
      log.error(errorCodes.tag('STS-YUBIOTP-0010') + 'credentials: reading ' +
                'the YubiKey OTP credential of ' + name + ' threw: ' +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.readYubiValue(). It threw.");
      return '';
    }
  }

  private parseYubiRecord(raw, name) {
    const { log } = this.deps;
    log.debug("Entering Credentials.parseYubiRecord().");
    if (!raw) {
      log.debug("Leaving Credentials.parseYubiRecord(). None.");
      return null;
    }
    try {
      const parsed = JSON.parse(raw);
      log.debug("Leaving Credentials.parseYubiRecord().");
      return parsed;
    } catch (e) {
      log.debug("Caught in Credentials.parseYubiRecord(): " +
                ((e && e.message) || e));
      log.warn('credentials: the stsYubiOtpCredential value on ' + name +
               ' is not JSON.');
      log.debug("Leaving Credentials.parseYubiRecord(). Not JSON.");
      return { unusable: true, why: 'the stored value is not readable' };
    }
  }

  // The record WITHOUT its AES key, for a page. Whether a sealed secret
  // opens is asked once per text (`sealedSecretVerdict()`).
  yubiStatusOf(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.yubiStatusOf().");
    const name = String(username || '').trim();
    const parsed = this.parseYubiRecord(this.readYubiValue(name), name);
    if (!parsed) {
      log.debug("Leaving Credentials.yubiStatusOf(). None.");
      return null;
    }
    if (parsed.unusable) {
      log.debug("Leaving Credentials.yubiStatusOf(). Unusable.");
      return parsed;
    }
    if (parsed.sealed &&
        !this.sealedSecretVerdict(parsed.secret, 'yubiotp-secret',
                                  name).opens) {
      log.debug("Leaving Credentials.yubiStatusOf(). Will not open.");
      return { unusable: true, publicId: parsed.publicId || '',
               id: parsed.id || '',
               why: 'the stored secret is sealed under a different ' +
                    'key-encryption key' };
    }
    const out = Object.assign({}, parsed);
    delete out.secret;
    log.debug("Leaving Credentials.yubiStatusOf().");
    return out;
  }

  // The record WITH the AES key and private identity opened, for a check.
  private yubiOf(username) {
    const { log, keystore } = this.deps;
    log.debug("Entering Credentials.yubiOf().");
    const name = String(username || '').trim();
    const parsed = this.parseYubiRecord(this.readYubiValue(name), name);
    if (!parsed) {
      log.debug("Leaving Credentials.yubiOf(). None.");
      return null;
    }
    if (parsed.unusable) {
      log.debug("Leaving Credentials.yubiOf(). Unusable.");
      return parsed;
    }
    let text = String(parsed.secret || '');
    if (parsed.sealed) {
      const opened = keystore.open(text, 'yubiotp-secret',
                                   this.openOptions(name, 'yubiotp-secret'));
      if (!opened) {
        log.warn('credentials: the YubiKey OTP secret of ' + name +
                 ' will not open under this process\'s key-encryption key.');
        log.debug("Leaving Credentials.yubiOf(). Will not open.");
        return { unusable: true, publicId: parsed.publicId || '',
                 id: parsed.id || '',
                 why: 'the stored secret is sealed under a different ' +
                      'key-encryption key' };
      }
      text = opened;
    }
    let inner: any = null;
    try {
      inner = JSON.parse(text);
    } catch (e) {
      log.debug("Caught in Credentials.yubiOf(): " +
                ((e && e.message) || e));
      inner = null;
    }
    if (!inner || !inner.k || !inner.p) {
      log.debug("Leaving Credentials.yubiOf(). No key.");
      return { unusable: true, publicId: parsed.publicId || '',
               why: 'the stored value is not readable' };
    }
    log.debug("Leaving Credentials.yubiOf().");
    return Object.assign({}, parsed, { k: inner.k, p: inner.p });
  }

  private writeYubiRecord(username, record) {
    const { log, keystore, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.writeYubiRecord().");
    const name = String(username || '').trim();
    if (!directory || typeof directory.writeYubi !== 'function') {
      log.debug("Leaving Credentials.writeYubiRecord(). No store.");
      return coded('STS-YUBIOTP-0011', { ok: false, errors: ['No credential ' +
        'store is installed, so a YubiKey OTP cannot be kept.'] });
    }
    const out = Object.assign({}, record);
    delete out.k;
    delete out.p;
    const clear = JSON.stringify({ k: record.k, p: record.p });
    if (keystore.persists()) {
      const sealedSecret = keystore.seal(clear, 'yubiotp-secret', 'cell',
                                         this.sealOptions(name,
                                                          'yubiotp-secret'));
      if (!sealedSecret) {
        log.error(errorCodes.tag('STS-YUBIOTP-0009') + 'credentials: the ' +
                  'YubiKey OTP secret of ' + name + ' could not be sealed, ' +
                  'so it was NOT written.');
        log.debug("Leaving Credentials.writeYubiRecord(). Not sealed.");
        return coded('STS-YUBIOTP-0009', { ok: false, errors: ['The ' +
          'YubiKey secret could not be encrypted, so it was not stored.'] });
      }
      out.secret = sealedSecret;
      out.sealed = true;
    } else {
      out.secret = clear;
      out.sealed = false;
    }
    let written = false;
    try {
      written = directory.writeYubi(name, JSON.stringify(out));
    } catch (e) {
      log.error(errorCodes.tag('STS-YUBIOTP-0010') + 'credentials: writing ' +
                'the YubiKey OTP credential of ' + name + ' threw: ' +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.writeYubiRecord(). It threw.");
      return coded('STS-YUBIOTP-0010', { ok: false, errors: ['The ' +
        'credential store refused the write.'] });
    }
    if (!written) {
      log.debug("Leaving Credentials.writeYubiRecord(). No entry.");
      return coded('STS-YUBIOTP-0010', { ok: false, errors: ['There is ' +
        'nobody called "' + name + '" in this realm\'s directory.'] });
    }
    log.debug("Leaving Credentials.writeYubiRecord(). Written.");
    return { ok: true };
  }

  /**
   * Mints a YubiKey OTP slot to program, holding it pending. Nothing is
   * written to the directory. The programming line is returned once and
   * is not logged.
   *
   * @param username - the person
   * @returns `{ ok: true, publicId, ykman, expiresAt }`, or a refusal
   */
  beginYubiEnrolment(username) {
    const { log, mode, totp } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.beginYubiEnrolment().");
    const name = String(username || '').trim();
    const lib = this.yubiLib();
    if (!directory || typeof directory.writeYubi !== 'function') {
      log.debug("Leaving Credentials.beginYubiEnrolment(). No store.");
      return coded('STS-YUBIOTP-0011', { ok: false, errors: ['No credential ' +
        'store is installed, so a YubiKey OTP cannot be enrolled.'] });
    }
    if (!lib.offered()) {
      log.debug("Leaving Credentials.beginYubiEnrolment(). Off.");
      return coded('STS-YUBIOTP-0007', { ok: false, errors: ['YubiKey OTP ' +
        'enrolment is turned off (yubiotp.offered, or the authentication ' +
        'policy).'] });
    }
    if (!name || /[\u0000-\u001f\u007f]/.test(name)) {
      log.debug("Leaving Credentials.beginYubiEnrolment(). No name.");
      return coded('STS-YUBIOTP-0006', { ok: false, errors: ['There is no ' +
        'person to enrol a YubiKey OTP for.'] });
    }
    if (!mode.autoCreates() && !this.entryExists(name)) {
      log.debug("Leaving Credentials.beginYubiEnrolment(). No entry.");
      return coded('STS-YUBIOTP-0006', { ok: false, errors: ['There is ' +
        'nobody called "' + name + '" in this realm\'s directory.'] });
    }
    const minted = lib.generate();
    const ttl = totp.settings().enrolmentTtlMs;
    this.sweepPendingTotp();
    pendingTotp.set(this.pendingYubiKeyOf(name), {
      kind: 'yubi', k: minted.k, p: minted.p, publicId: minted.publicId,
      ykman: minted.ykman, expires: Date.now() + ttl
    });
    log.info('credentials: a YubiKey OTP enrolment was started for ' +
             name + '. Nothing is stored until an OTP confirms it.');
    log.debug("Leaving Credentials.beginYubiEnrolment(). Minted.");
    return { ok: true, username: name, publicId: minted.publicId,
             ykman: minted.ykman, expiresAt: Date.now() + ttl };
  }

  /**
   * The YubiKey OTP enrolment waiting for an OTP, if any.
   *
   * @param username - the person
   * @returns the pending enrolment, or null
   */
  pendingYubiFor(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingYubiFor().");
    this.sweepPendingTotp();
    const held = pendingTotp.get(this.pendingYubiKeyOf(username));
    log.debug("Leaving Credentials.pendingYubiFor().");
    return held || null;
  }

  /**
   * Forgets a pending YubiKey OTP enrolment.
   *
   * @param username - the person
   */
  abandonYubiEnrolment(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.abandonYubiEnrolment().");
    const key = this.pendingYubiKeyOf(username);
    if (pendingTotp.has(key)) {
      pendingTotp.delete(key);
    }
    log.debug("Leaving Credentials.abandonYubiEnrolment().");
  }

  // Spends `composite` under the credential's id. A store fault is 0005;
  // a value that is not strictly above the last one is a replay (0004).
  private async yubiAdvance(name, key, composite) {
    const { log, counters, realms, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.yubiAdvance().");
    const answer = await counters.advance({
      scope: Credentials.YUBI_COUNTER_SCOPE, key: key,
      value: composite, realm: realms.currentId() });
    if (!answer.ok && answer.reason === 'behind') {
      log.warn('credentials: a YubiKey OTP for ' + name + ' was REFUSED: ' +
               'composite ' + composite + ' is not above ' +
               Number(answer.highest || 0) + '.');
      log.debug("Leaving Credentials.yubiAdvance(). Replay.");
      return coded('STS-YUBIOTP-0004', { ok: false, reason: 'replay',
        detail: Sentence.say('refusals.factor.yubiReplay') });
    }
    if (!answer.ok) {
      log.error(errorCodes.tag('STS-YUBIOTP-0005') + 'credentials: a ' +
                'YubiKey OTP for ' + name + ' matched and could not be ' +
                'proved unspent (' + (answer.why || answer.reason) + ').');
      log.debug("Leaving Credentials.yubiAdvance(). Store.");
      return coded('STS-YUBIOTP-0005', { ok: false, reason: 'store',
        detail: Sentence.say('refusals.factor.yubiUnchecked') });
    }
    log.debug("Leaving Credentials.yubiAdvance(). Spent.");
    return { ok: true };
  }

  /**
   * Stores a pending enrolment once an OTP proves the key holds it.
   * The counters are spent before the record is written.
   *
   * @param username - the person
   * @param otp - the OTP the key typed
   * @returns a promise of `{ ok: true }`, or a refusal
   */
  async confirmYubiEnrolment(username, otp) {
    const { log, crypto, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.confirmYubiEnrolment().");
    const name = String(username || '').trim();
    const held = this.pendingYubiFor(name);
    if (!held) {
      log.debug("Leaving Credentials.confirmYubiEnrolment(). Nothing.");
      return coded('STS-YUBIOTP-0008', { ok: false, reason: 'expired',
        errors: ['That enrolment has expired. Start again.'] });
    }
    const opened = this.yubiLib().open(
      { k: held.k, p: held.p, publicId: held.publicId }, otp);
    if (!opened.ok) {
      log.debug("Leaving Credentials.confirmYubiEnrolment(). Refused.");
      return coded(errorCodes.codeOf(opened) || 'STS-YUBIOTP-0003',
        { ok: false, reason: opened.reason,
          errors: [opened.detail || opened.error || 'That OTP was refused.'] });
    }
    const id = 'yubi-' + crypto.randomBytes(16).toString('base64url');
    const spent = await this.yubiAdvance(name, id, opened.fields.composite);
    if (!spent.ok) {
      log.debug("Leaving Credentials.confirmYubiEnrolment(). Not spent.");
      return spent;
    }
    const indexed = this.yubiStore().indexPublicId(held.publicId, {
      username: name, credentialId: id, serial: '' });
    if (!indexed.ok) {
      log.debug("Leaving Credentials.confirmYubiEnrolment(). Public id.");
      return indexed;
    }
    const prior = this.yubiStatusOf(name);
    const written = this.writeYubiRecord(name, {
      id: id, publicId: held.publicId, k: held.k, p: held.p,
      use: opened.fields.use, session: opened.fields.session,
      composite: opened.fields.composite,
      enrolledAt: Date.now(), lastUsedAt: Date.now(),
      source: 'enrolled', serial: '', token: '' });
    if (!written.ok) {
      this.yubiStore().dropPublicId(held.publicId, id);
      log.debug("Leaving Credentials.confirmYubiEnrolment(). Not written.");
      return written;
    }
    if (prior && prior.publicId && prior.publicId !== held.publicId) {
      this.yubiStore().dropPublicId(prior.publicId, prior.id || '');
    }
    this.abandonYubiEnrolment(name);
    log.info('credentials: ' + name + ' enrolled a YubiKey OTP as a ' +
             'second factor.');
    log.debug("Leaving Credentials.confirmYubiEnrolment(). Enrolled.");
    return { ok: true, username: name, kind: 'yubiotp', id: id,
             publicId: held.publicId };
  }

  /**
   * Installs an inventoried YubiKey OTP as the person's credential. The
   * caller has already checked the OTP. The public identity is indexed
   * and the composite is spent before the entry is written.
   *
   * @param username - the person
   * @param spec - `{ serial, publicId, k, p, composite, use, session }`
   * @returns a promise of `{ ok: true, id }`, or a refusal
   */
  async installImportedYubi(username, spec) {
    const { log } = this.deps;
    log.debug("Entering Credentials.installImportedYubi().");
    const name = String(username || '').trim();
    const s = spec || {};
    const serial = String(s.serial || '');
    const id = 'yubi:' + serial;
    const spent = await this.yubiAdvance(name, id, Number(s.composite));
    if (!spent.ok) {
      log.debug("Leaving Credentials.installImportedYubi(). Not spent.");
      return spent;
    }
    const indexed = this.yubiStore().indexPublicId(String(s.publicId || ''), {
      username: name, credentialId: id, serial: serial });
    if (!indexed.ok) {
      log.debug("Leaving Credentials.installImportedYubi(). Public id.");
      return indexed;
    }
    const prior = this.yubiStatusOf(name);
    const written = this.writeYubiRecord(name, {
      id: id, publicId: String(s.publicId || ''), k: s.k, p: s.p,
      use: Number(s.use || 0), session: Number(s.session || 0),
      composite: Number(s.composite || 0),
      enrolledAt: Date.now(), lastUsedAt: Date.now(),
      source: 'csv-import', serial: serial, token: id });
    if (!written.ok) {
      this.yubiStore().dropPublicId(String(s.publicId || ''), id);
      log.debug("Leaving Credentials.installImportedYubi(). Not written.");
      return written;
    }
    if (prior && prior.publicId && prior.publicId !== String(s.publicId)) {
      this.yubiStore().dropPublicId(prior.publicId, prior.id || '');
    }
    log.debug("Leaving Credentials.installImportedYubi(). Installed.");
    return { ok: true, id: id, username: name };
  }

  /**
   * Removes a person's YubiKey OTP credential and its public-id index.
   *
   * @param username - the person
   * @param opts - `onlySerial`: remove it only when it is that serial's
   * @returns `{ ok: true, publicId?, id? }`, or a refusal
   */
  removeYubiOtp(username, opts?) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.removeYubiOtp().");
    const name = String(username || '').trim();
    this.abandonYubiEnrolment(name);
    const held = this.yubiStatusOf(name);
    if (!held) {
      log.debug("Leaving Credentials.removeYubiOtp(). None.");
      return { ok: true, username: name };
    }
    if (opts && opts.onlySerial &&
        String(held.serial || '') !== String(opts.onlySerial)) {
      log.debug("Leaving Credentials.removeYubiOtp(). Another token's.");
      return { ok: true, username: name };
    }
    if (!directory || typeof directory.writeYubi !== 'function') {
      log.debug("Leaving Credentials.removeYubiOtp(). No store.");
      return coded('STS-YUBIOTP-0011', { ok: false, errors: ['No credential ' +
        'store is installed.'] });
    }
    try {
      directory.writeYubi(name, null);
    } catch (e) {
      log.error(errorCodes.tag('STS-YUBIOTP-0010') + 'credentials: removing ' +
                'the YubiKey OTP credential of ' + name + ' threw: ' +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.removeYubiOtp(). It threw.");
      return coded('STS-YUBIOTP-0010', { ok: false, errors: ['The ' +
        'credential store refused the write.'] });
    }
    if (held.publicId) {
      this.yubiStore().dropPublicId(held.publicId, held.id || '');
    }
    log.info('credentials: the YubiKey OTP credential of ' + name +
             ' was removed.');
    log.debug("Leaving Credentials.removeYubiOtp(). Removed.");
    return { ok: true, username: name, publicId: held.publicId || '',
             id: held.id || '' };
  }

  /**
   * Verifies a YubiKey OTP and spends its counters. `hardware` is always
   * false: this service holds the AES key.
   *
   * @param username - the person
   * @param otp - the OTP
   * @returns a promise of `{ ok: true, kind: 'yubiotp', hardware: false }`,
   *   or a refusal
   */
  async verifyYubiOtpAsync(username, otp) {
    const { log, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.verifyYubiOtpAsync().");
    const name = String(username || '').trim();
    const record = this.yubiOf(name);
    if (!record) {
      log.debug("Leaving Credentials.verifyYubiOtpAsync(). None.");
      return coded('STS-YUBIOTP-0006', { ok: false, reason: 'none',
        detail: Sentence.say('refusals.factor.yubiNoneFor', { name: name }) });
    }
    if (record.unusable) {
      log.error(errorCodes.tag('STS-YUBIOTP-0002') + 'credentials: ' + name +
                ' holds a YubiKey OTP this process cannot read (' +
                record.why + ').');
      log.debug("Leaving Credentials.verifyYubiOtpAsync(). Unusable.");
      return coded('STS-YUBIOTP-0002', { ok: false, reason: 'unusable',
        detail: Sentence.say('refusals.factor.yubiUnreadable') });
    }
    const lost = this.lostTokenRefusal('yubico', record.serial);
    if (lost) {
      log.debug("Leaving Credentials.verifyYubiOtpAsync(). A lost token.");
      return lost;
    }
    const opened = this.yubiLib().open(
      { k: record.k, p: record.p, publicId: record.publicId }, otp);
    if (!opened.ok) {
      log.debug("Leaving Credentials.verifyYubiOtpAsync(). Refused.");
      return coded(errorCodes.codeOf(opened) || 'STS-YUBIOTP-0003',
        { ok: false, reason: opened.reason, detail: opened.detail });
    }
    const spent = await this.yubiAdvance(name, record.id,
                                         opened.fields.composite);
    if (!spent.ok) {
      log.debug("Leaving Credentials.verifyYubiOtpAsync(). Not spent.");
      return spent;
    }
    const written = this.writeYubiRecord(name, Object.assign({}, record, {
      use: opened.fields.use, session: opened.fields.session,
      composite: opened.fields.composite, lastUsedAt: Date.now() }));
    if (!written.ok) {
      log.error(errorCodes.tag('STS-YUBIOTP-0010') + 'credentials: the ' +
                'YubiKey OTP counter of ' + name + ' was spent in the ' +
                'store and could not be written to the entry.');
    }
    log.debug("Leaving Credentials.verifyYubiOtpAsync(). Accepted.");
    return { ok: true, kind: 'yubiotp', hardware: false,
             use: opened.fields.use, session: opened.fields.session,
             composite: opened.fields.composite };
  }

  /**
   * Splits an LDAP simple-bind password into the password and a trailing
   * YubiKey OTP when the person holds one whose public identity is that
   * suffix. Anything else is left whole, so a password is not spent as
   * an OTP and an OTP is not accepted as a password.
   *
   * @param username - the person, or any key the directory locates
   * @param password - the bind credential
   * @returns `{ password, otp }`, or null
   */
  yubiPasswordSplit(username, password) {
    const { log } = this.deps;
    log.debug("Entering Credentials.yubiPasswordSplit().");
    const status = this.yubiStatusOf(username);
    const publicId = String((status && status.publicId) || '').toLowerCase();
    const text = String(password == null ? '' : password);
    const otpLen = publicId.length + 32;
    if (!publicId || otpLen < 32 || otpLen > 48 || (otpLen % 2) !== 0 ||
        text.length <= otpLen) {
      log.debug("Leaving Credentials.yubiPasswordSplit(). No.");
      return null;
    }
    const otp = text.slice(text.length - otpLen).toLowerCase();
    if (!otp.startsWith(publicId) || !this.yubiLib().looksLike(otp)) {
      log.debug("Leaving Credentials.yubiPasswordSplit(). No match.");
      return null;
    }
    log.debug("Leaving Credentials.yubiPasswordSplit(). Split.");
    return { password: text.slice(0, text.length - otpLen), otp: otp };
  }

  // ---------------------------------------------------------------------------
  // WHO HOLDS WHAT, ACROSS THE WHOLE REALM (2026-09-10).
  //
  // **THE ONE FUNCTION HERE THAT ANSWERS ABOUT SOMEBODY OTHER THAN A NAMED
  // PERSON**, written for the roster on `/admin/users` — the operator's view —
  // and for the
  // management API resource beside it. Everything else in this file is asked
  // about one name because every other caller has one.
  //
  // It is HERE and not in `admin-ui/admin.ts` for the reason this file exists
  // at all: *who holds a credential* is a credential-store question, and the
  // console answering it by reading `stsTotpCredential` off entries itself
  // would be a second implementation of what an enrolment IS — including the
  // sealed/clear distinction, which the console has no business knowing about.
  //
  // **IT IS THE UNION OF TWO POPULATIONS AND NEITHER ALONE WOULD DO.** The
  // directory's own people are the authoritative list; but a service whose
  // directory hook is missing still has people it has SEEN, and — the case that
  // forced this — somebody provisioned through SCIM who spent an activation
  // link, enrolled an authenticator and has never signed in is in the directory
  // and in no other register. The caller passes the names it knows and this
  // adds the rest.
  //
  // **IT IS CAPPED**, for `/portal/applications`'s reason: this walks the realm
  // and reads an attribute per person on the one thread that answers every
  // socket this service holds, and a directory with fifty thousand entries in
  // it is a state this repository's own bulk-load jobs create deliberately.
  // ---------------------------------------------------------------------------
  //
  // **THE CAP IS `credentials.factorScanLimit` SINCE 2026-09-12** and this
  // constant is its default. The reply has always carried `capped` and `limit`,
  // so a page drawing it says when it stopped; what an operator with a larger
  // directory could not do was move the number.
  /** The default cap on the realm walk of `secondFactorHolders()`. */
  static readonly FACTOR_SCAN_LIMIT = 5000;

  private factorScanLimit() {
    const { log, config } = this.deps;
    const { FACTOR_SCAN_LIMIT } = Credentials;
    log.debug("Entering Credentials.factorScanLimit().");
    const n = Number(config.value('credentials.factorScanLimit'));
    log.debug("Leaving Credentials.factorScanLimit().");
    return isFinite(n) && n > 0 ? Math.floor(n) : FACTOR_SCAN_LIMIT;
  }

  /**
   * Lists who holds which second factor across the realm: the directory's
   * people and the names the caller knows, capped.
   *
   * @param alsoKnown - names the caller has seen
   * @param opts - `limit`; `credentials.factorScanLimit` when omitted
   * @returns `{ rows, scanned, capped, limit, … }`
   */
  secondFactorHolders(alsoKnown, opts?) {
    const { log } = this.deps;
    log.debug('Entering Credentials.secondFactorHolders().');
    const population = this.secondFactorPopulation(alsoKnown, opts);
    const rows = population.rows.map((row) => {
      return this.factorHolderRow(row);
    });
    log.debug('Leaving Credentials.secondFactorHolders(). ' + rows.length +
              ' person/people.');
    return { rows: rows, scanned: population.scanned,
             capped: population.capped, limit: population.limit,
             directoryPeople: population.directoryPeople,
             store: population.store };
  }

  // ===========================================================================
  // THE SAME POPULATION, WITHOUT ASKING ANYBODY ANYTHING YET (#352,
  // 2026-09-29).
  //
  // **`secondFactorHolders()` ASKED `mechanismsFor()` OF EVERY NAME IT
  // LISTED, AND `/admin/users` SHOWS FIFTY.** That is about nine directory
  // reads, a copy of the entry for the mail factor and an unseal of the TOTP
  // secret per person, for five thousand people (the cap) plus everybody the
  // register has seen — on testidp ten seconds a request, whatever the page,
  // on the one thread a request worker has. The list needed three things per
  // name to exist at all: the name, whether it came from the directory, and
  // whether the register knows it. Everything else is DECORATION of the rows
  // somebody is looking at.
  //
  // So the roster is three functions now, and the page calls them in the
  // order *list, filter, page, decorate*:
  //
  //   * `secondFactorPopulation()` — this one: the union, deduplicated and
  //     sorted exactly as before, capped exactly as before, and nothing read
  //     per name. Its `isApplication` is the directory's answer to *is this
  //     key a registered application*, built once (see `peopleRows()`).
  //   * `factorHolderRow(row)` — the full row `secondFactorHolders()` always
  //     returned, for ONE name: what the shown slice is decorated with.
  //   * `factorCensus(names)` — the handful of facts the tiles and the
  //     `?factor=` filter need, for every name, in one pass. See below.
  //
  // `secondFactorHolders()` is the first two composed, unchanged in what it
  // answers, for any caller that really does want everybody decorated.
  // ===========================================================================
  /**
   * Lists the population the second-factor roster is drawn from — the
   * directory's people (capped) and the names the caller knows — without
   * reading anything per name.
   *
   * @param alsoKnown - names the caller has seen
   * @param opts - `limit`; `credentials.factorScanLimit` when omitted;
   *   `directoryFirst`, the `{ names, more }` a caller already asked for
   *   (`directoryFirstNames()`, #616), so the directory is not asked again;
   *   `directoryPeople`, the count already asked (`directoryPeopleCount()`,
   *   #798) — null where it was asked and failed, and 0 a count, so a
   *   missing count is omitted rather than passed as `undefined`
   * @returns `{ rows: [{ username, inDirectory, known }], scanned, capped,
   *   limit, directoryPeople, store, isApplication }`
   */
  secondFactorPopulation(alsoKnown, opts?) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.secondFactorPopulation().');
    const options = opts || {};
    const limit = Math.max(1, Number(options.limit || this.factorScanLimit()));
    const seen = new Map();
    const add = (name, source) => {
      log.debug("Entering add().");
      const value = String(name == null ? '' : name).trim();
      if (!value) {
        log.debug("Leaving add().");
        return;
      }
      const key = value.toLowerCase();
      if (!seen.has(key)) {
        seen.set(key, { username: value, inDirectory: false, known: false });
      }
      seen.get(key)[source] = true;
      log.debug("Leaving add().");
    };
    // `scanned` is how many of the directory's names the list read, and
    // `capped` whether the directory held more than that (#610: it used to
    // be the length of a listing of everybody, which was also the only
    // count of the people there was). `directoryPeople` is that count now,
    // asked of the directory rather than read off a list; null where the
    // directory offers no count, and the caller then has only the list.
    let scanned = 0;
    let capped = false;
    let directoryPeople = null;
    const upTo = this.directoryHook('personNamesUpTo');
    const counter = this.directoryHook('personCount');
    if (directory && (upTo || typeof directory.persons === 'function')) {
      let people = [];
      try {
        if (options.directoryFirst) {
          // Asked already, asynchronously, by a caller that could wait
          // (#616): `directoryFirstNames()`.
          people = options.directoryFirst.names || [];
          capped = !!options.directoryFirst.more;
        } else if (upTo) {
          // The first `limit` names and whether there were more, without
          // listing the rest.
          const first = upTo(limit) || { names: [], more: false };
          people = first.names || [];
          capped = !!first.more;
        } else {
          people = directory.persons() || [];
          directoryPeople = people.length;
          if (people.length > limit) {
            capped = true;
            people = people.slice(0, limit);
          }
        }
      } catch (e) {
        log.error(errorCodes.tag('STS-AUTHN-0079') +
                  'credentials: listing this realm\'s people threw: ' +
                  e.message);
      }
      scanned = people.length;
      people.forEach((name) => { add(name, 'inDirectory'); });
    }
    if (options.directoryPeople !== undefined) {
      // Asked already, asynchronously (#798): `directoryPeopleCount()`.
      // Null means the count was asked and failed. 0 is a count, so this
      // is not `options.directoryPeople || counter()`.
      directoryPeople = options.directoryPeople;
    } else if (counter) {
      try {
        directoryPeople = Number(counter()) || 0;
      } catch (e) {
        log.error(errorCodes.tag('STS-AUTHN-0334') +
                  'credentials: counting this realm\'s people threw: ' +
                  ((e && e.message) || e));
        directoryPeople = null;
      }
    }
    (alsoKnown || []).forEach((name) => { add(name, 'known'); });

    const rows = Array.from(seen.values());
    // The order `secondFactorHolders()` always sorted its rows into, and
    // `peopleRows()` folds spellings in this order — so it is kept exactly,
    // comparator and all.
    rows.sort((a, b) => {
      return a.username.toLowerCase() < b.username.toLowerCase() ? -1 : 1;
    });
    // WHICH KEYS ARE APPLICATIONS, asked once of the directory rather than
    // once per row of the register (`peopleRows()` argues it). Null where the
    // directory offers no such hook, and the caller then asks the registry
    // per row as it always did.
    let isApplication = null;
    const matcherHook = this.directoryHook('applicationMatcher');
    if (matcherHook) {
      try {
        isApplication = matcherHook();
      } catch (e) {
        log.debug('Caught in Credentials.secondFactorPopulation(): ' +
                  ((e && e.message) || e));
        // Asked per row instead, which is slower and never different.
        isApplication = null;
      }
    }
    log.debug('Leaving Credentials.secondFactorPopulation(). ' + rows.length +
              ' name(s).');
    return { rows: rows, scanned: scanned, capped: capped, limit: limit,
             directoryPeople: directoryPeople, store: !!directory,
             isApplication: typeof isApplication === 'function'
               ? isApplication : null };
  }

  // ---------------------------------------------------------------------
  // THE DIRECTORY'S FIRST NAMES, ASKED WITHOUT HOLDING THE EVENT LOOP
  // (#616). `secondFactorPopulation()` is synchronous and asks the
  // directory's `personNamesUpTo` hook, which in a windowed process is a
  // handful of synchronous statements to the store; a caller that can wait
  // — `GET /admin-api/users` — asks this first, through the hook's
  // asynchronous twin, and hands the answer over as `directoryFirst`. A
  // directory without the twin is asked the synchronous question.
  // ---------------------------------------------------------------------
  /**
   * The first `credentials.factorScanLimit` (or `limit`) people's names
   * and whether there were more, asked of the directory asynchronously.
   *
   * @param limit - optional; how many at most
   * @returns a promise of `{ names, more }`, or of null where no directory
   *   offers the question
   */
  async directoryFirstNames(limit?) {
    const { log } = this.deps;
    log.debug('Entering Credentials.directoryFirstNames().');
    const most = Math.max(1, Number(limit || this.factorScanLimit()));
    const asyncUpTo = this.directoryHook('personNamesUpToAsync');
    const upTo = this.directoryHook('personNamesUpTo');
    let first = null;
    if (asyncUpTo) {
      first = await asyncUpTo(most);
    } else if (upTo) {
      first = upTo(most);
    }
    log.debug('Leaving Credentials.directoryFirstNames(). ' +
              (first ? (first.names || []).length + ' name(s).'
                : 'No directory.'));
    return first || null;
  }

  // THE PEOPLE COUNT, ASKED WITHOUT HOLDING THE EVENT LOOP (#798).
  // `secondFactorPopulation()` asks `personCount()` synchronously, and in a
  // windowed process that is one `count` of `ou=users` on the worker that
  // serves sign-ins. A caller that can wait asks this first and hands the
  // answer over as `directoryPeople`. No hook means `undefined`, and the
  // caller omits the option so the synchronous count still runs. A count
  // of 0 is a count; a throw is null (the page draws no count) under the
  // code the synchronous count already records.
  /**
   * How many people the realm defines, asked of the directory
   * asynchronously.
   *
   * @returns a promise of the count, of null where the count threw, or of
   *   undefined where the directory offers no asynchronous count
   */
  async directoryPeopleCount() {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.directoryPeopleCount().');
    const hook = this.directoryHook('personCountAsync');
    if (!hook) {
      log.debug('Leaving Credentials.directoryPeopleCount(). No count.');
      return undefined;
    }
    let n: number | null = null;
    try {
      const raw = Number(await hook());
      // `Number.isFinite` and not `raw || 0`: a count of 0 is a count.
      n = Number.isFinite(raw) ? raw : 0;
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0334') +
                'credentials: counting this realm\'s people threw: ' +
                ((e && e.message) || e));
      n = null;
    }
    log.debug('Leaving Credentials.directoryPeopleCount(). ' + n);
    return n;
  }

  /**
   * Builds one row of the second-factor roster: what one name can sign in
   * with, from `mechanismsFor()`.
   *
   * @param row - a population row, `{ username, inDirectory, known }`
   * @returns the roster row
   */
  factorHolderRow(row) {
    const { log } = this.deps;
    log.debug('Entering Credentials.factorHolderRow().');
    const mechanisms = this.mechanismsFor(row.username);
    log.debug('Leaving Credentials.factorHolderRow().');
    return {
      username: row.username,
      inDirectory: row.inDirectory,
      known: row.known,
      password: mechanisms.password,
      primaryKeys: mechanisms.primaryKeys,
      mfaKeys: mechanisms.mfaKeys,
      totp: mechanisms.totp,
      totpUsable: mechanisms.totpUsable,
      totpDetail: mechanisms.totpDetail,
      // THE RECOVERY CODES AS A COUNT AND NEVER AS CODES. This roster is the
      // operator's view and is drawn on `/admin/users`, which must never show
      // a working second factor — `backupCodeStatus()` is what the whole row
      // is built from and it carries none.
      backupCodes: mechanisms.backupCodes,
      // Whether this person should be told to generate a set — the flag that
      // replaced the automatic issue on 2026-09-11, on the roster so that an
      // operator can see the population it is true of rather than one row at
      // a time.
      recoveryAdvised: mechanisms.recoveryAdvised,
      mfaRequired: mechanisms.mfaRequired,
      secondFactor: mechanisms.secondFactor,
      usable: mechanisms.usable
    };
  }

  // ===========================================================================
  // THE SHOWN ROWS' FACTORS, READ TOGETHER (#820, 2026-10-22).
  //
  // `factorHolderRow()` is `mechanismsFor()` for one name — about nine
  // directory reads (the keys, the password, the authenticator, the recovery
  // codes twice, the emailed factor, the requirement, the reset link, the
  // lock) — and `/admin/users` asked it of every row it showed. In a windowed
  // process each read that missed the window was a SYNCHRONOUS round trip
  // through the bridge, every one charged to the request's store budget. On
  // 8081 (product, postgres, 4 request workers, ~660,000 people, a sign-in
  // load) fifty rows spent the 5,000 ms budget: the log carried
  // STS-AUTHN-0071, -0065 and -0080 wrapping STS-LDAP-0175, the console said
  // the page could not be drawn, and code exchanges on the same worker were
  // refused for a database connection while it stood still.
  //
  // So a caller that can wait asks for EVERY shown row at once: the
  // directory's `credentialRowsAsync()` reads each name by the census's
  // resolution, asynchronously and a page at a time, and hands the values
  // back raw. `interpretValues()` reads them ONCE — `keysFromValues()`,
  // `totpStatusFromValue()` and the mail factor's `heldOfAttributes()` —
  // and returns the census facts `factsFromValues()` returns, so a shown
  // row does not parse the keys or the authenticator a second time (#820,
  // #929). Recovery codes are read only for the row
  // (`backupCodesFromValue()`, `backupCodeStatusOfHeld()`); the census does
  // not start computing them. A row is the row `factorHolderRow()` gives,
  // member for member. `tests/users_page_rows_async.js` compares them.
  //
  // **A REFUSAL IS UNKNOWN, NOT NONE**: where the store could not be read
  // (unavailable, or the budget spent) every row is answered null — drawn
  // with no factors, as a row nothing folded into always was — rather than
  // as a person who holds nothing, and the page is still drawn. Any other
  // throw is asked one row at a time, the census's fallback.
  // ===========================================================================
  /**
   * Builds the roster rows of several population rows at once, the
   * directory asked asynchronously.
   *
   * @param rows - population rows, `{ username, inDirectory, known }`
   * @returns a promise of one roster row per row, as `factorHolderRow()`
   *   builds it, or null for each where the store refused
   */
  async factorHolderRowsAsync(rows) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.factorHolderRowsAsync(). ' +
              (rows || []).length + ' row(s).');
    const list = rows || [];
    const hook = this.directoryHook('credentialRowsAsync');
    if (!hook || !list.length) {
      log.debug('Leaving Credentials.factorHolderRowsAsync(). ' +
                (list.length ? 'No asynchronous door; one at a time.'
                  : 'Nothing to read.'));
      return list.map((row) => {
        return this.factorHolderRow(row);
      });
    }
    const names = this.censusNames(list.map((row) => {
      return row.username;
    }));
    let raws = null;
    try {
      raws = await hook(names);
    } catch (e) {
      if (Credentials.storeRefused(errorCodes, e)) {
        log.error(errorCodes.tag('STS-AUTHN-0410') +
                  'credentials: the credentials of ' + list.length +
                  ' shown row(s) could not be read from the store, so they ' +
                  'are drawn with their factors unknown: ' + e.message);
        log.debug('Leaving Credentials.factorHolderRowsAsync(). Store ' +
                  'refused.');
        return list.map(() => {
          return null;
        });
      }
      log.error(errorCodes.tag('STS-AUTHN-0410') +
                'credentials: reading the credentials of ' + list.length +
                ' shown row(s) together threw, so each row is asked on its ' +
                'own: ' + e.message);
      raws = null;
    }
    if (!Array.isArray(raws) || raws.length !== list.length) {
      log.debug('Leaving Credentials.factorHolderRowsAsync(). One at a ' +
                'time.');
      return list.map((row) => {
        return this.factorHolderRow(row);
      });
    }
    let mailFactor = null;
    try {
      mailFactor = require('./mail_factor');
    } catch (e) {
      log.debug('Caught in Credentials.factorHolderRowsAsync(): ' +
                ((e && e.message) || e));
      // Not held, for `mailFactorOf()`'s reason.
      mailFactor = null;
    }
    const out = list.map((row, index) => {
      return this.factorHolderRowFromValues(row, raws[index], names[index],
                                            mailFactor);
    });
    log.debug('Leaving Credentials.factorHolderRowsAsync(). ' + out.length +
              ' row(s), read together.');
    return out;
  }

  // One roster row from the values the directory handed over. The eight
  // facts and the authenticator come from `interpretValues()`, read once;
  // the row adds only what the census does not carry (`totpDetail`, the
  // recovery-code count, `recoveryAdvised`). Called once per shown row
  // (#820), so this must not parse the keys or the authenticator again.
  // `raw` null finds no entry and holds nothing, as `mechanismsFor()`
  // answers for one.
  private factorHolderRowFromValues(row, raw, name, mailFactor) {
    const { log, backupCodes } = this.deps;
    log.debug('Entering Credentials.factorHolderRowFromValues().');
    const read = this.interpretValues(raw, name, mailFactor, true);
    const facts = read.facts;
    const authenticator = read.authenticator;
    const held = read.held;
    const mfaKeys = facts.mfaKeys;
    const totpEnrolled = facts.totp;
    log.debug('Leaving Credentials.factorHolderRowFromValues().');
    return {
      username: row.username,
      inDirectory: row.inDirectory,
      known: row.known,
      password: facts.password,
      primaryKeys: facts.primaryKeys,
      mfaKeys: mfaKeys,
      totp: totpEnrolled,
      totpUsable: facts.totpUsable,
      // `mechanismsFor()`'s `totpDetail`, member for member.
      totpDetail: totpEnrolled
        ? { enrolledAt: authenticator.enrolledAt || 0,
            lastUsedAt: authenticator.lastUsedAt || 0,
            algorithm: authenticator.algorithm || '',
            digits: authenticator.digits || 0,
            period: authenticator.period || 0,
            sealed: !!authenticator.sealed,
            unusable: !!authenticator.unusable,
            why: authenticator.why || '' }
        : null,
      // A count and never the codes — `factorHolderRow()`'s reason.
      backupCodes: this.backupCodeStatusOfHeld(held),
      // A key beside a password only (#1135), as `mechanismsFor()` reads it.
      recoveryAdvised: backupCodes.offered() &&
                       ((mfaKeys > 0 && facts.password) || totpEnrolled) &&
                       !held,
      mfaRequired: facts.mfaRequired,
      secondFactor: facts.secondFactor,
      usable: facts.usable
    };
  }

  // THE SHOWN ROWS' DNs, ASKED TOGETHER (#820): one DN per name by
  // `personDnOf()`'s rule, from the directory's `personDnsAsync()`; where
  // the directory offers none, `personDnOf()` one name at a time. A name the
  // store could not answer is '' — a row drawn without a DN, which the
  // console's search already reads as a person who cannot be named.
  /**
   * The entry DN of each named person, asked asynchronously.
   *
   * @param names - the usernames
   * @returns a promise of one DN per name, '' where there is none
   */
  async personDnsAsync(names) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.personDnsAsync(). ' +
              (names || []).length + ' name(s).');
    const list = (names || []).map((name) => {
      return String(name == null ? '' : name);
    });
    const hook = this.directoryHook('personDnsAsync');
    if (hook && list.length) {
      try {
        const dns = await hook(list);
        if (Array.isArray(dns) && dns.length === list.length) {
          log.debug('Leaving Credentials.personDnsAsync(). Asked together.');
          return dns.map((dn) => {
            return String(dn || '');
          });
        }
      } catch (e) {
        if (Credentials.storeRefused(errorCodes, e)) {
          log.error(errorCodes.tag('STS-AUTHN-0410') +
                    'credentials: the DNs of ' + list.length + ' shown ' +
                    'row(s) could not be read from the store, so they are ' +
                    'drawn without one: ' + e.message);
          log.debug('Leaving Credentials.personDnsAsync(). Store refused.');
          return list.map(() => {
            return '';
          });
        }
        log.error(errorCodes.tag('STS-AUTHN-0410') +
                  'credentials: reading the DNs of ' + list.length + ' shown ' +
                  'row(s) together threw, so each is asked on its own: ' +
                  e.message);
      }
    }
    const out = list.map((name) => {
      try {
        return String(this.deviceStore('personDnOf', [name]) || '');
      } catch (e) {
        log.debug('Caught in Credentials.personDnsAsync(): ' +
                  ((e && e.message) || e));
        // Drawn without a DN, as `personDnOf()`'s caller draws one.
        return '';
      }
    });
    log.debug('Leaving Credentials.personDnsAsync(). One at a time.');
    return out;
  }

  // ===========================================================================
  // THE CENSUS: WHAT EVERYBODY HOLDS, IN ONE PASS (#352, 2026-09-29).
  //
  // The seven tiles on `/admin/users` — hold a second factor, an authenticator
  // app, a security key, a passwordless key, password only, an enrolment this
  // process cannot read, no way in yet — are counts over the WHOLE population,
  // and so is the `?factor=` filter, which has to know every row's factors to
  // say which ones match. Those were the reason the page asked
  // `mechanismsFor()` of everybody. They need seven facts per person, not
  // `mechanismsFor()`'s twenty, and none of the seven needs a secret.
  //
  // **THE DIRECTORY HANDS OVER RAW VALUES AND THIS FILE INTERPRETS THEM**,
  // which is the rule at the head of `secondFactorHolders()` kept rather than
  // bent: *what an enrolment is* — which `stsWebauthnCredential` values are
  // keys and in which role, what a sealed TOTP record is, when an emailed
  // factor is held — is decided here and in `common/mail_factor.ts`, and
  // `ldap_server.js`'s `credentialCensus()` only reads attributes off entries.
  // A second implementation of the rule in the directory would agree with
  // this one until the day it did not, and the tile would be the thing that
  // was wrong.
  //
  // **THE SAME ANSWERS `mechanismsFor()` GIVES, BY CONSTRUCTION**: the keys go
  // through `keysFromValues()`, the authenticator through
  // `totpStatusFromValue()` and the emailed factor through
  // `mailFactor.heldOfAttributes()` — the functions the one-name path uses.
  // The TOTP verdict is `sealedSecretVerdict()`, so each sealed secret is
  // opened at most once per process and key set, and not at all on a repeat
  // request.
  // `tests/users_page_before_decoration.js` computes both and compares them.
  //
  // **WHERE THE DIRECTORY OFFERS NO CENSUS** — a test's stub, an older
  // `ldap_server.js` — every name is answered by `mechanismsFor()`, which is
  // the old cost and the same answer.
  //
  // What it does NOT carry, deliberately: the recovery codes, `totpDetail`,
  // the requirement flag and the reset link. No tile and no filter reads
  // them, and they are on the rows somebody is looking at, where
  // `factorHolderRow()` supplies them whole.
  // ===========================================================================
  /**
   * Answers, for each name, the facts the users list counts and filters by:
   * `password`, `primaryKeys`, `mfaKeys`, `totp`, `totpUsable`,
   * `mfaRequired`, `secondFactor` and `usable` — in one pass over the
   * directory, unsealing each TOTP secret at most once per process.
   *
   * @param names - the names, as the population lists them
   * @returns a Map from each name (trimmed) to its facts
   */
  factorCensus(names) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.factorCensus().');
    const list = this.censusNames(names);
    const census = this.directoryHook('credentialCensus');
    let raws = null;
    if (census) {
      try {
        raws = census(list);
      } catch (e) {
        if (this.censusFailureRefuses(e)) {
          log.error(errorCodes.tag('STS-AUTHN-0293') +
                    'credentials: the directory\'s credential census could ' +
                    'not read the store, so ' + list.length + ' name(s) are ' +
                    'answered unknown rather than one at a time: ' +
                    e.message);
          log.debug('Leaving Credentials.factorCensus(). Store refused.');
          return new Map();
        }
        log.error(errorCodes.tag('STS-AUTHN-0293') +
                  'credentials: the directory\'s credential census threw, so ' +
                  'each person is asked on their own: ' + e.message);
        raws = null;
      }
    }
    const out = this.censusFacts(list, raws);
    log.debug('Leaving Credentials.factorCensus(). ' + out.size +
              ' name(s).');
    return out;
  }

  // ===========================================================================
  // THE CENSUS FOR A CALLER THAT CAN WAIT (#621, 2026-10-14).
  //
  // `GET /admin-api/users` and `/admin-api/mfa` asked `factorCensus()` for
  // up to `factorScanLimit` names, and in a windowed process the directory
  // answered each with a synchronous round trip to the store — 5,000 of them
  // and a request worker frozen for 10 s on 8081 at 382,000 people. The
  // directory's `credentialCensusAsync()` reads the same raw values for the
  // same names, resolved by the same rule, a page at a time without holding
  // the event loop (`ldap_server.js` argues it), and they are interpreted
  // here by the SAME code (`censusFacts()`), so the two doors cannot give
  // different facts. Where the directory offers no asynchronous census — a
  // test's stub, an older `ldap_server.js` — this is `factorCensus()`. A
  // census that FAILED (the store could not be read) is the synchronous
  // census's failure: logged under STS-AUTHN-0293 and, where the store
  // refused it or the directory is windowed, answered unknown; otherwise one
  // person at a time (`censusFailureRefuses()`).
  // ===========================================================================
  /**
   * `factorCensus()`, with the directory asked asynchronously.
   *
   * @param names - the names, as the population lists them
   * @returns a promise of a Map from each name (trimmed) to its facts
   */
  async factorCensusAsync(names) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.factorCensusAsync().');
    const census = this.directoryHook('credentialCensusAsync');
    if (!census) {
      log.debug('Leaving Credentials.factorCensusAsync(). No asynchronous ' +
                'census; asked synchronously.');
      return this.factorCensus(names);
    }
    const list = this.censusNames(names);
    let raws = null;
    try {
      raws = await census(list);
    } catch (e) {
      if (this.censusFailureRefuses(e)) {
        log.error(errorCodes.tag('STS-AUTHN-0293') +
                  'credentials: the directory\'s credential census could not ' +
                  'read the store, so ' + list.length + ' name(s) are ' +
                  'answered unknown rather than one at a time: ' + e.message);
        log.debug('Leaving Credentials.factorCensusAsync(). Store refused.');
        return new Map();
      }
      log.error(errorCodes.tag('STS-AUTHN-0293') +
                'credentials: the directory\'s credential census threw, so ' +
                'each person is asked on their own: ' + e.message);
      raws = null;
    }
    const out = this.censusFacts(list, raws);
    log.debug('Leaving Credentials.factorCensusAsync(). ' + out.size +
              ' name(s).');
    return out;
  }

  // ---------------------------------------------------------------------------
  // A CENSUS THE STORE REFUSED IS NOT ASKED AGAIN ONE PERSON AT A TIME (#786).
  // The census failing because the store could not be read — the directory
  // unavailable (STS-LDAP-0130, -0131) or this request's directory budget
  // spent (STS-LDAP-0175) — is a failure every one-person read would meet
  // too: on 8081 the users list fell back to three reads per person for
  // ~165,000 names, every one refused and logged, and a request worker was
  // held for minutes. Those names are answered unknown instead (an empty
  // Map: the list draws them with no factors, counted in no tile), and the
  // census is logged once. Since #786's review any store-side failure, and
  // any failure at all in a windowed process, is answered the same way
  // (`censusFailureRefuses()`, below); only a failure that is not the
  // store's, in a process holding the directory in memory, is still
  // answered one at a time, as is a directory that offers no census. That
  // answer passes
  // `withoutRecoveryCodes`, so neither recovery-code read runs:
  // `backupCodeStatus()`, or `recoveryAdvised`'s `backupCodesOf()` for a
  // person who holds a second factor.
  // ---------------------------------------------------------------------------
  private static storeRefused(errorCodes, e) {
    helpers.log.debug("Entering Credentials.storeRefused().");
    const code = errorCodes.codeOf(e);
    helpers.log.debug("Leaving Credentials.storeRefused(). " + code);
    return code === 'STS-LDAP-0130' || code === 'STS-LDAP-0131' ||
           code === 'STS-LDAP-0175';
  }

  // ---------------------------------------------------------------------------
  // AND ANY OTHER STORE-SIDE FAILURE IS REFUSED TOO (#786's review,
  // 2026-11-13). `storeRefused()` lists three codes, and a census can fail on
  // the store for others: a pool that timed out (STS-STORE-0066), a query the
  // driver refused, a page the window could not read. Each of those sent the
  // census back to `mechanismsFor()` one name at a time, which on a large
  // realm is the multi-minute outage #786 was about. So a census failure is
  // answered unknown, and the page says the census is unavailable, when:
  //
  //   * `storeRefused()` names its code, as before;
  //   * its code is any STS-STORE- or STS-LDAP- code: the store or the
  //     directory said it could not answer, and a one-name read meets the
  //     same store;
  //   * the directory is a window onto the store (`directoryWindowed`, a
  //     hook `ldap_server.js` offers), whatever the failure was: there every
  //     one-name read is a synchronous store round trip, so a fallback over
  //     `factorScanLimit` names holds the event loop for as long as the
  //     store takes.
  //
  // A process holding the whole directory in memory, with a failure that is
  // not the store's, still answers one name at a time, as it always did:
  // there `mechanismsFor()` reads the Map.
  // ---------------------------------------------------------------------------
  private censusFailureRefuses(e) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.censusFailureRefuses().');
    if (Credentials.storeRefused(errorCodes, e)) {
      log.debug('Leaving Credentials.censusFailureRefuses(). Listed.');
      return true;
    }
    const code = String(errorCodes.codeOf(e) || '');
    if (/^STS-(STORE|LDAP)-/.test(code)) {
      log.debug('Leaving Credentials.censusFailureRefuses(). ' + code + '.');
      return true;
    }
    const windowed = this.directoryHook('directoryWindowed');
    let inWindow = false;
    try {
      inWindow = !!(windowed && windowed());
    } catch (err) {
      log.debug('Caught in Credentials.censusFailureRefuses(): ' +
                ((err && err.message) || err));
      // Not known: a window is the safe reading, since the fallback is what
      // costs a windowed process minutes.
      inWindow = true;
    }
    log.debug('Leaving Credentials.censusFailureRefuses(). windowed=' +
              inWindow);
    return inWindow;
  }

  // The names a census is asked about, as both doors trim them.
  private censusNames(names) {
    const { log } = this.deps;
    log.debug('Entering Credentials.censusNames().');
    log.debug('Leaving Credentials.censusNames().');
    return (names || []).map((name) => {
      return String(name == null ? '' : name).trim();
    });
  }

  // The census's facts from the directory's raw values — or, where it gave
  // none that fit, from `mechanismsFor()` one name at a time. Both doors'
  // second half, so they interpret the values identically.
  private censusFacts(list, raws) {
    const { log } = this.deps;
    log.debug('Entering Credentials.censusFacts().');
    const out = new Map();
    if (!Array.isArray(raws) || raws.length !== list.length) {
      list.forEach((name) => {
        out.set(name, this.factsOf(this.mechanismsFor(name,
          { withoutRecoveryCodes: true })));
      });
      log.debug('Leaving Credentials.censusFacts(). ' + out.size +
                ' name(s), one at a time.');
      return out;
    }
    let mailFactor = null;
    try {
      mailFactor = require('./mail_factor');
    } catch (e) {
      log.debug('Caught in Credentials.censusFacts(): ' +
                ((e && e.message) || e));
      // Not held, for `mailFactorOf()`'s reason.
      mailFactor = null;
    }
    list.forEach((name, index) => {
      out.set(name, this.factsFromValues(raws[index], name, mailFactor));
    });
    log.debug('Leaving Credentials.censusFacts(). ' + out.size +
              ' name(s), in one pass.');
    return out;
  }

  // ===========================================================================
  // THE TILES OVER THE WHOLE DIRECTORY (#610, 2026-10-13).
  //
  // The tiles on `/admin/users` counted the CAPPED list. These are the same
  // facts over every person the realm's directory defines, without listing
  // them: the directory COUNTS its people and those holding a password, and
  // hands over, raw, only the people holding one of the attributes named
  // here — the ones without any of them hold no key, no authenticator and
  // no emailed factor by this file's own rules, so their facts are known
  // without reading them: a password or nothing. The holders are
  // interpreted by `factsFromValues()`, the census's function, so a key's
  // role, the sealed TOTP verdict (`sealedSecretVerdict()`, each secret
  // opened at most once per process and key set) and the emailed factor
  // under the realm's policy are decided exactly as for one person.
  // **Nothing here is approximated by presence** except the password, which
  // the directory counts by the attribute holding a value — the census
  // reads its first value as well, so an empty first value counts there as
  // no password and here as one.
  //
  // The definitions, over the realm's people (`ou=users`):
  //   people        everybody there;
  //   withSecond    holds a second factor (`mfaRequired`);
  //   withTotp, withKeys, primaryKeys, unreadable — as the census's own;
  //   passwordOnly  holds a password and no second factor;
  //   noWayIn       holds neither a password nor a sign-in key (`usable`).
  // Null where the directory offers no tally; the caller then has only the
  // list.
  // ===========================================================================
  /**
   * Counts the census's facts over every person the realm's directory
   * defines, reading only the people who hold a credential attribute.
   *
   * @returns `{ people, withPassword, withSecond, withTotp, withKeys,
   *   primaryKeys, passwordOnly, unreadable, noWayIn }`, or null
   */
  directoryFactorCounts() {
    const { log, errorCodes } = this.deps;
    const { PASSWORD_ATTRIBUTE } = Credentials;
    log.debug('Entering Credentials.directoryFactorCounts().');
    const tallies = this.directoryHook('credentialTallies');
    if (!tallies) {
      log.debug('Leaving Credentials.directoryFactorCounts(). No tally.');
      return null;
    }
    const mailFactor = this.mailFactorModule();
    let tally = null;
    try {
      tally = tallies({ password: PASSWORD_ATTRIBUTE,
                        holding: this.holdingAttributes(mailFactor) });
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0335') +
                'credentials: counting this realm\'s credential holders ' +
                'threw: ' + ((e && e.message) || e));
      tally = null;
    }
    const out = this.factorCountsOf(tally, mailFactor);
    log.debug('Leaving Credentials.directoryFactorCounts().');
    return out;
  }

  // `directoryFactorCounts()` FOR A CALLER THAT CAN WAIT (2026-10-21): the
  // directory's tallies asked on the driver's read pool where it offers that
  // (`credentialTalliesAsync`), and the same arithmetic over them. The
  // synchronous door stood a request worker still for up to nine seconds on
  // a realm of 280,000 people (8081), sign-ins and all.
  /**
   * `directoryFactorCounts()`, the directory asked asynchronously.
   *
   * @returns a promise of the counts, or of null
   */
  async directoryFactorCountsAsync() {
    const { log, errorCodes } = this.deps;
    const { PASSWORD_ATTRIBUTE } = Credentials;
    log.debug('Entering Credentials.directoryFactorCountsAsync().');
    const tallies = this.directoryHook('credentialTalliesAsync');
    if (!tallies) {
      log.debug('Leaving Credentials.directoryFactorCountsAsync(). No ' +
                'asynchronous tally: the synchronous one.');
      return this.directoryFactorCounts();
    }
    const mailFactor = this.mailFactorModule();
    let tally = null;
    try {
      tally = await tallies({ password: PASSWORD_ATTRIBUTE,
                              holding: this.holdingAttributes(mailFactor) });
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0335') +
                'credentials: counting this realm\'s credential holders ' +
                'threw: ' + ((e && e.message) || e));
      tally = null;
    }
    const out = this.factorCountsOf(tally, mailFactor);
    log.debug('Leaving Credentials.directoryFactorCountsAsync().');
    return out;
  }

  // The census's module for emailed codes, or null where it is not held.
  private mailFactorModule() {
    const { log } = this.deps;
    log.debug('Entering Credentials.mailFactorModule().');
    let mailFactor = null;
    try {
      mailFactor = require('./mail_factor');
    } catch (e) {
      log.debug('Caught in Credentials.mailFactorModule(): ' +
                ((e && e.message) || e));
      // Not held, for `mailFactorOf()`'s reason.
      mailFactor = null;
    }
    log.debug('Leaving Credentials.mailFactorModule().');
    return mailFactor;
  }

  // The credential attributes whose holders the tallies read.
  private holdingAttributes(mailFactor) {
    const { log } = this.deps;
    const { WEBAUTHN_ATTRIBUTE, TOTP_ATTRIBUTE } = Credentials;
    log.debug('Entering Credentials.holdingAttributes().');
    const holding = [WEBAUTHN_ATTRIBUTE, TOTP_ATTRIBUTE];
    if (mailFactor && mailFactor.OPT_IN_ATTRIBUTE) {
      holding.push(mailFactor.OPT_IN_ATTRIBUTE);
    }
    log.debug('Leaving Credentials.holdingAttributes().');
    return holding;
  }

  // The tiles' counts from the directory's tallies; null for no answer.
  private factorCountsOf(tally, mailFactor) {
    const { log } = this.deps;
    log.debug('Entering Credentials.factorCountsOf().');
    if (!tally) {
      log.debug('Leaving Credentials.factorCountsOf(). No answer.');
      return null;
    }
    const out = { people: Number(tally.people) || 0,
                  withPassword: Number(tally.withPassword) || 0,
                  withSecond: 0, withTotp: 0, withKeys: 0, primaryKeys: 0,
                  passwordOnly: 0, unreadable: 0, noWayIn: 0,
                  // WHEN THE DIRECTORY COUNTED THEM, AND FOR HOW LONG IT
                  // KEEPS A COUNT AGAINST ANOTHER PROCESS'S WRITES (#684):
                  // `ldap_server.js`'s `credentialTallies()` says why.
                  // Not tiles: `AdminViews.directoryTilesOf()` lifts both
                  // out beside them. Null where the directory did not say.
                  countedAt: Number(tally.countedAt) || null,
                  keptForSeconds: tally.keptForSeconds === undefined ||
                                  tally.keptForSeconds === null
                    ? null : Number(tally.keptForSeconds) };
    // The holders with a password and a second factor come off
    // `passwordOnly`, and those with no password and a sign-in key off
    // `noWayIn`; everybody else is a password or nothing.
    let passwordAndSecond = 0;
    let keyWithoutPassword = 0;
    (tally.holders || []).forEach((holder) => {
      const f = this.factsFromValues(holder.raw, holder.name, mailFactor);
      out.withSecond += f.mfaRequired ? 1 : 0;
      out.withTotp += f.totp ? 1 : 0;
      out.withKeys += f.mfaKeys > 0 ? 1 : 0;
      out.primaryKeys += f.primaryKeys > 0 ? 1 : 0;
      out.unreadable += f.totp && !f.totpUsable ? 1 : 0;
      passwordAndSecond += f.password && f.mfaRequired ? 1 : 0;
      keyWithoutPassword += !f.password && f.primaryKeys > 0 ? 1 : 0;
    });
    out.passwordOnly = Math.max(0, out.withPassword - passwordAndSecond);
    out.noWayIn = Math.max(0, out.people - out.withPassword -
                           keyWithoutPassword);
    log.debug('Leaving Credentials.factorCountsOf(). ' + out.people +
              ' people, ' + (tally.holders || []).length + ' read.');
    return out;
  }

  /**
   * Counts how many of the given names answer to a person in the realm's
   * directory — the register's names, asked per name, never per person.
   *
   * @param names - the names
   * @returns the count, or null where the directory offers no such count
   */
  directoryPeopleNamed(names) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.directoryPeopleNamed().');
    const hook = this.directoryHook('countPeopleNamed');
    let n = null;
    if (hook) {
      try {
        n = Number(hook(names || [])) || 0;
      } catch (e) {
        log.error(errorCodes.tag('STS-AUTHN-0335') +
                  'credentials: counting which names are people here ' +
                  'threw: ' + ((e && e.message) || e));
        n = null;
      }
    }
    log.debug('Leaving Credentials.directoryPeopleNamed(). ' + n);
    return n;
  }

  // THE DIRECTORY'S VERSION OF ITS PEOPLE (2026-10-21): a number every write
  // under `ou=users` moves, for a caller that keeps something built from
  // them (`/admin/users`' population). Null where no directory offers one.
  /**
   * The ambient realm's people's version, as the directory counts it.
   *
   * @returns a number, or null
   */
  directoryPeopleVersion() {
    const { log } = this.deps;
    log.debug('Entering Credentials.directoryPeopleVersion().');
    const hook = this.directoryHook('peopleVersion');
    const version = hook ? Number(hook()) : null;
    log.debug('Leaving Credentials.directoryPeopleVersion().');
    return version === null || Number.isFinite(version) ? version : null;
  }

  // `directoryPeopleNamed()` FOR A CALLER THAT CAN WAIT (2026-10-21), for
  // `directoryFactorCountsAsync()`'s reason.
  /**
   * `directoryPeopleNamed()`, the directory asked asynchronously.
   *
   * @param names - the names
   * @returns a promise of the count, or of null
   */
  async directoryPeopleNamedAsync(names) {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Credentials.directoryPeopleNamedAsync().');
    const hook = this.directoryHook('countPeopleNamedAsync');
    if (!hook) {
      log.debug('Leaving Credentials.directoryPeopleNamedAsync(). The ' +
                'synchronous one.');
      return this.directoryPeopleNamed(names);
    }
    let n = null;
    try {
      n = Number(await hook(names || [])) || 0;
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0335') +
                'credentials: counting which names are people here ' +
                'threw: ' + ((e && e.message) || e));
      n = null;
    }
    log.debug('Leaving Credentials.directoryPeopleNamedAsync(). ' + n);
    return n;
  }

  // `mechanismsFor()`'s answer cut down to the census's members, for the
  // one-name fallback — so both paths hand back one shape.
  private factsOf(mechanisms) {
    const { log } = this.deps;
    log.debug('Entering Credentials.factsOf().');
    log.debug('Leaving Credentials.factsOf().');
    return {
      password: !!mechanisms.password,
      primaryKeys: mechanisms.primaryKeys || 0,
      mfaKeys: mechanisms.mfaKeys || 0,
      totp: !!mechanisms.totp,
      totpUsable: !!mechanisms.totpUsable,
      // `interpretValues()`'s two #1955 facts (P4, P5), in its order, so
      // the census answers the same members by either door.
      hotp: !!mechanisms.hotp,
      yubi: !!mechanisms.yubi,
      mfaRequired: !!mechanisms.mfaRequired,
      secondFactor: mechanisms.secondFactor || '',
      usable: !!mechanisms.usable
    };
  }

  // ONE PARSE OF A PERSON'S CREDENTIAL VALUES (#929). The census
  // (`factsFromValues()`) and a shown row (`factorHolderRowFromValues()`)
  // each used to parse the keys, the authenticator and the mailed factor
  // and then compute the same eight facts. The Users page builds a row for
  // every person it shows (#820), so a second parse there is the cost this
  // removes. Recovery codes are read only when the caller asks: the census
  // does not carry them and must not start computing them. `raw` null is a
  // name that finds no entry, which holds nothing, as `mechanismsFor()`
  // answers for one.
  /**
   * Interprets one person's raw credential values into the census facts,
   * the authenticator record and, when asked, the held recovery codes.
   *
   * @param raw - the directory's values, or null
   * @param name - the person
   * @param mailFactor - the mailed-factor module, or null
   * @param withBackup - whether to read the recovery codes
   * @returns `{ facts, authenticator, held }`; `held` is null when the
   *   recovery codes were not asked for
   */
  private interpretValues(raw, name, mailFactor, withBackup) {
    const { log } = this.deps;
    log.debug('Entering Credentials.interpretValues().');
    const values = raw || {};
    const keys = this.keysFromValues(values.webauthn || [], name);
    const uses = this.keyUses(keys.length);
    const primaryKeys = uses.primary;
    const mfaKeys = uses.mfa;
    const authenticator = this.totpStatusFromValue(values.totp || '', name);
    const totpEnrolled = !!authenticator;
    // #1955 P4: an HOTP token, off the same entry's values; a code step
    // asks for either (`mechanismsFor()`'s `oneTimeCode`).
    const hotpEnrolled = !!values.hotp;
    const yubiEnrolled = !!values.yubi;
    const oneTimeCode = totpEnrolled || hotpEnrolled || yubiEnrolled;
    let mailHeld = '';
    if (mailFactor && values.mail &&
        typeof mailFactor.heldOfAttributes === 'function') {
      try {
        mailHeld = mailFactor.heldOfAttributes(values.mail) || '';
      } catch (e) {
        log.debug('Caught in Credentials.interpretValues(): ' +
                  ((e && e.message) || e));
        // Not held, for `mailFactorOf()`'s reason.
        mailHeld = '';
      }
    }
    const password = !!values.password;
    // Only a roster row asks. The census's callers (`censusFacts()`,
    // `factorCountsOf()`) pass false, so they do not open the codes.
    const held = withBackup ?
      this.backupCodesFromValue(values.backupCodes || '', name) : null;
    log.debug('Leaving Credentials.interpretValues().');
    return {
      facts: {
        password: password,
        primaryKeys: primaryKeys,
        mfaKeys: mfaKeys,
        totp: totpEnrolled,
        totpUsable: totpEnrolled && !authenticator.unusable,
        hotp: hotpEnrolled,
        yubi: yubiEnrolled,
        // `mechanismsFor()`'s two lines, read against the same three facts.
        mfaRequired: mfaKeys > 0 || oneTimeCode || !!mailHeld,
        secondFactor: mfaKeys > 0 ? 'webauthn' :
                      (oneTimeCode ? 'totp' :
                       (mailHeld ? 'email-' + mailHeld : '')),
        usable: password || primaryKeys > 0
      },
      authenticator: authenticator,
      held: held
    };
  }

  // The census's facts: `interpretValues()`'s object and nothing else.
  // Recovery codes are not read here.
  private factsFromValues(raw, name, mailFactor) {
    const { log } = this.deps;
    log.debug('Entering Credentials.factsFromValues().');
    const facts = this.interpretValues(raw, name, mailFactor, false).facts;
    log.debug('Leaving Credentials.factsFromValues().');
    return facts;
  }

  // ---------------------------------------------------------------------------
  // REMOVE IT. **THIS ONE CANNOT LOCK ANYBODY OUT AND SO HAS NO REFUSAL**,
  // which is the whole difference from `removeKey()`: a TOTP secret is never
  // the only way in, because it can never be a primary credential. What
  // removing it does is drop the account to one factor, which is a real change
  // and is therefore audited by every caller.
  //
  // It is used by the person themselves on `/portal/mfa` and by an operator's
  // Clear on their row under `/admin/users` — the second being what somebody
  // who has lost their phone needs, since there is no other way back: the
  // secret is on a device this service cannot reach.
  // ---------------------------------------------------------------------------
  /**
   * Removes a person's authenticator app; it cannot lock anybody out.
   *
   * @param username - the person
   * @returns `{ ok: true, username }`, or a refusal
   */
  removeTotp(username) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.removeTotp().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.removeTotp(). username=' + name);
    if (!directory || typeof directory.writeTotp !== 'function') {
      log.debug("Leaving Credentials.removeTotp().");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    this.abandonTotpEnrolment(name);
    if (!this.totpOf(name)) {
      log.debug('Leaving Credentials.removeTotp(). There was none.');
      return coded('STS-AUTHN-0076', { ok: false, errors: ['No authenticator ' +
          'app is enrolled for ' +
                                   name + '.'] });
    }
    try {
      directory.writeTotp(name, null);
    } catch (e) {
      log.debug("Leaving Credentials.removeTotp().");
      return coded('STS-AUTHN-0073', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    log.info('credentials: the authenticator enrolment for ' + name +
             ' was removed. That account is down to one factor.');
    log.debug('Leaving Credentials.removeTotp(). Removed.');
    return { ok: true, username: name };
  }

  // ===========================================================================
  // RECOVERY CODES, ON THE SAME ENTRY AS EVERYTHING ELSE (2026-09-10).
  //
  // The THIRD second factor. It was the one nobody had to choose — a set was
  // issued automatically the first time a person came to hold either of the
  // other two — until 2026-09-11, when that reversed (see below): a person now
  // generates a set when they ask. `common/backup_codes.ts` owns what a code
  // IS — the alphabet, the length, the comparison; this section owns WHERE THE
  // SET LIVES, WHEN IT IS ISSUED and what spending one does, because those are
  // credential-store questions and this file is the credential store.
  //
  // ---------------------------------------------------------------------------
  // IT IS ISSUED WHEN THE PERSON ASKS TO SEE ONE, IN TWO STEPS, AND NOTHING IS
  // STORED UNTIL THEY SAY THEY HAVE KEPT IT (2026-09-11).
  //
  // **THIS SECTION SAID THE OPPOSITE FOR AS LONG AS IT EXISTED AND THE OLD
  // ARGUMENT IS KEPT HERE BECAUSE IT IS STILL TRUE.** It read:
  //
  // > IT IS ISSUED BY AN ACT AND NOT BY A REQUEST, AND THAT IS THE WHOLE
  // > FEATURE. `ensureBackupCodes()` is called from exactly two places — the
  // > end of `confirmTotpEnrolment()`, and `addKey()` when the role is `mfa`.
  // > There is no "generate my codes" door anywhere. THE DEFECT THAT
  // > ARRANGEMENT CLOSES IS A CATEGORY OF ACCOUNT, NOT A BUG: making recovery a
  // > thing a person has to remember to ask for produces exactly the population
  // > it exists to protect, one person at a time — the ones who did not ask are
  // > precisely the ones who will need it.
  //
  // **THAT COST IS REAL AND IT HAS BEEN PAID RATHER THAN ARGUED AWAY.** What
  // replaces the automatic issue is not silence: enrolling a second factor now
  // leaves `/portal/mfa` carrying a standing, unmissable prompt to generate a
  // set, and `mechanismsFor()` reports `recoveryAdvised` so any surface can
  // draw it. A nudge somebody can ignore is weaker than a set they were handed,
  // and that is the trade this change makes deliberately.
  //
  // **WHY IT HAD TO CHANGE**: a set is HASHED now (below), and a hash can only
  // be made from a code at the moment it exists in the clear. An automatic
  // issue would have to hash and store a list at a moment nobody was looking at
  // it — which is a credential the person never saw, and the one thing worse
  // than a way back nobody asked for.
  //
  // ---------------------------------------------------------------------------
  // TWO STEPS, AND THE FIRST WRITES NOTHING.
  //
  // `beginBackupCodes()` generates a set and puts it in a PENDING map; nothing
  // reaches the directory. `confirmBackupCodes()` takes that pending set,
  // hashes every code and writes the record. **This is `beginTotpEnrolment()` /
  // `confirmTotpEnrolment()` beside it, shape for shape, and for its reason**:
  // a set written before the person said they had kept it is a second factor
  // they cannot produce — somebody who opens the page, sees ten strings and
  // closes the tab would otherwise have replaced a working list with one they
  // never read.
  //
  // So the honest states are three and the page draws all of them: no set, a
  // set SHOWN AND NOT YET CONFIRMED (which is not a credential and works
  // nowhere), and a set confirmed.
  //
  // **A PENDING SET EXPIRES**, on `backupCodes.pendingTtlS`, and expiring it
  // changes nothing about a set already confirmed. A person who walked away
  // mid-flow comes back to the set they had.
  //
  // **AND CONFIRMING REPLACES.** A second set confirmed over a first is the
  // only way a person reaches one, so the page says — before it generates
  // anything — that the list they are holding stops working. That is the sharp
  // edge of this design and it is stated where the button is, not here.
  //
  // ---------------------------------------------------------------------------
  // HASHED AND NOT ENCRYPTED, WHICH IS `userPassword`'s RULE AND THE OPPOSITE
  // OF THE TOTP SECRET BESIDE IT.
  //
  // `common/crypto.js` states it: a secret this service VERIFIES is hashed, a
  // secret it must PRESENT cannot be. A recovery code used to be both, because
  // `/portal/mfa` let a person read their remaining codes back. **It does not
  // any more** — the set is shown ONCE, at the moment it is generated — so the
  // code is verify-only and the rule points the other way.
  //
  // `backupCodes.hash()` is `crypto.hashSecret()`, which is scrypt at N=2^15
  // and is the same function `userPassword` goes through (rule 3r: one place).
  // The consequence that had to be designed around is the COST: one hash is
  // 72ms on this machine and a WRONG code must be compared against every code
  // in the set, which measured **906ms of blocked event loop** for a default
  // set of ten. So `verifyBackupCodeAsync()` exists and the sign-in door uses
  // it — the candidates go to libuv's THREAD POOL, in parallel.
  //
  // **A SET WRITTEN BY AN OLDER BUILD STILL WORKS**, and that is not
  // compatibility for its own sake: somebody is holding it on paper, and the
  // one thing this mechanism may never do is stop working with nothing having
  // said so. `backupCodes.isHash()` tells the two forms apart PER ENTRY, a
  // legacy entry is compared as a string exactly as it was, and the record is
  // reported as `legacy` so `/portal/mfa` can invite the person to generate a
  // hashed set — an invitation rather than a migration, because migrating would
  // mean writing hashes of codes at a moment nobody is looking, which is the
  // thing the paragraph above refuses.
  //
  // **A SET THAT WILL NOT OPEN IS REPORTED AS UNUSABLE AND NEVER AS ABSENT**,
  // for `totpOf()`'s reason. It matters less than it did — a hashed vault is
  // not sealed, so there is nothing to fail to open — and it is kept for the
  // legacy sealed sets, which are exactly the ones somebody is holding on
  // paper.
  //
  // ---------------------------------------------------------------------------
  // THE WHOLE SET IS ONE BLOB AND THE COUNTS ARE OUTSIDE IT.
  //
  // (It was SEALED until 2026-09-11 and its entries were codes; since then the
  // entries are hashes and the blob is stored in the clear — see
  // `writeBackupCodesRecord()`. The argument below for one blob and the counts
  // beside it is unchanged.)
  //
  // `vault` is a JSON array of `{ code, usedAt }` — sealed as one string — and
  // `total`, `remaining`, `generatedAt` and `lastUsedAt` sit beside it in the
  // clear. Two reasons, and the second is the one that decided it:
  //
  //   * A per-code seal would be N ciphertexts whose LENGTHS are a list of the
  //     code lengths, and whose count is the number of codes. Nothing secret,
  //     but nothing gained either.
  //   * **Every page that reports on this needs the counts and almost none of
  //     them needs the codes.** `/admin/users` says "7 of 10 unused" for an
  //     operator who must never be shown the codes themselves; the sign-in
  //     screen decides whether to offer the *use a recovery code* link at all.
  //     Making those readable without opening the vault means the console can
  //     be honest about an account whose codes this process cannot decrypt.
  //
  // **THE VAULT IS AUTHORITATIVE AND THE COUNTS ARE A RENDERING OF IT**,
  // rewritten from the array on every write. A reader that needs to be right
  // about how many are left opens the vault; a reader that needs to draw a page
  // reads the count.
  // ===========================================================================

  // Invented, like the three beside it — nothing in RFC 4519 or any other
  // schema worth borrowing has an attribute for a recovery code, because the
  // notion postdates every LDAP schema document by decades. Single-valued: the
  // value is one JSON object and `ldap/ldap_server.js` assigns rather than
  // appends, for `stsTotpCredential`'s reason — a second value would be a
  // second set, and a code names neither.
  /** The attribute that holds a person's recovery codes, hashed. */
  static readonly BACKUP_CODES_ATTRIBUTE = 'stsBackupCodes';

  // ---------------------------------------------------------------------------
  // READ THE SET. Null where there is none, and `{ unusable: true }` where
  // there is one this process cannot open — see the header: absent would let a
  // second set be issued over a list somebody is holding on paper.
  // ---------------------------------------------------------------------------
  private backupCodesOf(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.backupCodesOf().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.backupCodesOf(). username=' + name);
    if (!directory || typeof directory.readBackupCodes !== 'function') {
      log.debug('Leaving Credentials.backupCodesOf(). No store.');
      return null;
    }
    let raw = '';
    try {
      raw = directory.readBackupCodes(name) || '';
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0080') +
                'credentials: reading the recovery codes for ' + name +
                ' threw: ' + e.message);
      log.debug('Leaving Credentials.backupCodesOf(). It threw.');
      return null;
    }
    const out = this.backupCodesFromValue(raw, name);
    log.debug('Leaving Credentials.backupCodesOf().');
    return out;
  }

  // WHAT A STORED VALUE IS AS A SET OF RECOVERY CODES, in one place (#820,
  // 2026-10-22): `backupCodesOf()` reads the value for one person and
  // `factorHolderRowsAsync()` is handed it for the rows a page shows, and
  // both must read it alike — `keysFromValues()`'s arrangement.
  private backupCodesFromValue(raw, name) {
    const { log, keystore, backupCodes } = this.deps;
    const { BACKUP_CODES_ATTRIBUTE } = Credentials;
    log.debug('Entering Credentials.backupCodesFromValue().');
    if (!raw) {
      log.debug('Leaving Credentials.backupCodesFromValue(). None issued.');
      return null;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.warn('credentials: the ' + BACKUP_CODES_ATTRIBUTE + ' value on ' +
               name + ' is not JSON this service wrote and is being reported ' +
               'as an unusable set rather than ignored: ' + e.message);
      log.debug('Leaving Credentials.backupCodesFromValue(). Not JSON.');
      return { unusable: true, why: 'the stored value is not readable' };
    }
    let vault = parsed.vault;
    if (parsed && parsed.sealed) {
      const opened = keystore.open(parsed.vault, 'recovery-codes',
                                   this.openOptions(name, 'recovery-codes'));
      if (!opened) {
        log.warn('credentials: the recovery codes for ' + name + ' are ' +
                 'sealed and will not open under this process\'s ' +
                 'key-encryption key. ' +
                 'They are reported as UNUSABLE rather than as absent, ' +
                 'because absent would let a second set be issued over the ' +
                 'one that person is holding.');
        log.debug('Leaving Credentials.backupCodesFromValue(). Sealed under ' +
                  'another key.');
        return { unusable: true, sealed: true,
                 total: Number(parsed.total || 0),
                 remaining: Number(parsed.remaining || 0),
                 generatedAt: Number(parsed.generatedAt || 0),
                 lastUsedAt: Number(parsed.lastUsedAt || 0),
                 why: 'the stored set is sealed under a different ' +
                      'key-encryption key' };
      }
      vault = opened;
    }
    let codes;
    try {
      codes = JSON.parse(vault);
    } catch (e) {
      log.warn('credentials: the recovery code list for ' + name + ' opened ' +
               'and is not the array this service writes: ' + e.message);
      log.debug('Leaving Credentials.backupCodesFromValue(). The vault is ' +
                'not an array.');
      return { unusable: true, why: 'the stored code list is not readable' };
    }
    if (!Array.isArray(codes)) {
      log.debug('Leaving Credentials.backupCodesFromValue(). The vault is ' +
                'not an array.');
      return { unusable: true, why: 'the stored code list is not a list' };
    }
    // **NORMALISED TO ONE SHAPE HERE, WHICH IS WHY NOTHING ABOVE THIS LINE
    // BRANCHES ON THE VERSION.** A version 2 entry is `{ hash, usedAt }` and a
    // version 1 entry — written before 2026-09-11, and possibly printed and
    // filed by its owner — is `{ code, usedAt }`. Both become `{ hash, usedAt
    // }` with `hashed` saying which the stored value really is, so every reader
    // below gets one field and the ONE place that has to care is the comparison
    // in `verifyBackupCode()`.
    //
    // The legacy form is not rewritten. Migrating it would mean hashing the
    // codes — which this service can still read — and that is a set of hashes
    // made at a moment nobody was looking at the codes, which is the thing the
    // header refuses. The portal invites the person to generate a new set
    // instead.
    const normalised = codes.map((one) => {
      const stored = one && one.hash !== undefined ? one.hash
        : (one || {}).code;
      return { hash: String(stored || ''),
               usedAt: Number((one || {}).usedAt || 0) };
    });
    const legacy = normalised.some((one) => {
      return one.hash && !backupCodes.isHash(one.hash);
    });
    log.debug('Leaving Credentials.backupCodesFromValue(). ' +
              normalised.length + ' code(s), ' +
              normalised.filter((one) => { return !one.usedAt; }).length +
              ' unused, hashed=' + !legacy + '.');
    return {
      codes: normalised,
      hashed: !legacy,
      legacy: legacy,
      sealed: !!parsed.sealed,
      generatedAt: Number(parsed.generatedAt || 0),
      lastUsedAt: Number(parsed.lastUsedAt || 0)
    };
  }

  // ---------------------------------------------------------------------------
  // WRITE THE SET, sealing a LEGACY set where the key outlives the process.
  // ONE place, so that an issue and a spend cannot disagree about what is on
  // the entry — the same arrangement `writeTotpRecord()` has with its two
  // callers.
  //
  // The counts are computed HERE from the array rather than taken from the
  // caller, which is what makes the header's "the vault is authoritative and
  // the counts are a rendering of it" true by construction rather than by
  // everybody remembering.
  // ---------------------------------------------------------------------------
  private writeBackupCodesRecord(username, codes, meta) {
    const { log, errorCodes, keystore, backupCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.writeBackupCodesRecord().');
    const name = String(username || '').trim();
    const info = meta || {};
    // **EVERY ENTRY IS A HASH AND THE CALLER HAS ALREADY MADE IT.** Hashing
    // here would put scrypt inside the one function every spend goes through,
    // so marking a code used would re-hash the nine beside it — 650ms to record
    // something the caller already knew. `confirmBackupCodes()` hashes once, at
    // the only moment the codes exist in the clear.
    //
    // `hash` is carried verbatim, including a LEGACY entry that is a code
    // rather than a hash: a spend rewrites the whole array, and re-writing a
    // legacy set as anything but itself would silently break the list its owner
    // is holding on paper.
    const list = (codes || []).map((one) => {
      return { hash: String(one.hash || ''), usedAt: Number(one.usedAt || 0) };
    });
    const plain = JSON.stringify(list);
    // **A LEGACY SET IS STILL A LIST OF CODES, AND IT IS SEALED AS IT WAS**
    // (#70). Until then this wrote every set in the clear with `hashed: true`,
    // so the first spend from a pre-2026-09-11 set that product mode had
    // sealed put its remaining codes — working credentials, not hashes — in
    // every directory dump. The rule is the one the old writer had and
    // `writeTotpRecord()` still has: sealed wherever the key-encryption key
    // outlives the process, and a set that cannot be sealed there is NOT
    // written — the spend that asked is refused (STS-AUTHN-0093), which is
    // the fail-closed answer `backupFinish()` already gives a failed write.
    const legacy = list.some((one) => {
      return one.hash && !backupCodes.isHash(one.hash);
    });
    let vault = plain;
    let sealedVault = false;
    if (legacy && keystore.persists()) {
      const sealedText = keystore.seal(plain, 'recovery-codes', 'cell',
                                       this.sealOptions(name,
                                                        'recovery-codes'));
      if (!sealedText) {
        log.error(errorCodes.tag('STS-AUTHN-0195') +
                  'credentials: the legacy recovery codes for ' + name +
                  ' could not be sealed, so they were NOT written. Storing ' +
                  'them in the clear would put working codes in every ' +
                  'directory dump.');
        log.debug('Leaving Credentials.writeBackupCodesRecord(). A legacy ' +
                  'set could not be sealed.');
        return coded('STS-AUTHN-0195', { ok: false, errors: ['The recovery ' +
            'codes could not be encrypted, so the change was not stored.'] });
      }
      vault = sealedText;
      sealedVault = true;
    }
    const out = {
      version: 2,
      total: list.length,
      remaining: list.filter((one) => { return !one.usedAt; }).length,
      generatedAt: Number(info.generatedAt || Date.now()),
      lastUsedAt: Number(info.lastUsedAt || 0),
      // **NOT SEALED, AND THAT IS THE POINT OF THE CHANGE RATHER THAN AN
      // OMISSION.** The vault used to be encrypted under the key-encryption key
      // so that `/portal/mfa` could show the codes back; it holds scrypt hashes
      // now, which are not secret — `userPassword` sits in the clear beside
      // them for exactly the same reason. It also removes the failure mode the
      // old code had to refuse on: a set that could not be sealed was not
      // written at all, and a set that would not OPEN was a live credential
      // nobody could check.
      //
      // (A LEGACY set is the exception, above: its entries are codes, so it
      // is sealed where the key persists and `hashed` says what it holds.)
      sealed: sealedVault,
      hashed: !legacy,
      vault: vault
    };
    let written = false;
    try {
      written = directory.writeBackupCodes(name, JSON.stringify(out));
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0081') +
                'credentials: writing the recovery codes for ' + name +
                ' threw: ' + e.message);
      log.debug('Leaving Credentials.writeBackupCodesRecord(). It threw.');
      return coded('STS-AUTHN-0081', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    if (!written) {
      log.debug('Leaving Credentials.writeBackupCodesRecord(). No entry.');
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" ' +
                                   'in this realm\'s directory.'] });
    }
    log.debug('Leaving Credentials.writeBackupCodesRecord(). ' +
              out.remaining + ' of ' + out.total + ' unused, sealed=' +
              out.sealed + '.');
    return { ok: true, total: out.total, remaining: out.remaining };
  }

  // ===========================================================================
  // GENERATING A SET: TWO STEPS, AND THE FIRST WRITES NOTHING (2026-09-11).
  //
  // This replaces `ensureBackupCodes()`, which issued a set as a SIDE EFFECT of
  // enrolling a second factor and is gone. The header above carries the old
  // argument and what dropping it costs; what follows is the shape that
  // replaced it.
  //
  // **IT IS `beginTotpEnrolment()` / `confirmTotpEnrolment()` AGAIN.** That
  // pair is two doors away in this same file and the reasoning is identical: an
  // unconfirmed secret written to somebody's entry is a second factor they
  // cannot produce. Here it is sharper still, because confirming REPLACES — so
  // a set written before the person said they had kept it would replace a
  // working list with one they never read.
  // ===========================================================================


  // A pending set is a live credential in this service's memory — and, where
  // minted state is written down, in one sealed row. It expires for the same
  // reason an authorization code does: the window in which it can be confirmed
  // should be the window in which somebody is actually looking at the page.
  private pendingTtlMs() {
    const { log, config } = this.deps;
    log.debug("Entering Credentials.pendingTtlMs().");
    log.debug("Leaving Credentials.pendingTtlMs().");
    return Math.max(60, Math.min(3600,
      Number(config.value('backupCodes.pendingTtlS') || 900))) * 1000;
  }

  private forgetExpiredPending() {
    const { log } = this.deps;
    log.debug("Entering Credentials.forgetExpiredPending().");
    const now = Date.now();
    pendingBackupCodes.forEach((record, handle) => {
      if (record.expires < now) {
        pendingBackupCodes.delete(handle);
      }
    });
    log.debug("Leaving Credentials.forgetExpiredPending().");
  }

  // ---------------------------------------------------------------------------
  // STEP ONE: generate a set, show it, store NOTHING.
  //
  // **IT ANSWERS THE CODES IN THE CLEAR AND THIS IS THE ONLY MOMENT THEY
  // EXIST.** After `confirmBackupCodes()` has hashed them there is no function
  // anywhere — on the portal, the console or `/admin-api` — that can produce
  // them again, which is the whole consequence of hashing and is said on every
  // surface that draws them.
  //
  // It never throws and it never touches an existing set: a person who begins
  // this and walks away still holds whatever they held before.
  // ---------------------------------------------------------------------------
  /**
   * Generates a set of recovery codes to show once, storing nothing; an
   * existing set is untouched.
   *
   * @param username - the person
   * @param opts - `count` and `length`; the realm's settings when omitted
   * @returns `{ ok: true, handle, codes, … }`, or a refusal
   */
  beginBackupCodes(username, opts?) {
    const { log, backupCodes, errorCodes, crypto } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.beginBackupCodes().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.beginBackupCodes(). username=' + name);
    const options = opts || {};
    if (!directory || typeof directory.writeBackupCodes !== 'function') {
      // NOT an error, and the same version-skew contract every function here
      // keeps: an older `ldap/ldap_server.js` leaves a service whose second
      // factors work exactly as they did.
      log.debug('Leaving Credentials.beginBackupCodes(). No store for them.');
      return coded('STS-AUTHN-0059', { ok: false, reason: 'no-store',
               errors: ['This credential store does not hold recovery ' +
                        'codes.'] });
    }
    if (!backupCodes.offered()) {
      log.debug('Leaving Credentials.beginBackupCodes(). Turned off.');
      return coded('STS-AUTHN-0082', { ok: false, reason: 'disabled',
               errors: ['Recovery codes are turned off on this service ' +
                        '(the authentication policy).'] });
    }
    if (!name) {
      log.debug('Leaving Credentials.beginBackupCodes(). No name.');
      return coded('STS-AUTHN-0058', { ok: false, reason: 'name',
               errors: ['A set of recovery codes belongs to somebody.'] });
    }
    const live = backupCodes.settings();
    const minted = backupCodes.generate({ count: options.count || live.count,
                                          length: options.length ||
                                                  live.length });
    if (!minted) {
      log.error(errorCodes.tag('STS-AUTHN-0083') +
                'credentials: no recovery codes could be generated for ' +
                name + '.');
      log.debug('Leaving Credentials.beginBackupCodes(). Generation failed.');
      return coded('STS-AUTHN-0083', { ok: false, reason: 'generate',
               errors: ['A set of recovery codes could not be generated.'] });
    }
    this.forgetExpiredPending();
    // ONE PENDING SET PER PERSON. Beginning again replaces the previous pending
    // set rather than adding to it — otherwise a person who pressed the button
    // twice would be holding two lists and could confirm the one they were no
    // longer looking at.
    pendingBackupCodes.forEach((record, handle) => {
      if (record.username === name) {
        pendingBackupCodes.delete(handle);
      }
    });
    // A handle and not the username: two tabs must not be able to confirm each
    // other's set, and the form carries this back. The bytes are this
    // service's crypto module's (#453): node's `crypto` is required nowhere
    // but there.
    const handle = crypto.randomBytes(24).toString('base64url');
    pendingBackupCodes.set(pendingCodesKey(handle), {
      username: name,
      codes: minted,
      begunAt: Date.now(),
      expires: Date.now() + this.pendingTtlMs()
    });
    log.info('credentials: a set of ' + minted.length + ' recovery codes was ' +
             'generated for ' + name + ' and is being SHOWN. Nothing is ' +
             'stored until they confirm they have kept it.');
    log.debug('Leaving Credentials.beginBackupCodes(). ' + minted.length +
              ' pending.');
    return { ok: true, handle: handle, codes: minted.slice(),
             total: minted.length,
             expiresAt: Date.now() + this.pendingTtlMs(),
             replacing: !!this.backupCodesOf(name) };
  }

  // What is pending for this person, for a page that has to redraw itself.
  /**
   * Returns a pending set of recovery codes, for a page that has to redraw.
   *
   * @param username - the person
   * @param handle - the pending set's handle
   * @returns the pending set, or null
   */
  pendingBackupCodesFor(username, handle) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingBackupCodesFor().");
    this.forgetExpiredPending();
    const record = pendingBackupCodes.get(pendingCodesKey(handle));
    if (!record || record.username !== String(username || '').trim()) {
      log.debug("Leaving Credentials.pendingBackupCodesFor().");
      return null;
    }
    log.debug("Leaving Credentials.pendingBackupCodesFor().");
    return record;
  }

  // ---------------------------------------------------------------------------
  // STEP TWO: the person says they have kept it, and NOW it is hashed and
  // stored.
  //
  // **THE HASHING IS HERE AND NOWHERE ELSE**, which is what keeps a spend
  // cheap: `writeBackupCodesRecord()` carries hashes verbatim, so marking one
  // code used does not re-hash the nine beside it.
  //
  // **IT IS THE ONLY WRITER THAT CREATES A SET**, and it REPLACES: a set
  // confirmed over an existing one is how a person reaches a second list, and
  // the page says so before it generates anything. That is the reversal of the
  // old ONCE rule, and the old rule's reason — a printed list that stops
  // working with nothing having said so — is answered by saying so, loudly, at
  // the one moment somebody is choosing.
  // ---------------------------------------------------------------------------
  /**
   * Hashes and stores a pending set of recovery codes once the person says
   * they kept it, replacing any set they held.
   *
   * @param username - the person
   * @param handle - the pending set's handle
   * @returns `{ ok: true, total, remaining }`, or a refusal
   */
  confirmBackupCodes(username, handle) {
    const { log, backupCodes, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.confirmBackupCodes().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.confirmBackupCodes(). username=' + name);
    const record = this.pendingBackupCodesFor(name, handle);
    if (!record) {
      // The two causes are not told apart on purpose: a handle that expired and
      // a handle that was never this person's are the same thing to do about —
      // generate again — and distinguishing them would let a caller learn that
      // a handle it guessed belonged to somebody.
      log.debug('Leaving Credentials.confirmBackupCodes(). No pending set.');
      return coded('STS-AUTHN-0084', { ok: false, reason: 'pending',
               errors: ['There is no set of recovery codes waiting to be ' +
                        'confirmed, or it has expired. Nothing was stored, ' +
                        'so the set you were shown does not work — generate ' +
                        'another one.'] });
    }
    const hashed = record.codes.map((code) => {
      return { hash: backupCodes.hash(code), usedAt: 0 };
    });
    const written = this.writeBackupCodesRecord(name, hashed,
      { generatedAt: record.begunAt, lastUsedAt: 0 });
    if (!written.ok) {
      // **THE PENDING SET IS KEPT ON A FAILED WRITE**, which is the opposite of
      // what a tidy implementation does and is the point: the person is looking
      // at the codes right now, so leaving the handle live means pressing the
      // button again is the whole recovery. Dropping it would send somebody
      // holding a freshly printed list back to the beginning.
      log.error(errorCodes.tag('STS-AUTHN-0085') +
                'credentials: the recovery codes for ' + name + ' could not ' +
                'be stored (' + (written.errors || []).join(' ') + '). The ' +
                'set is still pending, so confirming again will retry.');
      log.debug('Leaving Credentials.confirmBackupCodes(). The write failed.');
      return coded('STS-AUTHN-0085',
                   { ok: false, reason: 'store', retryable: true,
               errors: written.errors });
    }
    pendingBackupCodes.delete(pendingCodesKey(handle));
    log.info('credentials: ' + name + ' confirmed a set of ' + written.total +
             ' recovery codes. Only the hashes are stored — this service can ' +
             'never show them again.');
    log.debug('Leaving Credentials.confirmBackupCodes(). Stored ' +
              written.total + '.');
    return { ok: true, total: written.total, remaining: written.remaining };
  }

  // Throw away a pending set without storing it. The Cancel beside the Confirm:
  // a person who decides they are not ready should not leave a live list in
  // this process's memory for the rest of the TTL.
  /**
   * Throws away a pending set of recovery codes without storing it.
   *
   * @param username - the person
   * @param handle - the pending set's handle
   * @returns `{ ok: true, discarded }`
   */
  discardBackupCodes(username, handle) {
    const { log } = this.deps;
    log.debug("Entering Credentials.discardBackupCodes().");
    const record = this.pendingBackupCodesFor(username, handle);
    if (!record) {
      log.debug("Leaving Credentials.discardBackupCodes().");
      return { ok: true, discarded: false };
    }
    pendingBackupCodes.delete(pendingCodesKey(handle));
    log.info('credentials: a pending set of recovery codes for ' +
             String(username) + ' was discarded without being stored.');
    log.debug("Leaving Credentials.discardBackupCodes().");
    return { ok: true, discarded: true };
  }


  // ---------------------------------------------------------------------------
  // WHAT A PERSON HOLDS, WITHOUT THE CODES. What every page that reports on
  // this asks — the console's per-person row, the portal's status card, the
  // sign-in screen deciding whether to offer the link at all.
  //
  // **THE CODES ARE NOT IN IT AND THAT IS THE POINT.** One function answers
  // *how many are left* and a different one answers *what are they*, so a page
  // that wanted the first cannot accidentally render the second. `/admin/users`
  // calls this one and there is no call site anywhere in the console for the
  // other.
  // ---------------------------------------------------------------------------
  /**
   * Says what recovery codes a person holds, without the codes.
   *
   * @param username - the person
   * @returns `{ present, usable, total, remaining, … }`
   */
  backupCodeStatus(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.backupCodeStatus().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.backupCodeStatus(). username=' + name);
    const out = this.backupCodeStatusOfHeld(this.backupCodesOf(name));
    log.debug("Leaving Credentials.backupCodeStatus().");
    return out;
  }

  // `backupCodeStatus()`'s answer from a set already read (#820), so a
  // roster row built from values read together reports it exactly alike.
  private backupCodeStatusOfHeld(held) {
    const { log } = this.deps;
    log.debug("Entering Credentials.backupCodeStatusOfHeld().");
    if (!held) {
      log.debug('Leaving Credentials.backupCodeStatusOfHeld(). None issued.');
      return { present: false, usable: false, total: 0, remaining: 0,
               used: 0, generatedAt: 0, lastUsedAt: 0, sealed: false, why: '' };
    }
    if (held.unusable) {
      log.debug('Leaving Credentials.backupCodeStatusOfHeld(). Present and ' +
                'unreadable.');
      // The counts come off the record's CLEAR half, which is exactly what the
      // header says that half is for: a console can be honest about a set this
      // process cannot decrypt rather than reporting it as nothing.
      return { present: true, usable: false,
               total: Number(held.total || 0),
               remaining: Number(held.remaining || 0),
               used: Math.max(0,
                              Number(held.total || 0) -
                              Number(held.remaining || 0)),
               generatedAt: Number(held.generatedAt || 0),
               lastUsedAt: Number(held.lastUsedAt || 0),
               sealed: !!held.sealed, why: held.why || '' };
    }
    const remaining = held.codes.filter((one) => { return !one.usedAt; });
    log.debug('Leaving Credentials.backupCodeStatusOfHeld(). ' +
              remaining.length + ' of ' + held.codes.length +
              ' unused, hashed=' + !!held.hashed + '.');
    return { present: true, usable: true,
             total: held.codes.length, remaining: remaining.length,
             used: held.codes.length - remaining.length,
             generatedAt: held.generatedAt, lastUsedAt: held.lastUsedAt,
             sealed: held.sealed,
             // **HOW THE SET IS STORED, REPORTED (2026-09-11).** A set written
             // before that date holds the CODES and still verifies; one written
             // since holds scrypt hashes. It is on the STATUS rather than
             // available only by opening the set, for the reason the counts
             // are: every page that reports on this needs to know, and none of
             // them should be reading the entries to find out.
             hashed: !!held.hashed,
             legacy: !!held.legacy,
             why: '' };
  }

  // ---------------------------------------------------------------------------
  // SHOWING A SET BACK IS NOT POSSIBLE ANY MORE, AND THIS FUNCTION IS THE PLACE
  // THAT SAYS SO (2026-09-11).
  //
  // It used to open the sealed vault and hand the codes to `/portal/mfa`, which
  // was the whole reason a set was ENCRYPTED rather than hashed. A set is
  // hashed now, so there is nothing to show: `$scrypt$32768$8$1$…` is not a
  // recovery code and no function anywhere can turn it back into one.
  //
  // **IT IS KEPT AS A REFUSAL RATHER THAN DELETED**, which is the same call
  // `credentials.ts` makes about an endpoint an error message names: the
  // portal, the console and `/admin-api` all had a door here, and a door that
  // vanishes answers 404 while a door that refuses explains. It also means a
  // caller left over from an older build gets a sentence rather than `is not a
  // function`.
  // ---------------------------------------------------------------------------
  /**
   * Refuses to show a set of recovery codes back, which hashing made
   * impossible; kept so every old door explains rather than answering 404.
   *
   * @param username - the person
   * @returns the refusal
   */
  revealBackupCodes(username) {
    const { log } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.revealBackupCodes().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.revealBackupCodes(). username=' + name);
    const held = this.backupCodesOf(name);
    log.debug('Leaving Credentials.revealBackupCodes(). Refused: they are ' +
              'hashed.');
    return coded('STS-AUTHN-0086', {
      ok: false,
      impossible: true,
      present: !!held,
      errors: ['Recovery codes cannot be shown again. Since 2026-09-11 this ' +
               'service stores only a HASH of each code — the same scrypt ' +
               'hash it stores for a password — so there is nothing here to ' +
               'show and no function anywhere that could produce one. A set ' +
               'is displayed once, at the moment it is generated, and ' +
               'generating a new set replaces the one you have.']
    });
  }

  // ---------------------------------------------------------------------------
  // SPEND ONE. The verification half, and it is REAL IN BOTH MODES for the
  // reason `verifyTotp()` is: there is nothing left of a single-use recovery
  // credential once the comparison goes, and a client author would have no
  // artifact to test against.
  //
  // **THE CODE IS MARKED SPENT BEFORE THE CALLER IS TOLD IT WORKED**, which is
  // the opposite of `verifyTotp()`'s arrangement with its counter and is the
  // one place these two mechanisms differ on purpose. A TOTP code that verifies
  // and whose counter fails to write can at worst be replayed inside a
  // ninety-second window. **A recovery code whose spend fails to write is a
  // permanent credential** — it would go on working for ever, which is the
  // single property a single-use credential may not have. So a failed write
  // REFUSES the authentication, and the person is told to use a different code.
  //
  // **EVERY CODE IN THE SET IS COMPARED EVEN AFTER A MATCH**, for the reason
  // `totp.verify()` walks its whole window: returning early makes the time
  // taken depend on WHICH code matched, which is a better oracle than the
  // string comparison this bothers to make constant-time.
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // COMPARING A PRESENTED CODE AGAINST A STORED SET.
  //
  // **ONE ENTRY MAY BE A HASH AND ANOTHER MAY BE A CODE**, which is the whole
  // reason this is a function rather than a loop written twice: a set stored by
  // a build older than 2026-09-11 holds the codes themselves, somebody is
  // holding it on paper, and refusing it would be this mechanism breaking in
  // exactly the way it exists to prevent. `backupCodes.isHash()` decides PER
  // ENTRY, so a set is never half-refused.
  //
  // **EVERY ENTRY IS COMPARED EVEN AFTER A MATCH**, which the synchronous door
  // below already did and which is kept: stopping early would make the time
  // this takes a function of WHERE in the list the code sits, and the set is
  // stored in generation order.
  // ---------------------------------------------------------------------------
  private compareOne(presented, entry) {
    const { log, backupCodes } = this.deps;
    log.debug("Entering Credentials.compareOne().");
    const stored = String((entry || {}).hash || '');
    if (!stored) {
      log.debug("Leaving Credentials.compareOne().");
      return false;
    }
    log.debug("Leaving Credentials.compareOne().");
    return backupCodes.isHash(stored)
      ? backupCodes.matchesHash(presented, stored)
      : backupCodes.matches(presented, stored);
  }

  private matchAgainstSet(presented, entries, hits?) {
    const { log } = this.deps;
    log.debug("Entering Credentials.matchAgainstSet().");
    let matchedIndex = -1;
    let spentIndex = -1;
    for (let i = 0; i < entries.length; i++) {
      const hit = hits ? hits[i] : this.compareOne(presented, entries[i]);
      if (hit) {
        if (entries[i].usedAt) {
          if (spentIndex < 0) {
            spentIndex = i;
          }
        } else if (matchedIndex < 0) {
          matchedIndex = i;
        }
      }
    }
    log.debug("Leaving Credentials.matchAgainstSet().");
    return { matchedIndex: matchedIndex, spentIndex: spentIndex };
  }

  // **PREPARE / COMPARE / FINISH, WHICH IS THIS FILE'S OWN SHAPE.**
  // `verify()` above is already split this way (`verifyPrepare()` /
  // `verifyFinish()`) and the reason is stated there: everything decidable
  // WITHOUT the expensive comparison is decided in the first half, so the
  // synchronous and asynchronous doors refuse in the same ORDER and cannot come
  // to disagree about when to say no. Here the expensive half is scrypt over up
  // to ten codes, and every refusal below costs none of it.
  private backupPrepare(name, presented) {
    const { log, backupCodes, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.backupPrepare().");
    const held = this.backupCodesOf(name);
    if (!held) {
      log.debug('backupPrepare(): none issued.');
      log.debug("Leaving Credentials.backupPrepare().");
      return { done: coded('STS-AUTHN-0087', { ok: false, reason: 'none',
                       detail: Sentence.say('refusals.factor.backupNoneFor',
                                            { name: name }) }) };
    }
    if (held.unusable) {
      log.error(errorCodes.tag('STS-AUTHN-0089') +
                'credentials: ' + name + ' holds a set of recovery codes ' +
                'this process cannot read (' + held.why + '), so they ' +
                'cannot be checked. They are refused rather than let ' +
                'through.');
      log.debug("Leaving Credentials.backupPrepare().");
      return { done: coded('STS-AUTHN-0089', { ok: false, reason: 'unusable',
                       detail: Sentence.say(
                         'refusals.factor.backupUnreadable') }) };
    }
    // THE SHAPE FIRST, and it matters far more than it did. A password typed
    // into this box used to cost ten constant-time string comparisons; it would
    // now cost ten scrypt hashes — most of a second of blocked event loop, or
    // ten worker jobs — for something that cannot possibly be a code.
    if (!backupCodes.wellFormed(presented)) {
      log.debug('backupPrepare(): not the shape of a code.');
      log.debug("Leaving Credentials.backupPrepare().");
      return { done: coded('STS-AUTHN-0090', { ok: false, reason: 'shape',
                       detail: Sentence.say('refusals.factor.backupShape') }) };
    }
    log.debug("Leaving Credentials.backupPrepare().");
    return { held: held };
  }

  private backupFinish(name, held, found, alsoSpent?) {
    const { log, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.backupFinish().");
    // Codes ANOTHER node has spent that this entry still shows unused — see
    // `verifyBackupCodeAsync()`. Written as spent with this one, so a
    // write-back from here does not resurrect them.
    const others = alsoSpent || [];
    const matchedIndex = found.matchedIndex;
    const spentIndex = found.spentIndex;
    if (matchedIndex < 0 && spentIndex >= 0) {
      // NAMED rather than answered as "wrong". Somebody working down a printed
      // list and re-typing the one they crossed out has done nothing suspicious
      // and needs to be told to use the next one, not that their list is
      // broken — which is exactly the distinction `totp.verify()` draws about a
      // replayed step.
      log.info('credentials: a recovery code for ' + name + ' was refused as ' +
               'already spent.');
      log.debug("Leaving Credentials.backupFinish().");
      return coded('STS-AUTHN-0091', { ok: false, reason: 'spent',
               detail: Sentence.say('refusals.factor.backupSpent') });
    }
    if (matchedIndex < 0) {
      log.info('credentials: a recovery code for ' + name + ' did not match.');
      log.debug("Leaving Credentials.backupFinish().");
      return coded('STS-AUTHN-0092', { ok: false, reason: 'mismatch',
               detail: Sentence.say('refusals.factor.backupMismatch') });
    }
    // THE HASHES ARE CARRIED VERBATIM. A spend rewrites the array to mark one
    // entry used and must not re-hash anything: the codes are not here to hash,
    // and re-hashing what IS here would hash a hash.
    const list = held.codes.map((one, i) => {
      const spentNow = i === matchedIndex ||
        (!one.usedAt && others.indexOf(i) >= 0);
      return { hash: one.hash,
               usedAt: spentNow ? Date.now() : Number(one.usedAt || 0) };
    });
    const written = this.writeBackupCodesRecord(name, list,
      { generatedAt: held.generatedAt, lastUsedAt: Date.now() });
    if (!written.ok) {
      // A REFUSAL, and see the header: this is the one place in this file where
      // a failed write undoes a successful verification. A single-use
      // credential that could not be marked spent is a permanent one.
      log.error(errorCodes.tag('STS-AUTHN-0093') +
                'credentials: a recovery code for ' + name + ' verified and ' +
                'could NOT be marked as spent (' +
                (written.errors || []).join(' ') + '), so it was REFUSED. A ' +
                'code that cannot be spent is a code that works for ever.');
      log.debug("Leaving Credentials.backupFinish().");
      return coded('STS-AUTHN-0093', { ok: false, reason: 'store',
               detail: Sentence.say('refusals.factor.backupUnrecorded') });
    }
    log.info('credentials: ' + name + ' signed in with a recovery code. ' +
             written.remaining + ' of ' + written.total + ' remain.');
    log.debug("Leaving Credentials.backupFinish().");
    return { ok: true, remaining: written.remaining, total: written.total };
  }

  /**
   * Verifies and spends a recovery code on the event loop; not cluster-safe.
   *
   * @param username - the person
   * @param presented - the code
   * @returns `{ ok, … }`
   */
  verifyBackupCode(username, presented) {
    const { log } = this.deps;
    log.debug("Entering Credentials.verifyBackupCode().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.verifyBackupCode(). username=' + name);
    const ready = this.backupPrepare(name, presented);
    if (ready.done) {
      log.debug('Leaving Credentials.verifyBackupCode(). Refused before ' +
                'comparing.');
      return ready.done;
    }
    const out = this.backupFinish(name, ready.held,
                             this.matchAgainstSet(presented, ready.held.codes));
    log.debug('Leaving Credentials.verifyBackupCode(). ok=' + out.ok);
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE ASYNCHRONOUS DOOR, AND IT IS THE ONE THE SIGN-IN SCREEN USES.
  //
  // **BECAUSE A WRONG CODE COSTS TEN SCRYPT HASHES.** Measured on this machine:
  // 72ms each, 906ms for a default set of ten — and node runs this service's
  // six listener families on ONE THREAD, so that is not a slow request, it is a
  // service that answers nobody for most of a second. `common/CLAUDE.md` has
  // the whole argument beside the `scrypt.derive` job, which exists for exactly
  // this.
  //
  // **THE CANDIDATES GO IN PARALLEL**, which the password door does not do and
  // does not need to: it has one hash to check and this has ten. libuv's
  // thread pool (four threads by default, `UV_THREADPOOL_SIZE`) turns 906ms
  // of blocked loop into a fraction of that in wall time, during which this
  // service keeps answering.
  //
  // The synchronous door above is KEPT and is not deprecated: `npm test`
  // drives it, and a caller that cannot be made asynchronous is better off
  // blocking than wrong.
  // ---------------------------------------------------------------------------
  /**
   * Verifies a recovery code with the scrypt comparisons on libuv's pool,
   * and spends it across the cluster; the door the sign-in screen uses.
   *
   * @param username - the person
   * @param presented - the code
   * @returns a promise of `{ ok, … }`
   */
  verifyBackupCodeAsync(username, presented) {
    const { log, realms, backupCodes } = this.deps;
    log.debug("Entering Credentials.verifyBackupCodeAsync().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.verifyBackupCodeAsync(). username=' + name);
    let ready;
    try {
      ready = this.backupPrepare(name, presented);
    } catch (e) {
      log.debug("Leaving Credentials.verifyBackupCodeAsync().");
      return Promise.reject(e);
    }
    if (ready.done) {
      log.debug('Leaving Credentials.verifyBackupCodeAsync(). Refused ' +
                'before comparing.');
      return Promise.resolve(ready.done);
    }
    const entries = ready.held.codes;
    // The realm the code belongs to, captured before any await: the reconcile a
    // spend schedules runs on a timer, outside the request's ambient realm.
    const realm = realms.current();
    log.debug("Leaving Credentials.verifyBackupCodeAsync().");
    return Promise.all(entries.map((entry) => {
      const stored = String((entry || {}).hash || '');
      if (!stored) {
        return Promise.resolve(false);
      }
      // A LEGACY entry is a string comparison and costs nothing, so it is done
      // here rather than dispatched — sending a `constantTimeEquals` to a
      // worker would be an IPC round trip to save nothing, which is the same
      // judgement `crypto.js` makes about RS256.
      if (!backupCodes.isHash(stored)) {
        return Promise.resolve(backupCodes.matches(presented, stored));
      }
      return backupCodes.matchesHashAsync(presented, stored);
    })).then((hits) => {
      const found = this.matchAgainstSet(presented, entries, hits);
      if (found.matchedIndex < 0) {
        const refused = this.backupFinish(name, ready.held, found);
        log.debug('Leaving Credentials.verifyBackupCodeAsync(). ok=' +
                  refused.ok);
        return refused;
      }
      return this.spendBackupCode(name, ready.held, found, realm);
    });
  }

  // ---------------------------------------------------------------------------
  // A RECOVERY CODE, SPENT ACROSS THE CLUSTER (2026-09-14, #46 section 2).
  //
  // **TWO DEFECTS, AND THE SECOND IS THE ONE WORTH UNDERSTANDING.**
  //
  //   * A code worked once PER NODE: each node read "unused" off its own copy
  //     of the entry and wrote "used" back, and inside the change log's window
  //     both accepted. Fixed by CLAIMING the code before it is accepted — the
  //     claim is keyed by the person and the code's stored hash, which is
  //     unique per code (a salted scrypt) and never the code.
  //   * **SPENDING TWO DIFFERENT CODES ON TWO NODES AT ONCE LEFT ONE UNSPENT.**
  //     The set is ONE attribute holding the whole array, the entry is last
  //     writer wins, and A's write says "code 0 used, code 1 unused" while B's
  //     says the reverse. Whichever lands last RESURRECTS the other's code on
  //     the entry. A claim alone does not fix that: the claim still refuses the
  //     resurrected code, but only for its lifetime, and after that the entry
  //     is the only record and the entry is wrong.
  //
  // **THE CLAIMS ARE THE TRUTH ABOUT WHICH CODES ARE SPENT, AND THE ENTRY IS
  // MADE TO CONVERGE ON THEM.** Three places do it, and each closes a hole the
  // others leave:
  //
  //   1. **AT THE SPEND**, every code the entry still shows unused is asked
  //      about (`isClaimed`, up to nine reads in parallel) and any another node
  //      has claimed is written as spent together with this one. That alone is
  //      not enough — of two concurrent spends, the one that asked BEFORE the
  //      other claimed can be the last writer (linearise the four operations
  //      and at least one of the two sees the other, but it need not be the one
  //      whose write lands last).
  //   2. **A SPEND ON A SHARED STORE SCHEDULES A RECONCILE** a few seconds
  //      later (`RECOVERY_RECONCILE_MS`), once the other node's write has had
  //      time to arrive: it catches up with the store, re-reads the set, and
  //      writes any claimed-but-unmarked code as spent. The last write to the
  //      entry is always followed by its writer's reconcile, and a reconcile
  //      writes a superset of every claim made before it — so whichever order
  //      the commits land in, the entry ends with every spent code marked. It
  //      writes nothing if the set was REPLACED meanwhile (`generatedAt`
  //      differs): writing an old set back over a new one would be far worse
  //      than the defect it repairs.
  //   3. **A CODE REFUSED BY ITS CLAIM** — the entry said unused, a claim said
  //      spent — repairs the entry on the spot (`STS-AUTHN-0091`), which covers
  //      a node that died between its write and its reconcile.
  //
  // **WHAT IS LEFT, SAID PLAINLY**: a claim lives at most thirty days (the
  // ceiling `cluster_claims.js` puts on every claim). A code resurrected on the
  // entry by a node that wrote it and then died before its reconcile, which is
  // never presented and whose set sees no other spend for thirty days, is
  // usable once more after that. Every step above has to fail, in that order,
  // for it.
  //
  // **A CODE THAT VERIFIED AND COULD NOT BE WRITTEN KEEPS ITS CLAIM.** The door
  // refuses it (`STS-AUTHN-0093`, as before) and the claim makes sure it stays
  // spent — a code somebody was told not to use must not quietly work on the
  // next node.
  //
  // **THE SYNCHRONOUS DOOR DOES NONE OF THIS** and has no caller outside the
  // tests; see `verifyTotp()` beside it for the same note.
  // ---------------------------------------------------------------------------
  /** The claim scope a recovery code is spent under. */
  static readonly RECOVERY_SCOPE = 'authn.recovery-code';
  /** How long a spent recovery code's claim is held. */
  static readonly RECOVERY_CLAIM_TTL_MS = 30 * 24 * 60 * 60 * 1000;
  // Longer than LISTEN/NOTIFY's delivery (under a second) and the replication
  // poll's five-second backstop, so the other node's write has normally
  // arrived; the reconcile catches up explicitly as well, so this bounds the
  // wait rather than the correctness.
  /** How long to wait before converging the entry on the claims. */
  static readonly RECOVERY_RECONCILE_MS = 8000;

  private recoveryClaimOf(name, entry, realmId) {
    const { log } = this.deps;
    const { RECOVERY_SCOPE, RECOVERY_CLAIM_TTL_MS } = Credentials;
    log.debug("Entering Credentials.recoveryClaimOf().");
    log.debug("Leaving Credentials.recoveryClaimOf().");
    return { scope: RECOVERY_SCOPE, value: name + '\n' + String(entry.hash),
             ttlMs: RECOVERY_CLAIM_TTL_MS, realm: realmId };
  }

  // The indexes of codes this entry shows unused and a claim says are spent.
  private claimedButUnmarked(name, codes, realmId, except) {
    const { log, claims } = this.deps;
    log.debug("Entering Credentials.claimedButUnmarked().");
    log.debug("Leaving Credentials.claimedButUnmarked().");
    return Promise.all(codes.map((one, i) => {
      if (i === except || one.usedAt || !one.hash) {
        return Promise.resolve(false);
      }
      return claims.isClaimed(this.recoveryClaimOf(name, one, realmId))
        .catch((e) => {
          // Not claimed as far as this spend can tell. The reconcile asks
          // again, and a code a claim still guards is refused when presented
          // anyway.
          log.debug("Caught in Credentials.claimedButUnmarked(): " +
                    ((e && e.message) || e));
          return false;
        });
    })).then((flags) => {
      return flags.map((flag, i) => {
        return flag ? i : -1;
      }).filter((i) => { return i >= 0; });
    });
  }

  private sharedStore() {
    const { log, loadPersistence } = this.deps;
    log.debug("Entering Credentials.sharedStore().");
    // LAZY, for `cluster_claims.js`'s reason: this file is a leaf on the
    // require path and must not pull the store module ahead of #4a.
    const persistence = loadPersistence();
    log.debug("Leaving Credentials.sharedStore().");
    return persistence;
  }

  // Step 2 of the header: converge the entry on the claims.
  /**
   * Converges the person's entry on the recovery-code claims: marks used
   * every code another node spent.
   *
   * @param username - the person
   * @param realm - the realm
   * @param generatedAt - the set's generation time
   * @returns a promise of `{ repaired, … }`
   */
  reconcileBackupCodes(username, realm, generatedAt) {
    const { log, realms, errorCodes } = this.deps;
    log.debug("Entering Credentials.reconcileBackupCodes().");
    const name = String(username || '').trim();
    const persistence = this.sharedStore();
    log.debug("Leaving Credentials.reconcileBackupCodes().");
    return Promise.resolve().then(() => {
      return typeof persistence.syncNow === 'function' &&
        persistence.clusterStore() ? persistence.syncNow() : null;
    }).catch((e) => {
      log.debug("Caught in Credentials.reconcileBackupCodes(): " +
                ((e && e.message) || e));
      return null;
    }).then(() => {
      return realms.run(realm, () => {
        const held = this.backupCodesOf(name);
        if (!held || held.unusable ||
            (generatedAt !== undefined &&
             Number(held.generatedAt) !== Number(generatedAt))) {
          return { repaired: 0 };
        }
        return this.claimedButUnmarked(name, held.codes, realm.id, -1)
          .then((indexes) => {
            if (!indexes.length) {
              return { repaired: 0 };
            }
            const list = held.codes.map((one, i) => {
              return { hash: one.hash,
                       usedAt: indexes.indexOf(i) >= 0 ? Date.now()
                         : Number(one.usedAt || 0) };
            });
            const written = this.writeBackupCodesRecord(name, list,
              { generatedAt: held.generatedAt, lastUsedAt: held.lastUsedAt });
            if (!written.ok) {
              log.error(errorCodes.tag('STS-AUTHN-0184') + 'credentials: ' +
                        indexes.length + ' recovery code(s) of ' + name +
                        ' spent on another node could not be written as ' +
                        'spent: ' + (written.errors || []).join(' ') + ' ' +
                        'Their claims still refuse them.');
              return { repaired: 0, failed: indexes.length };
            }
            log.info('credentials: ' + indexes.length + ' recovery code(s) ' +
                     'of ' + name + ' spent on another node were written as ' +
                     'spent on the entry.');
            return { repaired: indexes.length };
          });
      });
    });
  }

  private scheduleBackupReconcile(name, realm, generatedAt) {
    const { log, errorCodes } = this.deps;
    const { RECOVERY_RECONCILE_MS } = Credentials;
    log.debug("Entering Credentials.scheduleBackupReconcile().");
    if (!this.sharedStore().clusterStore()) {
      // One process: nothing else writes this entry, so there is nothing to
      // converge.
      log.debug("Leaving Credentials.scheduleBackupReconcile(). No shared " +
                "store.");
      return;
    }
    const timer = setTimeout(() => {
      this.reconcileBackupCodes(name, realm, generatedAt).catch((e) => {
        log.error(errorCodes.tag('STS-AUTHN-0184') + 'credentials: ' +
                  'reconciling the recovery codes of ' + name + ' threw: ' +
                  ((e && e.message) || e));
      });
    }, RECOVERY_RECONCILE_MS);
    if (timer && typeof timer.unref === 'function') {
      timer.unref();
    }
    log.debug("Leaving Credentials.scheduleBackupReconcile().");
  }

  private spendBackupCode(name, held, found, realm) {
    const { log, errorCodes, claims } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.spendBackupCode().");
    const entry = held.codes[found.matchedIndex];
    log.debug("Leaving Credentials.spendBackupCode(). Claiming.");
    return claims.claim(this.recoveryClaimOf(name, entry, realm.id))
      .then((claimed) => {
        if (!claimed.ok && claimed.reason === 'used') {
          log.warn('credentials: a recovery code for ' + name + ' matched a ' +
                   'code this entry shows unused and was REFUSED: it has ' +
                   'already been spent, by another node or a request racing ' +
                   'this one. The entry is being corrected.');
          return this.reconcileBackupCodes(name, realm, held.generatedAt)
            .catch((e) => {
              log.debug("Caught in Credentials.spendBackupCode(): " +
                        ((e && e.message) || e));
              return null;
            }).then(() => {
              return coded('STS-AUTHN-0091', { ok: false, reason: 'spent',
                detail: Sentence.say('refusals.factor.backupSpent') });
            });
        }
        if (!claimed.ok) {
          log.error(errorCodes.tag('STS-AUTHN-0182') + 'credentials: a ' +
                    'recovery code for ' + name + ' matched and could not be ' +
                    'proved unspent (' + (claimed.why || claimed.reason) +
                    '), so it was refused.');
          return coded('STS-AUTHN-0182', { ok: false, reason: 'store',
            detail: Sentence.say('refusals.factor.codeUncheckedAgain') });
        }
        return this.claimedButUnmarked(name, held.codes, realm.id,
                                       found.matchedIndex)
          .then((others) => {
            const out = this.backupFinish(name, held, found, others);
            if (out.ok) {
              this.scheduleBackupReconcile(name, realm, held.generatedAt);
            }
            return out;
          });
      });
  }

  // ---------------------------------------------------------------------------
  // CLEAR THE SET. An operator's act on that person's row under `/admin/users`.
  // (This said it was the ONLY way to a second set, issued by the next second
  // factor enrolled; since 2026-09-11 a person generates a new set themselves
  // on `/portal/mfa` and nothing issues one automatically. The log line below
  // said the old thing until 2026-09-17, #70.)
  //
  // **IT CANNOT LOCK ANYBODY OUT AND SO HAS NO REFUSAL**, which is
  // `removeTotp()`'s position exactly: a recovery code is never a way in on its
  // own, so clearing the set drops the account to whatever it already had. What
  // it removes is the way BACK, which is a real change and is why every caller
  // audits it.
  // ---------------------------------------------------------------------------
  /**
   * Clears a person's recovery codes; it cannot lock anybody out.
   *
   * @param username - the person
   * @returns `{ ok: true, … }`, or a refusal
   */
  removeBackupCodes(username) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.removeBackupCodes().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.removeBackupCodes(). username=' + name);
    if (!directory || typeof directory.writeBackupCodes !== 'function') {
      log.debug('Leaving Credentials.removeBackupCodes(). No store.');
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    if (!this.backupCodesOf(name)) {
      log.debug('Leaving Credentials.removeBackupCodes(). There was none.');
      return coded('STS-AUTHN-0087', { ok: false, errors: ['No recovery ' +
          'codes have been issued for ' +
                                   name + '.'] });
    }
    try {
      directory.writeBackupCodes(name, null);
    } catch (e) {
      log.debug('Leaving Credentials.removeBackupCodes(). The write threw.');
      return coded('STS-AUTHN-0081', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    log.info('credentials: the recovery codes for ' + name + ' were cleared. ' +
             'Nothing issues a new set: they generate and confirm one ' +
             'themselves on /portal/mfa, which prompts them to while they ' +
             'hold a second factor.');
    log.debug('Leaving Credentials.removeBackupCodes(). Cleared.');
    return { ok: true, username: name };
  }

  // ===========================================================================
  // APP PASSWORDS (#101, 2026-09-22): WHERE THEY LIVE AND WHEN ONE IS ACCEPTED.
  //
  // `common/app_passwords.ts` owns what one IS — the shape, the public id, the
  // five doors a scope may name, the hash. This file owns the records on the
  // entry and the moment a presented value is accepted as one, beside the
  // password it stands in for, because "when does a password-shaped thing let
  // somebody in" must have one answer.
  //
  // **ONE JSON VALUE, SINGLE-VALUED, LIKE THE RECOVERY CODES BESIDE IT**
  // (`stsAppPassword`). A list of records, each `{ id, name, doors, hash,
  // createdAt, createdBy, lastUsedAt, lastUsedDoor }`. The HASH is scrypt
  // (`crypto.hashSecret()`, rule 3r), so the value is not secret in the way a
  // TOTP seed is — and it is still WITHHELD from every LDAP read, which is
  // `userPassword`'s treatment and the right one for a verifier.
  //
  // **LAST USE IS WRITTEN AT MOST ONCE A MINUTE PER PASSWORD.** A pooled LDAP
  // client binds on every connection it opens, and a directory write per bind
  // would be a persisted write per bind. A minute is what "last used" is read
  // to that precision anyway.
  //
  // **A VALUE THIS SERVICE CANNOT READ IS REFUSED, NOT IGNORED**: no app
  // password on that entry is accepted, and a new one is not made over it, for
  // the recovery codes' reason — reporting it as absent would write over
  // records somebody's client is still using.
  // ===========================================================================
  // ---------------------------------------------------------------------------
  // A PERSON'S IDENTITY VERIFICATIONS (#127), passed through to the directory
  // for `common/identity_assurance.js`, which owns their shape. Here because
  // this is the one module the directory hands its per-person read and write
  // pairs to; nothing here interprets the value.
  // ---------------------------------------------------------------------------
  /**
   * Reads a person's identity verifications, passed through from the
   * directory.
   *
   * @param username - the person
   * @returns the stored value, or null
   */
  readIdaVerifications(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.readIdaVerifications().');
    if (!directory || typeof directory.readIdaVerifications !== 'function') {
      log.debug('Leaving Credentials.readIdaVerifications(). No store.');
      return null;
    }
    const value = String(directory.readIdaVerifications(
      String(username || '')) || '');
    // SEALED SINCE 2026-10-01 (see writeIdaVerifications()); a value written
    // before then, or without a durable key, is the JSON as it is.
    if (crypto.isEncryptedWithKek(value)) {
      const opened = this.deps.keystore.open(value, IDA_SEAL_LABEL,
        this.openOptions(username, IDA_SEAL_LABEL));
      if (!opened) {
        log.warn(this.deps.errorCodes.tag('STS-OAUTH-0788') + 'credentials: ' +
                 'the identity verifications of ' + username + ' are sealed ' +
                 'and will not open under this process\'s key-encryption ' +
                 'key; read as none.');
      }
      log.debug('Leaving Credentials.readIdaVerifications(). Sealed.');
      return opened ? String(opened) : '';
    }
    log.debug('Leaving Credentials.readIdaVerifications().');
    return value;
  }

  /**
   * Writes a person's identity verifications through the directory.
   *
   * @param username - the person
   * @param value - the value to store
   * @returns what the directory write answered, or false with no store
   */
  writeIdaVerifications(username, value) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.writeIdaVerifications().');
    if (!directory || typeof directory.writeIdaVerifications !== 'function') {
      log.debug('Leaving Credentials.writeIdaVerifications(). No store.');
      return false;
    }
    // SEALED (2026-10-01, rcbj): the evidence carries document numbers. A
    // person's material, so under their home CELL's key where there is one,
    // as the authenticator secret is; and only under a DURABLE key — keys
    // persist, one is held, and it is not development's ephemeral one —
    // for applications.js's sealsClientSecrets() reason: a product-mode
    // realm on a development container would otherwise refuse every record
    // or seal one under a key that dies with the process.
    let stored = String(value || '');
    const keystore = this.deps.keystore;
    if (stored && keystore.persists() && keystore.sealed() &&
        !keystore.hasEphemeralKek()) {
      const sealed = keystore.seal(stored, IDA_SEAL_LABEL, 'cell',
        this.sealOptions(username, IDA_SEAL_LABEL));
      if (!sealed) {
        log.error(this.deps.errorCodes.tag('STS-OAUTH-0788') +
                  'credentials: the identity verifications of ' + username +
                  ' could not be sealed, so they were NOT written.');
        log.debug('Leaving Credentials.writeIdaVerifications(). Not sealed.');
        return false;
      }
      stored = sealed;
    }
    const written = !!directory.writeIdaVerifications(String(username || ''),
                                                      stored);
    log.debug('Leaving Credentials.writeIdaVerifications(). ' + written);
    return written;
  }

  // A person's enrolled SIOPv2 subjects (#129), for `oid4vc/siop.ts`: the
  // values as stored (null where there is no store or no entry), the whole
  // list written back, and the owner of one — each a hook the directory
  // passes in, as the identity verifications' are.
  /**
   * Reads a person's enrolled SIOPv2 subjects.
   *
   * @param username - the person
   * @returns the values as stored, or null with no store or entry
   */
  readSelfIssuedSubjects(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.readSelfIssuedSubjects().');
    if (!directory ||
        typeof directory.readSelfIssuedSubjects !== 'function') {
      log.debug('Leaving Credentials.readSelfIssuedSubjects(). No store.');
      return null;
    }
    const values = directory.readSelfIssuedSubjects(String(username || ''));
    log.debug('Leaving Credentials.readSelfIssuedSubjects().');
    return values;
  }

  /**
   * Writes a person's whole list of SIOPv2 subjects.
   *
   * @param username - the person
   * @param values - the list
   * @returns what the directory write answered, or false with no store
   */
  writeSelfIssuedSubjects(username, values) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.writeSelfIssuedSubjects().');
    if (!directory ||
        typeof directory.writeSelfIssuedSubjects !== 'function') {
      log.debug('Leaving Credentials.writeSelfIssuedSubjects(). No store.');
      return false;
    }
    const written = !!directory.writeSelfIssuedSubjects(
      String(username || ''), values);
    log.debug('Leaving Credentials.writeSelfIssuedSubjects(). ' + written);
    return written;
  }

  /**
   * Returns the owner of a SIOPv2 subject.
   *
   * @param matches - the directory's matcher for the subject
   * @returns the owner's username, or empty
   */
  selfIssuedSubjectOwner(matches) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.selfIssuedSubjectOwner().');
    if (!directory ||
        typeof directory.selfIssuedSubjectOwner !== 'function') {
      log.debug('Leaving Credentials.selfIssuedSubjectOwner(). No store.');
      return '';
    }
    const owner = String(directory.selfIssuedSubjectOwner(matches) || '');
    log.debug('Leaving Credentials.selfIssuedSubjectOwner().');
    return owner;
  }

  // A person's PUBLISHED DIDs (#1291), for `oid4vc/person_did.ts`: the
  // values as stored (null where there is no store or no entry) and the
  // whole list written back — hooks the directory passes in, as the
  // self-issued subjects' are.
  /**
   * Reads a person's published DIDs.
   *
   * @param username - the person
   * @returns the values as stored, or null with no store or entry
   */
  readPublishedDids(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.readPublishedDids().');
    if (!directory || typeof directory.readPublishedDids !== 'function') {
      log.debug('Leaving Credentials.readPublishedDids(). No store.');
      return null;
    }
    const values = directory.readPublishedDids(String(username || ''));
    log.debug('Leaving Credentials.readPublishedDids().');
    return values;
  }

  /**
   * Writes a person's whole list of published DIDs.
   *
   * @param username - the person
   * @param values - the list
   * @returns what the directory write answered, or false with no store
   */
  writePublishedDids(username, values) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.writePublishedDids().');
    if (!directory || typeof directory.writePublishedDids !== 'function') {
      log.debug('Leaving Credentials.writePublishedDids(). No store.');
      return false;
    }
    const written = !!directory.writePublishedDids(String(username || ''),
                                                   values);
    log.debug('Leaving Credentials.writePublishedDids(). ' + written);
    return written;
  }

  // THE DEVICE REGISTER (#130), for `common/devices.ts`: the directory's
  // seven hooks, each answering nothing (an empty list, false, '', null)
  // where no directory is loaded in this process — and `hasHook`, which says
  // whether the loaded directory offers one (#164 phase 3: the index).
  /**
   * Calls one of the directory's device-register hooks; answers nothing
   * where no directory is loaded in this process.
   *
   * @param operation - the hook's name, or `hasHook`
   * @param args - its arguments
   * @returns the hook's answer
   */
  deviceStore(operation: string, args: any[]): any {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.deviceStore(). ' + operation);
    if (operation === 'hasHook') {
      const offered = !!directory &&
        typeof directory[String((args || [])[0])] === 'function';
      log.debug('Leaving Credentials.deviceStore(). hasHook ' + offered);
      return offered;
    }
    const empty = (operation === 'listDeviceEntries' ||
                   operation === 'deviceEntriesOwnedBy') ? [] :
      (operation === 'personDnOf' || operation === 'applicationDnOf') ? '' :
      (operation === 'ownerOf' || operation === 'deviceEntryByIndex')
        ? null : false;
    if (!directory || typeof directory[operation] !== 'function') {
      log.debug('Leaving Credentials.deviceStore(). No store.');
      return empty;
    }
    const answer = directory[operation].apply(null, args);
    log.debug('Leaving Credentials.deviceStore().');
    return answer;
  }

  // THE OPENID FEDERATION REGISTER (#132), for `oidfed/oidfed_store.ts`: the
  // directory's three hooks over ou=oidfed, each answering nothing (an empty
  // list, false) where no directory is loaded in this process.
  /**
   * Calls one of the directory's OpenID Federation hooks over `ou=oidfed`;
   * answers nothing where no directory is loaded.
   *
   * @param operation - the hook's name
   * @param args - its arguments
   * @returns the hook's answer
   */
  oidfedStore(operation: string, args: any[]): any {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.oidfedStore(). ' + operation);
    const empty = operation === 'listOidfedEntries' ? [] : false;
    if (!directory || typeof directory[operation] !== 'function') {
      log.debug('Leaving Credentials.oidfedStore(). No store.');
      return empty;
    }
    const answer = directory[operation].apply(null, args);
    log.debug('Leaving Credentials.oidfedStore().');
    return answer;
  }

  // THE AGENT REGISTER (#3028), for `common/agents.ts`: the directory's
  // hooks over ou=agents. Each answers nothing where no directory is
  // loaded in this process. A person the register cannot see is
  // `{ kind: 'none' }`, so a missing directory is "no such person" and
  // never "this names an agent". One agent (`readAgentEntry`) is null
  // when the hook is missing, never the list. The indexed lookup
  // (`agentEntriesBySlot`) is null then too, which its caller reads as "not
  // known" and refuses on, never as "no agent holds it".
  /**
   * Calls one of the directory's agent hooks over `ou=agents`; answers
   * nothing where no directory is loaded.
   *
   * @param operation - the hook's name
   * @param args - its arguments
   * @returns the hook's answer
   */
  agentStore(operation: string, args: any[]): any {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.agentStore(). ' + operation);
    const empty = operation === 'listAgentEntries' ? [] :
      (operation === 'resolveAgentPerson' ? { kind: 'none', dn: '' } :
       (operation === 'readAgentEntry' ||
        operation === 'agentEntriesBySlot' ? null : false));
    if (!directory || typeof directory[operation] !== 'function') {
      log.debug('Leaving Credentials.agentStore(). No store.');
      return empty;
    }
    const answer = directory[operation].apply(null, args);
    log.debug('Leaving Credentials.agentStore().');
    return answer;
  }

  // THE DELEGATION REGISTER (#3028), for `common/agent_delegations.ts`:
  // the directory's hooks over ou=delegations. Each answers nothing
  // where no directory is loaded. One relationship
  // (`readDelegationEntry`) is null when the hook is missing. The
  // list is empty. A write or a delete is false.
  /**
   * Calls one of the directory's delegation hooks over
   * `ou=delegations`. Answers nothing where no directory is loaded.
   *
   * @param operation - the hook's name
   * @param args - its arguments
   * @returns the hook's answer
   */
  delegationStore(operation: string, args: any[]): any {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.delegationStore(). ' + operation);
    const empty = operation === 'listDelegationEntries' ||
      operation === 'findDelegationEntries' ? [] :
      (operation === 'readDelegationEntry' ? null :
        (operation === 'pageDelegationEntries' ?
          { entries: [], total: 0, more: false } : false));
    if (!directory || typeof directory[operation] !== 'function') {
      log.debug('Leaving Credentials.delegationStore(). No store.');
      return empty;
    }
    const answer = directory[operation].apply(null, args);
    log.debug('Leaving Credentials.delegationStore().');
    return answer;
  }

  // THE PLATFORM REGISTER (#3028), for `common/agent_platforms.ts`.
  /**
   * Calls one of the directory's hooks over `ou=agentPlatforms`. With no
   * directory loaded nothing is registered and nothing can be.
   *
   * @param operation - the hook's name
   * @param args - its arguments
   * @returns the hook's answer
   */
  agentPlatformStore(operation: string, args: any[]): any {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.agentPlatformStore(). ' + operation);
    const there = !!directory && typeof directory[operation] === 'function';
    const answer = there ? directory[operation].apply(null, args)
      : (operation === 'listAgentPlatformEntries' ? [] : false);
    log.debug('Leaving Credentials.agentPlatformStore(). ' + there);
    return answer;
  }

  // THE CLAIMS PROVIDER REGISTER AND A PERSON'S TOKENS AT EACH (#147), for
  // `oauth-oidc/claims_providers.ts`: the directory function of that name,
  // or an empty answer where no directory is loaded (`oidfedStore()`'s
  // arrangement).
  /**
   * Calls the directory's Claims Provider register function of that name;
   * answers nothing where no directory is loaded.
   *
   * @param operation - the function's name
   * @param args - its arguments
   * @returns the function's answer
   */
  claimsAggregationStore(operation: string, args: any[]): any {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.claimsAggregationStore(). ' + operation);
    const empty = operation === 'listClaimProviderEntries' ||
      operation === 'claimSourceTokenHolders' ? [] :
      (operation === 'readClaimSourceTokens' ? '' : false);
    if (!directory || typeof directory[operation] !== 'function') {
      log.debug('Leaving Credentials.claimsAggregationStore(). No store.');
      return empty;
    }
    const answer = directory[operation].apply(null, args);
    log.debug('Leaving Credentials.claimsAggregationStore().');
    return answer;
  }

  // A PERSON'S ACCOUNT IDS AT CLIENTS (#148): every `<client_id> <aud_sub>`
  // value (none where no directory is loaded), and a write of all of them.
  /**
   * Returns a person's account ids at clients, each `<client_id> <aud_sub>`.
   *
   * @param username - the person
   * @returns the values, empty where no directory is loaded
   */
  audSubsOf(username: string): string[] {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.audSubsOf().');
    const values = directory && typeof directory.readAudSubs === 'function'
      ? (directory.readAudSubs(String(username || '')) || []) : [];
    log.debug('Leaving Credentials.audSubsOf().');
    return values.map(String);
  }

  /**
   * Writes all of a person's account ids at clients.
   *
   * @param username - the person
   * @param values - every `<client_id> <aud_sub>` value
   * @returns whether it was written
   */
  writeAudSubs(username: string, values: string[]): boolean {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.writeAudSubs().');
    const written = !!(directory &&
      typeof directory.writeAudSubs === 'function' &&
      directory.writeAudSubs(String(username || ''), values || []));
    log.debug('Leaving Credentials.writeAudSubs(). ' + written);
    return written;
  }

  // A PERSON'S CIBA USER CODE (#131), for `oauth-oidc/ciba.ts`: the stored
  // hash ('' for none or no store), and the hash written ('' removes it).
  /**
   * Reads the hash of a person's CIBA user code.
   *
   * @param username - the person
   * @returns the stored hash, or empty for none or no store
   */
  readCibaUserCode(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.readCibaUserCode().');
    const value = directory && typeof directory.readCibaUserCode ===
      'function' ? String(directory.readCibaUserCode(String(username || '')) ||
                          '') : '';
    log.debug('Leaving Credentials.readCibaUserCode().');
    return value;
  }

  /**
   * Writes the hash of a person's CIBA user code; empty removes it.
   *
   * @param username - the person
   * @param value - the hash
   * @returns what the directory write answered
   */
  writeCibaUserCode(username, value) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.writeCibaUserCode().');
    const written = !!(directory && typeof directory.writeCibaUserCode ===
      'function' && directory.writeCibaUserCode(String(username || ''),
                                                String(value || '')));
    log.debug('Leaving Credentials.writeCibaUserCode(). ' + written);
    return written;
  }

  /** The attribute that holds a person's app passwords, hashed. */
  static readonly APP_PASSWORDS_ATTRIBUTE = 'stsAppPassword';
  /** How often an app password's last use is written, at most. */
  static readonly APP_PASSWORD_USE_WRITE_MS = 60 * 1000;

  private appPasswordRecords(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.appPasswordRecords().');
    const name = String(username || '').trim();
    if (!name || !directory ||
        typeof directory.readAppPasswords !== 'function') {
      log.debug('Leaving Credentials.appPasswordRecords(). No store.');
      return { ok: true, records: [], stored: false };
    }
    let raw = '';
    try {
      raw = directory.readAppPasswords(name) || '';
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0220') + 'credentials: reading ' +
                'the app passwords of ' + name + ' threw: ' +
                ((e && e.message) || e));
      log.debug('Leaving Credentials.appPasswordRecords(). It threw.');
      return { ok: false, records: [], stored: true };
    }
    if (!raw) {
      log.debug('Leaving Credentials.appPasswordRecords(). None.');
      return { ok: true, records: [], stored: true };
    }
    let parsed = null;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug('Caught in Credentials.appPasswordRecords(): ' +
                ((e && e.message) || e));
      parsed = null;
    }
    if (!parsed || !Array.isArray(parsed.passwords)) {
      log.warn(errorCodes.tag('STS-AUTHN-0220') + 'credentials: the ' +
               Credentials.APP_PASSWORDS_ATTRIBUTE + ' value on ' + name +
               ' is not what this service writes, so none of it is ' +
               'accepted and nothing is written over it.');
      log.debug('Leaving Credentials.appPasswordRecords(). Unreadable.');
      return { ok: false, records: [], stored: true };
    }
    const records = parsed.passwords.filter((one) => {
      return one && typeof one.id === 'string' && typeof one.hash === 'string';
    }).map((one) => {
      return { id: String(one.id), name: String(one.name || ''),
               doors: Array.isArray(one.doors) ? one.doors.map(String) : [],
               hash: String(one.hash),
               createdAt: Number(one.createdAt || 0),
               createdBy: String(one.createdBy || ''),
               lastUsedAt: Number(one.lastUsedAt || 0),
               lastUsedDoor: String(one.lastUsedDoor || '') };
    });
    log.debug('Leaving Credentials.appPasswordRecords(). ' + records.length +
              ' record(s).');
    return { ok: true, records: records, stored: true };
  }

  private writeAppPasswordRecords(username, records) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.writeAppPasswordRecords().');
    const name = String(username || '').trim();
    let written = false;
    try {
      written = !!directory.writeAppPasswords(name, records.length
        ? JSON.stringify({ version: 1, passwords: records }) : null);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0220') + 'credentials: writing ' +
                'the app passwords of ' + name + ' threw: ' +
                ((e && e.message) || e));
      written = false;
    }
    if (!written) {
      log.debug('Leaving Credentials.writeAppPasswordRecords(). Not written.');
      return coded('STS-AUTHN-0220', { ok: false, errors: ['The app ' +
          'passwords could not be written onto ' + name + '\'s entry.'] });
    }
    log.debug('Leaving Credentials.writeAppPasswordRecords(). ' +
              records.length + ' record(s).');
    return { ok: true };
  }

  // A record as any page, the API or an audit row may see it: NEVER the hash.
  private appPasswordView(one) {
    const { log, appPasswords } = this.deps;
    log.debug('Entering Credentials.appPasswordView().');
    log.debug('Leaving Credentials.appPasswordView().');
    return { id: one.id, name: one.name, doors: one.doors.slice(),
             doorLabels: one.doors.map((door) => {
               return appPasswords.doorLabel(door);
             }),
             createdAt: one.createdAt, createdBy: one.createdBy,
             lastUsedAt: one.lastUsedAt, lastUsedDoor: one.lastUsedDoor };
  }

  // The person's app passwords, newest first, as `appPasswordView()` draws
  // them. `unreadable` where the stored value is not this service's.
  /**
   * Returns a person's app passwords, newest first, never their hashes.
   *
   * @param username - the person
   * @returns `{ ok, unreadable, passwords }`
   */
  appPasswordsOf(username) {
    const { log } = this.deps;
    log.debug('Entering Credentials.appPasswordsOf().');
    const held = this.appPasswordRecords(username);
    const list = held.records.slice().sort((a, b) => {
      return b.createdAt - a.createdAt;
    }).map((one) => this.appPasswordView(one));
    log.debug('Leaving Credentials.appPasswordsOf(). ' + list.length + '.');
    return { ok: held.ok, unreadable: !held.ok, passwords: list };
  }

  // ---------------------------------------------------------------------------
  // MAKING ONE. Answers the password ONCE, printed, in `password`; nothing
  // anywhere can produce it again. `spec`: `{ name, doors, createdBy }`.
  // ---------------------------------------------------------------------------
  /**
   * Makes an app password, answering it once in `password`.
   *
   * @param username - the person
   * @param spec - `name`, `doors` and `createdBy`
   * @returns the created app password with `password`, or a refusal
   */
  createAppPassword(username, spec?) {
    const { log, appPasswords } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.createAppPassword().');
    const name = String(username || '').trim();
    const asked = spec || {};
    if (!directory || typeof directory.writeAppPasswords !== 'function') {
      log.debug('Leaving Credentials.createAppPassword(). No store.');
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    if (!name || !this.entryExists(name)) {
      log.debug('Leaving Credentials.createAppPassword(). Nobody.');
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" in this realm\'s directory.'] });
    }
    if (!this.isPersonEntry(name)) {
      log.debug('Leaving Credentials.createAppPassword(). Not a person.');
      return coded('STS-AUTHN-0221', { ok: false, errors: ['"' + name +
          '" is not a person in this realm\'s directory. An app password ' +
          'is a person\'s; an application uses its own client ' +
          'credentials.'] });
    }
    const live = appPasswords.settings();
    if (!live.enabled) {
      log.debug('Leaving Credentials.createAppPassword(). Turned off.');
      return coded('STS-AUTHN-0218', { ok: false, errors: ['App passwords ' +
          'are turned off in this realm (appPasswords.enabled). One ' +
          'already made goes on working.'] });
    }
    const label = appPasswords.nameOf(asked.name);
    if (!label) {
      log.debug('Leaving Credentials.createAppPassword(). Bad name.');
      return coded('STS-AUTHN-0215', { ok: false, errors: ['Give the app ' +
          'password a name of at most ' + appPasswords.MAX_NAME +
          ' characters, saying which client it is for.'] });
    }
    const scope = appPasswords.scopeOf(asked.doors);
    if (!scope.ok) {
      log.debug('Leaving Credentials.createAppPassword(). Bad scope.');
      return coded('STS-AUTHN-0216', { ok: false, errors: [(scope.bad.length
        ? 'There is no door called ' + scope.bad.join(', ') + '. '
        : 'Choose at least one door. ') + 'An app password is scoped to ' +
        'one or more of: ' + appPasswords.DOOR_IDS.join(', ') + '.'] });
    }
    const held = this.appPasswordRecords(name);
    if (!held.ok) {
      log.debug('Leaving Credentials.createAppPassword(). Unreadable.');
      return coded('STS-AUTHN-0220', { ok: false, errors: ['The app ' +
          'passwords already on this entry cannot be read, so none is ' +
          'made over them. An administrator can see what is stored on the ' +
          'directory page.'] });
    }
    if (held.records.some((one) => { return one.name === label; })) {
      log.debug('Leaving Credentials.createAppPassword(). Duplicate name.');
      return coded('STS-AUTHN-0215', { ok: false, errors: ['There is ' +
          'already an app password called "' + label + '". Revoke it, or ' +
          'give this one another name.'] });
    }
    if (held.records.length >= live.maxPerPerson) {
      log.debug('Leaving Credentials.createAppPassword(). At the cap.');
      return coded('STS-AUTHN-0217', { ok: false, errors: [name + ' ' +
          'already holds ' + held.records.length + ' app passwords, which ' +
          'is the most one person may (appPasswords.maxPerPerson). Revoke ' +
          'one first.'] });
    }
    const made = appPasswords.generate(held.records.map((one) => one.id));
    const record = { id: made.id, name: label, doors: scope.doors,
                     hash: appPasswords.hash(made.password),
                     createdAt: Date.now(),
                     createdBy: String(asked.createdBy || name),
                     lastUsedAt: 0, lastUsedDoor: '' };
    const written = this.writeAppPasswordRecords(name,
      held.records.concat([record]));
    if (!written.ok) {
      log.debug('Leaving Credentials.createAppPassword(). Not written.');
      return written;
    }
    log.info('credentials: an app password "' + label + '" (' + made.id +
             ') was made for ' + name + ' by ' + record.createdBy +
             ', scoped to ' + scope.doors.join(', ') + '. It was shown once.');
    log.debug('Leaving Credentials.createAppPassword(). Made.');
    return Object.assign({ ok: true, username: name,
                           password: made.printed },
                         this.appPasswordView(record));
  }

  // Revoking one, by its id. Answers what went — never its hash.
  /**
   * Revokes one of a person's app passwords by its id.
   *
   * @param username - the person
   * @param id - the app password's id
   * @returns `{ ok: true, username, revoked }`, or a refusal
   */
  revokeAppPassword(username, id) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.revokeAppPassword().');
    const name = String(username || '').trim();
    const wanted = String(id || '').trim().toUpperCase();
    if (!directory || typeof directory.writeAppPasswords !== 'function') {
      log.debug('Leaving Credentials.revokeAppPassword(). No store.');
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    const held = this.appPasswordRecords(name);
    if (!held.ok) {
      log.debug('Leaving Credentials.revokeAppPassword(). Unreadable.');
      return coded('STS-AUTHN-0220', { ok: false, errors: ['The app ' +
          'passwords on this entry cannot be read.'] });
    }
    const going = held.records.filter((one) => one.id === wanted)[0];
    if (!wanted || !going) {
      log.debug('Leaving Credentials.revokeAppPassword(). No such one.');
      return coded('STS-AUTHN-0219', { ok: false, errors: [name + ' holds ' +
          'no app password with the id "' + wanted + '".'] });
    }
    const written = this.writeAppPasswordRecords(name,
      held.records.filter((one) => one.id !== wanted));
    if (!written.ok) {
      log.debug('Leaving Credentials.revokeAppPassword(). Not written.');
      return written;
    }
    log.info('credentials: the app password "' + going.name + '" (' +
             going.id + ') of ' + name + ' was revoked.');
    log.debug('Leaving Credentials.revokeAppPassword(). Revoked.');
    return { ok: true, username: name, revoked: this.appPasswordView(going) };
  }

  // WHICH OF THE FIVE PASSWORD-ONLY DOORS REFUSE THIS PERSON'S OWN PASSWORD,
  // the question `secondFactorRefusal()` answers per request, asked of the
  // whole table at once for the pages that say it: `/portal/app-passwords`,
  // `/portal/mfa`, the person's /admin/users page and `/admin-api`. One
  // function, so a page cannot promise a door the verifier then refuses.
  /**
   * Says which of the five password-only doors refuse this person's own
   * password, for the pages that say so.
   *
   * @param username - the person
   * @returns `{ secondFactor, holds, … }` with the doors each way
   */
  passwordOnlyDoors(username) {
    const { log, mode, appPasswords } = this.deps;
    log.debug('Entering Credentials.passwordOnlyDoors().');
    const name = String(username || '').trim();
    const person = !!name && this.isPersonEntry(name);
    // Any key, where the realm lets a key be a second factor (#1135).
    const holds = person &&
      (this.keyUses(this.keysOf(name).length).mfa > 0 || !!this.totpOf(name));
    const requirement = person ? this.mfaRequirementFor(name)
      : { required: false, byUser: false, byRealm: false };
    const secondFactor = holds || requirement.required;
    const applies = secondFactor &&
      !mode.acceptsPasswordAloneFromSecondFactorAccounts();
    const alone = appPasswords.passwordAloneDoors();
    const refused = applies ? appPasswords.DOOR_IDS.filter((door) => {
      return alone.indexOf(door) < 0;
    }) : [];
    log.debug('Leaving Credentials.passwordOnlyDoors(). refused=' +
              refused.join(','));
    return { secondFactor: secondFactor, holds: holds,
             requirement: requirement, applies: applies, alone: alone,
             refused: refused,
             accepted: appPasswords.DOOR_IDS.filter((door) => {
               return refused.indexOf(door) < 0;
             }) };
  }

  // WHICH RECORD A PRESENTED VALUE WOULD BE, or null — and null for almost
  // every password there is, because the shape and the id are asked first and
  // cost nothing. Only where the verification got as far as a NAME: the
  // reserved refusal, a disabled account and development mode have already
  // answered, and an app password does not change any of them.
  private appPasswordCandidate(ready, password) {
    const { log, appPasswords } = this.deps;
    log.debug('Entering Credentials.appPasswordCandidate().');
    const settled = ready && ready.done &&
      ['no-credential', 'unreadable-credential'].indexOf(ready.done.reason) < 0;
    if (!ready || !ready.name || settled) {
      log.debug('Leaving Credentials.appPasswordCandidate(). Not asked.');
      return null;
    }
    const id = appPasswords.idOf(password);
    if (!id) {
      log.debug('Leaving Credentials.appPasswordCandidate(). Not the shape.');
      return null;
    }
    const held = this.appPasswordRecords(ready.name);
    const record = held.ok
      ? held.records.filter((one) => one.id === id)[0] : null;
    log.debug('Leaving Credentials.appPasswordCandidate(). ' +
              (record ? 'One to check.' : 'None by that id.'));
    return record ? { record: record, hash: record.hash } : null;
  }

  // The answer once a candidate's hash was checked. Null where it did not
  // match, so the presented value is tried as the password — an ordinary
  // password that happens to look like one is still a password.
  private appPasswordAnswer(ready, candidate, matched, opts) {
    const { log, appPasswords } = this.deps;
    const coded = this.coded.bind(this);
    log.debug('Entering Credentials.appPasswordAnswer().');
    if (!matched) {
      log.debug('Leaving Credentials.appPasswordAnswer(). No match.');
      return null;
    }
    const record = candidate.record;
    const door = String((opts && opts.door) || '');
    const via = (opts && opts.via) || 'unstated';
    if (!appPasswords.isDoor(door) || record.doors.indexOf(door) < 0) {
      // NEVER AT A BROWSER SIGN-IN: the sign-in screen passes no door, so it
      // lands here. A browser can do the second factor, and a credential
      // that skips it has no business there.
      log.info('credentials: ' + ready.name + ' presented the app password ' +
               '"' + record.name + '" (' + record.id + ') at ' + via +
               (door ? ', and it is scoped to ' + record.doors.join(', ') +
                       ' only'
                     : ', which accepts no app password at all') +
               '. Refused as a wrong password is.');
      log.debug('Leaving Credentials.appPasswordAnswer(). Out of scope.');
      return coded('STS-AUTHN-0214', { ok: false,
        reason: 'app-password-out-of-scope',
        detail: 'an app password was presented where it is not accepted' });
    }
    this.noteAppPasswordUsed(ready.name, record.id, door);
    log.info('credentials: ' + ready.name + ' authenticated with the app ' +
             'password "' + record.name + '" (' + record.id + ') at ' + via +
             '.');
    log.debug('Leaving Credentials.appPasswordAnswer(). Accepted.');
    return { ok: true, reason: 'app-password',
             appPassword: { id: record.id, name: record.name,
                            doors: record.doors.slice() },
             detail: 'an app password ("' + record.name + '", ' + record.id +
                     ') scoped to this door matched — one factor' };
  }

  // Last use, at most once a minute per password (see the header). A write
  // that fails is logged and the acceptance stands: when it was last used is
  // a report, not a credential.
  private noteAppPasswordUsed(name, id, door) {
    const { log } = this.deps;
    log.debug('Entering Credentials.noteAppPasswordUsed().');
    const held = this.appPasswordRecords(name);
    const now = Date.now();
    const record = held.ok ? held.records.filter((one) => one.id === id)[0]
      : null;
    if (!record || (now - record.lastUsedAt <
                    Credentials.APP_PASSWORD_USE_WRITE_MS &&
                    record.lastUsedDoor === door)) {
      log.debug('Leaving Credentials.noteAppPasswordUsed(). Not written.');
      return;
    }
    record.lastUsedAt = now;
    record.lastUsedDoor = door;
    const written = this.writeAppPasswordRecords(name, held.records);
    log.debug('Leaving Credentials.noteAppPasswordUsed(). written=' +
              !!written.ok);
  }

  // ---------------------------------------------------------------------------
  // HOW CAN THIS PERSON SIGN IN? The question the sign-in screen, the
  // activation flow and the portal all ask, answered once.
  //
  // `usable` is the whole of it: a person with no password and no PRIMARY key
  // cannot authenticate, however many `mfa` keys they hold. That combination is
  // reachable — enrol a key as a second factor, then remove the password — and
  // it is exactly the lockout `removeKey()` above refuses to create.
  //
  // **THERE ARE TWO SECOND FACTORS SINCE 2026-09-10 AND `usable` DID NOT
  // CHANGE**, which is the property to check first if this is ever reworked: an
  // authenticator app can never be a primary credential (see the TOTP section
  // above), so it cannot make an unusable account usable and it cannot be the
  // thing whose removal locks somebody out.
  //
  // **WHAT DID CHANGE IS `mfaRequired`**, which is now "does this person hold
  // EITHER kind of second factor". The sign-in screen reads it, so enrolling an
  // authenticator is what makes a password alone stop being enough — the whole
  // meaning of *a user configured to use it*.
  // ---------------------------------------------------------------------------
  // THE EMAILED FACTOR'S STATUS (#64), or an empty one where the module is
  // not loaded — a test of this module alone, which holds no mail channel.
  private mailFactorOf(name) {
    const { log } = this.deps;
    log.debug("Entering Credentials.mailFactorOf().");
    let out = { held: '', optedIn: '', why: 'unavailable', verified: false };
    try {
      const status = require('./mail_factor').status(name);
      out = { held: status.usable ? status.kind : '',
              optedIn: status.optedIn, why: status.why,
              verified: status.verified };
    } catch (e) {
      log.debug("Caught in Credentials.mailFactorOf(): " +
                ((e && e.message) || e));
      // Not held, which is the direction that asks for nothing that cannot
      // arrive.
    }
    log.debug("Leaving Credentials.mailFactorOf().");
    return out;
  }

  // WHAT A PERSON'S KEYS COUNT AS (#1135): a key has no role, so each one
  // the person holds counts as a way IN where the realm lets a key sign
  // somebody in on its own, and as a SECOND FACTOR where it lets a key be
  // one — `webauthnPolicy.useAllowed()`, the same question the sign-in asks.
  // `primaryKeys` and `mfaKeys` keep their names on the facts they always
  // fed (`usable`, `mfaRequired`, `secondFactor`), and are now the same keys
  // counted twice, or once, or not at all, as the realm decides.
  /**
   * Counts a person's keys by the uses this realm accepts for a key.
   *
   * @param held - how many keys the person holds
   * @returns `{ primary, mfa }`: the keys usable passwordless, and as a
   *   second factor
   */
  private keyUses(held: number): { primary: number; mfa: number } {
    const { log, webauthnPolicy } = this.deps;
    log.debug('Entering Credentials.keyUses().');
    const n = held > 0 ? held : 0;
    const out = {
      primary: n && webauthnPolicy.useAllowed('primary').ok ? n : 0,
      mfa: n && webauthnPolicy.useAllowed('mfa').ok ? n : 0
    };
    log.debug('Leaving Credentials.keyUses(). primary=' + out.primary +
              ', mfa=' + out.mfa);
    return out;
  }

  /**
   * Returns what a person holds to sign in with: password, keys by use, the
   * authenticator app and recovery codes.
   *
   * @param username - the person
   * @param [opts] - `withoutRecoveryCodes` skips both recovery-code reads
   *   (#786). The census asks for that: no tile reports them, and it
   *   throws `recoveryAdvised` away
   * @returns `{ username, password, primaryKeys, mfaKeys, keys, totp, … }`
   */
  mechanismsFor(username, opts?) {
    const { log, backupCodes } = this.deps;
    log.debug("Entering Credentials.mechanismsFor().");
    const name = String(username || '').trim();
    const keys = this.keysOf(name);
    const password = this.hasPassword(name);
    const uses = this.keyUses(keys.length);
    // THE ENROLMENT WITHOUT ITS SECRET (#352): nothing below reads the
    // secret, only whether it opens, and `totpStatusOf()` remembers that per
    // sealed text rather than unsealing on every call — this is asked for
    // every row a users page shows.
    const authenticator = this.totpStatusOf(name);
    // An enrolment this process cannot READ is not an enrolment it can ignore:
    // it still means this person configured two factors, and reporting it as
    // absent would sign them in with one. `verifyTotp()` refuses it by name.
    const totpEnrolled = !!authenticator;
    // THE HOTP TOKEN (#1955 P4), reported the same three ways, and beside it
    // `oneTimeCode`: what the sign-in's code step asks for is either.
    const token = this.hotpStatusOf(name);
    const hotpEnrolled = !!token;
    const yubi = this.yubiStatusOf(name);
    const yubiEnrolled = !!yubi;
    const oneTimeCode = totpEnrolled || hotpEnrolled || yubiEnrolled;
    // THE EMAILED SECOND FACTOR (#64), HELD only while it is usable: opted
    // in, allowed by the realm's authentication policy, mail working and the
    // address verified (`common/mail_factor.ts` argues why). Asked lazily —
    // that module reaches the mail channel, which requires the directory.
    const mailFactor = this.mailFactorOf(name);
    // Not read for a caller that counts and filters a list (#786): no tile
    // and no filter reads a recovery code, and on a large directory each
    // read was another store round trip per person. `recoveryAdvised`
    // reads the same attribute again (`backupCodesOf()`), and the census
    // throws that flag away (`factsOf()`), so it is left false rather
    // than computed.
    const skipRecovery = !!(opts && opts.withoutRecoveryCodes);
    log.debug("Leaving Credentials.mechanismsFor().");
    return {
      username: name,
      password: password,
      primaryKeys: uses.primary,
      mfaKeys: uses.mfa,
      keys: keys,
      // The authenticator app, reported as three separate facts because they
      // lead to three different sentences on a page: enrolled, when, and
      // whether this process can actually check it.
      totp: totpEnrolled,
      totpUsable: totpEnrolled && !authenticator.unusable,
      totpDetail: totpEnrolled
        ? { enrolledAt: authenticator.enrolledAt || 0,
            lastUsedAt: authenticator.lastUsedAt || 0,
            algorithm: authenticator.algorithm || '',
            digits: authenticator.digits || 0,
            period: authenticator.period || 0,
            sealed: !!authenticator.sealed,
            unusable: !!authenticator.unusable,
            why: authenticator.why || '' }
        : null,
      hotp: hotpEnrolled,
      hotpUsable: hotpEnrolled && !token.unusable,
      hotpDetail: hotpEnrolled
        ? { enrolledAt: token.enrolledAt || 0,
            lastUsedAt: token.lastUsedAt || 0,
            digits: token.digits || 0, counter: token.counter || 0,
            sealed: !!token.sealed, unusable: !!token.unusable,
            why: token.why || '', source: token.source || 'enrolled',
            token: token.token || '', serial: token.serial || '',
            vendor: token.vendor || '', model: token.model || '' }
        : null,
      yubi: yubiEnrolled,
      yubiUsable: yubiEnrolled && !yubi.unusable,
      yubiDetail: yubiEnrolled
        ? { enrolledAt: yubi.enrolledAt || 0,
            lastUsedAt: yubi.lastUsedAt || 0,
            publicId: yubi.publicId || '',
            source: yubi.source || 'enrolled',
            serial: yubi.serial || '',
            sealed: !!yubi.sealed, unusable: !!yubi.unusable,
            why: yubi.why || '' }
        : null,
      oneTimeCode: oneTimeCode,
      // Can they get in at all? UNCHANGED, and see the header: a second factor
      // has never been a way in on its own and an authenticator app is not one
      // either.
      usable: password || uses.primary > 0,
      // THE RECOVERY CODES (2026-09-10), reported as a STATUS OBJECT and never
      // as the codes themselves. `backupCodeStatus()` is what fills it and its
      // header argues the split: one function answers *how many are left* and a
      // different one answers *what are they*, so a page that wanted the first
      // cannot render the second by accident.
      //
      // **IT IS NOT PART OF `mfaRequired` AND MUST NEVER BECOME SO.** A
      // recovery code is what somebody falls back to when they cannot produce
      // the factor they are configured for; a person holding nothing but a set
      // of codes is not a person configured for two factors, and treating them
      // as one would ask for a second factor at a sign-in they have no way to
      // complete.
      //
      // **THE SET IS NO LONGER ISSUED BY AN ENROLMENT EITHER (2026-09-11).** It
      // is generated when the person asks to see one and stored — hashed — only
      // once they confirm they have kept it. `recoveryAdvised` below is what
      // replaced the automatic issue.
      // Skipped with `recoveryAdvised` when `skipRecovery` is set, above.
      backupCodes: skipRecovery ? null : this.backupCodeStatus(name),
      // Is a second factor required of them? A person holding an `mfa` key or
      // an enrolled authenticator is saying their password alone is not enough,
      // so the sign-in screen demands it as well — which is what makes the flag
      // mean anything. **The recovery codes are deliberately not on this line**
      // — see the field above.
      mfaRequired: uses.mfa > 0 || oneTimeCode || !!mailFactor.held,
      // The emailed factor (#64): `held` is `code`, `link` or '', and the
      // rest says why it is not held where it is opted into.
      mailFactor: mailFactor,
      // WHICH ONE, since there are two and the screen has to ask for the right
      // thing. A person holding both is asked for the SECURITY KEY, because it
      // is the stronger of the two and the ceremony is the one that is bound to
      // this origin; the code is what they fall back to when they are at a
      // machine with no authenticator attached, and `authn.js` draws that link.
      // The emailed factor comes LAST (#64): it is the weakest of the three
      // (NIST SP 800-63B-4 section 3.1.3.1), so a person holding another is
      // asked for that, and offered the email as a way round it.
      // `totp` is the one-time code step, whichever kind answers it.
      secondFactor: uses.mfa > 0 ? 'webauthn' :
                    (oneTimeCode ? 'totp' :
                     (mailFactor.held ? 'email-' + mailFactor.held : '')),
      // Has this person finished setting themselves up? What product mode asks
      // before it will let an activation link be spent, and what the sign-in
      // screen asks before it refuses somebody with nothing. **An authenticator
      // app is deliberately NOT enough to count as activated**, for `usable`'s
      // reason: an account whose only credential is a second factor is an
      // account nobody can sign in to.
      activated: password || keys.length > 0,
      // ---------------------------------------------------------------------
      // SHOULD THIS PERSON BE TOLD TO GENERATE A SET? (2026-09-11)
      //
      // **THIS IS WHAT REPLACED THE AUTOMATIC ISSUE, AND IT IS WEAKER ON
      // PURPOSE-IN-THE-KNOWLEDGE-THAT-IT-IS.** A set used to be created as a
      // side effect of enrolling a second factor, which protected exactly the
      // population that never thinks to ask. Hashing made that impossible — a
      // hash can only be made while the code is in the clear — so what is left
      // is to ASK, everywhere it is true, and to keep asking.
      //
      // It is true of somebody who HAS a second factor and holds no usable set.
      // Not of somebody with no second factor at all: recovery codes stand in
      // for a factor, so prompting a password-only account would be offering a
      // way back from a door they have not walked through.
      //
      // **A LEGACY SET COUNTS AS HAVING ONE.** It still works, its owner may be
      // holding it on paper, and telling them to replace it would be this
      // service inventing urgency about a credential that is fine.
      // A KEY IS A SECOND FACTOR ONLY BESIDE A PASSWORD (#1135), as
      // `addKey()`'s advice reads it: a passwordless person's keys are their
      // way in, with no second step for a code to stand in for.
      // False, unread, when the caller asked not to read recovery codes
      // (#786): the census does not report this flag.
      recoveryAdvised: skipRecovery ? false :
                       (backupCodes.offered() &&
                        ((uses.mfa > 0 && password) || oneTimeCode) &&
                        !this.backupCodesOf(name)),
      // IS A SECOND FACTOR REQUIRED OF THEM (2026-09-13), whether or not they
      // hold one — by an administrator on their entry, or by the realm. It is
      // NOT `mfaRequired` above, which is what they HOLD: somebody required to
      // use a second factor who has none is exactly who the sign-in screen asks
      // to enrol one.
      mfaRequirement: this.mfaRequirementFor(name),
      // A password reset link outstanding, as an expiry and never as a token.
      passwordResetLink: this.passwordResetPending(name),
      // WHETHER THE ACCOUNT IS DISABLED (2026-09-17) — `accountDisabled()`.
      disabled: this.accountDisabled(name)
    };
  }

  // ===========================================================================
  // ENROLLING A SECURITY KEY, IN TWO STEPS (2026-09-10).
  //
  // **THIS IS THE DOOR THAT DID NOT EXIST, AND ITS ABSENCE IS WHY NOBODY COULD
  // HOLD A BACKUP KEY.** Until today the only WebAuthn enrolment in this
  // service was the sign-in screen's checkbox, which is enrol-on-first-use and
  // is deliberately reserved for people who hold NO second factor yet — because
  // enrolment there for somebody who already holds one is the bypass
  // `authn/CLAUDE.md` argues at length: register your own authenticator, be
  // signed in claiming two factors, never meet the one the account is
  // configured for.
  //
  // So there was exactly one key per person and no way to add another. A lost
  // YubiKey meant an operator clearing the enrolment, which is a support queue
  // — and the whole reason WebAuthn has a credential id, a multi-valued
  // attribute here and a `maxKeysPerPerson` setting is that **several keys per
  // person is the ordinary case**: one at the desk, one in a drawer.
  //
  // ---------------------------------------------------------------------------
  // TWO STEPS, AND THE FIRST WRITES NOTHING — the shape the RFC 6238 pair above
  // already has, for the same reason.
  //
  // `beginKeyEnrolment()` mints a CHALLENGE and holds it in a pending record
  // (persisted since 2026-09-14 — see `pendingKeys`); `confirmKeyEnrolment()`
  // takes what the browser produced, verifies it against that challenge, and
  // only then writes the key. A challenge on somebody's entry would be nothing
  // at all — it is the ceremony that produces the credential — so unlike the
  // TOTP secret there is no half-state to be locked out by. What the two steps
  // buy here is the CHALLENGE BINDING itself: a registration is only worth
  // anything if the challenge it signed over is one this service minted, for
  // this person, recently.
  //
  // ---------------------------------------------------------------------------
  // `excludeCredentials` IS THE PART THAT MAKES A BACKUP KEY MEAN SOMETHING.
  //
  // WebAuthn's own mechanism for *do not enrol this authenticator twice*: the
  // keys the person already holds go out with the options, and a conforming
  // authenticator that recognises one of them REFUSES rather than creating a
  // second credential. Without it the commonest mistake — pressing Add and
  // touching the key already plugged in — produces a second credential on the
  // same device, which is a backup that is lost with the original.
  //
  // **IT IS THE BROWSER THAT ENFORCES IT AND THIS SERVICE CHECKS ANYWAY.** The
  // list is a request like every other ceremony option, so
  // `confirmKeyEnrolment()` refuses a credential id already on the entry — one
  // authenticator, one row, however the ceremony was driven.
  //
  // ---------------------------------------------------------------------------
  // THE ROLE IS CHOSEN AT THE START AND CARRIED, never read back off the
  // answer.
  //
  // Same rule the sign-in screen's ceremony follows: the POST at the other end
  // is the browser's RESULT and nothing in it says what was asked for. A role
  // taken from the returned body would be a caller deciding whether their own
  // credential is a way IN or a second factor.
  // ===========================================================================


  // Long enough to find the key in a drawer, short enough that an abandoned
  // ceremony is not sitting in memory. It rides the SAME setting the
  // authenticator app's unconfirmed enrolment does, because they are the same
  // question asked about two mechanisms and two settings would be two answers
  // to it.
  private keyEnrolmentTtlMs() {
    const { log, config } = this.deps;
    log.debug("Entering Credentials.keyEnrolmentTtlMs().");
    log.debug("Leaving Credentials.keyEnrolmentTtlMs().");
    return Math.max(1, Number(config.value('totp.enrolmentTtlMinutes') || 10)) *
           60 * 1000;
  }

  private sweepPendingKeys() {
    const { log } = this.deps;
    log.debug("Entering Credentials.sweepPendingKeys().");
    const now = Date.now();
    pendingKeys.forEach((value, key) => {
      if (!value || value.expires < now) {
        pendingKeys.delete(key);
      }
    });
    log.debug("Leaving Credentials.sweepPendingKeys().");
  }

  // ---------------------------------------------------------------------------
  // STEP ONE: MINT A CHALLENGE AND SAY WHAT THE CEREMONY WILL BE.
  //
  // It REFUSES here rather than at the end wherever it can — the mechanism
  // being off, no use of a key allowed, the cap reached, the person not
  // existing in product mode — because a person who has touched their key and then been
  // told the realm does not allow it has spent a ceremony on a refusal that was
  // knowable before it started. `addKey()` makes the same checks at the end and
  // that is not duplication: this one is a COURTESY and that one is the
  // enforcement, and the enforcement has to be at the write.
  // ---------------------------------------------------------------------------
  /**
   * Mints a WebAuthn registration challenge and says what the ceremony will
   * be, refusing anything knowable before the person touches their key.
   *
   * @param username - the person
   * @param opts - `kind`, `lane` (#643:
   *   `classical` by default, or `pqc`), and `classicalOnly` (#944: the
   *   classical retry of a registration that failed on the device)
   * @returns `{ ok: true, enrolmentId, challenge, … }`, or a refusal
   */
  beginKeyEnrolment(username, opts?) {
    const { log, mode, webauthnPolicy, errorCodes,
      crypto } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.beginKeyEnrolment().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.beginKeyEnrolment(). username=' + name);
    const options = opts || {};
    // NO ROLE IS ASKED (#1135): whether a key may be enrolled at all.
    const allowed = webauthnPolicy.enrolmentAllowed();
    if (!allowed.ok) {
      log.debug('Leaving Credentials.beginKeyEnrolment(). No key may be ' +
                'enrolled here.');
      return coded(errorCodes.codeOf(allowed) || 'STS-AUTHN-0044',
                   { ok: false, errors: [allowed.why] });
    }
    // THE LANE (#643), chosen now and carried to the finish: `classical`
    // where none is named, which is every enrolment while the switch is off.
    // Refused here as a courtesy and again at the write (`addKey()`). While
    // the passkey policy requires a post-quantum passkey at registration
    // and both lanes are on (#718), `enrolmentLane()` answers the
    // post-quantum lane for a classical choice or none: it is the only one
    // whose key the policy would take, and the page offered no other.
    // THE PERSON'S PASSKEY POLICY (#535) where the door selected none, as
    // `addKey()` selects it, so the lane is the one the write will hold.
    if (!this.deps.passkeyPolicy.hasSelection()) {
      this.deps.passkeyPolicy.select(name, '');
    }
    let lane = webauthnPolicy.enrolmentLane(String(options.lane || ''));
    // THE CLASSICAL RETRY (#944), refused here — not only on the page that
    // offers it — where the realm forbids a classical passkey (pqcOnly, or
    // a post-quantum passkey required at registration): STS-AUTHN-0420.
    // Allowed, it is carried on the pending record, so the finish holds the
    // credential to the retry's list, and it is made in the primary lane
    // while both lanes are on.
    const classicalOnly = options.classicalOnly === true;
    if (classicalOnly) {
      const retryAllowed = webauthnPolicy.classicalRetryRefusal();
      if (!retryAllowed.ok) {
        log.debug('Leaving Credentials.beginKeyEnrolment(). The classical ' +
                  'retry is refused here.');
        return coded(errorCodes.codeOf(retryAllowed) || 'STS-AUTHN-0420',
                     { ok: false, reason: 'algorithms',
                       errors: [retryAllowed.why] });
      }
      lane = webauthnPolicy.classicalRetryLane(lane);
    }
    // A CLIENT KNOWN NOT TO MAKE AN ML-DSA PASSKEY (#1112): the person's
    // profile's `clientRules`, or a client this realm learned, arms the
    // enrolment as the classical retry from the start — never where a
    // classical passkey is not allowed (`offerFor()` asks the retry's own
    // refusal) nor in the post-quantum lane. Carried on the pending record
    // with what the ceremony row records.
    let clientRule: { narrowed: boolean; record: string } | null = null;
    if (!classicalOnly) {
      const decided = passkeyClients.offerFor({ lane: lane });
      clientRule = decided.record
        ? { narrowed: decided.narrowed, record: decided.record } : null;
    }
    const offerClassical = classicalOnly ||
                           !!(clientRule && clientRule.narrowed);
    const laneAllowed = webauthnPolicy.laneRefusal(lane);
    if (!laneAllowed.ok) {
      log.debug('Leaving Credentials.beginKeyEnrolment(). The lane is not ' +
                'offered here.');
      return coded(errorCodes.codeOf(laneAllowed) || 'STS-AUTHN-0351',
                   { ok: false, reason: 'lane', errors: [laneAllowed.why] });
    }
    if (!directory || typeof directory.writeWebauthn !== 'function') {
      log.debug("Leaving Credentials.beginKeyEnrolment().");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed, so a security key ' +
                                   'cannot be enrolled.'] });
    }
    // PRODUCT MODE REFUSES TO ENROL FOR SOMEBODY WHO DOES NOT EXIST, which is
    // `addKey()`'s own refusal made early — see the header.
    // `entryExists()` for the same reason (2026-09-18): the check this used,
    // `hasAnyEntry()` (removed), read the key store, which answers an array
    // for a name nobody created, so this refusal never refused.
    if (!mode.autoCreates() && !this.entryExists(name)) {
      log.debug("Leaving Credentials.beginKeyEnrolment().");
      return coded('STS-AUTHN-0024', { ok: false, errors: ['This service is ' +
                                   'in product mode, where a security key ' +
                                   'can only be enrolled for somebody who ' +
                                   'already exists.'] });
    }
    const held = this.keysOf(name);
    const cap = webauthnPolicy.settings().maxKeysPerPerson;
    if (held.length >= cap) {
      log.debug("Leaving Credentials.beginKeyEnrolment().");
      return coded('STS-AUTHN-0067', { ok: false,
               errors: ['You already hold ' + held.length + ' security ' +
                        'key(s), which is the most this service allows. ' +
                        'Remove one first.'] });
    }
    this.sweepPendingKeys();
    // WHICH KIND OF AUTHENTICATOR WAS ASKED FOR (2026-09-26): `passkey` or
    // `security-key` since #470 — which of `/portal/keys`' two calls to
    // action was pressed — carried to the finish so the
    // armed ceremony asks for what was chosen. A kind the policy does not
    // offer is dropped rather than refused — `webauthn.authenticatorAttachment`
    // decides the ceremony either way (`creationOptions()`), so it is a
    // preference and never a way round the setting.
    const kind = webauthnPolicy.authenticatorKinds()
      .indexOf(String(options.kind || '')) >= 0 ? String(options.kind) : '';
    const record = {
      // Random bytes from this service's own crypto module (#453), as
      // `issueActivation()` below draws them.
      id: crypto.randomBytes(24).toString('base64url'),
      username: name,
      challenge: crypto.randomBytes(32).toString('base64url'),
      kind: kind,
      lane: lane,
      // The classical retry (#944): the algorithms less ML-DSA — asked for,
      // or armed by a client rule (#1112).
      classicalOnly: offerClassical,
      clientRule: clientRule,
      // WHAT THIS CEREMONY OFFERS (#940), under the person's passkey
      // profile as selected above: the finish holds the credential to it as
      // well as to what is offered then (`heldToOffer()`), so neither a
      // client nor a profile changed in between widens it.
      offered: webauthnPolicy.algorithmIds(lane, offerClassical),
      // NO LABEL (#470): the key takes its provider's or its group's name, and
      // the page asks for a nickname once it is registered.
      label: '',
      // THE PERSON'S USER HANDLE (#474), minted and stored now if they hold
      // none: the page creates the credential under it and the row records
      // it. Their entry exists (product refused above otherwise); where it
      // does not, in development, a fresh handle is used and adopted at the
      // write. THE LANE'S HANDLE since #643: the post-quantum lane's own, so
      // its credential does not replace the classical one on the device.
      userHandle: this.userHandleOf(name, { mint: true, lane: lane }) ||
                  this.newUserHandle(),
      // EVERY key they hold IN THIS LANE (#643): the point is
      // *this authenticator is already registered here*, which is a fact about
      // the device rather than about what the credential is for — and, since
      // the lanes, about the handle it was registered under: a device holding
      // this person's classical passkey is exactly where their post-quantum
      // one may go. With the switch off every key is classical (a key with no
      // lane is), so the list is every key, as it always was.
      exclude: held.filter((one) => {
        return Credentials.keyLane(one) === lane;
      }).map((one) => { return one.credentialId; }),
      // WHEN THESE OPTIONS WERE ISSUED (#1108): the ceremony row's
      // `durationMs` is measured from it at the finish.
      issuedAt: Date.now(),
      expires: Date.now() + this.keyEnrolmentTtlMs()
    };
    pendingKeys.set(name.toLowerCase(), record);
    log.info('credentials: ' + name + ' started enrolling a ' +
             'passkey' + (kind ? ' (' + kind + ')' : '') +
             (lane !== 'primary' ? ' in the ' + lane + ' lane' : '') + '. ' +
             record.exclude.length +
             ' authenticator(s) already enrolled are excluded.');
    log.debug('Leaving Credentials.beginKeyEnrolment(). Challenge minted ' +
              'and held.');
    return { ok: true, enrolmentId: record.id, challenge: record.challenge,
             kind: kind, lane: lane, classicalOnly: classicalOnly,
             // What a client rule did to the offer (#1112), or null.
             clientRule: clientRule,
             exclude: record.exclude.slice(),
             userHandle: record.userHandle,
             expiresAt: new Date(record.expires).toISOString() };
  }

  /**
   * Returns the pending security key enrolment, if any.
   *
   * @param username - the person
   * @returns the pending enrolment, or null
   */
  pendingKeyEnrolmentFor(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingKeyEnrolmentFor().");
    this.sweepPendingKeys();
    const held = pendingKeys.get(String(username || '').trim().toLowerCase());
    log.debug("Leaving Credentials.pendingKeyEnrolmentFor().");
    return held || null;
  }

  // A DELETED PERSON'S CEREMONIES GO WITH THEM (2026-11-16, rcbj's rule on
  // #1612). The pending authenticator-app secret and the pending security-key
  // challenge are keyed by the NAME, so a person made again under it inside
  // their lifetime (`authn.pendingTtlS`, minutes) could finish the deleted
  // one's enrolment — a secret, or a key bound to the deleted entry's user
  // handle, written onto the new entry. The directory's one person delete
  // (`removePersonEntry()`) calls this. Two keys, and the administrators'
  // ceremonies (`pendingAdminKeys`, keyed by both names) walked for either
  // name: that store holds only ceremonies begun in the last few minutes,
  // which `sweepPendingAdminKeys()` walks on every read already, so the
  // cost is theirs and not the directory's. A re-homing keeps them.
  /**
   * Forgets every enrolment pending for a deleted person: the authenticator
   * app, their security key, and an administrator's ceremony for them or by
   * them.
   *
   * @param username - the deleted person's name
   * @returns how many were pending
   */
  forgetPending(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.forgetPending().");
    const name = String(username || '').trim().toLowerCase();
    if (!name) {
      log.debug("Leaving Credentials.forgetPending(). Nobody named.");
      return 0;
    }
    let gone = 0;
    [pendingTotp, pendingKeys].forEach(function (store) {
      if (store.has(name)) {
        gone += 1;
      }
      store.delete(name);
    });
    const admin: string[] = [];
    pendingAdminKeys.forEach(function (value, key) {
      const parts = String(key).split('\n');
      if (parts[0] === name || parts[1] === name) {
        admin.push(String(key));
      }
    });
    admin.forEach(function (key) {
      pendingAdminKeys.delete(key);
    });
    gone += admin.length;
    log.debug("Leaving Credentials.forgetPending(). " + gone);
    return gone;
  }

  /**
   * Forgets a pending security key enrolment.
   *
   * @param username - the person
   */
  abandonKeyEnrolment(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.abandonKeyEnrolment().");
    pendingKeys.delete(String(username || '').trim().toLowerCase());
    log.debug("Leaving Credentials.abandonKeyEnrolment().");
  }

  // ---------------------------------------------------------------------------
  // STEP TWO: VERIFY WHAT THE BROWSER PRODUCED, AND ONLY THEN WRITE IT.
  //
  // The caller passes the ORIGIN and the RP ID because only it knows what the
  // browser was talking to — a realm's base URL carries a path and an origin
  // never does, which is the mistake `authn/authn.ts`'s `originOf()` exists to
  // stop being made twice.
  // ---------------------------------------------------------------------------
  // **IT ANSWERS A PROMISE SINCE 2026-09-14**: the write claims the credential
  // id across nodes first (`addKeyClaimed()`). Every refusal before the write
  // is the same object it was, resolved.
  /**
   * Verifies what the browser produced for a pending enrolment and only then
   * writes the key, claiming its credential id across the cluster.
   *
   * @param username - the person
   * @param enrolmentId - the pending enrolment's id
   * @param credential - what the browser posted
   * @param opts - `origin` and `rpId`, what the browser was talking to,
   *   and `door` (#943), `portal` or `activation`, and `application`
   *   (#1108), for the ceremony's row
   * @returns a promise of `addKey()`'s answer, or a refusal
   */
  confirmKeyEnrolment(username, enrolmentId, credential, opts?) {
    const { log } = this.deps;
    log.debug("Entering Credentials.confirmKeyEnrolment().");
    // THE CEREMONY'S ROW (#943), however it ends: the pending enrolment is
    // read FIRST, because a completed one is dropped — its lane is what the
    // credential's algorithm was held to (`expectedAlgorithms`).
    const name = String(username || '').trim();
    const held = this.pendingKeyEnrolmentFor(name) || null;
    const door = (opts || {}).door === 'activation' ? 'activation' : 'portal';
    const note = (answer, threw?) => {
      log.debug("Entering confirmKeyEnrolment() note().");
      const key = answer && answer.ok ? this.keysOf(name).filter(
        function (one) {
          return String(one.credentialId) ===
                 String(answer.credentialId || '');
        })[0] || null : null;
      webauthnCeremonies.record({
        ceremony: 'registration', door: door, username: name,
        lane: webauthnPolicy.laneOf(held && held.lane) || 'primary',
        outcome: answer && answer.ok ? 'success' : 'refused',
        errorCode: answer && answer.ok ? ''
          : String(this.deps.errorCodes.codeOf(answer) ||
                   (threw ? 'STS-AUTHN-0027' : '')),
        // THE OFFER AS IT WAS ARMED (#940's `offered`), so a retry's or a
        // client rule's narrower list (#1112) is the one recorded.
        offered: held && Array.isArray(held.offered) && held.offered.length
          ? held.offered
          : this.deps.webauthnPolicy.algorithmIds(
            webauthnPolicy.laneOf(held && held.lane) || 'primary'),
        algorithm: key ? Credentials.keyAlgorithm(key).name : '',
        posted: credential, attestation: key ? key.attestation : null,
        narrowed: held && held.clientRule
          ? String(held.clientRule.record || '') : '',
        // (#1108) No application at `/portal/keys` or an activation link.
        application: String((opts || {}).application || ''),
        issuedAt: held ? Number(held.issuedAt) || 0 : 0 });
      log.debug("Leaving confirmKeyEnrolment() note().");
    };
    log.debug("Leaving Credentials.confirmKeyEnrolment().");
    return Promise.resolve().then(() => {
      return this.checkKeyEnrolment(username, enrolmentId, credential, opts);
    }).then(function (answer) {
      note(answer);
      return answer;
    }, function (e) {
      note(null, true);
      throw e;
    });
  }

  private checkKeyEnrolment(username, enrolmentId, credential, opts) {
    const { log } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.checkKeyEnrolment().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.checkKeyEnrolment(). username=' + name);
    const options = opts || {};
    const held = this.pendingKeyEnrolmentFor(name);
    if (!held) {
      log.debug('Leaving Credentials.checkKeyEnrolment(). Nothing pending.');
      return coded('STS-AUTHN-0075', { ok: false, reason: 'expired',
               errors: ['That enrolment has expired. Start again.'] });
    }
    // THE ID IS CHECKED, so that a ceremony begun in one tab cannot be finished
    // with the challenge of another. It is the same rule the sign-in screen's
    // `mfa_id` follows.
    // AN UPGRADE IN PROGRESS (#939) IS NOT AN ENROLMENT: it is finished
    // through `confirmKeyUpgrade()`, whose write replaces or annotates the
    // classical key. Finished here it would add a key without the proof of
    // possession the upgrade's first step asks for.
    if (held.upgrade) {
      log.debug('Leaving Credentials.checkKeyEnrolment(). An upgrade, not ' +
                'an enrolment.');
      return coded('STS-AUTHN-0456', { ok: false, reason: 'mismatch',
               errors: ['A passkey upgrade is in progress, not a new ' +
                        'passkey. Finish or cancel the upgrade.'] });
    }
    if (String(enrolmentId || '') !== held.id) {
      log.debug('Leaving Credentials.checkKeyEnrolment(). A different ' +
                'enrolment.');
      return coded('STS-AUTHN-0094', { ok: false, reason: 'mismatch',
               errors: ['That enrolment is not the one in progress. Start ' +
                        'again.'] });
    }
    log.debug('Leaving Credentials.checkKeyEnrolment(). Verifying the ' +
              'registration.');
    return this.verifyKeyRegistration(name, held, credential, options,
      (stored) => {
        return this.keyEnrolmentWritten(name, held, stored);
      });
  }

  // ---------------------------------------------------------------------------
  // THE VERIFICATION BOTH REGISTRATION CEREMONIES SHARE (#945): the person's
  // own (`checkKeyEnrolment()`, above) and an administrator's on their behalf
  // (`checkAdminKeyEnrolment()`, below). Everything from the browser's answer
  // to the write is ONE copy, so an administrator's enrolment is verified
  // exactly as self-enrolment is — the challenge, the origin and RP ID, user
  // verification, the algorithms the lane offered (#643, #944), the
  // exclusion, the attestation statement (#105) and its algorithms (#941),
  // and then `addKeyClaimed()` and so `addKey()`, the one writer, where the
  // passkey policy and the issuance policy decide (#536, #718). `held` is the
  // pending record either door minted; `written` turns the claimed write's
  // answer into the door's.
  // ---------------------------------------------------------------------------
  private verifyKeyRegistration(name, held, credential, options, written) {
    const { log, webauthnPolicy, webauthnVerifier } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.verifyKeyRegistration().");
    if (!credential || !credential.response ||
        !credential.response.attestationObject) {
      // The browser reports one error for a declined prompt, a missing
      // authenticator and a timeout, so what arrives is given back as given
      // rather than guessed at.
      const said = credential && credential.error
        ? credential.error + ': ' + (credential.message || '')
        : 'the browser sent no credential';
      log.debug('Leaving Credentials.verifyKeyRegistration(). No credential.');
      return coded('STS-AUTHN-0022',
                   { ok: false, reason: 'browser', errors: [said] });
    }

    // THE PERSON'S PASSKEY PROFILE (#940) where the door selected none, as
    // the begin selected it, so the list now is read under the profile the
    // ceremony was armed under.
    if (!this.deps.passkeyPolicy.hasSelection()) {
      this.deps.passkeyPolicy.select(name, '');
    }
    let verdict;
    try {
      verdict = webauthnVerifier.verifyRegistration({
        attestationObject: credential.response.attestationObject,
        clientDataJSON: credential.response.clientDataJSON,
        expectedChallenge: held.challenge,
        expectedOrigin: String(options.origin || ''),
        expectedRpId: String(options.rpId || ''),
        requireUserVerification: webauthnPolicy.requireUserVerification(),
        // WebAuthn Level 3 section 7.1: the credential's alg must be one of
        // the pubKeyCredParams this realm offered (#105) — IN THE LANE THE
        // ENROLMENT WAS BEGUN IN (#643), so an ML-DSA key answering the
        // primary lane, or a classical key the post-quantum one, is refused
        // as an algorithm that was not offered (STS-AUTHN-0228).
        // The classical retry's list where it was begun as one (#944).
        // And no wider than what the begin offered under the person's
        // passkey profile (#940), whatever the browser posted.
        expectedAlgorithms: webauthnPolicy.heldToOffer(
          webauthnPolicy.algorithmIds(held.lane, held.classicalOnly === true),
          held.offered)
      });
    } catch (e) {
      log.debug('Leaving Credentials.verifyKeyRegistration(). Verification ' +
                'threw.');
      return coded('STS-AUTHN-0027', { ok: false, reason: 'invalid',
               errors: ['The registration could not be checked: ' +
                        e.message] });
    }
    if (!verdict.ok) {
      log.info('credentials: a security key enrolment for ' + name +
               ' did not verify; failed: ' +
               (verdict.failed || []).join('; '));
      log.debug('Leaving Credentials.verifyKeyRegistration(). It did not ' +
                'verify.');
      return coded(webauthnPolicy.failureCodeFor(verdict),
                   { ok: false, reason: 'invalid',
               // WHAT FAILED, SAID AS FAILED (2026-11-14, found by #444's
               // D12): a check is named for what must hold, so a bare list
               // read "did not verify — credential algorithm was offered"
               // where it meant the algorithm was NOT offered.
               errors: ['The registration did not verify; this check ' +
                        'failed: ' + (verdict.failed || []).join('; ') +
                        '.'] });
    }

    // **THE EXCLUSION, CHECKED HERE AS WELL AS REQUESTED.**
    // `excludeCredentials` is a request to the browser like every other
    // ceremony option; this is what makes one authenticator one row whatever
    // drove the ceremony. It is refused as a DUPLICATE rather than written as a
    // second key, because two rows for one device is a backup that is lost with
    // the original.
    if (held.exclude.indexOf(String(verdict.credentialId)) >= 0) {
      log.info('credentials: ' + name + ' presented an authenticator that is ' +
               'already enrolled. Refused as a duplicate.');
      log.debug('Leaving Credentials.verifyKeyRegistration(). Already ' +
                'enrolled.');
      return coded('STS-AUTHN-0095', { ok: false, reason: 'duplicate',
               errors: ['That authenticator is already enrolled. Use a ' +
                        'DIFFERENT one — a backup on the same device is lost ' +
                        'with the original.'] });
    }

    // THE ATTESTATION STATEMENT (#105), the same library the sign-in screen
    // asks, and then THROUGH THE CLAIM (2026-09-14), which is why this
    // function answers a promise now — see `addKeyClaimed()`. A refused
    // statement is refused like a ceremony that did not verify, and the
    // pending enrolment is kept, as for a refused write below.
    log.debug('Leaving Credentials.verifyKeyRegistration(). Verifying the ' +
              'attestation, then writing through the claim.');
    return this.deps.webauthnAttestation.assess(verdict).then((attested) => {
      if (!attested.ok) {
        log.info('credentials: a security key enrolment for ' + name +
                 ' was refused on its attestation — ' + attested.why);
        return coded(this.deps.errorCodes.codeOf(attested) ||
                     'STS-AUTHN-0241',
                     { ok: false, reason: 'attestation',
                       errors: [attested.why] });
      }
      return Credentials.keyProviderFor(verdict.aaguid,
        attested.attestation).then((named) => {
      return this.addKeyClaimed(name,
        Credentials.registeredKey(verdict, credential, attested, named,
                                  held)).then((stored) => {
        // THE DOOR'S EPILOGUE (#964), not keyEnrolmentWritten here: an
        // administrator's enrolment must keep the person's pending record
        // and answer lane and enrolledBy. Self-enrolment passes that
        // function; the administrator's door passes its own.
        return written(stored);
      });
      });
    });
  }

  // WHAT A VERIFIED REGISTRATION HANDS THE ONE WRITER, `addKey()`: the
  // verifier's verdict, the browser's reports, the attestation's record and
  // the provider's name, and what the pending record carried. One builder
  // for the enrolment's finish and the upgrade's (#939), so the two write
  // the same row for the same ceremony.
  private static registeredKey(verdict, credential, attested, named,
                               held): Record<string, any> {
    helpers.log.debug("Entering Credentials.registeredKey().");
    helpers.log.debug("Leaving Credentials.registeredKey().");
    return {
      provider: named.provider,
      providerSource: named.providerSource,
      credentialId: verdict.credentialId,
      publicKeyJwk: verdict.publicKeyJwk,
      signCount: verdict.signCount,
      label: held.label || undefined,
      attachment: credential.authenticatorAttachment || null,
      userVerified: !!(verdict.flags && verdict.flags.uv),
      aaguid: verdict.aaguid || null,
      algorithm: verdict.algorithm || null,
      coseAlg: verdict.coseAlg || null,
      attestation: attested.attestation,
      // #470: what the passkey pages group and describe the key by.
      backupEligible: !!(verdict.flags && verdict.flags.be),
      backupState: !!(verdict.flags && verdict.flags.bs),
      transports: Credentials.transportsOf(credential),
      discoverable: Credentials.discoverableOf(credential),
      // CTAP 2.1's minPinLength, as the key reported it (#529).
      minPinLength: Credentials.reportedMinPinLength(verdict),
      // And its credProtect level (#1955 P7), null for none reported.
      credProtect: Credentials.reportedCredProtect(verdict),
      // The handle the page created it under (#474), and its lane (#643),
      // both off the pending record.
      userHandle: held.userHandle,
      lane: webauthnPolicy.laneOf(held.lane) || 'primary',
      // WHO ENROLLED IT, where an administrator did (#945): off the pending
      // record that door minted, never off the browser's answer.
      enrolledBy: held.enrolledBy || undefined
    };
  }

  // The end of `confirmKeyEnrolment()`, once the claimed write has answered.
  private keyEnrolmentWritten(name, held, stored) {
    const { log, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.keyEnrolmentWritten().");
    if (!stored.ok) {
      // NOT ABANDONED. The ceremony was good and the write was refused — the
      // cap reached in another tab, passkeys turned off while they were
      // touching the key — so the pending record stays and the page can say
      // what happened without making them start over for a reason that may have
      // gone away.
      log.debug('Leaving Credentials.keyEnrolmentWritten(). The store ' +
                'refused it.');
      return coded(errorCodes.codeOf(stored) || 'STS-AUTHN-0068',
                   { ok: false, reason: 'refused', errors: stored.errors });
    }
    this.abandonKeyEnrolment(name);
    log.info('credentials: ' + name + ' enrolled a passkey' +
             (held.lane === 'pqc' ? ' in the pqc lane' : '') +
             '. They now hold ' + this.keysOf(name).length + '.');
    log.debug('Leaving Credentials.keyEnrolmentWritten(). Enrolled.');
    return { ok: true, username: name,
             credentialId: stored.credentialId,
             held: this.keysOf(name).length };
  }

  // ===========================================================================
  // UPGRADING A CLASSICAL PASSKEY TO AN ML-DSA ONE (#939, 2026-10-23; rule
  // 3ct).
  //
  // A person with a classical passkey and an authenticator that can make an
  // ML-DSA one could register a second passkey (two rows for one device) or
  // remove the classical one and register again (locked out if the new
  // registration fails after the removal). The upgrade is three steps on
  // the ONE pending record an enrolment uses (`pendingKeys`, persisted and
  // per realm, so a ceremony begun on one node is finished on another), with
  // `upgrade` on it — so beginning an ordinary enrolment drops an upgrade in
  // progress and the reverse, and `checkKeyEnrolment()` refuses to finish an
  // upgrade as an enrolment (STS-AUTHN-0456):
  //
  //   1. `beginKeyUpgrade()` refuses whatever it can know before a ceremony
  //      (`keyUpgradeRefusal()`, and the issuance policy asked with the
  //      `upgrade` fact group), and mints an ASSERTION challenge bound to
  //      this upgrade and this one credential.
  //   2. `proveKeyUpgrade()` verifies an assertion BY THAT CREDENTIAL over
  //      that challenge — proof of possession, fresh, and spent across the
  //      cluster like a sign-in's (`spendAssertion()`: the challenge claimed
  //      once, the counter advanced) — and only then mints the REGISTRATION
  //      challenge, with an exclude list that leaves the classical
  //      credential out so the same authenticator may answer.
  //   3. `confirmKeyUpgrade()` verifies the registration against ML-DSA
  //      only (`webauthnPolicy.upgradeAlgorithmIds()`, section 7.1's
  //      offered-algorithm check), its attestation as any registration's,
  //      and hands the key to `addKeyClaimed()` with `upgrade`, whose ONE
  //      write of the whole set replaces the classical row (`replace`) or
  //      marks it with its successor and appends the new one
  //      (`alongside`). Every registration rule applies — the passkey
  //      policy's post-quantum and attestation-algorithm rows (#718, #941)
  //      among them — and the classical row is touched by nothing before
  //      that write, so any refusal leaves it as it was.
  //
  // **THE DEVICE IS NOT THIS SERVICE'S TO PROTECT, AND IT IS SAID**: in
  // place, the registration is made under the primary lane's user handle,
  // so an authenticator replaces the classical credential it holds as soon
  // as it makes the new one — before this service has seen the answer. A
  // write refused after that (the cap reached in another tab, a policy row
  // changed mid-ceremony) leaves the classical row here and no classical
  // credential on that device; the person signs in with another passkey or
  // another way, and upgrades again. Every check that can be made before
  // the ceremony is made before it for that reason. A key registered before
  // #474 has no minted handle, and its upgrade is made under the one the
  // person holds now, which a device keeps beside the old credential.
  //
  // **NO SESSION ENDS**: the classical key that signed sessions in is
  // replaced by its own holder, who just proved possession of it — #722's
  // removal ends sessions so that somebody removing a key they do not
  // recognise signs out whoever enrolled it, and nobody here is a stranger
  // to the key.
  // ===========================================================================

  /**
   * The upgrade history one stored key carries (#939), or null: on a key
   * that IS an upgrade, when, from which algorithm and credential, and
   * what the write did; on a classical key upgraded beside it, which key
   * succeeded it and when.
   *
   * @param key - the stored WebAuthn key
   * @returns `{ upgradedAt, mode, previousAlgorithm, previousCredentialId,
   *   upgradedTo }`, or null for a key no upgrade touched
   */
  static keyUpgradeHistory(key: any): { upgradedAt: number; mode: string;
                                        previousAlgorithm: string;
                                        previousCredentialId: string;
                                        upgradedTo: string } | null {
    helpers.log.debug("Entering Credentials.keyUpgradeHistory().");
    const k = key || {};
    if (!k.upgradedAt && !k.upgradedTo && !k.previousCredentialId) {
      helpers.log.debug("Leaving Credentials.keyUpgradeHistory(). None.");
      return null;
    }
    const out = {
      upgradedAt: Number(k.upgradedAt) || 0,
      mode: k.previousCredentialId
        ? (k.upgradeMode === 'alongside' ? 'alongside' : 'replace') : '',
      previousAlgorithm: String(k.previousAlgorithm || ''),
      previousCredentialId: String(k.previousCredentialId || ''),
      upgradedTo: String(k.upgradedTo || '') };
    helpers.log.debug("Leaving Credentials.keyUpgradeHistory().");
    return out;
  }

  /**
   * Decides whether one of a person's keys may be upgraded to an ML-DSA
   * one (#939), by everything knowable without the issuance policy: the
   * realm offers it, the key is theirs and classical, it has no
   * post-quantum successor still held, a key may still be enrolled,
   * and — beside it — the cap leaves room.
   *
   * @param username - the person
   * @param key - one of their stored keys, or null for an id that named
   *   none of theirs
   * @param mode - `replace` or `alongside` where the caller names it
   *   (#1100); the lanes' `upgradeMode()` otherwise
   * @returns `{ ok: true }`, or a refusal carrying its code
   */
  keyUpgradeRefusal(username, key, mode?) {
    const { log, webauthnPolicy, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.keyUpgradeRefusal().");
    const realm = webauthnPolicy.upgradeRefusal();
    if (!realm.ok) {
      log.debug("Leaving Credentials.keyUpgradeRefusal(). Not offered.");
      return coded(errorCodes.codeOf(realm) || 'STS-AUTHN-0450',
                   { ok: false, reason: 'upgrade', errors: [realm.why] });
    }
    if (!key) {
      log.debug("Leaving Credentials.keyUpgradeRefusal(). Not theirs.");
      return coded('STS-AUTHN-0451', { ok: false, reason: 'upgrade',
               errors: [Sentence.say('refusals.passkey.upgradeNotTheirs',
                 { name: String(username || '') })] });
    }
    if (Credentials.keyAlgorithm(key).postQuantum) {
      log.debug("Leaving Credentials.keyUpgradeRefusal(). Already " +
                "post-quantum.");
      return coded('STS-AUTHN-0452', { ok: false, reason: 'upgrade',
               errors: [Sentence.say('refusals.passkey.upgradeAlreadyPq',
                 { algorithm: String(Credentials.keyAlgorithm(key).name) })]
             });
    }
    const held = this.keysOf(username);
    if (key.upgradedTo && held.some(function (one) {
      return String(one.credentialId) === String(key.upgradedTo);
    })) {
      log.debug("Leaving Credentials.keyUpgradeRefusal(). Upgraded " +
                "already.");
      return coded('STS-AUTHN-0453', { ok: false, reason: 'upgrade',
               errors: [Sentence.say('refusals.passkey.upgradeDone')] });
    }
    const enrolment = webauthnPolicy.enrolmentAllowed();
    if (!enrolment.ok) {
      log.debug("Leaving Credentials.keyUpgradeRefusal(). No key may be " +
                "allowed.");
      return coded(errorCodes.codeOf(enrolment) || 'STS-AUTHN-0044',
                   { ok: false, reason: 'upgrade', errors: [enrolment.why] });
    }
    if ((mode || webauthnPolicy.upgradeMode()) === 'alongside' &&
        held.length >= webauthnPolicy.settings().maxKeysPerPerson) {
      log.debug("Leaving Credentials.keyUpgradeRefusal(). At the cap.");
      return coded('STS-AUTHN-0067', { ok: false, reason: 'upgrade',
               errors: [Sentence.say('refusals.passkey.upgradeAtCap',
                 { count: held.length })] });
    }
    log.debug("Leaving Credentials.keyUpgradeRefusal(). Allowed.");
    return { ok: true };
  }

  /**
   * The person's keys an upgrade may be begun for (#939), by
   * `keyUpgradeRefusal()`.
   *
   * @param username - the person
   * @returns the stored keys, possibly none
   */
  upgradableKeysOf(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.upgradableKeysOf().");
    const out = this.keysOf(username).filter((one) => {
      return this.keyUpgradeRefusal(username, one).ok;
    });
    log.debug("Leaving Credentials.upgradableKeysOf(). " + out.length);
    return out;
  }

  /**
   * The upgrade in progress (#939), if the pending record is one.
   *
   * @param username - the person
   * @returns the pending record, or null
   */
  pendingKeyUpgradeFor(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingKeyUpgradeFor().");
    const held = this.pendingKeyEnrolmentFor(username);
    log.debug("Leaving Credentials.pendingKeyUpgradeFor().");
    return held && held.upgrade ? held : null;
  }

  /**
   * Begins the upgrade of one of a person's classical passkeys to an
   * ML-DSA one (#939): refuses what it can before any ceremony and mints
   * the assertion challenge the classical key proves possession over.
   *
   * @param username - the person
   * @param credentialId - the classical passkey's credential id, looked up
   *   among this person's keys
   * @param opts - `mode`: `replace` or `alongside` to name what the write
   *   does (#1100); the lanes decide where it is left out
   * @returns `{ ok: true, upgradeId, challenge, credentialId, mode, lane,
   *   expiresAt }`, or a refusal
   */
  beginKeyUpgrade(username, credentialId, opts?) {
    const { log, webauthnPolicy, crypto } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.beginKeyUpgrade().");
    const name = String(username || '').trim();
    if (!this.deps.passkeyPolicy.hasSelection()) {
      this.deps.passkeyPolicy.select(name, '');
    }
    const directory = this.directory;
    if (!directory || typeof directory.replaceWebauthn !== 'function') {
      log.debug("Leaving Credentials.beginKeyUpgrade(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: [Sentence.say(
                   'refusals.passkey.upgradeNoStore')] });
    }
    const key = this.keysOf(name).filter(function (one) {
      return String(one.credentialId) === String(credentialId || '');
    })[0] || null;
    // THE MODE A CALLER NAMES (#1100): the post-login activity asks for
    // `replace` — the ML-DSA passkey in the classical one's place, under its
    // handle, on its authenticator — whatever the lanes; otherwise the
    // lanes decide (`upgradeMode()`), as they always did.
    const mode = opts && (opts.mode === 'replace' ||
                          opts.mode === 'alongside')
      ? String(opts.mode) : webauthnPolicy.upgradeMode();
    const refused = this.keyUpgradeRefusal(name, key, mode);
    if (!refused.ok) {
      log.debug("Leaving Credentials.beginKeyUpgrade(). Refused.");
      return refused;
    }
    const previousAlgorithm = Credentials.keyAlgorithm(key).name;
    // THE ISSUANCE POLICY, ASKED BEFORE ANY CEREMONY with what is known
    // now: that this is an upgrade, what it does and from which
    // algorithm. No built-in rule refuses on it; a realm's own rule that
    // forbids upgrades is met here rather than after two ceremonies. The
    // new key's own facts are asked at the write, as any registration's.
    const policy = this.deps.passkeyPolicy.refusalFor('registration',
      { username: name, upgrade: { mode: mode,
                                   previousAlgorithm: previousAlgorithm } });
    if (policy) {
      log.debug("Leaving Credentials.beginKeyUpgrade(). The policy " +
                "refused it.");
      return coded(policy.code, { ok: false, reason: 'upgrade',
                                  errors: [policy.why] });
    }
    this.sweepPendingKeys();
    const record = {
      id: crypto.randomBytes(24).toString('base64url'),
      username: name,
      // THE PROOF'S CHALLENGE, an assertion's, replaced by the
      // registration's once the proof is in.
      challenge: crypto.randomBytes(32).toString('base64url'),
      // The kind of authenticator the classical key is on, so the
      // registration asks for the same kind (`creationOptions()`).
      kind: Credentials.keyGroup(key) === 'security-key' ? 'security-key'
                                                         : 'passkey',
      lane: mode === 'alongside' ? 'pqc' : 'primary',
      classicalOnly: false,
      // ITS NAME, which the upgraded key keeps.
      label: String(Credentials.keyName(key) || '').slice(0, 60),
      userHandle: '',
      exclude: [],
      upgrade: { credentialId: String(key.credentialId), mode: mode,
                 phase: 'proof', previousAlgorithm: previousAlgorithm,
                 provenAt: 0 },
      // When the proof's options were issued (#1108); the registration's
      // are `upgrade.provenAt`.
      issuedAt: Date.now(),
      expires: Date.now() + this.keyEnrolmentTtlMs()
    };
    pendingKeys.set(name.toLowerCase(), record);
    log.info('credentials: ' + name + ' began upgrading a ' +
             previousAlgorithm + ' passkey to a post-quantum one (' + mode +
             ').');
    log.debug("Leaving Credentials.beginKeyUpgrade(). The proof's " +
              "challenge is minted and held.");
    return { ok: true, upgradeId: record.id, challenge: record.challenge,
             credentialId: record.upgrade.credentialId, mode: mode,
             lane: record.lane,
             previousAlgorithm: previousAlgorithm,
             expiresAt: new Date(record.expires).toISOString() };
  }

  // The pending upgrade a step answers, or the refusal that says why
  // there is none to answer: nothing pending (0425), another one (0425),
  // or the step out of order (0427).
  private upgradeInHand(name, upgradeId, phase) {
    const { log } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.upgradeInHand(). " + phase);
    const held = this.pendingKeyEnrolmentFor(name);
    if (!held || !held.upgrade || String(upgradeId || '') !== held.id) {
      log.debug("Leaving Credentials.upgradeInHand(). None in progress.");
      return { held: null, refused: coded('STS-AUTHN-0454',
        { ok: false, reason: 'expired',
          errors: [Sentence.say('refusals.passkey.upgradeNotInProgress')] }) };
    }
    if (held.upgrade.phase !== phase) {
      log.debug("Leaving Credentials.upgradeInHand(). Out of order.");
      return { held: null, refused: coded('STS-AUTHN-0456',
        { ok: false, reason: 'mismatch',
          errors: [phase === 'proof'
            ? Sentence.say('refusals.passkey.upgradeProofDone')
            : Sentence.say('refusals.passkey.upgradeProofFirst')] }) };
    }
    log.debug("Leaving Credentials.upgradeInHand().");
    return { held: held, refused: null };
  }

  /**
   * The upgrade's proof of possession (#939): verifies an assertion by the
   * classical passkey over the challenge `beginKeyUpgrade()` minted,
   * spends it across the cluster, and mints the registration's challenge.
   * A refused proof drops the upgrade; the passkey is unchanged.
   *
   * @param username - the person
   * @param upgradeId - the upgrade in progress
   * @param assertion - what the browser posted
   * @param opts - `origin` and `rpId`, what the browser was talking to
   * @returns a promise of `{ ok: true, challenge, userHandle, exclude,
   *   lane }`, or a refusal
   */
  proveKeyUpgrade(username, upgradeId, assertion, opts?) {
    const { log, webauthnPolicy, webauthnVerifier, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.proveKeyUpgrade().");
    const name = String(username || '').trim();
    const options = opts || {};
    const inHand = this.upgradeInHand(name, upgradeId, 'proof');
    if (!inHand.held) {
      log.debug("Leaving Credentials.proveKeyUpgrade(). Nothing to prove.");
      return Promise.resolve(inHand.refused);
    }
    const held = inHand.held;
    const key = this.keysOf(name).filter(function (one) {
      return String(one.credentialId) === String(held.upgrade.credentialId);
    })[0] || null;
    // THE CEREMONY'S ROW (#943), however it ends: an assertion at the
    // upgrade's door, by the key being upgraded.
    const note = (answer, algorithm?) => {
      log.debug("Entering proveKeyUpgrade() note().");
      webauthnCeremonies.record({
        ceremony: 'assertion', door: 'upgrade', username: name,
        lane: key ? Credentials.keyLane(key) : 'primary',
        outcome: answer && answer.ok ? 'success' : 'refused',
        errorCode: answer && answer.ok ? ''
          : String(errorCodes.codeOf(answer) || ''),
        offered: key ? [Credentials.keyAlgorithm(key).name] : [],
        algorithm: String(algorithm || ''), posted: assertion,
        application: String(options.application || ''),
        issuedAt: Number(held.issuedAt) || 0 });
      log.debug("Leaving proveKeyUpgrade() note().");
      return answer;
    };
    const dropped = (code, why) => {
      log.debug("Entering proveKeyUpgrade() dropped().");
      this.abandonKeyEnrolment(name);
      log.debug("Leaving proveKeyUpgrade() dropped().");
      return note(coded(code, { ok: false, reason: 'proof', errors: [why] }));
    };
    if (!key) {
      log.debug("Leaving Credentials.proveKeyUpgrade(). The key is gone.");
      return Promise.resolve(dropped('STS-AUTHN-0457', 'The passkey you ' +
        'were upgrading is no longer registered, so nothing was changed.'));
    }
    const response = assertion && assertion.response;
    if (!assertion || assertion.error || !response ||
        !response.authenticatorData || !response.signature) {
      log.debug("Leaving Credentials.proveKeyUpgrade(). No assertion.");
      return Promise.resolve(dropped('STS-AUTHN-0455',
        (assertion && assertion.error
          ? 'Your browser did not use the passkey (' + assertion.error +
            '). '
          : 'Your browser did not use the passkey. ') +
        'Nothing was changed; start the upgrade again when you are ready.'));
    }
    if (String(assertion.rawId || assertion.id || '') !==
        String(key.credentialId)) {
      log.debug("Leaving Credentials.proveKeyUpgrade(). Another key.");
      return Promise.resolve(dropped('STS-AUTHN-0455', 'That was a ' +
        'different passkey from the one you are upgrading. Nothing was ' +
        'changed; start again and use the passkey you chose.'));
    }
    // A LEGACY U2F KEY'S PROOF (#1955 P7): the one set of expectations
    // every assertion door uses — the AppID's hash only with `appid: true`,
    // no UV flag of a key that cannot give one, and a refusal once its
    // AppID is no longer permitted. The person is signed in already, so it
    // is not a passwordless use.
    const legacy = webauthnPolicy.assertionExpectations(key,
      String(options.rpId || ''), assertion, false);
    if (legacy.refusal) {
      log.debug("Leaving Credentials.proveKeyUpgrade(). A U2F key refused.");
      return Promise.resolve(dropped(legacy.refusal.code,
                                     legacy.refusal.why));
    }
    let verdict;
    try {
      verdict = webauthnVerifier.verifyAssertion({
        authenticatorData: response.authenticatorData,
        clientDataJSON: response.clientDataJSON,
        signature: response.signature,
        publicKeyJwk: key.publicKeyJwk,
        expectedChallenge: held.challenge,
        expectedOrigin: String(options.origin || ''),
        expectedRpId: String(options.rpId || ''),
        requireUserVerification: legacy.requireUserVerification,
        previousSignCount: key.signCount,
        allowInsecure: webauthnPolicy.insecureAlgorithmsAllowed(),
        expectedAppId: legacy.expectedAppId,
        appidUsed: legacy.appidUsed
      });
    } catch (e) {
      log.debug("Caught in Credentials.proveKeyUpgrade(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.proveKeyUpgrade(). It threw.");
      return Promise.resolve(dropped('STS-AUTHN-0027', 'The passkey could ' +
        'not be checked: ' + ((e && e.message) || e) + '. Nothing was ' +
        'changed.'));
    }
    if (Credentials.clonedKeyVerdict(verdict)) {
      this.noteKeyCloned(name, key.credentialId, 'signature counter ' +
                         verdict.signCount + ', last recorded ' +
                         key.signCount + ' (a passkey upgrade)');
    }
    // A PASSKEY ON A DEVICE REPORTED LOST OR STOLEN (#3147) proves nothing
    // about who has it, and an upgrade would replace it with one that is
    // not refused.
    const lost = verdict.ok ? Credentials.lostDeviceRefusal(key) : null;
    if (lost) {
      log.debug("Leaving Credentials.proveKeyUpgrade(). A lost device.");
      return Promise.resolve(dropped(errorCodes.codeOf(lost),
        lost.why + ' Nothing was changed.'));
    }
    if (!verdict.ok) {
      log.debug("Leaving Credentials.proveKeyUpgrade(). It did not verify.");
      return Promise.resolve(dropped(webauthnPolicy.failureCodeFor(verdict),
        'The passkey did not verify; this check failed: ' +
        (verdict.failed || []).join('; ') + '. Nothing was changed.'));
    }
    log.debug("Leaving Credentials.proveKeyUpgrade(). Spending the proof.");
    return this.spendAssertion({
      username: name, credentialId: key.credentialId,
      signCount: verdict.signCount, flags: verdict.flags,
      challenge: held.challenge, ttlMs: this.keyEnrolmentTtlMs()
    }).then((spent) => {
      if (!spent.ok) {
        return dropped(errorCodes.codeOf(spent) || 'STS-AUTHN-0182',
          'The passkey could not be accepted just now (' +
          String(spent.detail || spent.reason) + '). Nothing was changed.');
      }
      // THE REGISTRATION'S CHALLENGE, ITS HANDLE AND ITS EXCLUDE LIST, now
      // and not at the begin: only a proven upgrade may arm a ceremony
      // that, in place, replaces the classical credential on the device.
      // The handle is the lane's — the classical key's own in place, so
      // the device replaces it; the post-quantum lane's beside it, so it
      // does not. The exclude list is the lane's keys LESS the classical
      // one, so the authenticator that holds it may answer.
      const lane = webauthnPolicy.laneOf(held.lane) || 'primary';
      const own = Credentials.isUserHandle(key.userHandle) && lane !==
        'pqc' ? String(key.userHandle) : '';
      held.userHandle = own ||
        this.userHandleOf(name, { mint: true, lane: lane }) ||
        this.newUserHandle();
      held.exclude = this.keysOf(name).filter(function (one) {
        return Credentials.keyLane(one) === lane &&
               String(one.credentialId) !== String(key.credentialId);
      }).map(function (one) {
        return String(one.credentialId);
      });
      held.challenge = this.deps.crypto.randomBytes(32).toString('base64url');
      held.upgrade.phase = 'registration';
      held.upgrade.provenAt = Date.now();
      held.expires = Date.now() + this.keyEnrolmentTtlMs();
      pendingKeys.set(name.toLowerCase(), held);
      log.info('credentials: ' + name + ' proved possession of the passkey ' +
               'being upgraded; the post-quantum registration is armed.');
      note({ ok: true }, String(verdict.algorithm ||
                                Credentials.keyAlgorithm(key).name));
      return { ok: true, challenge: held.challenge,
               userHandle: held.userHandle, exclude: held.exclude.slice(),
               lane: lane };
    });
  }

  /**
   * The upgrade's registration (#939): verifies the new passkey against
   * ML-DSA only and its attestation, and writes it — in place of the
   * classical key, or beside it — in one write. Any refusal leaves the
   * classical key as it was.
   *
   * @param username - the person
   * @param upgradeId - the upgrade in progress
   * @param credential - what the browser posted
   * @param opts - `origin` and `rpId`, what the browser was talking to
   * @returns a promise of `{ ok: true, credentialId, previousCredentialId,
   *   previousAlgorithm, algorithm, mode, lane, held }`, or a refusal
   */
  confirmKeyUpgrade(username, upgradeId, credential, opts?) {
    const { log, webauthnPolicy, errorCodes } = this.deps;
    log.debug("Entering Credentials.confirmKeyUpgrade().");
    const name = String(username || '').trim();
    const inHand = this.upgradeInHand(name, upgradeId, 'registration');
    if (!inHand.held) {
      log.debug("Leaving Credentials.confirmKeyUpgrade(). Nothing to " +
                "confirm.");
      return Promise.resolve(inHand.refused);
    }
    const held = inHand.held;
    const note = (answer, threw?) => {
      log.debug("Entering confirmKeyUpgrade() note().");
      const key = answer && answer.ok ? this.keysOf(name).filter(
        function (one) {
          return String(one.credentialId) ===
                 String(answer.credentialId || '');
        })[0] || null : null;
      webauthnCeremonies.record({
        ceremony: 'registration', door: 'upgrade', username: name,
        lane: String(held.lane || ''),
        outcome: answer && answer.ok ? 'success' : 'refused',
        errorCode: answer && answer.ok ? ''
          : String(errorCodes.codeOf(answer) ||
                   (threw ? 'STS-AUTHN-0027' : '')),
        offered: webauthnPolicy.upgradeAlgorithmIds(),
        algorithm: key ? Credentials.keyAlgorithm(key).name : '',
        posted: credential, attestation: key ? key.attestation : null,
        // (#1108) The registration's options were issued when the proof
        // was accepted.
        application: String((opts || {}).application || ''),
        issuedAt: Number((held.upgrade || {}).provenAt) || 0 });
      log.debug("Leaving confirmKeyUpgrade() note().");
    };
    log.debug("Leaving Credentials.confirmKeyUpgrade().");
    return Promise.resolve().then(() => {
      return this.checkKeyUpgrade(name, held, credential, opts || {});
    }).then(function (answer) {
      note(answer);
      return answer;
    }, function (e) {
      note(null, true);
      throw e;
    });
  }

  private checkKeyUpgrade(name, held, credential, options) {
    const { log, webauthnPolicy, webauthnVerifier } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.checkKeyUpgrade().");
    if (!credential || credential.error || !credential.response ||
        !credential.response.attestationObject) {
      // THE BROWSER COULD NOT MAKE IT, and nothing classical is offered
      // instead (#944's retry is not an upgrade's): the upgrade is dropped,
      // so the page offers the passkey's Upgrade again rather than a
      // ceremony against a challenge it has spent its patience on.
      this.abandonKeyEnrolment(name);
      log.debug("Leaving Credentials.checkKeyUpgrade(). No credential.");
      return coded('STS-AUTHN-0458', { ok: false, reason: 'browser',
        errors: [(credential && credential.error
          ? 'Your browser did not create the post-quantum passkey (' +
            credential.error + '). '
          : 'Your browser did not create the post-quantum passkey. ') +
          'Your passkey is unchanged.'] });
    }
    let verdict;
    try {
      verdict = webauthnVerifier.verifyRegistration({
        attestationObject: credential.response.attestationObject,
        clientDataJSON: credential.response.clientDataJSON,
        expectedChallenge: held.challenge,
        expectedOrigin: String(options.origin || ''),
        expectedRpId: String(options.rpId || ''),
        requireUserVerification: webauthnPolicy.requireUserVerification(),
        // ML-DSA ONLY: a classical credential answering an upgrade is
        // section 7.1's algorithm that was not offered (STS-AUTHN-0228).
        expectedAlgorithms: webauthnPolicy.upgradeAlgorithmIds()
      });
    } catch (e) {
      log.debug("Caught in Credentials.checkKeyUpgrade(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.checkKeyUpgrade(). It threw.");
      return coded('STS-AUTHN-0027', { ok: false, reason: 'invalid',
               errors: [Sentence.say('refusals.passkey.upgradeUnchecked',
                 { detail: String((e && e.message) || e) })] });
    }
    if (!verdict.ok) {
      log.debug("Leaving Credentials.checkKeyUpgrade(). It did not verify.");
      return coded(webauthnPolicy.failureCodeFor(verdict),
                   { ok: false, reason: 'invalid',
               errors: [Sentence.say('refusals.passkey.upgradeNotVerified',
                 { checks: (verdict.failed || []).join('; ') })] });
    }
    // THE EXCLUSION, as an enrolment checks it, and the classical
    // credential itself: an authenticator answering with the key being
    // upgraded made nothing new.
    if (held.exclude.indexOf(String(verdict.credentialId)) >= 0 ||
        String(verdict.credentialId) === String(held.upgrade.credentialId)) {
      log.debug("Leaving Credentials.checkKeyUpgrade(). Already enrolled.");
      return coded('STS-AUTHN-0095', { ok: false, reason: 'duplicate',
               errors: [Sentence.say('refusals.passkey.upgradeDuplicate')] });
    }
    log.debug("Leaving Credentials.checkKeyUpgrade(). Verifying the " +
              "attestation, then writing through the claim.");
    return this.deps.webauthnAttestation.assess(verdict).then((attested) => {
      if (!attested.ok) {
        return coded(this.deps.errorCodes.codeOf(attested) ||
                     'STS-AUTHN-0241',
                     { ok: false, reason: 'attestation',
                       errors: [attested.why + ' Your passkey is ' +
                                'unchanged.'] });
      }
      return Credentials.keyProviderFor(verdict.aaguid,
        attested.attestation).then((named) => {
        return this.addKeyClaimed(name,
          Credentials.registeredKey(verdict, credential, attested, named,
                                    held),
          { upgrade: { credentialId: held.upgrade.credentialId,
                       mode: held.upgrade.mode } });
      }).then((stored) => {
        return this.keyUpgradeWritten(name, held, stored);
      });
    });
  }

  // The end of `confirmKeyUpgrade()`, once the claimed write has answered.
  private keyUpgradeWritten(name, held, stored) {
    const { log, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.keyUpgradeWritten().");
    if (!stored.ok) {
      // KEPT, AS A REFUSED ENROLMENT IS, unless the classical key is what
      // went (0428): the proof stands and a reason that may go away (the
      // cap in another tab) need not cost the person their proof. The
      // classical row was not written either way.
      if (errorCodes.codeOf(stored) === 'STS-AUTHN-0457') {
        this.abandonKeyEnrolment(name);
      }
      log.debug("Leaving Credentials.keyUpgradeWritten(). Refused.");
      return coded(errorCodes.codeOf(stored) || 'STS-AUTHN-0068',
                   { ok: false, reason: stored.reason || 'refused',
                     errors: (stored.errors || []).map(function (one) {
                       return String(one) + ' Your passkey is unchanged.';
                     }) });
    }
    this.abandonKeyEnrolment(name);
    const now = this.keysOf(name).filter(function (one) {
      return String(one.credentialId) === String(stored.credentialId);
    })[0] || {};
    log.info('credentials: ' + name + ' upgraded a ' +
             held.upgrade.previousAlgorithm + ' passkey to ' +
             Credentials.keyAlgorithm(now).name + ' (' + held.upgrade.mode +
             ').');
    log.debug("Leaving Credentials.keyUpgradeWritten(). Upgraded.");
    return { ok: true, username: name,
             credentialId: stored.credentialId,
             previousCredentialId: held.upgrade.credentialId,
             previousAlgorithm: held.upgrade.previousAlgorithm,
             algorithm: Credentials.keyAlgorithm(now).name,
             mode: held.upgrade.mode,
             lane: webauthnPolicy.laneOf(held.lane) || 'primary',
             held: this.keysOf(name).length };
  }

  // ---------------------------------------------------------------------------

  // ===========================================================================

  // AN ADMINISTRATOR ENROLS A PASSKEY ON SOMEBODY'S BEHALF (#945, rule 3cv).
  //
  // rcbj's decision on the ticket: **a registration ceremony run in the
  // ADMINISTRATOR'S browser, for the PERSON's user handle and lane, with the
  // attestation verified as for self-enrolment — and no import of a
  // registration produced elsewhere.** The case is a hardware authenticator
  // an organisation hands out already registered (an ML-DSA security key,
  // say): the administrator plugs it in at the console, the ceremony runs
  // there against the realm's RP ID, and the credential is created under the
  // person's own handle, so it signs the person in exactly as one they made
  // themselves would. Nothing is imported: the attestation statement is the
  // authenticator's, verified here, and an operator cannot type a key in.
  //
  // THE SAME TWO STEPS AS THE PERSON'S OWN, with these differences, each a
  // reason rather than a preference:
  //
  //   * **THE CHALLENGE IS BOUND TO THE ADMINISTRATOR, THE PERSON AND THE
  //     LANE** — held in `pendingAdminKeys` under both names, so it neither
  //     replaces nor answers a ceremony the person armed themselves, and one
  //     administrator cannot finish another's.
  //   * **SHORT-LIVED**: `ADMIN_ENROLMENT_TTL_MS`, five minutes, or the
  //     person's own TTL where that is shorter. The administrator is at the
  //     console with the key in hand; "long enough to find it in a drawer"
  //     is the person's reason and not theirs.
  //   * **SINGLE USE, WHATEVER THE OUTCOME.** The finish takes the pending
  //     record before it verifies anything and claims the challenge across
  //     the cluster (`ADMIN_ENROLMENT_SCOPE`), so a second finish — a replay,
  //     a double click, a second node — finds nothing (STS-AUTHN-0442) or a
  //     spent challenge (STS-AUTHN-0443). The person's own pending record is
  //     kept on a refused write so they need not start again; an operator's
  //     act on somebody else's account starts again instead.
  //   * **THE PERSON MUST EXIST IN THIS REALM, IN EVERY MODE**
  //     (STS-AUTHN-0441): development creates a person at their first
  //     sign-in, and an administrator's act on a name nobody holds would
  //     create one. The directory is the realm's (the ambient realm), so a
  //     realm administrator reaches their own realm's people and nobody
  //     else's (#32).
  //   * **THE PASSKEY POLICY MUST ALLOW IT**: the person's profile's
  //     `adminEnrolment`, `off` by default (STS-AUTHN-0440), asked at the
  //     begin as a courtesy and at `addKey()`, the one writer, as the
  //     enforcement — beside the console role the API's gate already asks
  //     for (Admin Write, `admin:write`).
  //   * **THE KEY RECORDS WHO DID IT**: `enrolledBy { username, sub, at }`,
  //     drawn as "enrolled by an administrator" on the console, the API and
  //     the person's own passkey page, and told to the issuance policy as a
  //     fact (the `enrolment` group) so a realm can forbid it by policy.
  //
  // What the ceremony offers is ONE CALL SITE, `adminEnrolmentAlgorithms()`:
  // the pending record carries the list, the options are built from it, and
  // the verifier holds the credential to it.
  // ===========================================================================
  /** The claim scope an administrator's enrolment challenge is spent under. */
  static readonly ADMIN_ENROLMENT_SCOPE = 'authn.webauthn-admin-enrolment';
  /** The longest an administrator's enrolment challenge is held. */
  static readonly ADMIN_ENROLMENT_TTL_MS = 5 * 60 * 1000;
  /** The refusal while the passkey policy's `adminEnrolment` is off. */
  static readonly ADMIN_ENROLMENT_OFF = 'This person\'s passkey policy does ' +
    'not let an administrator enrol a passkey for them (adminEnrolment is ' +
    'off). Turn it on under Directory → Policies → Passkeys, or have them ' +
    'create one themselves on their account page.';

  /**
   * Reads an `enrolledBy` record (#945): `{ username, sub, at }`, the
   * administrator's name and token subject and when, each bounded. Anything
   * that names no administrator is not one.
   *
   * @param raw - what a key or a pending record carries
   * @returns the record, or null
   */
  static enrolledByOf(raw: unknown): { username: string; sub: string;
                                       at: number } | null {
    helpers.log.debug("Entering Credentials.enrolledByOf().");
    const given: any = raw && typeof raw === 'object' ? raw : null;
    const clean = function (value: unknown): string {
      helpers.log.debug("Entering enrolledByOf() clean().");
      helpers.log.debug("Leaving enrolledByOf() clean().");
      return String(value || '').trim()
        .replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 256);
    };
    const username = given ? clean(given.username) : '';
    if (!username) {
      helpers.log.debug("Leaving Credentials.enrolledByOf(). None.");
      return null;
    }
    const at = Number(given.at);
    helpers.log.debug("Leaving Credentials.enrolledByOf().");
    return { username: username, sub: clean(given.sub),
             at: Number.isFinite(at) && at > 0 ? Math.floor(at) : 0 };
  }

  // THE ALGORITHMS AN ADMINISTRATOR'S CEREMONY OFFERS (#945), IN ORDER — THE
  // ONE CALL SITE. The realm's list for the lane (`webauthn_policy.ts`'s
  // `algorithmIds()`, the same the person's own ceremony offers); a
  // per-population registration list (#940) replaces THIS LINE and nothing
  // else, because the pending record carries what it answers, the console's
  // options are built from that, and the verifier holds the credential to it.
  private adminEnrolmentAlgorithms(lane: string): number[] {
    const { log, webauthnPolicy } = this.deps;
    log.debug("Entering Credentials.adminEnrolmentAlgorithms().");
    const out = webauthnPolicy.algorithmIds(lane, false);
    log.debug("Leaving Credentials.adminEnrolmentAlgorithms().");
    return Array.isArray(out) ? out.slice() : [];
  }

  /**
   * Mints the challenge of a passkey registration an administrator runs in
   * their own browser on a person's behalf (#945), refusing anything
   * knowable before the authenticator is touched.
   *
   * @param username - the person the passkey is for
   * @param admin - `{ username, sub }`: the administrator
   * @param opts - `kind` and `lane`
   * @returns `{ ok: true, enrolmentId, challenge, kind, lane,
   *   userHandle, exclude, algorithms, expiresAt }`, or a refusal
   */
  beginAdminKeyEnrolment(username, admin, opts?) {
    const { log, webauthnPolicy, errorCodes, crypto } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.beginAdminKeyEnrolment().");
    const name = String(username || '').trim();
    const options = opts || {};
    const by = Credentials.enrolledByOf(admin);
    if (!by) {
      log.debug("Leaving Credentials.beginAdminKeyEnrolment(). No " +
                "administrator.");
      return coded('STS-AUTHN-0445', { ok: false, reason: 'admin',
               errors: ['An administrator\'s enrolment names the ' +
                        'administrator, and this request names nobody: it ' +
                        'carried no access token whose subject is a ' +
                        'person. Sign in to the console and try again.'] });
    }
    if (!directory || typeof directory.writeWebauthn !== 'function') {
      log.debug("Leaving Credentials.beginAdminKeyEnrolment(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed, so a security key ' +
                                   'cannot be enrolled.'] });
    }
    // THE PERSON, IN THIS REALM, IN EVERY MODE — see the header.
    if (!name || !this.entryExists(name)) {
      log.debug("Leaving Credentials.beginAdminKeyEnrolment(). Nobody " +
                "of that name here.");
      return coded('STS-AUTHN-0441', { ok: false, reason: 'person',
               errors: ['There is nobody called "' + name.slice(0, 80) +
                        '" in this realm\'s directory, so there is nobody ' +
                        'to enrol a passkey for.'] });
    }
    // THE PERSON'S PASSKEY POLICY (#535), which every check below reads,
    // and its switch, asked first so the answer names the switch.
    this.deps.passkeyPolicy.select(name, '');
    if (!this.deps.passkeyPolicy.adminEnrolmentAllowed()) {
      log.debug("Leaving Credentials.beginAdminKeyEnrolment(). The switch " +
                "is off.");
      return coded('STS-AUTHN-0440', { ok: false, reason: 'admin-enrolment',
               errors: [Credentials.ADMIN_ENROLMENT_OFF] });
    }
    // NO ROLE IS ASKED (#1135): whether a key may be enrolled at all.
    const allowed = webauthnPolicy.enrolmentAllowed();
    if (!allowed.ok) {
      log.debug("Leaving Credentials.beginAdminKeyEnrolment(). No key may " +
                "be enrolled here.");
      return coded(errorCodes.codeOf(allowed) || 'STS-AUTHN-0044',
                   { ok: false, errors: [allowed.why] });
    }
    // THE LANE (#643), as the person's own ceremony chooses it — including
    // #718's answer of the post-quantum lane where only its key would be
    // taken.
    const lane = webauthnPolicy.enrolmentLane(String(options.lane || ''));
    const laneAllowed = webauthnPolicy.laneRefusal(lane);
    if (!laneAllowed.ok) {
      log.debug("Leaving Credentials.beginAdminKeyEnrolment(). The lane is " +
                "not offered here.");
      return coded(errorCodes.codeOf(laneAllowed) || 'STS-AUTHN-0351',
                   { ok: false, reason: 'lane', errors: [laneAllowed.why] });
    }
    const held = this.keysOf(name);
    const cap = webauthnPolicy.settings().maxKeysPerPerson;
    if (held.length >= cap) {
      log.debug("Leaving Credentials.beginAdminKeyEnrolment(). At the cap.");
      return coded('STS-AUTHN-0067', { ok: false,
               errors: [name + ' already holds ' + held.length + ' security ' +
                        'key(s), which is the most this realm allows ' +
                        '(webauthn.maxKeysPerPerson). Remove one first.'] });
    }
    this.sweepPendingAdminKeys();
    const kind = webauthnPolicy.authenticatorKinds()
      .indexOf(String(options.kind || '')) >= 0 ? String(options.kind) : '';
    const record = {
      id: crypto.randomBytes(24).toString('base64url'),
      username: name,
      admin: by.username,
      challenge: crypto.randomBytes(32).toString('base64url'),
      kind: kind,
      lane: lane,
      label: '',
      // THE PERSON'S HANDLE IN THE LANE (#474, #643), minted now if they hold
      // none: the credential is created under it, so it is theirs on the
      // authenticator as one they made would be.
      userHandle: this.userHandleOf(name, { mint: true, lane: lane }) ||
                  this.newUserHandle(),
      // Every key they hold in this lane, as the person's own ceremony
      // excludes them.
      exclude: held.filter((one) => {
        return Credentials.keyLane(one) === lane;
      }).map((one) => { return one.credentialId; }),
      // WHAT THE CEREMONY OFFERS, the one call site's answer, carried so the
      // options and the verifier cannot disagree.
      offered: this.adminEnrolmentAlgorithms(lane),
      enrolledBy: { username: by.username, sub: by.sub, at: 0 },
      // When the options were issued (#1108), for the ceremony row.
      issuedAt: Date.now(),
      expires: Date.now() + Math.min(this.keyEnrolmentTtlMs(),
                                     Credentials.ADMIN_ENROLMENT_TTL_MS)
    };
    pendingAdminKeys.set(adminEnrolmentKey(by.username, name), record);
    log.info('credentials: ' + by.username + ' started enrolling a ' +
             'passkey for ' + name +
             (lane !== 'primary' ? ' in the ' + lane + ' lane' : '') +
             ', in their own browser. ' + record.exclude.length +
             ' authenticator(s) already enrolled are excluded.');
    log.debug("Leaving Credentials.beginAdminKeyEnrolment(). Challenge " +
              "minted and held.");
    return { ok: true, enrolmentId: record.id, challenge: record.challenge,
             kind: kind, lane: lane,
             userHandle: record.userHandle, exclude: record.exclude.slice(),
             algorithms: record.offered.slice(),
             expiresAt: new Date(record.expires).toISOString() };
  }

  // The administrators' pending records past their time, dropped as they
  // are read — the read is where an expired one must not be answered.
  private sweepPendingAdminKeys() {
    const { log } = this.deps;
    log.debug("Entering Credentials.sweepPendingAdminKeys().");
    const now = Date.now();
    pendingAdminKeys.forEach((value, key) => {
      if (!value || value.expires < now) {
        pendingAdminKeys.delete(key);
      }
    });
    log.debug("Leaving Credentials.sweepPendingAdminKeys().");
  }

  /**
   * Returns an administrator's pending enrolment for a person (#945), if
   * one is held and has not expired.
   *
   * @param admin - the administrator's username
   * @param username - the person
   * @returns the pending record, or null
   */
  pendingAdminKeyEnrolment(admin, username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.pendingAdminKeyEnrolment().");
    this.sweepPendingAdminKeys();
    const held = pendingAdminKeys.get(adminEnrolmentKey(admin, username));
    log.debug("Leaving Credentials.pendingAdminKeyEnrolment().");
    return held || null;
  }

  /**
   * Forgets an administrator's pending enrolment for a person (#945).
   *
   * @param admin - the administrator's username
   * @param username - the person
   */
  abandonAdminKeyEnrolment(admin, username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.abandonAdminKeyEnrolment().");
    // A NAME WITH A CONTROL CHARACTER WAS NEVER A KEY HERE: the begin
    // requires a directory entry, and no entry's name holds one. A delete of
    // it is still journalled, and a NUL in a journalled key is a row
    // PostgreSQL cannot hold (STS-STORE-0063, the fuzz run on 7fc43a1de),
    // so it is not asked. The door refuses it first (STS-AUTHN-0556).
    if (/[\u0000-\u001f\u007f]/.test(String(admin || '') +
                                     String(username || ''))) {
      log.debug("Leaving Credentials.abandonAdminKeyEnrolment(). No " +
                "record can be held under that name.");
      return;
    }
    pendingAdminKeys.delete(adminEnrolmentKey(admin, username));
    log.debug("Leaving Credentials.abandonAdminKeyEnrolment().");
  }

  /**
   * Verifies the registration an administrator's browser produced for a
   * person (#945) exactly as the person's own is verified, and only then
   * writes the key, marked `enrolledBy`. The pending record is spent first,
   * whatever the outcome.
   *
   * @param username - the person
   * @param admin - `{ username, sub }`: the administrator finishing it
   * @param enrolmentId - the pending enrolment's id
   * @param credential - what the browser posted
   * @param opts - `origin` and `rpId`, what the browser was talking to
   * @returns a promise of `{ ok: true, username, credentialId, held,
   *   lane, enrolledBy }`, or a refusal
   */
  confirmAdminKeyEnrolment(username, admin, enrolmentId, credential, opts?) {
    const { log } = this.deps;
    log.debug("Entering Credentials.confirmAdminKeyEnrolment().");
    const name = String(username || '').trim();
    const by = Credentials.enrolledByOf(admin);
    const held = by ? this.pendingAdminKeyEnrolment(by.username, name) : null;
    // THE CEREMONY'S ROW (#943), however it ends, at the administrator's
    // door: the person is the actor, as for every ceremony row — who ran
    // it is the door's to say, and
    // `admin.passkey.enrolled` names the administrator.
    const note = (answer, threw?) => {
      log.debug("Entering confirmAdminKeyEnrolment() note().");
      const key = answer && answer.ok ? this.keysOf(name).filter(
        function (one) {
          return String(one.credentialId) ===
                 String(answer.credentialId || '');
        })[0] || null : null;
      webauthnCeremonies.record({
        ceremony: 'registration', door: 'admin-enrolment', username: name,
        lane: webauthnPolicy.laneOf(held && held.lane) || 'primary',
        outcome: answer && answer.ok ? 'success' : 'refused',
        errorCode: answer && answer.ok ? ''
          : String(this.deps.errorCodes.codeOf(answer) ||
                   (threw ? 'STS-AUTHN-0447' : '')),
        offered: (held && held.offered) || [],
        algorithm: key ? Credentials.keyAlgorithm(key).name : '',
        posted: credential, attestation: key ? key.attestation : null,
        issuedAt: held ? Number(held.issuedAt) || 0 : 0 });
      log.debug("Leaving confirmAdminKeyEnrolment() note().");
    };
    log.debug("Leaving Credentials.confirmAdminKeyEnrolment().");
    return Promise.resolve().then(() => {
      return this.checkAdminKeyEnrolment(name, by, held, enrolmentId,
                                         credential, opts || {});
    }).then(function (answer) {
      note(answer);
      return answer;
    }, function (e) {
      note(null, true);
      throw e;
    });
  }

  private checkAdminKeyEnrolment(name, by, held, enrolmentId, credential,
                                 options) {
    const { log, realms, errorCodes, claims } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.checkAdminKeyEnrolment().");
    if (!by) {
      log.debug("Leaving Credentials.checkAdminKeyEnrolment(). No " +
                "administrator.");
      return coded('STS-AUTHN-0445', { ok: false, reason: 'admin',
               errors: ['An administrator\'s enrolment names the ' +
                        'administrator, and this request names nobody.'] });
    }
    if (!held) {
      log.debug("Leaving Credentials.checkAdminKeyEnrolment(). Nothing " +
                "pending.");
      return coded('STS-AUTHN-0442', { ok: false, reason: 'expired',
               errors: ['There is no enrolment of yours in progress for ' +
                        name.slice(0, 80) + ': it expired, it was already ' +
                        'finished, or it was begun by another ' +
                        'administrator. Start again.'] });
    }
    // SPENT NOW, WHATEVER FOLLOWS — see the header.
    this.abandonAdminKeyEnrolment(by.username, name);
    if (String(enrolmentId || '') !== String(held.id)) {
      log.debug("Leaving Credentials.checkAdminKeyEnrolment(). A different " +
                "enrolment.");
      return coded('STS-AUTHN-0443', { ok: false, reason: 'mismatch',
               errors: ['That enrolment is not the one in progress, so ' +
                        'nothing was registered and the one in progress ' +
                        'is cancelled. Start again.'] });
    }
    log.debug("Leaving Credentials.checkAdminKeyEnrolment(). Claiming the " +
              "challenge.");
    return claims.claim({
      scope: Credentials.ADMIN_ENROLMENT_SCOPE, value: String(held.challenge),
      ttlMs: Credentials.ADMIN_ENROLMENT_TTL_MS, realm: realms.currentId()
    }).then((claimed) => {
      if (!claimed.ok && claimed.reason === 'used') {
        log.warn('credentials: an administrator\'s passkey enrolment for ' +
                 name + ' was REFUSED: its challenge had already been ' +
                 'answered, by another node or a request racing this one.');
        return coded('STS-AUTHN-0443', { ok: false, reason: 'replay',
          errors: ['That enrolment has already been answered. Start ' +
                   'again.'] });
      }
      if (!claimed.ok) {
        log.error(errorCodes.tag('STS-AUTHN-0444') + 'credentials: whether ' +
                  'the challenge of an administrator\'s passkey enrolment ' +
                  'for ' + name + ' was already answered could not be asked ' +
                  '(' + (claimed.why || claimed.reason) + '), so it was ' +
                  'refused.');
        return coded('STS-AUTHN-0444', { ok: false, reason: 'store',
          errors: ['The passkey could not be registered just now. Start ' +
                   'again.'] });
      }
      // THE PERSON'S PASSKEY POLICY (#535), which the shared verification
      // and the writer read.
      this.deps.passkeyPolicy.select(name, '');
      const pending = Object.assign({}, held, {
        enrolledBy: { username: by.username,
                      sub: by.sub || String((held.enrolledBy || {}).sub || ''),
                      at: Date.now() } });
      return this.verifyKeyRegistration(name, pending, credential, options,
        (stored) => {
          return this.adminKeyEnrolmentWritten(name, pending, stored);
        });
    });
  }

  // The end of `confirmAdminKeyEnrolment()`, once the claimed write has
  // answered. Nothing to keep: the pending record was spent at the start.
  private adminKeyEnrolmentWritten(name, held, stored) {
    const { log, errorCodes } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.adminKeyEnrolmentWritten().");
    if (!stored.ok) {
      log.debug("Leaving Credentials.adminKeyEnrolmentWritten(). The store " +
                "refused it.");
      return coded(errorCodes.codeOf(stored) || 'STS-AUTHN-0068',
                   { ok: false, reason: stored.reason || 'refused',
                     errors: stored.errors });
    }
    log.info('credentials: ' + held.enrolledBy.username + ' enrolled a ' +
             'passkey for ' + name + '. They now hold ' +
             this.keysOf(name).length + '.');
    log.debug("Leaving Credentials.adminKeyEnrolmentWritten(). Enrolled.");
    return { ok: true, username: name,
             credentialId: stored.credentialId, lane: held.lane,
             enrolledBy: held.enrolledBy,
             held: this.keysOf(name).length };
  }

  // ---------------------------------------------------------------------------

  // THE ACTIVATION LINK (2026-09-06). HOW SOMEBODY WHO WAS PROVISIONED COMES TO
  // HOLD A CREDENTIAL.
  //
  // **IT IS IN THIS FILE BECAUSE IT IS A CREDENTIAL**, and the most dangerous
  // one here. A user object arrives from the management API or from SCIM with
  // no way to authenticate; something has to let the person set one up, and
  // that something can complete an account setup ON ITS OWN. A leaked
  // activation URL is an account takeover — no password needed, no second
  // factor, nothing else to guess.
  //
  // So it is treated as the credential it is, and every one of these is load
  // bearing:
  //
  //   * **32 BYTES OF `randomBytes`**, base64url. Not derived from the
  //     username, not a counter, not a UUIDv1 — an activation token that can be
  //     guessed from a name is a list of accounts anybody can take.
  //   * **HASHED AT REST**, with the same scrypt `hashSecret()` a password
  //     uses. A directory dump must not be a list of working account-takeover
  //     URLs, and this directory has pages that print every attribute of every
  //     entry.
  //   * **SINGLE USE.** Consumed the moment it succeeds, so a link in a browser
  //     history or a proxy log is spent.
  //   * **TIME LIMITED**, `security.activationTtlMinutes`, a day by default
  //     because the link is delivered by hand here.
  //   * **RATE LIMITED** at the door it is spent at — see `websecurity.ts`. A
  //     32-byte token is not guessable, but the endpoint that takes one must
  //     not be the one place in this service that answers guesses at network
  //     speed.
  //   * **SHOWN ONCE**, at the moment it is minted, exactly like the bootstrap
  //     password and a client secret.
  //
  // **IT DOES NOT SIGN ANYBODY IN.** Spending a link lets somebody CREATE a
  // credential and nothing else; when the setup finishes they are sent to the
  // ordinary sign-in screen to use it. That is the difference between a setup
  // link and a magic link, and it is deliberate: a link that both proved
  // identity and granted a session would be a permanent bypass of every
  // mechanism the person is in the middle of configuring.
  // ---------------------------------------------------------------------------
  private activationTtlMs() {
    const { log, config } = this.deps;
    log.debug("Entering Credentials.activationTtlMs().");
    log.debug("Leaving Credentials.activationTtlMs().");
    return Math.max(1,
                    Number(config.value('security.activationTtlMinutes') ||
                           1440)) *
           60 * 1000;
  }

  // Mint one for somebody. Returns the token IN THE CLEAR exactly once — the
  // caller shows it and forgets it, because what is stored is a hash and this
  // service can never produce it again.
  /**
   * Mints an activation link token for somebody, returned in the clear once;
   * its hash is stored.
   *
   * @param username - the person
   * @returns `{ ok: true, username, token, expires, … }`, or a refusal
   */
  issueActivation(username) {
    const { log, crypto, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.issueActivation().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.issueActivation(). username=' + name);
    if (!name) {
      log.debug("Leaving Credentials.issueActivation().");
      return coded('STS-AUTHN-0058', { ok: false, errors: ['Name the person ' +
          'to issue a link for.'] });
    }
    if (!directory || typeof directory.writeActivation !== 'function') {
      log.debug("Leaving Credentials.issueActivation().");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed, so an activation ' +
                                   'link cannot be issued.'] });
    }
    const token = crypto.randomBytes(32).toString('base64url');
    const expires = Date.now() + this.activationTtlMs();
    let written = false;
    try {
      written = directory.writeActivation(name, crypto.hashSecret(token),
                                          expires);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0101') +
                'credentials: writing an activation token for ' + name +
                ' threw: ' + e.message);
      log.debug("Leaving Credentials.issueActivation().");
      return coded('STS-AUTHN-0101', { ok: false, errors: ['The credential ' +
          'store refused the write: ' +
                                   e.message] });
    }
    if (!written) {
      log.debug("Leaving Credentials.issueActivation().");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" ' +
                                   'in this realm\'s directory. A person is ' +
                                   'provisioned first — through /admin-api, ' +
                                   'SCIM or an LDAP add — and activated ' +
                                   'after.'] });
    }
    // **THE TOKEN IS NOT LOGGED.** Every other credential event in this file
    // logs that it happened; this one logs that it happened and nothing about
    // what.
    log.info('credentials: an activation link was issued for ' + name +
             ', valid until ' + new Date(expires).toISOString() + '. It is ' +
             'shown to the caller ONCE and stored only as a hash — this ' +
             'service cannot produce it again, only replace it.');
    log.debug("Leaving Credentials.issueActivation().");
    return { ok: true, username: name, token: token, expires: expires,
             expiresAt: new Date(expires).toISOString() };
  }

  // Is this token the one on that person's entry, and is it still alive?
  //
  // **IT DOES NOT SAY WHICH OF THE THREE WENT WRONG TO A CALLER.** Wrong token,
  // expired token and no token at all are one answer at the door, because
  // distinguishing them tells an attacker whether a username is worth grinding.
  // The `reason` is for the LOG.
  /**
   * Checks an activation token against the person's entry.
   *
   * @param username - the person
   * @param token - the presented token
   * @returns `{ ok: true, reason: 'valid', expires }`, or a refusal whose
   *   reason is for the log only
   */
  checkActivation(username, token) {
    const { log, crypto, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.checkActivation().");
    const name = String(username || '').trim();
    log.debug('Entering Credentials.checkActivation(). username=' + name);
    if (!name || !token) {
      log.debug("Leaving Credentials.checkActivation().");
      return coded('STS-AUTHN-0096', { ok: false, reason: 'incomplete' });
    }
    if (!directory || typeof directory.readActivation !== 'function') {
      log.debug("Leaving Credentials.checkActivation().");
      return coded('STS-AUTHN-0059', { ok: false, reason: 'no-store' });
    }
    let held = null;
    try {
      held = directory.readActivation(name);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0097') +
                'credentials: reading the activation token for ' + name +
                ' threw: ' + e.message);
      log.debug("Leaving Credentials.checkActivation().");
      return coded('STS-AUTHN-0097', { ok: false, reason: 'store-error' });
    }
    if (!held || !held.hash) {
      log.debug("Leaving Credentials.checkActivation().");
      return coded('STS-AUTHN-0098', { ok: false, reason: 'none-issued' });
    }
    if (held.expires && held.expires <= Date.now()) {
      log.debug("Leaving Credentials.checkActivation().");
      return coded('STS-AUTHN-0099',
                   { ok: false, reason: 'expired', expired: true });
    }
    if (!crypto.verifySecret(token, held.hash)) {
      log.debug("Leaving Credentials.checkActivation().");
      return coded('STS-AUTHN-0100', { ok: false, reason: 'mismatch' });
    }
    log.debug("Leaving Credentials.checkActivation().");
    return { ok: true, reason: 'valid', expires: held.expires };
  }

  // Spend it. Called when the setup FINISHES, not when the link is opened — a
  // link consumed on opening would strand anybody whose browser prefetched it
  // or who reloaded the page.
  /**
   * Spends the activation token, when the setup finishes.
   *
   * @param username - the person
   * @returns true when it was removed
   */
  consumeActivation(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug('Entering Credentials.consumeActivation(). username=' + username);
    if (!directory || typeof directory.writeActivation !== 'function') {
      log.debug("Leaving Credentials.consumeActivation().");
      return false;
    }
    try {
      directory.writeActivation(String(username || '').trim(), '', 0);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0102') +
                'credentials: the activation token for ' + username +
                ' could not be cleared: ' + e.message);
      log.debug("Leaving Credentials.consumeActivation().");
      return false;
    }
    log.info('credentials: the activation link for ' + username + ' was ' +
             'spent and is now invalid.');
    log.debug("Leaving Credentials.consumeActivation().");
    return true;
  }

  // ---------------------------------------------------------------------------
  // A LINK, SPENT ACROSS THE CLUSTER (2026-09-14, #46 section 2).
  //
  // An activation link and a password reset link are each "check the hash on
  // the entry, do the work, clear the hash". On one node nothing yields between
  // the check and the clear that matters; across nodes the entry is last writer
  // wins and arrives a moment later, so the same link POSTed to two nodes at
  // once set TWO passwords — and a link that leaked (a proxy log, a shared
  // screen) raced against its owner was an account takeover that the owner's
  // own successful setup did nothing to stop.
  //
  // **THE LINK IS CLAIMED BEFORE THE WORK, AND THE CLAIM IS WHAT MAKES IT
  // SINGLE USE ACROSS NODES.** The value is the person and the token itself
  // (stored as a digest by `cluster_claims.js`, never the token), so a link an
  // administrator REISSUES is a new claim and the old one's claim guards
  // nothing that still verifies. Its lifetime is what remains of the link's
  // own, so the claim outlives every moment the hash on the entry could still
  // verify.
  //
  // **WHERE IT IS CLAIMED IS THE PORTAL'S DECISION, NOT THIS FILE'S**, because
  // only the door knows which request FINISHES: `/portal/activate` can take two
  // POSTs (a password, then an authenticator code) and spends the link on the
  // second. The door claims before it sets anything, releases the claim on any
  // answer that does not finish (`releaseLink()`), and keeps it on the one that
  // does. `checkActivation()` / `checkPasswordReset()` stay the first, free
  // check; this is what decides a race between two requests that both passed
  // it.
  //
  // **SYNCHRONOUS CALLERS KEEP THE SYNCHRONOUS CHECK.** These two functions are
  // asynchronous because a claim on postgres is a round trip, and the portal's
  // handlers are already `async`; `consumeActivation()` and
  // `consumePasswordReset()` are unchanged and still clear the entry, which is
  // what every page and `/admin/users` reads.
  // ---------------------------------------------------------------------------
  private linkClaim(kind, username, token) {
    const { log, errorCodes, claims } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.linkClaim(). kind=" + kind);
    const name = String(username || '').trim();
    let held = null;
    try {
      held = kind === 'activation'
        ? directory.readActivation(name)
        : directory.readPasswordResetLink(name);
    } catch (e) {
      log.debug("Caught in Credentials.linkClaim(): " +
                ((e && e.message) || e));
      held = null;
    }
    const remaining = held && held.expires ? held.expires - Date.now() : 0;
    log.debug("Leaving Credentials.linkClaim().");
    return claims.claim({
      scope: 'credentials.' + kind,
      value: name + '\n' + String(token || ''),
      // A minute past the link's own expiry, for the clock skew between nodes.
      ttlMs: Math.max(60 * 1000, remaining + 60 * 1000)
    }).then((claimed) => {
      if (claimed.ok) {
        return { ok: true, handle: claimed.handle };
      }
      if (claimed.reason === 'used') {
        log.warn('credentials: a ' + kind + ' link for ' + name + ' was ' +
                 'REFUSED: another request is spending it or has spent it, ' +
                 'on this node or another.');
        return coded('STS-AUTHN-0183', { ok: false, reason: 'spent' });
      }
      log.error(errorCodes.tag('STS-AUTHN-0182') + 'credentials: a ' + kind +
                ' link for ' + name + ' could not be proved unspent (' +
                (claimed.why || claimed.reason) + '), so it was refused.');
      return coded('STS-AUTHN-0182', { ok: false, reason: 'store' });
    });
  }

  /**
   * Claims an activation link across the cluster, so it is spent once.
   *
   * @param username - the person
   * @param token - the presented token
   * @returns a promise of the claim's answer, or a refusal
   */
  spendActivation(username, token) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.spendActivation().");
    if (!directory || typeof directory.readActivation !== 'function') {
      log.debug("Leaving Credentials.spendActivation(). No store.");
      return Promise.resolve(coded('STS-AUTHN-0059',
                                   { ok: false, reason: 'no-store' }));
    }
    log.debug("Leaving Credentials.spendActivation().");
    return this.linkClaim('activation', username, token);
  }

  /**
   * Claims a password reset link across the cluster, so it is spent once.
   *
   * @param username - the person
   * @param token - the presented token
   * @returns a promise of the claim's answer, or a refusal
   */
  spendPasswordReset(username, token) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.spendPasswordReset().");
    if (!directory || typeof directory.readPasswordResetLink !== 'function') {
      log.debug("Leaving Credentials.spendPasswordReset(). No store.");
      return Promise.resolve(coded('STS-AUTHN-0059',
                                   { ok: false, reason: 'no-store' }));
    }
    log.debug("Leaving Credentials.spendPasswordReset().");
    return this.linkClaim('password-reset', username, token);
  }

  // Gives a link's claim back: the request that claimed it did not finish.
  /**
   * Gives a link's claim back when the request that claimed it did not
   * finish.
   *
   * @param handle - the claim's handle
   */
  releaseLink(handle) {
    const { log, claims } = this.deps;
    log.debug("Entering Credentials.releaseLink().");
    log.debug("Leaving Credentials.releaseLink().");
    return claims.release(handle);
  }

  // Is one outstanding? What /admin/users draws beside somebody who cannot yet
  // sign in, so an operator can tell "never activated" from "link already
  // sent".
  /**
   * Says whether an activation link is outstanding.
   *
   * @param username - the person
   * @returns `{ expires, … }`, or null
   */
  activationPending(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.activationPending().");
    if (!directory || typeof directory.readActivation !== 'function') {
      log.debug("Leaving Credentials.activationPending().");
      return null;
    }
    try {
      const held = directory.readActivation(String(username || '').trim());
      if (!held || !held.hash) {
        log.debug("Leaving Credentials.activationPending().");
        return null;
      }
      log.debug("Leaving Credentials.activationPending().");
      return { expires: held.expires,
               expired: !!(held.expires && held.expires <= Date.now()) };
    } catch (e) {
      log.debug("Caught in Credentials.activationPending(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.activationPending().");
      return null;
    }
  }

  // ===========================================================================
  // WHAT AN ADMINISTRATOR DOES TO SOMEBODY'S CREDENTIALS FROM THEIR
  // /admin/users PAGE (2026-09-13).
  //
  // Five acts, and each is here rather than in `admin-core/admin_actions.ts`
  // because each is a question about the STORE: what a reset link is, which
  // keys count as a way in, what a second factor is. The action decides who
  // asked and what is said about it (the audit row, the Shared Signals events);
  // this file decides what happens to the entry.
  //
  //   * **`removePassword()`** takes the password off, for a reset link that
  //     revokes the one the person had. The removed hash goes on the front of
  //     the history, so the link cannot put the same password straight back in
  //     product mode, where the history is enforced.
  //   * **A PASSWORD RESET LINK** is the activation link's shape for a person
  //     who already has an account: 32 random bytes, hashed at rest, single
  //     use, `security.passwordResetTtlMinutes`, shown once. Its own attributes
  //     and not the activation token's, so issuing one does not throw away an
  //     activation somebody else is in the middle of.
  //   * **`removePrimaryKeys()`** takes every passkey off (since #1135, when
  //     a key lost its role; until then only the PRIMARY ones), and refuses
  //     where that would leave no way in — `removeKey()`'s rule about the
  //     last way in, applied to all of them at once.
  //   * **`removeSecondFactors()`** takes every second factor off: the
  //     authenticator app, every passkey and the recovery codes. Until #1135
  //     it took only the `mfa` keys and could lock nobody out; every key may
  //     be a way in now, so it refuses as `removePrimaryKeys()` does.
  //   * **`mfaRequirementFor()`** is whether a second factor is REQUIRED of
  //     somebody who may hold none: `stsMfaRequired` on their entry, or
  //     the authentication policy (#64). `mfaRequired` beside it in
  //     `mechanismsFor()` is still what they HOLD; the sign-in screen reads
  //     both.
  // ===========================================================================
  // Is there an entry for them? `hasEntry()` above deliberately always answers
  // false for the bootstrap's reason, so these actions ask the directory's own
  // `personExists()`; a store without it is treated as holding them, and the
  // write that follows is what refuses.
  private entryExists(name) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.entryExists().");
    if (!directory || typeof directory.personExists !== 'function') {
      log.debug("Leaving Credentials.entryExists(). Cannot ask; assumed.");
      return true;
    }
    let found = false;
    try {
      found = !!directory.personExists(name);
    } catch (e) {
      log.debug("Caught in Credentials.entryExists(): " +
                ((e && e.message) || e));
      found = false;
    }
    log.debug("Leaving Credentials.entryExists(). " + found);
    return found;
  }

  private passwordResetTtlMs() {
    const { log, config } = this.deps;
    log.debug("Entering Credentials.passwordResetTtlMs().");
    log.debug("Leaving Credentials.passwordResetTtlMs().");
    return Math.max(1,
                    Number(config.value('security.passwordResetTtlMinutes'))) *
           60 * 1000;
  }

  /**
   * Removes a person's password.
   *
   * @param username - the person
   * @returns `{ ok: true, username, removed }`, or a refusal
   */
  removePassword(username) {
    const { log, passwordPolicy, errorCodes, crypto } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.removePassword().");
    const name = String(username || '').trim();
    if (!name || !directory || typeof directory.clearPassword !== 'function') {
      log.debug("Leaving Credentials.removePassword(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed, so a password cannot ' +
                                   'be removed.'] });
    }
    let current = '';
    let history = [];
    try {
      current = String(directory.readPassword(name) || '');
      history = (typeof directory.readPasswordHistory === 'function'
        ? directory.readPasswordHistory(name) : []).map(String);
    } catch (e) {
      log.debug("Caught in Credentials.removePassword(): " +
                ((e && e.message) || e));
    }
    if (!current) {
      log.debug("Leaving Credentials.removePassword(). There was none.");
      return { ok: true, username: name, removed: false };
    }
    const profile = passwordPolicy.profileFor(name);
    const next = crypto.isHashedSecret(current)
      ? [passwordPolicy.historyValue(current)] : [];
    let written = false;
    try {
      written = directory.clearPassword(name, {
        history: next.concat(history).slice(0, profile.history) });
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0169') + 'credentials: removing ' +
                'the password of ' + name + ' threw: ' + e.message);
      written = false;
    }
    if (!written) {
      log.debug("Leaving Credentials.removePassword(). Not written.");
      return coded('STS-AUTHN-0169', { ok: false, errors: ['The password of ' +
                                   name + ' could not be removed from their ' +
                                   'entry.'] });
    }
    log.info('credentials: the password of ' + name + ' was removed. Nothing ' +
             'verifies against their entry until a new one is set.');
    log.debug("Leaving Credentials.removePassword(). Removed.");
    return { ok: true, username: name, removed: true };
  }

  // Mint a password reset link for somebody who is in the directory. The token
  // comes back IN THE CLEAR exactly once; what is stored is its hash.
  /**
   * Mints a password reset link token for somebody in the directory,
   * returned in the clear once; its hash is stored.
   *
   * @param username - the person
   * @param options - `{ source }`: who issued it, `self` (the
   *   forgot-password form) or `operator` (the default), recorded beside it
   *   for the recovery question at its spend (#724)
   * @returns `{ ok: true, username, token, expires, … }`, or a refusal
   */
  issuePasswordReset(username, options?) {
    const { log, crypto, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.issuePasswordReset().");
    const name = String(username || '').trim();
    if (!name) {
      log.debug("Leaving Credentials.issuePasswordReset(). No name.");
      return coded('STS-AUTHN-0058', { ok: false, errors: ['Name the person ' +
          'to issue a password reset link for.'] });
    }
    if (!directory || typeof directory.writePasswordResetLink !== 'function') {
      log.debug("Leaving Credentials.issuePasswordReset(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed, so a password reset ' +
                                   'link cannot be issued.'] });
    }
    if (!this.entryExists(name)) {
      log.debug("Leaving Credentials.issuePasswordReset(). Nobody by that " +
                "name.");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" in this realm\'s directory.'] });
    }
    const token = crypto.randomBytes(32).toString('base64url');
    const expires = Date.now() + this.passwordResetTtlMs();
    let written = false;
    try {
      written = directory.writePasswordResetLink(name, crypto.hashSecret(token),
        expires, options && options.source === 'self' ? 'self' : 'operator');
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0164') + 'credentials: writing a ' +
                'password reset link for ' + name + ' threw: ' + e.message);
      written = false;
    }
    if (!written) {
      log.debug("Leaving Credentials.issuePasswordReset(). Not written.");
      return coded('STS-AUTHN-0164', { ok: false, errors: ['The password ' +
          'reset link could not be written onto ' + name + '\'s entry.'] });
    }
    // **THE TOKEN IS NOT LOGGED**, for the activation link's reason.
    log.info('credentials: a password reset link was issued for ' + name +
             ', valid until ' + new Date(expires).toISOString() + '. It is ' +
             'shown ONCE and stored only as a hash.');
    log.debug("Leaving Credentials.issuePasswordReset().");
    return { ok: true, username: name, token: token, expires: expires,
             expiresAt: new Date(expires).toISOString() };
  }

  // Is this token the one on that person's entry, and is it still alive? The
  // REASON is for the log; a page answers every failure with one sentence, so
  // nobody learns which usernames have a link outstanding.
  /**
   * Checks a password reset token against the person's entry.
   *
   * @param username - the person
   * @param token - the presented token
   * @returns `{ ok: true, reason: 'valid', expires }`, or a refusal whose
   *   reason is for the log only
   */
  checkPasswordReset(username, token) {
    const { log, crypto } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.checkPasswordReset().");
    const name = String(username || '').trim();
    if (!name || !token) {
      log.debug("Leaving Credentials.checkPasswordReset(). Incomplete.");
      return coded('STS-AUTHN-0168', { ok: false, reason: 'incomplete' });
    }
    if (!directory || typeof directory.readPasswordResetLink !== 'function') {
      log.debug("Leaving Credentials.checkPasswordReset(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, reason: 'no-store' });
    }
    let held = null;
    try {
      held = directory.readPasswordResetLink(name);
    } catch (e) {
      log.debug("Caught in Credentials.checkPasswordReset(): " +
                ((e && e.message) || e));
      held = null;
    }
    if (!held || !held.hash) {
      log.debug("Leaving Credentials.checkPasswordReset(). None issued.");
      return coded('STS-AUTHN-0165', { ok: false, reason: 'none-issued' });
    }
    if (!held.expires || held.expires <= Date.now()) {
      log.debug("Leaving Credentials.checkPasswordReset(). Expired.");
      return coded('STS-AUTHN-0166', { ok: false, reason: 'expired' });
    }
    if (!crypto.verifySecret(String(token), held.hash)) {
      log.debug("Leaving Credentials.checkPasswordReset(). Mismatch.");
      return coded('STS-AUTHN-0167', { ok: false, reason: 'mismatch' });
    }
    log.debug("Leaving Credentials.checkPasswordReset(). Valid.");
    // WHO ISSUED IT (#724): a link written before the source was recorded
    // is an operator's, which is the only door that existed then that the
    // recovery question would not refuse.
    return { ok: true, reason: 'valid', expires: held.expires,
             source: held.source === 'self' ? 'self' : 'operator' };
  }

  // Spend it — when the new password is STORED, not when the link is opened,
  // for the activation link's reason: a link burned by a mail scanner or a
  // prefetch would strand somebody whose password was removed when it was
  // issued.
  // -------------------------------------------------------------------------
  // A RECOVERY WAITING FOR A PASSKEY SIGN-IN (#724). Written on the person's
  // entry (`stsRecoveryPending`, `<door> <instant>`) when a recovery door is
  // spent for a person who holds a passkey, read by `authn.ts`'s
  // `startSessionHere()` for the recovery question, and cleared by the first
  // passkey sign-in after it. On the ENTRY, not in a map, so every node and
  // a restart agree on it.
  // -------------------------------------------------------------------------
  /**
   * Tells whether the person holds a passkey (#724): what a
   * recovery would be weaker than.
   *
   * @param username - the person
   * @returns true when they hold at least one
   */
  holdsPasskey(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.holdsPasskey().");
    // The keys themselves (#911), not mechanismsFor(): that is nine store
    // reads and a TOTP unseal for a yes/no asked on every second-factor
    // step and recovery door. Any key, since a key has no role (#1135).
    const name = String(username || '').trim();
    // OR WHOSE PASSKEY WAS REPORTED LOST (#1955 P1) and not yet replaced:
    // the lost-key act removed the keys, and a recovery after it must be no
    // weaker than the passkey it replaces, so the person is still covered
    // while the `lost-key` recovery is pending. Read only when no key is
    // held, so an ordinary person costs nothing more.
    const held = this.keysOf(name).length > 0;
    const pending = held ? null : this.recoveryPending(name);
    const out = held || !!(pending && pending.door === 'lost-key');
    log.debug("Leaving Credentials.holdsPasskey(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE PIV CARDS A RECOVERY MUST BE NO WEAKER THAN (#3149). A person whose
  // strong sign-in is a smart card is covered by `recoveryAssurance` as a
  // passkey holder is. Two things say so, both already on the entry: a valid
  // certificate enrolled here that is a card a person signs in with
  // (`PivAttestation.isSignInCard()`: `piv-auth`, or a key attested on a card
  // under another sign-in profile, which the TLS door takes as a smart card
  // too), and, where the realm trusts an outside issuer
  // (`piv.externalIssuers`), a card UUID in `stsPivCardUuid`. The card
  // authentication key (slot 9e) works with no PIN and is not counted. THROWS where the certificates cannot be read; each
  // caller decides what that means, and both decide the safe way.
  // ---------------------------------------------------------------------------
  private smartCardCertificatesOf(name: string): any[] {
    const { log } = this.deps;
    log.debug("Entering Credentials.smartCardCertificatesOf().");
    // Required at the moment of use, as the enrolment register is.
    const cards = require('./piv_attestation').PivAttestation;
    const out = (this.deps.loadEnrollment()
      .enrolledOf({ kind: 'person', id: name }) || [])
      .filter(function (one: any) {
        return String(one.status || '') === 'valid' &&
               cards.isSignInCard(one);
      });
    log.debug("Leaving Credentials.smartCardCertificatesOf(). " + out.length);
    return out;
  }

  /**
   * Whether a person holds a PIV card they can sign in with (#3149).
   *
   * @param username - the person
   * @returns true for a valid PIV authentication certificate, or an outside
   *   card where the realm trusts its issuer; true also where the
   *   certificates cannot be read, so a recovery is held rather than let by
   */
  holdsSmartCard(username) {
    const { log, config } = this.deps;
    log.debug("Entering Credentials.holdsSmartCard().");
    const name = String(username || '').trim();
    const directory = this.directory;
    if (!name || !directory) {
      log.debug("Leaving Credentials.holdsSmartCard(). Nobody to ask about.");
      return false;
    }
    let held = false;
    try {
      held = this.smartCardCertificatesOf(name).length > 0;
      if (!held && typeof directory.readPivCardUuid === 'function') {
        const issuers = config.value('piv.externalIssuers');
        held = (Array.isArray(issuers) ? issuers.length > 0 : !!issuers) &&
               !!directory.readPivCardUuid(name);
      }
    } catch (e) {
      log.debug("Caught in Credentials.holdsSmartCard(): " +
                ((e && e.message) || e));
      held = true;
    }
    log.debug("Leaving Credentials.holdsSmartCard(). " + held);
    return held;
  }

  /**
   * Whether `recoveryAssurance` covers a person: they hold a passkey (#724)
   * or a PIV card (#3149), or reported their last one lost.
   *
   * @param username - the person
   * @returns true when a recovery must be no weaker than what they hold
   */
  recoveryCovered(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.recoveryCovered().");
    const out = this.holdsPasskey(username) || this.holdsSmartCard(username);
    log.debug("Leaving Credentials.recoveryCovered(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // WHICH CARD COMPLETES A RECOVERY (#3149). A password a recovery set can
  // enrol a certificate (EST takes one), and a `piv-auth` profile says
  // nothing of where the key is: a software key enrolled that way would
  // otherwise complete the recovery that produced it. So a certificate
  // enrolled here counts when it was issued BEFORE the recovery, or by an
  // administrator who is somebody else, or over an attested hardware key,
  // which is what registering a new passkey under the policy proves. It must
  // still be valid: a card reported lost must not clear the recovery its own
  // loss recorded. One not enrolled here counts only as an outside PIV card
  // the realm mapped by its card UUID (`pivCard`), which an administrator put
  // on the entry; a card a `certSignIn.profiles` profile covers may be bound
  // by a mail address, which is what the recovery itself proved. The card
  // authentication key never counts: it asks for no PIN.
  // ---------------------------------------------------------------------------
  /**
   * Whether the certificate that signed a person in is a smart card that
   * may complete a pending recovery (#3149).
   *
   * @param username - the person
   * @param credential - the session's certificate credential: `kind`,
   *   `serial`, `smartCard`, `pivCard`, `cardAuth`
   * @returns true when it answers a recovery as a passkey does
   */
  smartCardAnswersRecovery(username, credential) {
    const { log } = this.deps;
    log.debug("Entering Credentials.smartCardAnswersRecovery().");
    const given = credential || {};
    if (String(given.kind || '') !== 'certificate' ||
        given.smartCard !== true || given.cardAuth === true) {
      log.debug("Leaving Credentials.smartCardAnswersRecovery(). No card.");
      return false;
    }
    const name = String(username || '').trim();
    let record: any = null;
    try {
      const enrollment = this.deps.loadEnrollment();
      const wanted = enrollment.normalSerial(String(given.serial || ''));
      record = (enrollment.enrolledOf({ kind: 'person', id: name }) || [])
        .filter(function (one: any) {
          return !!wanted && enrollment.normalSerial(one.serialHex) === wanted;
        })[0] || null;
    } catch (e) {
      log.debug("Caught in Credentials.smartCardAnswersRecovery(): " +
                ((e && e.message) || e));
      log.debug("Leaving Credentials.smartCardAnswersRecovery(). Unread.");
      return false;
    }
    if (!record || String(record.status || '') !== 'valid') {
      const outside = !record && given.pivCard === true;
      log.debug("Leaving Credentials.smartCardAnswersRecovery(). " +
                (record ? 'Not valid.' : 'An outside card: ' + outside));
      return outside;
    }
    const pending = this.recoveryPending(name);
    const by = record.requestedBy || {};
    const since = pending ? Date.parse(pending.at) : NaN;
    const out = !pending ||
      Date.parse(String(record.issuedAt || '')) < since ||
      (by.admin === true && !!by.id &&
       String(by.id).toLowerCase() !== name.toLowerCase()) ||
      String(record.keySource || '') === 'attested-hardware';
    log.debug("Leaving Credentials.smartCardAnswersRecovery(). " + out);
    return out;
  }

  /**
   * The pending recovery on a person's entry (#724).
   *
   * @param username - the person
   * @returns `{ door, at }`, or null where none is pending
   */
  recoveryPending(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.recoveryPending().");
    if (!directory || typeof directory.readRecoveryPending !== 'function') {
      log.debug("Leaving Credentials.recoveryPending(). No store.");
      return null;
    }
    let raw = '';
    try {
      raw = String(directory.readRecoveryPending(
        String(username || '').trim()) || '');
    } catch (e) {
      log.debug("Caught in Credentials.recoveryPending(): " +
                ((e && e.message) || e));
      raw = '';
    }
    if (!raw) {
      log.debug("Leaving Credentials.recoveryPending(). None.");
      return null;
    }
    const parts = raw.split(' ');
    log.debug("Leaving Credentials.recoveryPending(). " + parts[0]);
    return { door: parts[0] || '', at: parts[1] || '' };
  }

  /**
   * Records, or clears, a pending recovery on a person's entry (#724).
   *
   * @param username - the person
   * @param door - the recovery door, or '' to clear it
   * @returns true when it was written
   */
  setRecoveryPending(username, door) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.setRecoveryPending(). door=" + door);
    if (!directory || typeof directory.writeRecoveryPending !== 'function') {
      log.debug("Leaving Credentials.setRecoveryPending(). No store.");
      return false;
    }
    const name = String(username || '').trim();
    // A LOST KEY'S RECOVERY IS KEPT (#1955 P1) when a later door writes
    // its own: the loss is what keeps the person covered (`holdsPasskey()`),
    // and a reset link spent after it must not uncover them. Only clearing
    // — a passkey signing them in — ends it.
    const current = door ? this.recoveryPending(name) : null;
    const kept = current && current.door === 'lost-key' ? 'lost-key' : '';
    // AND THE FIRST INSTANT IS KEPT (#3149): `at` is when the recovery that
    // nothing has completed began. A second recovery that moved it would
    // make a certificate enrolled between the two look older than both.
    const began = current && Number.isFinite(Date.parse(current.at))
      ? current.at : new Date().toISOString();
    const value = door ? String(kept || door) + ' ' + began : '';
    let written = false;
    try {
      written = !!directory.writeRecoveryPending(name, value);
    } catch (e) {
      log.debug("Caught in Credentials.setRecoveryPending(): " +
                ((e && e.message) || e));
      written = false;
    }
    if (!written) {
      log.error(errorCodes.tag('STS-AUTHN-0382') + 'credentials: the ' +
                'pending recovery of ' + name + ' could not be ' +
                (door ? 'written' : 'cleared') + '.');
    }
    log.debug("Leaving Credentials.setRecoveryPending(). " + written);
    return written;
  }

  /**
   * Whether a recovery has to be recorded before a reset can stand (#962).
   * The same test `noteRecovery()` uses, so a caller that treats a false
   * `noteRecovery()` as a failed reset does not invent a second rule: a
   * person who holds a passkey, and the passkey policy selected for them
   * is not `any`. No passkey, and `any`, are not a failed write — nothing
   * was supposed to be written, and a later change of the row does not
   * reach back to a recovery made while it allowed one.
   *
   * @param username - the person
   * @returns true when a pending recovery has to be written
   */
  recoveryHoldRequired(username) {
    const { log, passkeyPolicy } = this.deps;
    log.debug("Entering Credentials.recoveryHoldRequired().");
    const name = String(username || '').trim();
    if (!name || !this.recoveryCovered(name)) {
      log.debug("Leaving Credentials.recoveryHoldRequired(). Holds no " +
                "passkey and no smart card.");
      return false;
    }
    if (!passkeyPolicy.hasSelection()) {
      passkeyPolicy.select(name, '');
    }
    const required = passkeyPolicy.recoveryAssurance() !== 'any';
    log.debug("Leaving Credentials.recoveryHoldRequired(). " + required);
    return required;
  }

  /**
   * Records that a recovery door restored access (#724), where it matters:
   * `recoveryHoldRequired()` — the person holds a passkey and the passkey
   * policy selected for them holds a recovery to it (`recoveryAssurance`
   * not `any`). Under `any`, and for a person who holds no passkey, nothing
   * is written and false is not a failed write. A false return when a hold
   * WAS required is the directory write failing (`setRecoveryPending`,
   * STS-AUTHN-0382); the caller decides what that does to the reset.
   *
   * @param username - the person
   * @param door - the recovery door (`passkey_policy.ts`'s RECOVERY_DOORS)
   * @returns true when a pending recovery was written
   */
  noteRecovery(username, door) {
    const { log } = this.deps;
    log.debug("Entering Credentials.noteRecovery(). door=" + door);
    const name = String(username || '').trim();
    if (!this.recoveryHoldRequired(name)) {
      log.debug("Leaving Credentials.noteRecovery(). No hold is required.");
      return false;
    }
    const written = this.setRecoveryPending(name, String(door || ''));
    log.debug("Leaving Credentials.noteRecovery(). " + written);
    return written;
  }

  /**
   * Records an activation link as a recovery (#724) where the person held a
   * passkey BEFORE the link was issued — an administrator's link to somebody
   * who had already set up an account. A passkey the activation itself
   * enrolled is not one it could be weaker than. Called before the link is
   * consumed, while its expiry (and so its issue, the TTL before it) can
   * still be read.
   *
   * @param username - the person
   * @returns true when a pending recovery was written
   */
  noteActivationRecovery(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.noteActivationRecovery().");
    const name = String(username || '').trim();
    let held = null;
    try {
      held = directory && typeof directory.readActivation === 'function'
        ? directory.readActivation(name) : null;
    } catch (e) {
      log.debug("Caught in Credentials.noteActivationRecovery(): " +
                ((e && e.message) || e));
      held = null;
    }
    const issuedAt = held && held.expires
      ? Number(held.expires) - this.activationTtlMs() : 0;
    let before = issuedAt > 0 && this.keysOf(name).some(function (one) {
      return Number(one.enrolledAt || 0) > 0 &&
             Number(one.enrolledAt) < issuedAt;
    });
    if (!before && issuedAt > 0) {
      // Or a PIV card (#3149). Certificates that cannot be read hold it.
      try {
        before = this.smartCardCertificatesOf(name).some(function (one) {
          return Date.parse(String(one.issuedAt || '')) < issuedAt;
        });
      } catch (e) {
        log.debug("Caught in Credentials.noteActivationRecovery(): " +
                  ((e && e.message) || e));
        before = true;
      }
    }
    if (!before) {
      log.debug("Leaving Credentials.noteActivationRecovery(). No passkey " +
                "or smart card held before the link.");
      return false;
    }
    const out = this.noteRecovery(name, 'activation');
    log.debug("Leaving Credentials.noteActivationRecovery(). " + out);
    return out;
  }

  /**
   * Spends the password reset token, when the new password is stored.
   *
   * @param username - the person
   * @returns true when it was removed
   */
  consumePasswordReset(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.consumePasswordReset().");
    if (!directory || typeof directory.writePasswordResetLink !== 'function') {
      log.debug("Leaving Credentials.consumePasswordReset(). No store.");
      return false;
    }
    let cleared = false;
    try {
      cleared = !!directory.writePasswordResetLink(
        String(username || '').trim(), '', 0);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0164') + 'credentials: the ' +
                'password reset link for ' + username + ' could not be ' +
                'cleared: ' +
                e.message);
      cleared = false;
    }
    log.debug("Leaving Credentials.consumePasswordReset(). " + cleared);
    return cleared;
  }

  /**
   * Says whether a password reset link is outstanding.
   *
   * @param username - the person
   * @returns the link's expiry details, or null
   */
  passwordResetPending(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.passwordResetPending().");
    if (!directory || typeof directory.readPasswordResetLink !== 'function') {
      log.debug("Leaving Credentials.passwordResetPending(). No store.");
      return null;
    }
    let held = null;
    try {
      held = directory.readPasswordResetLink(String(username || '').trim());
    } catch (e) {
      log.debug("Caught in Credentials.passwordResetPending(): " +
                ((e && e.message) || e));
      held = null;
    }
    log.debug("Leaving Credentials.passwordResetPending().");
    return held && held.hash
      ? { expires: held.expires, expired: !(held.expires > Date.now()) }
      : null;
  }

  // Is a second factor required of this person, and by whom? `byRealm` is the
  // setting as the AMBIENT realm reads it, which is the realm the sign-in
  // screen runs in.
  /**
   * Says whether a second factor is required of a person, and by whom: their
   * entry or the ambient realm's setting.
   *
   * @param username - the person
   * @returns `{ required, byUser, byRealm, … }`
   */
  mfaRequirementFor(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.mfaRequirementFor().");
    const name = String(username || '').trim();
    // A SERVICE ACCOUNT WHOSE POLICY EXEMPTS IT (#221; its own profile
    // since #1240): nothing is required of it, by its entry, the realm or a
    // console role.
    if (name && this.deps.serviceAccounts.isServiceAccountName(name) &&
        this.deps.serviceAccountPolicy.exemptFromSecondFactor(
          this.deps.serviceAccountPolicy.profileFor(name))) {
      log.debug("Leaving Credentials.mfaRequirementFor(). An exempt service " +
                "account.");
      return { required: false, byUser: false, byRealm: false,
               byAdministrator: false, offered: false,
               exemptServiceAccount: true };
    }
    let byUser = false;
    if (name && directory && typeof directory.readMfaRequired === 'function') {
      try {
        byUser = !!directory.readMfaRequired(name);
      } catch (e) {
        log.debug("Caught in Credentials.mfaRequirementFor(): " +
                  ((e && e.message) || e));
        byUser = false;
      }
    }
    // #64: the authentication policy's `requireSecondFactor`, which replaced
    // `authn.mfaRequired`. `always` is the old `true`.
    // A SERVICE ACCOUNT has nobody to answer one, so product mode's "everybody"
    // (#1490) means people; what the realm configured still applies to it.
    const byRealm = (name && this.deps.serviceAccounts.isServiceAccountName(name)
      ? this.deps.authnPolicy.configuredSecondFactor()
      : this.deps.authnPolicy.requireSecondFactor()) === 'always';
    // #246: ADMINISTRATORS, by the same policy's own field — `offer` (the
    // default for now) shows the set-up step with an Ignore button, `always`
    // requires it. The default realm's built-in administrator is only ever
    // OFFERED one: rcbj's "we can offer it, but they can decline", and the
    // account a service with no other administrator is recovered through.
    const forAdmins = name
      ? String(this.deps.authnPolicy.requireSecondFactorForAdministrators())
      : 'if-held';
    let byAdministrator = false;
    let offered = false;
    if (forAdmins !== 'if-held') {
      const roles = this.deps.consoleRolesOf(name);
      if (roles.read || roles.write) {
        const builtIn = this.deps.realms.currentId() === 'default' &&
          name === require('./bootstrap_name').current();
        byAdministrator = forAdmins === 'always' && !builtIn;
        offered = !byAdministrator;
      }
    }
    const required = byUser || byRealm || byAdministrator;
    log.debug("Leaving Credentials.mfaRequirementFor(). user=" + byUser +
              ", realm=" + byRealm + ", administrator=" + byAdministrator +
              ", offered=" + (offered && !required));
    return { required: required, byUser: byUser, byRealm: byRealm,
             byAdministrator: byAdministrator,
             offered: offered && !required, exemptServiceAccount: false };
  }

  /**
   * Sets or clears the requirement of a second factor on a person's entry.
   *
   * @param username - the person
   * @param required - whether one is required
   * @returns `{ ok: true, username, required }`, or a refusal
   */
  setMfaRequired(username, required) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.setMfaRequired(). required=" + !!required);
    const name = String(username || '').trim();
    if (!name || !directory ||
        typeof directory.writeMfaRequired !== 'function') {
      log.debug("Leaving Credentials.setMfaRequired(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed.'] });
    }
    if (!this.entryExists(name)) {
      log.debug("Leaving Credentials.setMfaRequired(). Nobody by that name.");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" in this realm\'s directory.'] });
    }
    let written = false;
    try {
      written = !!directory.writeMfaRequired(name, !!required);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0170') + 'credentials: ' +
                'stsMfaRequired for ' + name + ' could not be written: ' +
                e.message);
      written = false;
    }
    if (!written) {
      log.debug("Leaving Credentials.setMfaRequired(). Not written.");
      return coded('STS-AUTHN-0170', { ok: false, errors: ['The ' +
          'second-factor requirement could not be written onto ' + name +
          '\'s entry.'] });
    }
    log.info('credentials: a second factor is ' +
             (required ? 'now REQUIRED of ' : 'no longer required of ') + name +
             '.');
    log.debug("Leaving Credentials.setMfaRequired(). Written.");
    return { ok: true, username: name, required: !!required };
  }

  // ---------------------------------------------------------------------------
  // WHO MAY ACT FOR A PERSON (#108, 2026-09-23) — the person's half of the
  // delegation policy, on their own entry beside the second-factor
  // requirement: `stsNotDelegated` (Kerberos's NOT_DELEGATED, "sensitive and
  // cannot be delegated") and `stsMayAct` (the one party they have named as
  // their delegate, whose `sub` is RFC 8693 section 4.4's `may_act` in the
  // access tokens issued about them). `common/delegation_policy.ts` decides
  // what they MEAN; this is the store, reached through the directory's slot
  // like everything else here. Every read is wrapped: a directory consulted
  // during an issuance must never fail it.
  // ---------------------------------------------------------------------------
  /**
   * Returns the person's half of the delegation policy: `stsNotDelegated`,
   * `stsMayAct` and the groups. A read that fails answers null.
   *
   * @param username - the person
   * @returns the facts, or null
   */
  delegationFactsFor(username) {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.delegationFactsFor().");
    const name = String(username || '').trim();
    if (!name || !directory ||
        typeof directory.readDelegationFacts !== 'function') {
      log.debug("Leaving Credentials.delegationFactsFor(). No store.");
      return null;
    }
    let facts = null;
    try {
      facts = directory.readDelegationFacts(name);
    } catch (e) {
      log.debug("Caught in Credentials.delegationFactsFor(): " +
                ((e && e.message) || e));
      facts = null;
    }
    log.debug("Leaving Credentials.delegationFactsFor().");
    return facts;
  }

  /**
   * Lists the people carrying `stsNotDelegated` or `stsMayAct`.
   *
   * @returns the rows, empty with no store
   */
  delegationFlaggedPersons() {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.delegationFlaggedPersons().");
    if (!directory ||
        typeof directory.delegationFlaggedPersons !== 'function') {
      log.debug("Leaving Credentials.delegationFlaggedPersons(). No store.");
      return [];
    }
    let rows = [];
    try {
      rows = directory.delegationFlaggedPersons() || [];
    } catch (e) {
      log.debug("Caught in Credentials.delegationFlaggedPersons(): " +
                ((e && e.message) || e));
      rows = [];
    }
    log.debug("Leaving Credentials.delegationFlaggedPersons(). " +
              rows.length);
    return rows;
  }

  /**
   * Sets or clears `stsNotDelegated` on a person's entry.
   *
   * @param username - the person
   * @param value - whether nobody may act for them
   * @returns `{ ok: true, username, notDelegated }`, or a refusal
   */
  setNotDelegated(username, value) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.setNotDelegated(). value=" + !!value);
    const name = String(username || '').trim();
    if (!name || !directory ||
        typeof directory.writeNotDelegated !== 'function') {
      log.debug("Leaving Credentials.setNotDelegated(). No store.");
      return coded('STS-AUTHN-0226', { ok: false, errors: ['No credential ' +
                                   'store is installed.'] });
    }
    if (!this.entryExists(name)) {
      log.debug("Leaving Credentials.setNotDelegated(). Nobody by that name.");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" in this realm\'s directory.'] });
    }
    let written = false;
    try {
      written = !!directory.writeNotDelegated(name, !!value);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0226') + 'credentials: ' +
                'stsNotDelegated for ' + name + ' could not be written: ' +
                e.message);
      written = false;
    }
    if (!written) {
      log.debug("Leaving Credentials.setNotDelegated(). Not written.");
      return coded('STS-AUTHN-0226', { ok: false, errors: ['stsNotDelegated ' +
          'could not be written onto ' + name + '\'s entry.'] });
    }
    log.info('credentials: ' + name + ' is ' + (value ? 'now' : 'no longer') +
             ' marked as one who cannot be delegated (stsNotDelegated).');
    log.debug("Leaving Credentials.setNotDelegated(). Written.");
    return { ok: true, username: name, notDelegated: !!value };
  }

  // `delegate` is a DN — of a person or of an application entry in this
  // realm — or empty to clear. It is resolved before it is written, so an
  // entry that names nobody (or the person themselves) is refused here
  // rather than discovered at the token that would have carried it.
  /**
   * Names, or clears, the one party a person has chosen as their delegate.
   *
   * @param username - the person
   * @param delegate - the DN of a person or application in the realm, or
   *   empty to clear
   * @returns `{ ok: true, username, mayAct }`, or a refusal for a DN naming
   *   nobody or the person themselves
   */
  setMayAct(username, delegate) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.setMayAct().");
    const name = String(username || '').trim();
    const dn = String(delegate || '').trim();
    if (!name || !directory || typeof directory.writeMayAct !== 'function' ||
        typeof directory.readDelegationFacts !== 'function') {
      log.debug("Leaving Credentials.setMayAct(). No store.");
      return coded('STS-AUTHN-0226', { ok: false, errors: ['No credential ' +
                                   'store is installed.'] });
    }
    if (!this.entryExists(name)) {
      log.debug("Leaving Credentials.setMayAct(). Nobody by that name.");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" in this realm\'s directory.'] });
    }
    if (dn) {
      const self = this.delegationFactsFor(name) || {};
      const named = this.delegationFactsFor(dn) || {};
      const isApplication =
        /,\s*ou=applications\s*,/i.test(String(named.dn || ''));
      if (!/^[A-Za-z][A-Za-z0-9-]*=/.test(dn) || !named.found ||
          (!named.person && !isApplication)) {
        log.debug("Leaving Credentials.setMayAct(). Names nobody.");
        return coded('STS-AUTHN-0227', { ok: false, errors: ['"' + dn +
            '" is not the DN of a person or an application entry in this ' +
            'realm\'s directory. A delegate is named by the DN its entry ' +
            'has.'] });
      }
      if (self.dn && String(self.dn).toLowerCase() ===
          String(named.dn).toLowerCase()) {
        log.debug("Leaving Credentials.setMayAct(). Names themselves.");
        return coded('STS-AUTHN-0227', { ok: false, errors: ['A person ' +
            'cannot name themselves as the party who may act for them.'] });
      }
    }
    let written = false;
    try {
      written = !!directory.writeMayAct(name, dn);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0226') + 'credentials: ' +
                'stsMayAct for ' + name + ' could not be written: ' +
                e.message);
      written = false;
    }
    if (!written) {
      log.debug("Leaving Credentials.setMayAct(). Not written.");
      return coded('STS-AUTHN-0226', { ok: false, errors: ['stsMayAct could ' +
          'not be written onto ' + name + '\'s entry.'] });
    }
    log.info('credentials: ' + name + (dn ? ' named ' + dn + ' as the party ' +
             'who may act for them (stsMayAct).' : ' has no delegate now.'));
    log.debug("Leaving Credentials.setMayAct(). Written.");
    return { ok: true, username: name, mayAct: dn };
  }

  // THE PEOPLE A PERSON MAY FIND AS THEIR DELEGATE (2026-10-20,
  // `/portal/delegate`): native people of this realm whose `uid` contains
  // what they typed, the person themselves left out — `ldap_server.js`'s
  // `delegateCandidates()` decides who, and this only says who is asking.
  // What is chosen from the answer is still named through `setMayAct()`
  // above, which checks the DN again.
  /**
   * Finds the native people of this realm a person may name as their
   * delegate, by part of their `uid`.
   *
   * @param username - the person asking
   * @param query - the text they typed
   * @returns a promise of `{ ok: true, people, more }`, or a refusal where
   *   no directory can answer
   */
  async findDelegateCandidates(username, query) {
    const { log } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.findDelegateCandidates().");
    const name = String(username || '').trim();
    if (!name || !directory ||
        typeof directory.delegateCandidates !== 'function') {
      log.debug("Leaving Credentials.findDelegateCandidates(). No store.");
      return coded('STS-AUTHN-0226', { ok: false, errors: ['No credential ' +
                                   'store is installed.'] });
    }
    const self = this.delegationFactsFor(name) || {};
    const found = await directory.delegateCandidates(String(query || ''),
      { selfDn: String(self.dn || '') });
    log.debug("Leaving Credentials.findDelegateCandidates(). " +
              ((found && found.people) || []).length);
    return { ok: true, people: (found && found.people) || [],
             more: !!(found && found.more) };
  }

  // #186: the semantics a person allows — `delegation`, `impersonation`, both,
  // or none (an empty set, which the exchange policy reads as both for a
  // subject and as delegation only for an actor) — and their default.
  /**
   * Writes the delegation semantics a person allows, and their default.
   *
   * @param username - the person
   * @param allowed - `delegation` and/or `impersonation`; empty clears
   * @param dflt - `delegation`, `impersonation`, or empty to clear
   * @returns `{ ok: true, username, semantics, defaultSemantics }`, or a
   *   refusal for a value that is neither
   */
  setDelegationSemantics(username, allowed, dflt) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.setDelegationSemantics().");
    const name = String(username || '').trim();
    const KNOWN = ['delegation', 'impersonation'];
    const list = (Array.isArray(allowed) ? allowed
      : String(allowed || '').split(/[\s,]+/))
      .map(function (one) { return String(one).trim().toLowerCase(); })
      .filter(function (one, i, all) {
        return !!one && all.indexOf(one) === i;
      });
    const chosen = String(dflt || '').trim().toLowerCase();
    if (!name || !directory ||
        typeof directory.writeDelegationSemantics !== 'function') {
      log.debug("Leaving Credentials.setDelegationSemantics(). No store.");
      return coded('STS-AUTHN-0226', { ok: false, errors: ['No credential ' +
                                   'store is installed.'] });
    }
    const unknown = list.concat(chosen ? [chosen] : []).filter(function (one) {
      return KNOWN.indexOf(one) < 0;
    });
    if (unknown.length) {
      log.debug("Leaving Credentials.setDelegationSemantics(). Unknown.");
      return coded('STS-AUTHN-0295', { ok: false, errors: ['"' +
          unknown[0] + '" is not delegation or impersonation.'] });
    }
    if (!this.entryExists(name)) {
      log.debug("Leaving Credentials.setDelegationSemantics(). Nobody.");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" in this realm\'s directory.'] });
    }
    let written = false;
    try {
      written = !!directory.writeDelegationSemantics(name, list, chosen);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0226') + 'credentials: the ' +
                'delegation semantics of ' + name + ' could not be written: ' +
                e.message);
      written = false;
    }
    if (!written) {
      log.debug("Leaving Credentials.setDelegationSemantics(). Not written.");
      return coded('STS-AUTHN-0226', { ok: false, errors: ['The delegation ' +
          'semantics could not be written onto ' + name + '\'s entry.'] });
    }
    log.info('credentials: ' + name + ' allows ' +
             (list.length ? list.join(' and ') : 'the policy\'s default') +
             (chosen ? ', defaulting to ' + chosen : '') + ' (#186).');
    log.debug("Leaving Credentials.setDelegationSemantics(). Written.");
    return { ok: true, username: name, semantics: list,
             defaultSemantics: chosen };
  }

  // ---------------------------------------------------------------------------
  // A DISABLED ACCOUNT (2026-09-17, #36 follow-up).
  //
  // `pwdAccountLockedTime` on the person's entry — the same Internet-Draft
  // `pwdReset` above comes from (draft-behera-ldap-password-policy section
  // 5.3.3), whose value `000001010000Z` means "locked permanently, and only a
  // password administrator can unlock it". That is what an administrator
  // disabling an account says, and an LDAP client that already understands the
  // draft (OpenLDAP's ppolicy overlay writes and reads it) reads it without
  // being told about this service. ANY value is a lock here: the draft makes a
  // timestamp a temporary lockout that ends after `pwdLockoutDuration`, and no
  // policy in this service sets one, so the draft's own rule is that it lasts
  // until an administrator clears it.
  //
  // **THIS SERVICE ENFORCES IT MORE WIDELY THAN THE DRAFT ASKS**, which is the
  // safe direction: the draft talks about password binds, and a disabled
  // account here is refused at EVERY door — a password (below, in both modes),
  // a session (`authn.startSession()`), a live session (`authn.sessionOf()`),
  // any issuance (`issuance_gate.check()`), a Kerberos AS-REQ, and the
  // management API. `common/account_state.ts` is the one place that disables
  // and enables, and it ends everything the person holds when it does.
  //
  // `accountDisabled()` answers false where nothing can be asked — no store, a
  // store without the hook, no name — because a directory that does not exist
  // has disabled nobody; every door that authenticates in product mode has
  // already failed closed on the missing store for its own reason.
  //
  // **A DIRECTORY THAT EXISTS AND CANNOT BE READ IS ANOTHER MATTER (#2865,
  // 2026-12-17), AND IT ANSWERS DISABLED.** Until then the throw was caught
  // and answered false, so while the read failed every disabled account was
  // enabled at every door: the sign-in screen, the grants, an LDAP bind, the
  // KDC, which all ask this method or `AccountState.isDisabled()` over it.
  // A door that cannot tell does not open, so `accountDisabled()` answers
  // TRUE and the door gives its own disabled refusal; the read failure is
  // logged under STS-AUTHN-0642 here, once per question, and never sent.
  // **The cost is stated rather than hidden: while the directory cannot be
  // read, everybody is refused at every door that asks, until it answers.**
  //
  // A caller for whom "disabled" is not a refusal but a reason to ACT — skip
  // a write that is "already done", end a session for good, lift or impose a
  // lock — must not read "could not tell" as "disabled". It asks
  // `accountDisabledState()`, which keeps `unknown` apart; so do
  // `AccountState.disabledState()` and the callers that need it.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a person's account is disabled (`pwdAccountLockedTime`),
   * failing closed.
   *
   * @param username - the person
   * @returns true when disabled, or when the directory could not be read;
   *   false where nothing can be asked
   */
  accountDisabled(username) {
    const { log } = this.deps;
    log.debug("Entering Credentials.accountDisabled().");
    const disabled = this.accountDisabledState(username) !== 'enabled';
    log.debug("Leaving Credentials.accountDisabled(). " + disabled);
    return disabled;
  }

  /**
   * Whether a person's account is disabled, with "could not tell" kept
   * apart (#2865).
   *
   * @param username - the person
   * @returns `disabled`; `enabled`, also where nothing can be asked; or
   *   `unknown` when the directory's read threw (logged, STS-AUTHN-0642)
   */
  accountDisabledState(username): 'disabled' | 'enabled' | 'unknown' {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug("Entering Credentials.accountDisabledState().");
    const name = String(username == null ? '' : username).trim();
    if (!name || !directory ||
        typeof directory.readAccountDisabled !== 'function') {
      log.debug("Leaving Credentials.accountDisabledState(). Nothing to " +
                "ask.");
      return 'enabled';
    }
    let disabled = false;
    try {
      disabled = !!directory.readAccountDisabled(name);
    } catch (e) {
      log.debug("Caught in Credentials.accountDisabledState(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHN-0642') + 'credentials: whether ' +
                'the account "' + name + '" is disabled could not be read ' +
                'from the directory (' + ((e && e.message) || e) + '); it ' +
                'is treated as disabled, and refused, until the directory ' +
                'answers.');
      log.debug("Leaving Credentials.accountDisabledState(). Unknown.");
      return 'unknown';
    }
    log.debug("Leaving Credentials.accountDisabledState(). " + disabled);
    return disabled ? 'disabled' : 'enabled';
  }

  // The refusal every door gives a disabled account, with its code. The detail
  // is for the LOG; a door that answers a person says "authentication failed",
  // for the account-enumeration reason `verify()`'s callers give.
  /**
   * Returns the refusal every door gives a disabled account, with its code.
   *
   * @param username - the person
   * @param via - the door
   * @returns the refusal, whose detail is for the log
   */
  disabledRefusal(username, via) {
    const { log } = this.deps;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.disabledRefusal().");
    log.debug("Leaving Credentials.disabledRefusal().");
    return coded('STS-AUTHN-0200', { ok: false, reason: 'account-disabled',
      detail: 'the account "' + String(username || '') + '" is disabled ' +
              '(pwdAccountLockedTime is set on its entry), so it is refused ' +
              'at ' + (via || 'every door') + ' in every mode until an ' +
              'administrator enables it' });
  }

  // Writes or clears the lock. `common/account_state.ts` is the caller that
  // also ends what the person holds; this is only the attribute.
  // `options.riscReason` (#146): RISC account-disabled's reason, handed to the
  // directory write so its account observer can carry it.
  /**
   * Writes or clears the lock on a person's account; only the attribute.
   *
   * @param username - the person
   * @param disabled - whether to disable
   * @param options - `riscReason`, handed to the directory write
   * @returns `{ ok: true, username, disabled }`, or a refusal
   */
  setAccountDisabled(username, disabled, options?) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.setAccountDisabled(). disabled=" +
              !!disabled);
    const name = String(username || '').trim();
    if (!name || !directory ||
        typeof directory.writeAccountDisabled !== 'function') {
      log.debug("Leaving Credentials.setAccountDisabled(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
                                   'store is installed.'] });
    }
    if (!this.entryExists(name)) {
      log.debug("Leaving Credentials.setAccountDisabled(). Nobody by that " +
                "name.");
      return coded('STS-AUTHN-0061', { ok: false, errors: ['There is nobody ' +
          'called "' + name + '" in this realm\'s directory.'] });
    }
    let written = false;
    try {
      written = !!directory.writeAccountDisabled(name, !!disabled,
                                                 options || {});
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0202') + 'credentials: ' +
                'pwdAccountLockedTime for ' + name + ' could not be ' +
                'written: ' + e.message);
      written = false;
    }
    if (!written) {
      log.debug("Leaving Credentials.setAccountDisabled(). Not written.");
      return coded('STS-AUTHN-0202', { ok: false, errors: ['The account ' +
          'lock could not be written onto ' + name + '\'s entry.'] });
    }
    log.debug("Leaving Credentials.setAccountDisabled(). Written.");
    return { ok: true, username: name, disabled: !!disabled };
  }

  // The keys that went, as a caller may describe them — never the public key.
  private keySummary(one) {
    const { log } = this.deps;
    log.debug("Entering Credentials.keySummary().");
    log.debug("Leaving Credentials.keySummary().");
    return { credentialId: one.credentialId,
             label: one.label || '', enrolledAt: one.enrolledAt || 0 };
  }

  // AN ADMINISTRATOR'S "DISABLE PASSWORDLESS SIGN-IN" (2026-09-13), which
  // since #1135 removes every key the person holds: a key has no role, so
  // the keys that signed them in on their own are all of them. The name
  // stays the operation's, which the console and `/admin-api` call it by.
  /**
   * Removes every passkey a person holds, refusing where that would leave
   * them unable to sign in.
   *
   * @param username - the person
   * @returns `{ ok: true, username, … }`, or a refusal
   */
  removePrimaryKeys(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.removePrimaryKeys().");
    const name = String(username || '').trim();
    if (!directory || typeof directory.replaceWebauthn !== 'function') {
      log.debug("Leaving Credentials.removePrimaryKeys(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    const keys = this.keysOf(name);
    const primary = keys;
    if (!primary.length) {
      log.debug("Leaving Credentials.removePrimaryKeys(). None held.");
      return coded('STS-AUTHN-0160', { ok: false, errors: [name + ' holds no ' +
          'passkey, so there is no passwordless sign-in to disable.'] });
    }
    // THE LAST WAY IN, for every key at once. A person with no password
    // whose keys all go cannot sign in, and an operator must not do what
    // `removeKey()` refuses the owner — where a key is a way in at all.
    if (!this.hasPassword(name) &&
        this.deps.webauthnPolicy.useAllowed('primary').ok) {
      log.debug("Leaving Credentials.removePrimaryKeys(). They would have " +
                "no way in.");
      return coded('STS-AUTHN-0161', { ok: false, errors: [name + ' has no ' +
          'password, so their passkeys are the only way they ' +
          'can sign in. Reset their password (or issue a reset link) ' +
          'first, then disable the keys.'] });
    }
    try {
      directory.replaceWebauthn(name, []);
    } catch (e) {
      log.error(errorCodes.tag('STS-AUTHN-0163') + 'credentials: removing ' +
                'the passkeys of ' + name + ' threw: ' +
                e.message);
      log.debug("Leaving Credentials.removePrimaryKeys(). The store threw.");
      return coded('STS-AUTHN-0163', { ok: false, errors: ['The credential ' +
          'store refused the write: ' + e.message] });
    }
    log.info('credentials: ' + primary.length + ' passkey(s) of ' +
             name + ' were removed; they sign in with their password now.');
    log.debug("Leaving Credentials.removePrimaryKeys(). Removed " +
              primary.length + ".");
    return { ok: true, username: name,
             removed: primary.map((one) => this.keySummary(one)) };
  }

  // AN ADMINISTRATOR'S "DISABLE SECOND FACTORS": the authenticator app, the
  // recovery codes and — since #1135, when every key may be a second factor
  // — every passkey. Refused whole, as `removePrimaryKeys()` is, where the
  // keys are a person's only way in.
  /**
   * Removes a person's second factors: the authenticator app, the recovery
   * codes and every passkey.
   *
   * @param username - the person
   * @returns `{ ok: true, username, removed }`, or a refusal
   */
  removeSecondFactors(username) {
    const { log, errorCodes } = this.deps;
    const directory = this.directory;
    const coded = this.coded.bind(this);
    log.debug("Entering Credentials.removeSecondFactors().");
    const name = String(username || '').trim();
    if (!directory || typeof directory.replaceWebauthn !== 'function') {
      log.debug("Leaving Credentials.removeSecondFactors(). No store.");
      return coded('STS-AUTHN-0059', { ok: false, errors: ['No credential ' +
          'store is installed.'] });
    }
    const keys = this.keysOf(name);
    const mfa = keys;
    const hadTotp = !!this.totpOf(name);
    const hadCodes = !!this.backupCodesOf(name);
    const hadYubi = !!this.yubiStatusOf(name);
    if (!mfa.length && !hadTotp && !hadCodes && !hadYubi) {
      log.debug("Leaving Credentials.removeSecondFactors(). None held.");
      return coded('STS-AUTHN-0162', { ok: false, errors: [name + ' holds no ' +
          'second factor — no authenticator app, no passkey ' +
          'and no recovery codes — so there is nothing to disable.'] });
    }
    if (mfa.length && !this.hasPassword(name) &&
        this.deps.webauthnPolicy.useAllowed('primary').ok) {
      log.debug("Leaving Credentials.removeSecondFactors(). The keys are " +
                "their only way in.");
      return coded('STS-AUTHN-0161', { ok: false, errors: [name + ' has no ' +
          'password, so their passkeys are the only way they can sign in. ' +
          'Reset their password (or issue a reset link) first, then ' +
          'disable their second factors.'] });
    }
    const done = { totp: false, keys: [], backupCodes: false, yubi: false };
    try {
      if (mfa.length) {
        directory.replaceWebauthn(name, []);
        done.keys = mfa.map((one) => this.keySummary(one));
      }
      if (hadTotp) {
        directory.writeTotp(name, null);
        done.totp = true;
      }
      if (hadCodes) {
        directory.writeBackupCodes(name, null);
        done.backupCodes = true;
      }
      if (hadYubi) {
        const dropped = this.removeYubiOtp(name);
        if (dropped && dropped.ok === false) {
          throw new Error((dropped.errors && dropped.errors[0]) ||
                          'the YubiKey OTP credential could not be removed');
        }
        done.yubi = true;
      }
    } catch (e) {
      // WHAT WENT BEFORE THE THROW IS GONE AND IS REPORTED AS GONE, so a caller
      // emitting an event about each removal says what really happened.
      log.error(errorCodes.tag('STS-AUTHN-0163') + 'credentials: removing ' +
                'the second factors of ' + name + ' threw part way: ' +
                e.message);
      log.debug("Leaving Credentials.removeSecondFactors(). The store threw.");
      return coded('STS-AUTHN-0163', { ok: false, removed: done,
               errors: ['The credential store refused a write part way ' +
                        'through: ' + e.message +
                        '. What was removed before it is listed.'] });
    }
    this.abandonTotpEnrolment(name);
    log.info('credentials: every second factor of ' + name + ' was removed ' +
             '(authenticator app: ' + done.totp + ', mfa keys: ' +
             done.keys.length + ', recovery codes: ' + done.backupCodes + ').');
    log.debug("Leaving Credentials.removeSecondFactors(). Removed.");
    return { ok: true, username: name, removed: done };
  }

  // DECLARED AT REQUIRE TIME, for `cluster/cluster.js`'s reason: active-active
  // is held to the capability table before anything later in startup runs, so a
  // capability is the CODE being present. Each is the whole of its row — every
  // door that spends one of these values goes through a function above.
  //   * `authn.second-factors-once`: `verifyTotpAsync()`, the async recovery
  //     code door, `spendAssertion()`;
  //   * `credentials.links-once`: `spendActivation()`, `spendPasswordReset()`;
  //   * `ops.bootstrap-once`: `bootstrapOnce()`.
  /**
   * Declares the cluster capabilities this module provides: second factors
   * spent once, links spent once, and the bootstrap run once.
   */
  provideCapabilities() {
    const { log, capabilities } = this.deps;
    log.debug("Entering Credentials.provideCapabilities().");
    capabilities.provide('authn.second-factors-once');
    capabilities.provide('credentials.links-once');
    capabilities.provide('ops.bootstrap-once');
    log.debug("Leaving Credentials.provideCapabilities().");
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
const slot = new InstanceSlot<Credentials>(
  'common/credentials',
  () => new Credentials(Credentials.defaultDeps()),
  Credentials.wire,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The one place a presented password is verified, and the store of every
 * credential on a person's entry.
 *
 * The functions forward to the instance the composition root installs.
 * @namespace
 */
export = {
  Credentials: Credentials,
  // --- identity verifications, passed through (#127) ---
  readIdaVerifications: slot.forward('readIdaVerifications'),
  writeIdaVerifications: slot.forward('writeIdaVerifications'),
  readSelfIssuedSubjects: slot.forward('readSelfIssuedSubjects'),
  readPublishedDids: slot.forward('readPublishedDids'),
  writePublishedDids: slot.forward('writePublishedDids'),
  writeSelfIssuedSubjects: slot.forward('writeSelfIssuedSubjects'),
  selfIssuedSubjectOwner: slot.forward('selfIssuedSubjectOwner'),
  deviceStore: slot.forward('deviceStore'),
  oidfedStore: slot.forward('oidfedStore'),
  agentStore: slot.forward('agentStore'),
  delegationStore: slot.forward('delegationStore'),
  agentPlatformStore: slot.forward('agentPlatformStore'),
  audSubsOf: slot.forward('audSubsOf'),
  writeAudSubs: slot.forward('writeAudSubs'),
  claimsAggregationStore: slot.forward('claimsAggregationStore'),
  readCibaUserCode: slot.forward('readCibaUserCode'),
  writeCibaUserCode: slot.forward('writeCibaUserCode'),
  /**
   * Installs the instance the facades forward to, and runs its wiring.
   *
   * Installing twice, or after a default was built, is refused.
   * @param instance - the instance the composition root built
   */
  installInstance: (instance: Credentials): void => slot.install(instance),
  /**
   * Says where the instance the facades use came from.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  // --- the authenticator app (RFC 6238) ---
  TOTP_ATTRIBUTE: Credentials.TOTP_ATTRIBUTE,
  HOTP_ATTRIBUTE: Credentials.HOTP_ATTRIBUTE,
  HOTP_COUNTER_SCOPE: Credentials.HOTP_COUNTER_SCOPE,
  YUBI_ATTRIBUTE: Credentials.YUBI_ATTRIBUTE,
  YUBI_COUNTER_SCOPE: Credentials.YUBI_COUNTER_SCOPE,
  totpOf: slot.forward('totpOf'),
  // THE RECOVERY CODES (2026-09-10). `revealBackupCodes()` used to be the one
  // export here that handed back a live credential; since 2026-09-11 the set
  // is hashed and it only refuses — its own header says why it is kept.
  BACKUP_CODES_ATTRIBUTE: Credentials.BACKUP_CODES_ATTRIBUTE,
  // THE TWO-STEP ISSUE (2026-09-11). `ensureBackupCodes()` is gone: it issued
  // a set as a side effect of enrolling a second factor, which cannot survive
  // hashing — a hash can only be made while the code is in the clear, and an
  // automatic issue would hash a list nobody was looking at.
  beginBackupCodes: slot.forward('beginBackupCodes'),
  confirmBackupCodes: slot.forward('confirmBackupCodes'),
  discardBackupCodes: slot.forward('discardBackupCodes'),
  pendingBackupCodesFor: slot.forward('pendingBackupCodesFor'),
  backupCodeStatus: slot.forward('backupCodeStatus'),
  revealBackupCodes: slot.forward('revealBackupCodes'),
  verifyBackupCode: slot.forward('verifyBackupCode'),
  // The door the sign-in screen uses. See its header: a wrong code is ten
  // scrypt hashes, which is 906ms of blocked event loop on one thread.
  verifyBackupCodeAsync: slot.forward('verifyBackupCodeAsync'),
  removeBackupCodes: slot.forward('removeBackupCodes'),
  appPasswordsOf: slot.forward('appPasswordsOf'),
  passwordOnlyDoors: slot.forward('passwordOnlyDoors'),
  createAppPassword: slot.forward('createAppPassword'),
  revokeAppPassword: slot.forward('revokeAppPassword'),
  hasTotp: slot.forward('hasTotp'),
  beginTotpEnrolment: slot.forward('beginTotpEnrolment'),
  pendingTotpFor: slot.forward('pendingTotpFor'),
  abandonTotpEnrolment: slot.forward('abandonTotpEnrolment'),
  confirmTotpEnrolment: slot.forward('confirmTotpEnrolment'),
  verifyTotp: slot.forward('verifyTotp'),
  removeTotp: slot.forward('removeTotp'),
  secondFactorHolders: slot.forward('secondFactorHolders'),
  // THE USERS LIST'S THREE STEPS (#352): list, then decorate the shown rows,
  // and count everybody in one pass — see `secondFactorPopulation()`.
  secondFactorPopulation: slot.forward('secondFactorPopulation'),
  directoryFirstNames: slot.forward('directoryFirstNames'),
  directoryPeopleCount: slot.forward('directoryPeopleCount'),
  factorHolderRow: slot.forward('factorHolderRow'),
  factorHolderRowsAsync: slot.forward('factorHolderRowsAsync'),
  personDnsAsync: slot.forward('personDnsAsync'),
  factorCensus: slot.forward('factorCensus'),
  factorCensusAsync: slot.forward('factorCensusAsync'),
  directoryFactorCountsAsync: slot.forward('directoryFactorCountsAsync'),
  directoryPeopleNamedAsync: slot.forward('directoryPeopleNamedAsync'),
  directoryPeopleVersion: slot.forward('directoryPeopleVersion'),
  directoryFactorCounts: slot.forward('directoryFactorCounts'),
  directoryPeopleNamed: slot.forward('directoryPeopleNamed'),
  issueActivation: slot.forward('issueActivation'),
  checkActivation: slot.forward('checkActivation'),
  consumeActivation: slot.forward('consumeActivation'),
  activationPending: slot.forward('activationPending'),
  WEBAUTHN_ATTRIBUTE: Credentials.WEBAUTHN_ATTRIBUTE,
  USES: Credentials.USES,
  keyKind: Credentials.keyKind,
  keyAlgorithm: Credentials.keyAlgorithm,
  // #942: the report names an authenticator model by this string.
  aaguidString: Credentials.aaguidString,
  // #942: which stored values are keys, for the passkey report.
  keysOfValues: Credentials.keysOfValues,
  attestationAlgorithms: Credentials.attestationAlgorithms,
  renewAttestationEvidence: slot.forward('renewAttestationEvidence'),
  // #470: the passkey pages' group, provider and name for a stored key.
  keyGroup: Credentials.keyGroup,
  keyProvider: Credentials.keyProvider,
  keyName: Credentials.keyName,
  defaultKeyName: Credentials.defaultKeyName,
  keyProviderFor: Credentials.keyProviderFor,
  transportsOf: Credentials.transportsOf,
  discoverableOf: Credentials.discoverableOf,
  keysOf: slot.forward('keysOf'),
  // The WebAuthn user handle (#474).
  isUserHandle: Credentials.isUserHandle,
  withoutUsername: Credentials.withoutUsername,
  legacyUserHandle: Credentials.legacyUserHandle,
  newUserHandle: slot.forward('newUserHandle'),
  userHandleOf: slot.forward('userHandleOf'),
  ownerOfUserHandle: slot.forward('ownerOfUserHandle'),
  // The two lanes (#643).
  userHandleHolder: slot.forward('userHandleHolder'),
  keyLane: Credentials.keyLane,
  laneUser: Credentials.laneUser,
  laneSignalUser: Credentials.laneSignalUser,
  isLaneName: Credentials.isLaneName,
  LANES: Credentials.LANES,
  userHandleRefusal: slot.forward('userHandleRefusal'),
  addKey: slot.forward('addKey'),
  // #1955 P7: a legacy U2F credential imported by value.
  importU2fKey: slot.forward('importU2fKey'),
  appIdOf: Credentials.appIdOf,
  reportedCredProtect: Credentials.reportedCredProtect,
  removeKey: slot.forward('removeKey'),
  renameKey: slot.forward('renameKey'),
  // THE TWO-STEP ENROLMENT (2026-09-10), which is what lets somebody hold a
  // BACKUP key. `/portal/keys` drives all four; the sign-in screen's
  // enrol-on-first-use path does not, because there the ceremony is part of a
  // sign-in and the pending record it binds to is `authn.js`'s.
  beginKeyEnrolment: slot.forward('beginKeyEnrolment'),
  pendingKeyEnrolmentFor: slot.forward('pendingKeyEnrolmentFor'),
  abandonKeyEnrolment: slot.forward('abandonKeyEnrolment'),
  forgetPending: slot.forward('forgetPending'),
  confirmKeyEnrolment: slot.forward('confirmKeyEnrolment'),
  // Upgrading a classical passkey to an ML-DSA one (#939).
  keyUpgradeHistory: Credentials.keyUpgradeHistory,
  keyUpgradeRefusal: slot.forward('keyUpgradeRefusal'),
  upgradableKeysOf: slot.forward('upgradableKeysOf'),
  pendingKeyUpgradeFor: slot.forward('pendingKeyUpgradeFor'),
  beginKeyUpgrade: slot.forward('beginKeyUpgrade'),
  proveKeyUpgrade: slot.forward('proveKeyUpgrade'),
  confirmKeyUpgrade: slot.forward('confirmKeyUpgrade'),
  // AN ADMINISTRATOR'S ENROLMENT ON SOMEBODY'S BEHALF (#945): the same two
  // steps, bound to the administrator and the person, and `enrolledBy`.
  beginAdminKeyEnrolment: slot.forward('beginAdminKeyEnrolment'),
  pendingAdminKeyEnrolment: slot.forward('pendingAdminKeyEnrolment'),
  abandonAdminKeyEnrolment: slot.forward('abandonAdminKeyEnrolment'),
  confirmAdminKeyEnrolment: slot.forward('confirmAdminKeyEnrolment'),
  enrolledByOf: Credentials.enrolledByOf,
  ADMIN_ENROLMENT_SCOPE: Credentials.ADMIN_ENROLMENT_SCOPE,
  ADMIN_ENROLMENT_TTL_MS: Credentials.ADMIN_ENROLMENT_TTL_MS,
  addKeyClaimed: slot.forward('addKeyClaimed'),
  noteKeyUsed: slot.forward('noteKeyUsed'),
  androidAttestedCredentials: slot.forward('androidAttestedCredentials'),
  androidAttestedCredentialsAsync:
    slot.forward('androidAttestedCredentialsAsync'),
  backfillAndroidMarkers: slot.forward('backfillAndroidMarkers'),
  androidMarkerOf: Credentials.androidMarkerOf,
  noteAndroidRegistration: Credentials.noteAndroidRegistration,
  isAndroidRecheckable: Credentials.isAndroidRecheckable,
  ANDROID_MARKER_ATTRIBUTE: Credentials.ANDROID_MARKER_ATTRIBUTE,
  untrustKeyAttestation: slot.forward('untrustKeyAttestation'),
  noteKeyAttestationRefused: slot.forward('noteKeyAttestationRefused'),
  noteKeyPolicyRefused: slot.forward('noteKeyPolicyRefused'),
  noteKeyCloned: slot.forward('noteKeyCloned'),
  noteBootstrapPassword: slot.forward('noteBootstrapPassword'),
  mechanismsFor: slot.forward('mechanismsFor'),
  secondFactorDemand: slot.forward('secondFactorDemand'),
  serviceAccountRefusesDoor: slot.forward('serviceAccountRefusesDoor'),
  rotatesThroughDestination: slot.forward('rotatesThroughDestination'),
  bootstrap: slot.forward('bootstrap'),
  writeBootstrapPassword: slot.forward('writeBootstrapPassword'),
  PASSWORD_ATTRIBUTE: Credentials.PASSWORD_ATTRIBUTE,
  RESERVED_REFUSAL: Credentials.RESERVED_REFUSAL,
  setDirectory: slot.forward('setDirectory'),
  directoryInstalled: slot.forward('directoryInstalled'),
  addDirectoryHooks: slot.forward('addDirectoryHooks'),
  // The plaintext-password observer (2026-09-12) — see the block above it.
  setPasswordObserver: slot.forward('setPasswordObserver'),
  storable: slot.forward('storable'),
  verify: slot.forward('verify'),
  verifyAsync: slot.forward('verifyAsync'),
  upgradeHash: slot.forward('upgradeHash'),
  upgradeHashAsync: slot.forward('upgradeHashAsync'),
  // A PASSWORD THAT MUST BE CHANGED (2026-09-13) — see resetRefusal().
  passwordResetRequired: slot.forward('passwordResetRequired'),
  setPasswordResetRequired: slot.forward('setPasswordResetRequired'),
  setPassword: slot.forward('setPassword'),
  generatePassword: slot.forward('generatePassword'),
  // The password policy, for a door that wants to say so before it tries —
  // `passwordRules()` for a form to print, `passwordProblem()` for the shape of
  // one password, and `preparePassword()` for the LDAP handlers, which have to
  // apply a change inside an atomic modify rather than have it written for
  // them.
  passwordProblem: slot.forward('passwordProblem'),
  passwordRules: slot.forward('passwordRules'),
  preparePassword: slot.forward('preparePassword'),
  passwordWritten: slot.forward('passwordWritten'),
  hasPassword: slot.forward('hasPassword'),
  // WHAT AN ADMINISTRATOR DOES FROM A PERSON'S /admin/users PAGE (2026-09-13)
  // — see the block above module.exports.
  removePassword: slot.forward('removePassword'),
  issuePasswordReset: slot.forward('issuePasswordReset'),
  checkPasswordReset: slot.forward('checkPasswordReset'),
  consumePasswordReset: slot.forward('consumePasswordReset'),
  holdsPasskey: slot.forward('holdsPasskey'),
  recoveryPending: slot.forward('recoveryPending'),
  holdsSmartCard: slot.forward('holdsSmartCard'),
  recoveryCovered: slot.forward('recoveryCovered'),
  smartCardAnswersRecovery: slot.forward('smartCardAnswersRecovery'),
  setRecoveryPending: slot.forward('setRecoveryPending'),
  recoveryHoldRequired: slot.forward('recoveryHoldRequired'),
  noteRecovery: slot.forward('noteRecovery'),
  noteActivationRecovery: slot.forward('noteActivationRecovery'),
  passwordResetPending: slot.forward('passwordResetPending'),
  mfaRequirementFor: slot.forward('mfaRequirementFor'),
  accountDisabled: slot.forward('accountDisabled'),
  accountDisabledState: slot.forward('accountDisabledState'),
  disabledRefusal: slot.forward('disabledRefusal'),
  setAccountDisabled: slot.forward('setAccountDisabled'),
  setMfaRequired: slot.forward('setMfaRequired'),
  // #108: the person's half of the delegation policy.
  delegationFactsFor: slot.forward('delegationFactsFor'),
  delegationFlaggedPersons: slot.forward('delegationFlaggedPersons'),
  setNotDelegated: slot.forward('setNotDelegated'),
  setMayAct: slot.forward('setMayAct'),
  findDelegateCandidates: slot.forward('findDelegateCandidates'),
  setDelegationSemantics: slot.forward('setDelegationSemantics'),
  removePrimaryKeys: slot.forward('removePrimaryKeys'),
  removeSecondFactors: slot.forward('removeSecondFactors'),
  // SEVERAL NODES AGAINST ONE STORE (2026-09-14, #46) — each is argued above
  // its definition.
  verifyTotpAsync: slot.forward('verifyTotpAsync'),
  // #1955 P4: the HOTP credential, beside the authenticator app's.
  verifyAppCodeAsync: slot.forward('verifyAppCodeAsync'),
  hotpOf: slot.forward('hotpOf'),
  hasHotp: slot.forward('hasHotp'),
  beginHotpEnrolment: slot.forward('beginHotpEnrolment'),
  pendingHotpFor: slot.forward('pendingHotpFor'),
  abandonHotpEnrolment: slot.forward('abandonHotpEnrolment'),
  confirmHotpEnrolment: slot.forward('confirmHotpEnrolment'),
  installImportedOath: slot.forward('installImportedOath'),
  removeHotp: slot.forward('removeHotp'),
  verifyHotpAsync: slot.forward('verifyHotpAsync'),
  resyncHotpAsync: slot.forward('resyncHotpAsync'),
  // #1955 P5: the YubiKey OTP credential.
  yubiStatusOf: slot.forward('yubiStatusOf'),
  beginYubiEnrolment: slot.forward('beginYubiEnrolment'),
  pendingYubiFor: slot.forward('pendingYubiFor'),
  abandonYubiEnrolment: slot.forward('abandonYubiEnrolment'),
  confirmYubiEnrolment: slot.forward('confirmYubiEnrolment'),
  installImportedYubi: slot.forward('installImportedYubi'),
  removeYubiOtp: slot.forward('removeYubiOtp'),
  codeCredentialCopy: slot.forward('codeCredentialCopy'),
  verifyYubiOtpAsync: slot.forward('verifyYubiOtpAsync'),
  yubiPasswordSplit: slot.forward('yubiPasswordSplit'),
  spendAssertion: slot.forward('spendAssertion'),
  reconcileBackupCodes: slot.forward('reconcileBackupCodes'),
  spendActivation: slot.forward('spendActivation'),
  spendPasswordReset: slot.forward('spendPasswordReset'),
  releaseLink: slot.forward('releaseLink'),
  bootstrapOnce: slot.forward('bootstrapOnce')
};
