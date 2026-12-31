// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: krb5_person_keys.ts
//
// ===========================================================================
// STORED KERBEROS LONG-TERM KEYS: A DIRECTORY PERSON'S, AND A SERVICE
// PRINCIPAL'S (2026-09-12).
//
// A PRODUCT-MODE KDC AUTHENTICATED NOBODY UNTIL THIS FILE, and the reason was
// structural rather than an omission. Development keys every user from ONE
// shared password (`krb5.userPassword`) and creates accounts on demand; product
// mode turns both off, and what it has instead is a person's REAL password —
// stored as a scrypt hash on their directory entry by `common/credentials.ts`.
// A Kerberos key is RFC 3961's string-to-key over the PLAINTEXT and a salt, and
// no key can be derived from a hash. So there were no keys, and there was no
// account a person could use.
//
// THE DESIGN IS ONE SENTENCE: **DERIVE THE KEYS AT THE MOMENTS A PLAINTEXT
// PASSWORD IS IN HAND, AND STORE THEM ON THE PERSON'S OWN ENTRY.** There are
// exactly two such moments and `credentials.js` reports both through its
// password observer (rule 3e, argued there):
//
//   * the password is SET — the console, `/admin-api`, the portal's form, an
//     activation link, the product-mode bootstrap. The keys REPLACE any held
//     and the kvno moves up by one, so an AS-REQ with the old password fails
//     pre-authentication.
//   * the password is VERIFIED — the sign-in screen, an LDAP bind, SCIM Basic,
//     a WS-Trust UsernameToken, SSF Basic, the password grant. This is the
//     UPGRADE PATH for everybody who had a password before this file existed:
//     their first sign-in anywhere derives their keys. It derives only when the
//     keys are missing, cover fewer enctypes than `krb5.enctypes`, or were made
//     from a password the entry no longer holds.
//
// ---------------------------------------------------------------------------
// THE WINDOW, SAID RATHER THAN DISCOVERED.
//
// `setPassword()` and `verify()` are synchronous and RFC 3961 string-to-key is
// not — it is PBKDF2 through Web Crypto, 4096 iterations for the SHA-1 AES
// profiles and 32768 for RFC 8009's — so the derivation is kicked off AFTER the
// act and runs on its own. **A PASSWORD SET NOW HAS NO KEYS FOR A FEW TENS OF
// MILLISECONDS**, and in that window the KDC refuses the person with "sign in
// once" rather than accepting anything. The window can never be the dangerous
// way round: the keys carry a STAMP of the password hash they were derived
// beside, and the KDC refuses keys whose stamp is not the entry's current hash
// — so a key made from an OLD password is never used after the password
// changes, however the change arrived. An LDAP modify of `userPassword`
// included, which never passes through the observer at all and is caught by the
// stamp at the next AS-REQ and repaired at the next sign-in.
//
// A derivation that FAILS is logged and audited (`STS-KRB-0107`) and changes
// nothing about the act it observed: a sign-in is never delayed and never
// refused because a key could not be made.
//
// The plaintext is held by the closure of that one derivation and nowhere
// else, and is dropped when it settles. A JavaScript string cannot be wiped —
// `common/keystore.js` says the same thing about a decrypted signing key — so
// the claim is about the window, not about memory.
//
// ---------------------------------------------------------------------------
// WHERE THE KEYS LIVE, AND WHY TWO ATTRIBUTES RATHER THAN ONE PER ENCTYPE.
//
// On a person: `stsKrb5Keys` and `stsKrb5KeyInfo`. On a service principal's
// application entry under `ou=applications`: `krb5ServiceKeys` and
// `krb5ServiceKeyInfo`. The first of each pair is ONE value — a JSON document
// carrying the NAME, the REALM, the KVNO, the password STAMP and every
// enctype's key — SEALED as a whole under the key-encryption key wherever that
// key outlives the process (`keystore.persists()`, which is
// `writeTotpRecord()`'s rule and for its reason: development's key is
// ephemeral, and a directory attribute sealed under it is permanent garbage
// after a restart).
//
// **ONE SEALED VALUE IS THE SECURITY OF THE STORAGE.** The authentication tag
// covers the name and the stamp beside the keys, so a sealed value copied onto
// somebody else's entry names the wrong person, and one copied back after a
// password change carries the wrong stamp — both are refused by the reader.
// One value per enctype could have been spliced. In product mode a CLEAR value
// is refused outright, so an `ldapmodify` cannot plant a key it chose.
//
// The second of each pair is PUBLIC — the kvno, the enctypes, when, and how —
// so every page listing principals can say what is held without opening a key.
//
// ---------------------------------------------------------------------------
// WHICH TRUST REALM: THE AMBIENT ONE, SINCE 2026-09-15.
//
// This read *the KDC answers in no trust realm, so this file reads and writes
// the DEFAULT trust realm's directory* — pinned there by `ldap_server.js`'s
// slot — and *a password set or verified inside another trust realm derives
// NOTHING*. Both halves are gone: a trust realm whose Kerberos is on has a
// Kerberos realm and a principal database of its own, so a person in THAT
// realm's directory is a principal of THAT realm's KDC, and their keys belong
// on their own entry in their own realm.
//
// So every function here works in the AMBIENT realm — the realm a password was
// set in, or the realm the KDC entered for the request it is answering — and
// `principals.REALM` answers for that realm. What decides whether keys are
// derived at all is no longer "is this the default realm" but
// `principals.enabledIn()`: a realm with no KDC has nothing to hold keys for,
// which is the same sentence the old rule made about every realm but one.
//
// ---------------------------------------------------------------------------
// SERVICE PRINCIPALS, AND THE ONE TIME A KEY LEAVES THIS SERVICE.
//
// A service does not type a password. An operator creates one at
// `/admin/kerberos/principals` (or `POST /admin-api/kerberos/principals/
// create-service`), this file makes a RANDOM key per enctype, stores it sealed
// on the application entry for `<spn>@<realm>`, and hands back an MIT keytab
// (`krb5_keytab.ts`) — ONCE, as the answer to that request. Nothing reads a
// key back out afterwards; a service that has lost its keytab is ROTATED, which
// adds one to the kvno and hands over a new keytab carrying the previous kvno
// too, and tickets issued under the old key go on being accepted until they
// could have expired (PREVIOUS KEY VERSIONS, below) and are then refused
// KRB_AP_ERR_BADKEYVER. The KDC and
// this service's own acceptor prefer a stored key over one built from
// `krb5.servicePassword`, so the acceptor's SPN can be given a real keytab too.
//
// ---------------------------------------------------------------------------
// WHAT IT REQUIRES, AND WHAT IT MUST NOT BE REQUIRED BY.
//
// A LIBRARY (rule 3): it registers no route. It requires the principal
// database, the codec, the keytab writer and eight `common/` libraries —
// none of which requires it back. Two slots point INTO it and two OUT of it:
//
//   * `credentials.setPasswordObserver()` and `principals.setKeySource()` are
//     filled HERE, at require time. See each for its rule-3e argument.
//   * `setDirectory()` is filled by `ldap/ldap_server.js`, for the reason every
//     directory slot in this service is.
//
// **IT IS REACHABLE FROM NONE OF `krb5_kdc.js`, `krb5_service.js` AND
// `spnego.js`**, which kept it out of the parent project's `tests/Dockerfile`
// COPY set (an obligation until #1280; the arrangement stands): the principal
// database reaches it only through a slot, and the modules that require it
// are `ldap/ldap_server.js` and the two `admin-core/` halves.
// ===========================================================================

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16) — `common/realm_chooser.ts`'s
// shape:
//
//   * **`Krb5PersonKeys` TAKES EVERY MODULE IT USES THROUGH ITS CONSTRUCTOR**
//     (`Krb5PersonKeysDeps`): the logger, the settings, the realm registry,
//     the key store, the credential store, the application registry, the
//     audit log, the error codes, the Kerberos codec and principal database
//     (both JavaScript, and required as they were),
//     the keytab writer
//     and `common/crypto.js`. The principal database is typed by what this
//     file reads of it, because several of those members are getters its
//     `module.exports` gains after the object literal.
//   * **THE DIRECTORY SLOT IS STATE OF THE INSTANCE**; the in-flight
//     derivations stay a module-level `Map`, declared as it was.
//   * **THE TWO SLOTS THIS FILE FILLS** are filled by `installSlots()`, which
//     `Krb5PersonKeys.wire()` calls when the instance is installed (#50, R2):
//     the composition root builds the instance, and a process without the
//     root builds a default, and wires it, at load, where the original filled
//     them. The module still exports every old name, as a FACADE forwarding
//     to that one instance; `Krb5PersonKeys` is exported beside them for that
//     root.
//   * **THE CODEC REQUIRES ARE EXTENSIONLESS NOW** (`./krb5_crypto`), which
//     resolves to the same files.
// ---------------------------------------------------------------------------

import stsCrypto = require('../common/crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import config = require('../common/config');
import realms = require('../common/realms');
import keystore = require('../common/keystore');
import credentials = require('../common/credentials');
import applications = require('../common/applications');
import audit = require('../common/audit');
import LogInterval = require('../common/log_interval');
import errorCodes = require('../common/error_codes');
import RegistrationGate = require('../common/registration_gate');
import mode = require('../common/mode');
import DirectorySecrets = require('../ldap/directory_secrets');
import kbytes = require('./krb5_bytes');
import principals = require('./krb5_principals');
import keytab = require('./krb5_keytab');
// FAST, OTP PRE-AUTHENTICATION AND AUTHENTICATION INDICATORS (#173). Built
// here and handed to the KDC INSIDE the key source, so `krb5_kdc.js` reaches
// it through the slot it already reads and gains no require (see
// `installSlots()`).
import Krb5Fast = require('./krb5_fast');
import Krb5Pkinit = require('./krb5_pkinit');

// A stored record, an info value, a directory row: JSON this file wrote.
type Json = any;

// The six hooks `ldap/ldap_server.js` installs through `setDirectory()`.
interface DirectoryHooks {
  readPerson(name: string): Json;
  writePerson(name: string, keys: string | null,
              info: string | null): boolean;
  personKeyInfos(): Json[];
  readService(identifier: string): Json;
  writeService(identifier: string, keys: string | null,
               info: string | null): boolean;
  serviceKeyInfos(): Json[];
  // A COMPARE THE STORE DECIDES (#2503), called in the same turn as a
  // `writePerson()` or `writeService()` that compared first: settles
  // `{ held }` once that write has committed. `name` is a username or an
  // entry's DN (a service's, from `readService()`). Optional: without it
  // every compare is this process's.
  guardWrite?(name: string, compared: string[],
              written?: string[]): Promise<{ held: boolean;
                                            conflicts?: string[] }>;
  // WHO HOLDS A NAME (#2705): the usernames of the people whose
  // `userPrincipalName` (`upn`) or `mail` is `value`, at most three, or null
  // when the directory cannot answer yet. Optional: without it an
  // NT-ENTERPRISE name resolves by its implicit UPN only.
  peopleNamed?(kind: string, value: string): string[] | null;
}

// THE ATTRIBUTES A KEY WRITE COMPARES (#2503): the password the keys come
// from, and the record it replaces (an operator's "drop previous versions",
// or another process's derivation, must not be written back over).
const KEY_ATTRIBUTES = ['stsKrb5Keys', 'stsKrb5KeyInfo'];
const KEY_COMPARED = ['userPassword'].concat(KEY_ATTRIBUTES);

// What this file reads of the (JavaScript) principal database.
interface PrincipalDatabase {
  readonly REALM: string;
  readonly KDC_ETYPES: number[];
  readonly seedsDemoPrincipals: boolean;
  readonly KVNO: number;
  // Whether this realm's krbtgt is derived from krb5.krbtgtPassword (#169).
  readonly krbtgtFromPassword: boolean;
  userSalt(realm: string, name: string): string;
  enabledIn(realmId: string): boolean;
  kerberosRealmOf(realmId?: string): Json;
  // The acceptor's configured account, without the key source (2026-10-12).
  acceptorAccount?(): Json;
  find(name: string[], realm?: string): Json;
  longTermKey(principal: Json, etype: number): Promise<Uint8Array>;
  setKeySource?(source: {
    personKeys(name: string): Json;
    serviceKeys(spn: string): Json;
    krbtgtKeys?(): Json;
    acceptorKeyMissing?(spn: string): boolean;
    personDisabled?(name: string): boolean;
    nameStanding?(name: string): string;
    peopleNamed?(kind: string, value: string): string[] | null;
    userNameHolders?(name: string, implicit: string,
                     upn: boolean): Json | null;
    personSecondFactor?(name: string): Json;
    decideSignIn?(name: string, detail: Json): Promise<Json>;
    outdatedKeyRefusal?(name: string, etype: number,
                        had: number | null): Json;
    fast?: Krb5Fast;
    pkinit?: Krb5Pkinit;
  }): unknown;
}

// What this file reads of the credential store.
interface CredentialStore {
  setPasswordObserver?(fn: (name: string, password: string,
                            info?: Json) => void): unknown;
  secondFactorDemand?(name: string): Json;
  serviceAccountRefusesDoor?(name: string, door: string): boolean;
}

// What `openRecord()` answers.
interface Opened {
  ok: boolean;
  record?: Json;
  why?: string;
}

// Who asked for an act, for the audit row.
interface ActContext {
  actor?: unknown;
  via?: unknown;
}

// The password act a derivation follows (#2236): CAEP's word for who made
// it, and its instant in epoch milliseconds.
interface KeyCause {
  initiatingEntity?: string;
  atMs?: number;
}

interface Krb5PersonKeysDeps {
  log: typeof helpers.log;
  config: typeof config;
  realms: typeof realms;
  keystore: typeof keystore;
  credentials: CredentialStore;
  applications: typeof applications;
  audit: typeof audit;
  errorCodes: typeof errorCodes;
  mode: typeof mode;
  kbytes: Json;
  principals: PrincipalDatabase;
  keytab: typeof keytab;
  stsCrypto: typeof stsCrypto;
  fast: Krb5Fast;
  pkinit: Krb5Pkinit;
  // LAZILY, each (#169): the claim a cluster's first krbtgt key is made
  // under, and the store it is made against. Both load after this module in
  // the composition root, and neither is wanted by a process with no store.
  claims: () => Json;
  persistence: () => Json;
  // LAZILY too (#2404): the cluster's membership, for the version gate on a
  // raised iteration count. `cluster/cluster.js` loads before this module,
  // but nothing here needs it in a process with no cluster.
  cluster: () => Json;
  // LAZILY (#2618): when the realm's grace for old-count keys began
  // (`krb5_s2k_grace.js`), which requires this module lazily in turn.
  s2kGrace: () => Json;
}

// The first release whose KDC reads a stored `iterations` and advertises
// it (#2404). A cluster node older than this derives at the default count
// and writes a record without the field, so no node raises a count until
// every live member reports at least this version.
const ITERATIONS_MIN_VERSION = [1, 2, 0];

// What `keystore.seal()` counts these under, for `/admin/encryption`.
const SEAL_LABEL = 'kerberos-keys';

const PERSON_KEYS_ATTRIBUTE = 'stsKrb5Keys';
const PERSON_INFO_ATTRIBUTE = 'stsKrb5KeyInfo';
const SERVICE_KEYS_ATTRIBUTE = 'krb5ServiceKeys';
const SERVICE_INFO_ATTRIBUTE = 'krb5ServiceKeyInfo';

// The two that are never drawn anywhere, ciphertext included. `ldap_server.js`
// withholds them from the directory dump and from an LDAP search, and
// `applications.js` from every application view.
const WITHHELD_ATTRIBUTES = [PERSON_KEYS_ATTRIBUTE, SERVICE_KEYS_ATTRIBUTE];

// The record format, so that a value written by a later shape is refused by
// name rather than read wrongly.
const RECORD_VERSION = 1;

// ---------------------------------------------------------------------------
// THE DERIVATION's queues — see `observePassword()`.
//
// KEYED BY REALM AND NAME SINCE 2026-09-15. It was the name alone, which was
// one queue per person while there was one KDC; with a KDC per trust realm the
// same username exists in several realms as several people, and a derivation
// for one would serialise behind — and be waited on by — another realm's.
// ---------------------------------------------------------------------------
const inFlight: Map<string, Promise<unknown>> = new Map();

// What the password observer saw of a person's keys at the act (#2606):
// `Krb5PersonKeys.clearedSince()` compares the entry against it.
interface ObservedKeys {
  generation: number;
  hadKeys: boolean;
}

// THE KRBTGT CREATIONS IN FLIGHT, per trust realm (#169) — see
// `ensureKrbtgtKey()`. Bounded by the realms, like the queue above.
const krbtgtInFlight: Map<string, Promise<Json>> = new Map();

// The realms whose unreadable krbtgt record has been reported, so a KDC asking
// on every request says it ONCE per process (bounded by the realms).
const krbtgtUnreadableSaid: Set<string> = new Set();

// How long a node holds the right to make a realm's first krbtgt key.
const KRBTGT_CREATE_CLAIM_MS = 60000;

// THE ACCEPTOR KEYS IN FLIGHT, per trust realm (2026-10-12) — see
// `ensureAcceptorKey()` — and the realms whose failure to make one has been
// said, so an acceptor asking on every request reports it ONCE per process.
// Both bounded by the realms.
const acceptorInFlight: Map<string, Promise<Json>> = new Map();

// THE PEOPLE SEEN USING AN OLD-COUNT KEY INSIDE THE GRACE (#2618), by realm
// and name, on the UTC day `graceSeenDay`: a person is logged at
// most once a day per process, not on every AS-REQ (the rule against
// per-event logs). Emptied when the day changes and bounded by
// GRACE_SEEN_MAX, past which it is emptied too and the day starts over.
// Read and written with no await between.
const graceSeen: Set<string> = new Set();
let graceSeenDay = '';
const GRACE_SEEN_MAX = 10000;
const acceptorFailureSaid: Set<string> = new Set();

// What `info.generated` says on the application entry of a key this service
// made for its own acceptor, so that an operator's password still wins over it.
const ACCEPTOR_GENERATED = 'acceptor';

/**
 * The Kerberos keys this service stores on directory entries: a person's,
 * derived from their password at the moments it is in hand; a service
 * principal's, random, handed over once as a keytab; and each realm's random
 * krbtgt key. All sealed, and never read back out.
 *
 * It is the KDC's key source, installed into `krb5_principals.js`.
 */
class Krb5PersonKeys {
  /**
   * The keystore label the sealed keys are counted under.
   */
  static readonly SEAL_LABEL = SEAL_LABEL;
  /**
   * The person attribute holding the sealed keys.
   */
  static readonly PERSON_KEYS_ATTRIBUTE = PERSON_KEYS_ATTRIBUTE;
  /**
   * The person attribute holding the keys' public description.
   */
  static readonly PERSON_INFO_ATTRIBUTE = PERSON_INFO_ATTRIBUTE;
  /**
   * The application attribute holding a service principal's sealed keys.
   */
  static readonly SERVICE_KEYS_ATTRIBUTE = SERVICE_KEYS_ATTRIBUTE;
  /**
   * The application attribute holding the service keys' public description.
   */
  static readonly SERVICE_INFO_ATTRIBUTE = SERVICE_INFO_ATTRIBUTE;
  /**
   * The two person attributes.
   */
  static readonly ATTRIBUTES = [PERSON_KEYS_ATTRIBUTE, PERSON_INFO_ATTRIBUTE];
  /**
   * The two attributes never drawn anywhere, ciphertext included.
   */
  static readonly WITHHELD_ATTRIBUTES = WITHHELD_ATTRIBUTES;
  /**
   * The sealed record's format version.
   */
  static readonly RECORD_VERSION = RECORD_VERSION;

  private directory: DirectoryHooks | null = null;

  /**
   * Builds the register over the given dependencies.
   *
   * @param deps - the modules it uses, the FAST handler, and the cluster claims
   *   and persistence as loaders
   */
  constructor(private readonly deps: Krb5PersonKeysDeps) {
    deps.log.debug("Entering Krb5PersonKeys.constructor().");
    deps.log.debug("Leaving Krb5PersonKeys.constructor().");
  }

  // What the composition root passes, from the real modules — what
  // loading this module passed before #50's R2.
  /**
   * Returns the dependencies the composition root passes, from the real
   * modules.
   *
   * @returns the dependencies
   */
  static defaultDeps(): Krb5PersonKeysDeps {
    helpers.log.debug("Entering Krb5PersonKeys.defaultDeps().");
    helpers.log.debug("Leaving Krb5PersonKeys.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      realms: realms,
      keystore: keystore,
      credentials: credentials as CredentialStore,
      applications: applications,
      audit: audit,
      errorCodes: errorCodes,
      mode: mode,
      kbytes: kbytes,
      principals: principals as unknown as PrincipalDatabase,
      keytab: keytab,
      stsCrypto: stsCrypto,
      fast: new Krb5Fast(Krb5Fast.defaultDeps()),
      pkinit: new Krb5Pkinit(Krb5Pkinit.defaultDeps()),
      claims: function (): Json {
        return require('../cluster/cluster_claims');
      },
      persistence: function (): Json {
        return require('../persistence/persistence');
      },
      cluster: function (): Json {
        return require('../cluster/cluster');
      },
      s2kGrace: function (): Json {
        return require('./krb5_s2k_grace');
      }
    };
  }

  // What loading this module did with its instance before #50's R2, now
  // done by the slot for whichever instance is installed: its two slot fills.
  /**
   * Fills the password observer and the KDC's key source for the installed
   * instance.
   *
   * @param instance - the installed instance
   */
  static wire(instance: Krb5PersonKeys): void {
    helpers.log.debug("Entering Krb5PersonKeys.wire().");
    instance.installSlots();
    helpers.log.debug("Leaving Krb5PersonKeys.wire().");
  }

  /**
   * Installs the directory hooks the keys are read and written through, from
   * `ldap/ldap_server.js`; validated whole. Null clears them.
   *
   * @param hooks - `readPerson`, `writePerson`, `personKeyInfos`,
   *   `readService`, `writeService` and `serviceKeyInfos`, or null
   * @returns whether they were installed
   */
  setDirectory(hooks: DirectoryHooks | null): boolean {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Krb5PersonKeys.setDirectory().');
    if (hooks === null) {
      // CLEARED, which only a test does: `tests/CLAUDE.md`'s rule is that a
      // slot somebody stubbed is put back to what was there, and in a process
      // that never loaded the directory what was there is nothing.
      this.directory = null;
      log.debug('Leaving Krb5PersonKeys.setDirectory(). Cleared.');
      return true;
    }
    const needed = ['readPerson', 'writePerson', 'personKeyInfos',
                    'readService', 'writeService', 'serviceKeyInfos'];
    const missing = needed.filter(function (name) {
      return !hooks || typeof hooks[name] !== 'function';
    });
    if (missing.length) {
      // WHOLE, for `admin.js`'s `setLogoutReader()` reason: a register that
      // could read people and not write them would derive keys it could never
      // store, on every sign-in, for ever.
      log.error(errorCodes.tag('STS-KRB-0110') +
                'krb5-keys: setDirectory() was given something without ' +
                missing.join(', ') + ', so it was refused whole. No person ' +
                'will get Kerberos keys and no service principal can be ' +
                'stored.');
      log.debug('Leaving Krb5PersonKeys.setDirectory(). Refused.');
      return false;
    }
    this.directory = hooks;
    log.debug('Leaving Krb5PersonKeys.setDirectory(). Installed.');
    return true;
  }

  /**
   * Says whether the directory hooks are installed.
   *
   * @returns whether they are
   */
  installed(): boolean {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.installed().");
    log.debug("Leaving Krb5PersonKeys.installed().");
    return !!this.directory;
  }

  // What is installed, so a test that stubs the slot can put back exactly
  // that.
  /**
   * Returns the installed directory hooks, so a test that stubs them can put
   * them back.
   *
   * @returns the hooks, or null
   */
  currentDirectory(): DirectoryHooks | null {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.currentDirectory().");
    log.debug("Leaving Krb5PersonKeys.currentDirectory().");
    return this.directory;
  }

  // Whether the AMBIENT trust realm's KDC is a product one — decided when that
  // realm's principal database was built, which is the only mode its KDC
  // answers in.
  /**
   * Says whether the ambient trust realm's KDC is a product one.
   *
   * @returns whether it is
   */
  productKdc(): boolean {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.productKdc().");
    log.debug("Leaving Krb5PersonKeys.productKdc().");
    return !principals.seedsDemoPrincipals;
  }

  /**
   * Says whether directory people get Kerberos keys (`krb5.personKeys`).
   *
   * @returns whether they do
   */
  personKeysEnabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering Krb5PersonKeys.personKeysEnabled().");
    log.debug("Leaving Krb5PersonKeys.personKeysEnabled().");
    return config.value('krb5.personKeys') !== false;
  }

  // A short, one-way fingerprint of the STORED password hash. It is what binds
  // a set of keys to the password they were derived beside: the hash changes
  // on every password set (scrypt salts it), so a stamp that no longer matches
  // is a key made from a password the person no longer has. Not a secret — it
  // is a digest of a digest — but it is only ever TRUSTED from inside the
  // seal.
  /**
   * Returns the one-way fingerprint of a stored password hash that binds a set
   * of keys to the password they were derived beside.
   *
   * @param storedHash - the stored password hash
   * @returns the stamp
   */
  stampOf(storedHash: unknown): string {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering Krb5PersonKeys.stampOf().");
    log.debug("Leaving Krb5PersonKeys.stampOf().");
    return stsCrypto.digest('sha256', String(storedHash || ''), 'hex')
      .slice(0, 32);
  }

  private saltFor(name: string): string {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.saltFor().");
    log.debug("Leaving Krb5PersonKeys.saltFor().");
    return principals.userSalt(principals.REALM, name);
  }

  // A principal name this file will key: one component, printable, and
  // nothing that `ldap_server.js`'s lookup would read as a DN. AN '@' IS
  // ALLOWED (#3349): a user name may be an address, and RFC 4120 puts no
  // meaning on the character inside a component. Which names with one reach
  // two people is `krb5_principals.js`'s `userNameRefusal()`, asked at each
  // request. A name refused here is refused for its characters alone,
  // whoever it is, so the KDC may say why.
  private personNameProblem(name: unknown): string {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.personNameProblem().");
    const text = String(name == null ? '' : name);
    if (!text) {
      log.debug("Leaving Krb5PersonKeys.personNameProblem().");
      return 'no name';
    }
    if (text.length > 255 || /[\s/=,\\\x00-\x1f]/.test(text)) {
      log.debug("Leaving Krb5PersonKeys.personNameProblem().");
      return 'not a single-component principal name';
    }
    log.debug("Leaving Krb5PersonKeys.personNameProblem().");
    return '';
  }

  private isSealedValue(value: unknown): boolean {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.isSealedValue().");
    log.debug("Leaving Krb5PersonKeys.isSealedValue().");
    return String(value || '').indexOf('$aesgcm$') === 0;
  }

  // Seal a record for storage, or say it could not be.
  private sealRecord(record: Json): { value: string; sealed: boolean } | null {
    const { log, keystore } = this.deps;
    log.debug("Entering Krb5PersonKeys.sealRecord().");
    const plaintext = JSON.stringify(record);
    if (!keystore.persists()) {
      log.debug("Leaving Krb5PersonKeys.sealRecord().");
      return { value: plaintext, sealed: false };
    }
    const value = keystore.seal(plaintext, SEAL_LABEL);
    log.debug("Leaving Krb5PersonKeys.sealRecord().");
    return value ? { value: value, sealed: true } : null;
  }

  // Open a stored value: `{ ok, record }` or `{ ok: false, why }`.
  private openRecord(value: unknown): Opened {
    const { log, keystore } = this.deps;
    log.debug("Entering Krb5PersonKeys.openRecord().");
    const text = String(value || '');
    let plaintext = '';
    if (this.isSealedValue(text)) {
      plaintext = keystore.open(text, SEAL_LABEL) || '';
      if (!plaintext) {
        log.debug("Leaving Krb5PersonKeys.openRecord().");
        return { ok: false,
                 why: 'sealed under a different key-encryption key' };
      }
    } else if (keystore.persists()) {
      log.debug("Leaving Krb5PersonKeys.openRecord().");
      // A CLEAR VALUE WHERE A SEALED ONE IS REQUIRED. This service never
      // writes one while keys persist, so it came from somewhere else — an
      // `ldapmodify` — and a key somebody chose is exactly what the seal
      // exists to refuse.
      return { ok: false, why: 'stored in the clear, which this service ' +
                               'never writes while its key-encryption key ' +
                               'persists' };
    } else {
      plaintext = text;
    }
    try {
      const record = JSON.parse(plaintext);
      if (!record || record.v !== RECORD_VERSION ||
          typeof record.keys !== 'object') {
        log.debug("Leaving Krb5PersonKeys.openRecord().");
        return { ok: false, why: 'not a record this service wrote' };
      }
      log.debug("Leaving Krb5PersonKeys.openRecord().");
      return { ok: true, record: record };
    } catch (e) {
      log.debug("Caught in Krb5PersonKeys.openRecord(): " +
                ((e && e.message) || e));
      log.debug("Leaving Krb5PersonKeys.openRecord().");
      // Not JSON: reported as unreadable rather than thrown, because the
      // caller is the KDC answering a request.
      return { ok: false, why: 'not JSON' };
    }
  }

  private parseInfo(value: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.parseInfo().");
    try {
      log.debug("Leaving Krb5PersonKeys.parseInfo().");
      return value ? JSON.parse(String(value)) : null;
    } catch (e) {
      log.debug("Caught in Krb5PersonKeys.parseInfo(): " +
                ((e && e.message) || e));
      log.debug("Leaving Krb5PersonKeys.parseInfo().");
      // A public info value nothing can read describes nothing; the KEYS are
      // judged from the seal, never from this.
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // A CLEAR SUPERSEDES EVERY DERIVATION THAT STARTED BEFORE IT (#2606).
  //
  // The superseded checks in `derive()` asked only whether the password hash
  // was still the one the derivation started beside, and a clear does not
  // change the hash: a PBKDF2 in flight when an administrator cleared the
  // keys passed every check and wrote a new kvno after the clear (CI,
  // cluster: cleared at .190, kvno 4 written at .421). A derivation QUEUED
  // behind another when the clear landed was worse off still: it read the
  // entry only after the clear, so it had nothing to compare against.
  //
  // **THE CLEAR GENERATION.** A clear that finds keys no longer empties the
  // public info: it writes a TOMBSTONE, `{ clearGeneration, clearedAt }` and
  // no keys, the generation one above the one the info carried (0 when it
  // carried none, as every record written before this does). Every write of
  // keys carries the generation on: `derive()` from the entry as it is at
  // the write, and a re-stamp, a drop and a keytab mark by `Object.assign`
  // of the info they read. The password observer reads the generation IN
  // THE SAME TURN AS THE PASSWORD ACT, before anything is queued, and
  // `derive()` abandons itself (`why: 'superseded'`) when the entry's
  // generation is not that one, at its start and again at its write, with
  // no await between that read and the write. Keys present at the act and
  // gone at the write are a clear too, whoever made it (a node older than
  // this one, which writes no tombstone; an `ldapmodify` deleting them).
  //
  // **ACROSS PROCESSES** the write is guarded on `stsKrb5KeyInfo` (#2503), so
  // a tombstone another worker or node committed and this process has not
  // applied yet fails the guard, and the tombstone stands. A clear that
  // FINDS NOTHING changes nothing, as before: it writes no tombstone, so a
  // derivation it raced still lands (`sts_admin_api_operations` relies on
  // that while it waits for a new person's first keys).
  //
  // A tombstone is not a key: `personKerberosState()`, the people list and a
  // keytab mark read it as none, and a clear finding only a tombstone
  // answers `cleared: false`. Having no `kvno`, it keeps the next first key
  // at `krb5.kvno` with a `create` signal, exactly as an emptied info did.
  // -------------------------------------------------------------------------
  private infoIsTombstone(info: Json): boolean {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.infoIsTombstone().');
    const tombstone = !!info && typeof info === 'object' &&
      info.kvno == null && info.clearGeneration != null;
    log.debug('Leaving Krb5PersonKeys.infoIsTombstone(). ' + tombstone);
    return tombstone;
  }

  private clearGenerationOf(entry: Json): number {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.clearGenerationOf().');
    const info = entry ? this.parseInfo(entry.info) : null;
    const generation = info ? Number(info.clearGeneration) : 0;
    log.debug('Leaving Krb5PersonKeys.clearGenerationOf().');
    return Number.isFinite(generation) && generation > 0 ? generation : 0;
  }

  // The user names an entry has of its own, as it spells them. `asked`
  // stands in for a directory that does not say.
  private namesOf(entry: Json, asked: string): string[] {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.namesOf().');
    const names = Array.isArray(entry && entry.names)
      ? entry.names.map(String).filter(Boolean) : [];
    log.debug('Leaving Krb5PersonKeys.namesOf(). ' + names.length);
    return names.length ? names : [asked];
  }

  // Whether a client's name is this entry's username, ignoring case.
  private isTheirName(entry: Json, name: string): boolean {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.isTheirName().');
    const wanted = name.trim().toLowerCase();
    log.debug('Leaving Krb5PersonKeys.isTheirName().');
    return this.namesOf(entry, name).some(function (one) {
      return one.trim().toLowerCase() === wanted;
    });
  }

  /**
   * Says whose a client's name is. Throws where the directory cannot be read.
   *
   * @param name - a principal's one component
   * @returns `standing`: `own` for a person's username as the directory
   *   spells it, or the spelling their current keys are under; `other` for
   *   any other spelling that finds a person; `nobody` where there is none.
   *   And the person's entry: `entryUuids`, and when it was `created`
   */
  nameStanding(name: string): { standing: string; entryUuids?: string[];
                                created?: string } {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.nameStanding().');
    const entry = this.directory ? this.directory.readPerson(name) : null;
    if (!entry) {
      log.debug('Leaving Krb5PersonKeys.nameStanding(). Nobody.');
      return { standing: 'nobody' };
    }
    const own = this.namesOf(entry, name).indexOf(name) !== -1 ||
      (this.isTheirName(entry, name) && this.personKeys(name).state === 'ok');
    log.debug('Leaving Krb5PersonKeys.nameStanding(). ' + own);
    return { standing: own ? 'own' : 'other',
             entryUuids: entry.entryUuids || [],
             created: String(entry.created || '') };
  }

  // Kerberos keys are kept only under a person's own username, as the
  // directory spells it (#3419). Of several usable ones, the one the keys are
  // under now, or the first.
  private keyName(entry: Json, asked: string): string {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.keyName().');
    const self = this;
    const all = entry ? this.namesOf(entry, asked) : [asked];
    const names = all.filter(function (one) {
      return !self.personNameProblem(one);
    });
    let out = names.length ? names[0] : all[0];
    if (names.length > 1 && entry.keys) {
      const opened: Opened = this.openRecord(entry.keys);
      const bound = opened.ok ? String(opened.record.name) : '';
      out = names.indexOf(bound) !== -1 ? bound : out;
    }
    log.debug('Leaving Krb5PersonKeys.keyName().');
    return out;
  }

  // What the password observer saw of the keys at the act: the generation,
  // and whether keys were held. Read in the act's own turn.
  private observedKeys(seen: Json): ObservedKeys {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.observedKeys().');
    const observed = { generation: this.clearGenerationOf(seen),
                       hadKeys: !!(seen && seen.keys) };
    log.debug('Leaving Krb5PersonKeys.observedKeys(). generation ' +
              observed.generation + ', keys ' + observed.hadKeys + '.');
    return observed;
  }

  // Whether a clear landed on `entry` after the act `observed` describes.
  private clearedSince(observed: ObservedKeys | null | undefined,
                       entry: Json): boolean {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.clearedSince().');
    if (!observed) {
      log.debug('Leaving Krb5PersonKeys.clearedSince(). Nothing observed.');
      return false;
    }
    const cleared = !entry ||
      this.clearGenerationOf(entry) !== observed.generation ||
      (observed.hadKeys && !entry.keys);
    log.debug('Leaving Krb5PersonKeys.clearedSince(). ' + cleared);
    return cleared;
  }

  // -------------------------------------------------------------------------
  // STRING-TO-KEY, the one path every derivation here takes. `s2kparams` is
  // null for everything this file stores — the enctype's own default
  // iteration count, which is what `krb5_principals.js`'s `longTermKey()` uses
  // and what a client applies when PA-ETYPE-INFO2 carries none — and is a
  // parameter only so that the RFC 3962 Appendix B vectors can be run through
  // this same function.
  // -------------------------------------------------------------------------
  /**
   * Derives a Kerberos key with RFC 3961 string-to-key.
   *
   * @param etype - the enctype
   * @param password - the password
   * @param salt - the salt
   * @param s2kparams - the string-to-key parameters; the enctype's default when
   *   omitted
   * @returns a promise of the key
   */
  async deriveKey(etype: number, password: unknown, salt: unknown,
                  s2kparams?: unknown): Promise<Uint8Array> {
    const { log, stsCrypto, kbytes } = this.deps;
    log.debug("Entering Krb5PersonKeys.deriveKey().");
    log.debug("Leaving Krb5PersonKeys.deriveKey().");
    return stsCrypto.krb5StringToKey(etype, String(password),
                                     kbytes.utf8(String(salt)),
                                     s2kparams || null);
  }

  // -------------------------------------------------------------------------
  // THE ITERATION COUNT A NEW KEY IS DERIVED WITH (ASVS 5.0.0 11.4.2 and
  // 11.4.4). RFC 8009's default is 32,768 PBKDF2 iterations.
  // `krb5.s2kIterations` sets the count for the two RFC 8009 enctypes
  // (19, 20): 600,000 in product, OWASP's PBKDF2-HMAC-SHA256 figure, which
  // enctype 19 uses; enctype 20 uses the same count. 0 is the RFC's own
  // 32,768, the development default. The KDC advertises the count in
  // ETYPE-INFO2's
  // s2kparams (RFC 8009 section 4: the four-octet big-endian iteration count)
  // whenever it is not the enctype's default, so a client derives the same
  // key; `krb5_principals.js`'s `etypeInfo2For()` reads it off the record.
  //
  // **THE RFC 3962 ENCTYPES (17, 18) KEEP 4,096.** They exist, and only in
  // development or behind `krb5.allowSha1Enctypes`, for clients that speak
  // nothing newer — and the oldest of those (Windows among them) take RFC
  // 3962's default whatever s2kparams says, so a raised count there would be
  // a key such a client can never derive. rc4-hmac has no iteration count.
  //
  // Every record written since carries `iterations`, the count each enctype's
  // key was made with; one written before carries none and reads as each
  // enctype's default, which is what it was made with.
  // -------------------------------------------------------------------------
  /**
   * Answers the PBKDF2 iteration count a new key of this enctype is derived
   * with, under `krb5.s2kIterations`.
   *
   * @param etype - the enctype
   * @returns the count, or null for an enctype with none (rc4-hmac)
   */
  wantedIterations(etype: number): number | null {
    const { log, stsCrypto, config } = this.deps;
    log.debug("Entering Krb5PersonKeys.wantedIterations(). etype=" + etype);
    const profile = stsCrypto.krb5Etype(etype) as Json;
    if (!profile || !profile.defaultIterations) {
      log.debug("Leaving Krb5PersonKeys.wantedIterations(). No count.");
      return null;
    }
    const setting = Math.floor(Number(config.value('krb5.s2kIterations')));
    const raised = profile.rfc === 'RFC 8009' && setting > 0 &&
      setting !== Number(profile.defaultIterations);
    // A RAISED COUNT WAITS FOR EVERY NODE (#2404): an older KDC node would
    // advertise the default count for the key and drop `iterations` when it
    // wrote the record, so the person's right password would fail there.
    const count = raised && this.clusterReadsIterations()
      ? setting : Number(profile.defaultIterations);
    log.debug("Leaving Krb5PersonKeys.wantedIterations(). " + count);
    return count;
  }

  /**
   * Says whether every live member of the cluster runs a release that reads
   * and advertises a stored iteration count. No cluster is yes; a cluster
   * whose membership has not been read, or any live member whose version
   * is older or unknown, is no, so a key is derived at the default count
   * and derived again later, once the last old node has gone.
   *
   * @returns true when a raised count may be used
   */
  clusterReadsIterations(): boolean {
    const { log, cluster } = this.deps;
    log.debug("Entering Krb5PersonKeys.clusterReadsIterations().");
    let membership: Json = null;
    try {
      membership = cluster();
    } catch (e) {
      log.debug("Caught in Krb5PersonKeys.clusterReadsIterations(): " +
                ((e && e.message) || e));
    }
    if (!membership || typeof membership.mode !== 'function' ||
        membership.mode() === 'off') {
      log.debug("Leaving Krb5PersonKeys.clusterReadsIterations(). No " +
                "cluster.");
      return true;
    }
    const snap = typeof membership.snapshot === 'function'
      ? membership.snapshot() : null;
    const state = snap && snap.state;
    const nodes = state && Array.isArray(state.nodes) ? state.nodes : null;
    if (!nodes) {
      log.debug("Leaving Krb5PersonKeys.clusterReadsIterations(). " +
                "Membership not read.");
      return false;
    }
    const now = Number(state.now) || Date.now();
    const live = nodes.filter(function (node) {
      return node && !node.leftAt && Number(node.expiresAt) > now;
    });
    const old = live.filter(function (node) {
      return !Krb5PersonKeys.versionAtLeast(String(node.version || ''),
                                            ITERATIONS_MIN_VERSION);
    });
    log.debug("Leaving Krb5PersonKeys.clusterReadsIterations(). live=" +
              live.length + " old=" + old.length);
    return live.length > 0 && old.length === 0;
  }

  /**
   * Says whether a version string `M.N.O[.build]` is at least `[M, N, O]`;
   * an empty or unreadable one is not.
   *
   * @param version - the version a node reported
   * @param least - the release it must be at least
   * @returns true when it is
   */
  static versionAtLeast(version: string, least: number[]): boolean {
    helpers.log.debug("Entering Krb5PersonKeys.versionAtLeast(). " +
                      version);
    const parts = String(version || '').split('.');
    if (parts.length < 3) {
      helpers.log.debug("Leaving Krb5PersonKeys.versionAtLeast(). Unread.");
      return false;
    }
    for (let i = 0; i < 3; i++) {
      const n = Number(parts[i]);
      if (!/^[0-9]+$/.test(parts[i])) {
        helpers.log.debug("Leaving Krb5PersonKeys.versionAtLeast(). Unread.");
        return false;
      }
      if (n !== least[i]) {
        helpers.log.debug("Leaving Krb5PersonKeys.versionAtLeast(). " +
                          (n > least[i]));
        return n > least[i];
      }
    }
    helpers.log.debug("Leaving Krb5PersonKeys.versionAtLeast(). Equal.");
    return true;
  }

  /**
   * Answers the iteration count a stored record's key of this enctype was
   * derived with: the record's own, or the enctype's default for a record
   * from before counts were stored.
   *
   * @param record - the opened record
   * @param etype - the enctype
   * @returns the count, or null for an enctype with none
   */
  recordIterations(record: Json, etype: number): number | null {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering Krb5PersonKeys.recordIterations(). etype=" + etype);
    const profile = stsCrypto.krb5Etype(etype) as Json;
    if (!profile || !profile.defaultIterations) {
      log.debug("Leaving Krb5PersonKeys.recordIterations(). No count.");
      return null;
    }
    const stored = record && record.iterations
      ? Number(record.iterations[etype]) : NaN;
    const count = stored > 0 ? stored : Number(profile.defaultIterations);
    log.debug("Leaving Krb5PersonKeys.recordIterations(). " + count);
    return count;
  }

  /**
   * Encodes an iteration count as RFC 3962 / RFC 8009 s2kparams: four octets,
   * big-endian; null for no count.
   *
   * @param count - the iteration count
   * @returns the octets, or null
   */
  s2kparamsOf(count: number | null): Uint8Array | null {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.s2kparamsOf(). " + count);
    if (!(Number(count) > 0)) {
      log.debug("Leaving Krb5PersonKeys.s2kparamsOf(). None.");
      return null;
    }
    const n = Number(count) >>> 0;
    log.debug("Leaving Krb5PersonKeys.s2kparamsOf().");
    return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255,
                           (n >>> 8) & 255, n & 255]);
  }

  /**
   * Says whether a key derived with `had` iterations is current for its
   * enctype: what a new key would get, or MORE while the cluster gate holds
   * the count down (the review of #2408, S1). A key at the raised count is
   * never derived back down because a membership read came back empty for a
   * moment, or because a request worker asked before it attached: the gate
   * stops a key going UP, and a lowered count is an operator's change, which
   * still derives down with the gate open.
   *
   * @param had - the count the key was derived with, or null
   * @param etype - the enctype
   * @returns true when nothing is derived again for the count
   */
  countIsCurrent(had: number | null, etype: number): boolean {
    const { log, stsCrypto, config } = this.deps;
    log.debug("Entering Krb5PersonKeys.countIsCurrent(). etype=" + etype);
    const wanted = this.wantedIterations(etype);
    if (had === wanted) {
      log.debug("Leaving Krb5PersonKeys.countIsCurrent(). Equal.");
      return true;
    }
    const profile = stsCrypto.krb5Etype(etype) as Json;
    const setting = Math.floor(Number(config.value('krb5.s2kIterations')));
    const held = !!profile && profile.rfc === 'RFC 8009' && setting > 0 &&
      had != null && wanted != null &&
      wanted === Number(profile.defaultIterations) && had > wanted &&
      !this.clusterReadsIterations();
    log.debug("Leaving Krb5PersonKeys.countIsCurrent(). held=" + held);
    return held;
  }

  // Whether every wanted enctype's key in a record was made with the count a
  // new one would be (or more, while the cluster gate is closed).
  private iterationsCurrent(record: Json, wanted: number[]): boolean {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.iterationsCurrent().");
    const self = this;
    const current = wanted.every(function (etype) {
      return self.countIsCurrent(self.recordIterations(record, etype), etype);
    });
    log.debug("Leaving Krb5PersonKeys.iterationsCurrent(). " + current);
    return current;
  }

  // -------------------------------------------------------------------------
  // A KEY BELOW THE COUNT, REFUSED AFTER THE GRACE (#2618, rcbj's decision 1;
  // ASVS 5.0.0 11.4.2 and 11.4.4). A person's RFC 8009 key made before 1.2.0
  // is at 32,768 iterations, and only a password in hand here derives it
  // again — which a person who signs in only with Kerberos never brings. So
  // in product (`mode.refusesOutdatedKerberosKeys()`), once the realm's grace
  // has passed (`krb5_s2k_grace.js`: krb5.s2kIterationsGraceDays from the
  // instant the realm first ran this release), the KDC refuses an AS-REQ
  // that would be answered with such a key, KDC_ERR_KEY_EXPIRED (23) under
  // STS-KRB-0268, and the e-text tells the person to sign in on the web
  // once. That sign-in verifies the password, the observer above derives the
  // keys again at the wanted count (`derive()`: a record whose counts are not
  // current is not "already current"), and the next AS-REQ is answered.
  //
  // **WHAT IS NOT REFUSED**: an RFC 3962 key (17, 18), which keeps its 4,096
  // under krb5.allowSha1Enctypes by design (the clients it is kept for apply
  // RFC 3962's default whatever s2kparams says); a key ABOVE the wanted count,
  // or held at the raised count while the cluster gate is closed
  // (`countIsCurrent()`), since a sign-in could not raise it either; a
  // service principal's and the krbtgt's keys, which are random and derived
  // from no password; PKINIT, whose reply key is agreed by Diffie-Hellman;
  // and anything before the grace has begun — a store where the instant is
  // not durable never begins it. A development KDC refuses none.
  // -------------------------------------------------------------------------
  /**
   * Says whether a person's key of this enctype, derived with `had`
   * iterations, is below the count a new key would get: an RFC 8009 key
   * whose count is lower than wanted and not held current by the cluster
   * gate. Never an RFC 3962 key, which keeps its 4096.
   *
   * @param had - the count the key was derived with; null for the
   *   enctype's default (a record from before counts were stored)
   * @param etype - the enctype
   * @returns true when it is below
   */
  belowCount(had: number | null, etype: number): boolean {
    const { log, stsCrypto } = this.deps;
    log.debug('Entering Krb5PersonKeys.belowCount(). etype=' + etype);
    const profile = stsCrypto.krb5Etype(etype) as Json;
    if (!profile || profile.rfc !== 'RFC 8009') {
      log.debug('Leaving Krb5PersonKeys.belowCount(). Not RFC 8009.');
      return false;
    }
    const count = had == null ? Number(profile.defaultIterations)
      : Number(had);
    const wanted = this.wantedIterations(etype);
    const below = wanted != null && count < wanted &&
      !this.countIsCurrent(count, etype);
    log.debug('Leaving Krb5PersonKeys.belowCount(). ' + below);
    return below;
  }

  /**
   * Says whether a person's public key information names any RFC 8009 key
   * below the count a new key would get (`belowCount()`); what the console
   * and the grace job's daily count read. Nothing is opened.
   *
   * @param info - the public key information, as stored or parsed
   * @returns true when a key is below
   */
  infoBelowCount(info: unknown): boolean {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.infoBelowCount().');
    const parsed: Json = typeof info === 'string' ? this.parseInfo(info)
      : info;
    if (!parsed || typeof parsed !== 'object' || parsed.kvno == null ||
        this.infoIsTombstone(parsed)) {
      log.debug('Leaving Krb5PersonKeys.infoBelowCount(). No keys.');
      return false;
    }
    const self = this;
    const recorded = parsed.iterations || {};
    const below = (parsed.etypes || []).some(function (etype: unknown) {
      const held = recorded[String(etype)];
      return self.belowCount(held == null ? null : Number(held),
                             Number(etype));
    });
    log.debug('Leaving Krb5PersonKeys.infoBelowCount(). ' + below);
    return below;
  }

  /**
   * The KDC's question before it answers an AS-REQ with a person's
   * long-term key: null to answer, or `{ errorCode, eText }` when the key
   * of the enctype the reply uses is below the count and the realm's grace
   * has passed. Inside the grace the person is logged, at most once a day.
   *
   * @param name - the username
   * @param etype - the enctype the reply would be encrypted in
   * @param had - the count that key was derived with, or null for the
   *   enctype's default
   * @returns the refusal, or null
   */
  outdatedKeyRefusal(name: string, etype: number,
                     had: number | null): Json {
    const { log, mode } = this.deps;
    log.debug('Entering Krb5PersonKeys.outdatedKeyRefusal(). name=' + name +
              ' etype=' + etype);
    if (!mode.refusesOutdatedKerberosKeys() || !this.productKdc() ||
        !this.belowCount(had, etype)) {
      log.debug('Leaving Krb5PersonKeys.outdatedKeyRefusal(). Current, or ' +
                'not asked.');
      return null;
    }
    let grace: Json = null;
    try {
      grace = this.deps.s2kGrace().state();
    } catch (e) {
      // No record can be read, so no grace has visibly begun: answered as
      // before this change rather than refuse on a question not asked.
      log.error(this.deps.errorCodes.tag('STS-KRB-0269') + 'krb5-keys: ' +
                'the grace for old-count Kerberos keys could not be read (' +
                ((e && e.message) || e) + '); ' + name + '\'s key is used.');
      grace = null;
    }
    if (!grace || !grace.startedAt) {
      log.debug('Leaving Krb5PersonKeys.outdatedKeyRefusal(). The grace has ' +
                'not begun.');
      return null;
    }
    if (!grace.passed) {
      this.noteInGrace(name, grace);
      log.debug('Leaving Krb5PersonKeys.outdatedKeyRefusal(). Inside the ' +
                'grace.');
      return null;
    }
    log.debug('Leaving Krb5PersonKeys.outdatedKeyRefusal(). Refused.');
    // ASCII only, as every e-text is (KerberosString is a GeneralString).
    return { errorCode: 'STS-KRB-0268',
             eText: 'your Kerberos key was made with fewer PBKDF2 ' +
                    'iterations than this realm requires since ' +
                    String(grace.endsAt).slice(0, 10) + '. Sign in once ' +
                    'on the web with your password, which makes a new ' +
                    'key, then run kinit again' };
  }

  // A person seen using an old-count key inside the grace: logged once a day
  // per process (see `graceSeen`).
  private noteInGrace(name: string, grace: Json): void {
    const { log, realms } = this.deps;
    log.debug('Entering Krb5PersonKeys.noteInGrace().');
    const day = new Date().toISOString().slice(0, 10);
    if (day !== graceSeenDay || graceSeen.size >= GRACE_SEEN_MAX) {
      graceSeen.clear();
      graceSeenDay = day;
    }
    const key = realms.currentId() + '|' + name;
    if (!graceSeen.has(key)) {
      graceSeen.add(key);
      log.info('krb5-keys: ' + name + ' signed in to Kerberos with a key ' +
               'derived below krb5.s2kIterations; it is refused from ' +
               grace.endsAt + ' unless they sign in on the web before then.');
    }
    log.debug('Leaving Krb5PersonKeys.noteInGrace().');
  }

  // -------------------------------------------------------------------------
  // PREVIOUS KEY VERSIONS (2026-09-12).
  //
  // A password change and a rotation both move the kvno up by one, and until
  // this section they threw the old key away in the same write — so a ticket
  // issued an instant earlier, still well inside its lifetime, was refused
  // KRB_AP_ERR_BADKEYVER at its very next use. A real KDC keeps the previous
  // kvno in its database and a service keeps it in its keytab until those
  // tickets have expired; this is that, bounded twice —
  // `krb5.retainedKeyVersions` says how many, `krb5.retainedKeyTtlS` how long
  // each.
  //
  // **THEY LIVE INSIDE THE SAME SEALED VALUE, AS `previous`, AND NOT IN A
  // COMPANION ATTRIBUTE.** Three reasons, and the first is the one that
  // decides:
  //
  //   * ONE AUTHENTICATION TAG. The seal already binds the keys to a name and
  //     a password stamp; a companion attribute would be a second sealed value
  //     that could be copied, kept or restored independently of the first — an
  //     old version planted back beside a new current key, or a current key
  //     written while its previous versions are left on another entry. Inside
  //     the record they are replaced, pruned and cleared in the one write that
  //     replaces the current key, and a drop, a clear and a delete cannot miss
  //     them.
  //   * ONE WRITE. A password change retires the old current key and stores
  //     the new one atomically; two attributes would have a moment holding the
  //     new key and no previous version, or the reverse.
  //   * NO SCHEMA CHANGE. `stsKrb5Keys` and `krb5ServiceKeys` are already
  //     withheld everywhere, sealed, and on the schema rows a sighting
  //     preserves; a third and fourth attribute would have to be added to all
  //     of that and would be the one a future change forgot. `RECORD_VERSION`
  //     stays 1: `previous` is optional, a record without it has none, and an
  //     older reader ignores it.
  //
  // **A PREVIOUS VERSION IS NEVER A WAY IN.** It is handed to the KDC for ONE
  // purpose — decrypting a ticket already sealed under it — and
  // pre-authentication reads the current keys only (`krb5_principals.js`'s
  // `directoryUser()` puts those, and only those, in the key cache). An old
  // password cannot sign in.
  //
  // **THE BOUNDS ARE APPLIED ON READ AS WELL AS ON WRITE.** A version's expiry
  // is the EARLIER of the one stamped when it was retired and its retirement
  // plus the lifetime in force NOW, so shortening the setting ends windows at
  // once and lengthening it never resurrects one; the count is re-applied too.
  // What is past either bound is never used and never listed, and the next
  // write of that key removes it from storage.
  // -------------------------------------------------------------------------
  /**
   * Returns how many previous key versions are kept
   * (`krb5.retainedKeyVersions`).
   *
   * @returns the count, 0 for none
   */
  retainedVersionsLimit(): number {
    const { log, config } = this.deps;
    log.debug("Entering Krb5PersonKeys.retainedVersionsLimit().");
    const n = Number(config.value('krb5.retainedKeyVersions'));
    log.debug("Leaving Krb5PersonKeys.retainedVersionsLimit().");
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  }

  // Seconds a retired version is kept. Zero in the setting means the longest
  // a ticket issued under it can still be presented — see the settings row.
  /**
   * Returns how long a retired key version is kept, in seconds; a zero setting
   * means the longest a ticket issued under it can still be presented.
   *
   * @returns the seconds
   */
  retainedTtlSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering Krb5PersonKeys.retainedTtlSeconds().");
    const configured = Number(config.value('krb5.retainedKeyTtlS'));
    if (Number.isFinite(configured) && configured > 0) {
      log.debug("Leaving Krb5PersonKeys.retainedTtlSeconds().");
      return configured;
    }
    log.debug("Leaving Krb5PersonKeys.retainedTtlSeconds().");
    return Number(config.value('krb5.ticketLifetimeSeconds')) +
           Number(config.value('krb5.clockSkew'));
  }

  // When one retired version stops being usable, in epoch milliseconds; 0 for
  // an entry that says nothing readable about when it was retired. `ttlS` is
  // the lifetime to apply, where it is not `retainedTtlSeconds()` — the
  // krbtgt's (#169, `krbtgtTtlSeconds()`) — and is threaded through every
  // helper below for that one caller.
  private retainedUntilMs(entry: Json, ttlS?: number): number {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.retainedUntilMs().");
    const retired = Date.parse(String((entry || {}).retiredAt || ''));
    if (!Number.isFinite(retired)) {
      log.debug("Leaving Krb5PersonKeys.retainedUntilMs().");
      return 0;
    }
    const byNow = retired + (ttlS === undefined ? this.retainedTtlSeconds()
                                                : ttlS) * 1000;
    const stamped = Date.parse(String(entry.expiresAt || ''));
    const bounded = Number.isFinite(stamped) ? Math.min(stamped, byNow)
                                             : byNow;
    // A SERVICE ACCOUNT'S ROTATION (#221) may hold the retired version for
    // its overlap where that is longer than the bound above: the previous
    // password is accepted that long, and a ticket issued under its key must
    // be too. Stamped once, at the retirement, and never moved later.
    const held = Date.parse(String(entry.holdUntil || ''));
    log.debug("Leaving Krb5PersonKeys.retainedUntilMs().");
    return Number.isFinite(held) ? Math.max(bounded, held) : bounded;
  }

  // The entries of a `previous` list (sealed, with keys) or a `retained` list
  // (public, without) that are inside both bounds at `nowMs`: newest first, at
  // most the limit.
  private withinBounds(list: unknown, nowMs: number, ttlS?: number): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.withinBounds().");
    const limit = this.retainedVersionsLimit();
    if (!limit || !Array.isArray(list)) {
      log.debug("Leaving Krb5PersonKeys.withinBounds().");
      return [];
    }
    log.debug("Leaving Krb5PersonKeys.withinBounds().");
    return list.filter(function (entry) {
      return entry && Number.isFinite(Number(entry.kvno)) &&
             self.retainedUntilMs(entry, ttlS) > nowMs;
    }).sort(function (a, b) {
      return Number(b.kvno) - Number(a.kvno);
    }).slice(0, limit);
  }

  // What `previous` becomes when `outgoing` — the record being replaced —
  // stops being current at `nowMs`. An outgoing record at the SAME kvno as the
  // one replacing it is not retired (the same password adding enctypes is the
  // same version), so only the pruning happens.
  private retire(outgoing: Json, newKvno: number, nowMs: number,
                 ttlS?: number, holdMs?: number): Json[] {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.retire().");
    const kept = this.withinBounds(outgoing && outgoing.previous, nowMs, ttlS);
    if (!outgoing || Number(outgoing.kvno) === Number(newKvno) ||
        !this.retainedVersionsLimit()) {
      log.debug("Leaving Krb5PersonKeys.retire().");
      return kept;
    }
    const entry = {
      kvno: Number(outgoing.kvno),
      salt: outgoing.salt || '',
      createdAt: outgoing.derivedAt || outgoing.createdAt || '',
      retiredAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + (ttlS === undefined
        ? this.retainedTtlSeconds() : ttlS) * 1000).toISOString(),
      // #221: a rotation's overlap, where one was asked for.
      holdUntil: holdMs && holdMs > 0
        ? new Date(nowMs + holdMs).toISOString() : undefined,
      keys: outgoing.keys
    };
    log.debug("Leaving Krb5PersonKeys.retire().");
    return this.withinBounds([entry].concat(kept.filter(function (one) {
      return Number(one.kvno) !== entry.kvno;
    })), nowMs, ttlS);
  }

  // The public half of a sealed `previous` list, for the info attribute:
  // kvno, enctypes and the two dates, never a key.
  private retainedInfo(previous: unknown, nowMs: number,
                       ttlS?: number): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.retainedInfo().");
    log.debug("Leaving Krb5PersonKeys.retainedInfo().");
    return this.withinBounds(previous, nowMs, ttlS).map(function (entry) {
      return {
        kvno: Number(entry.kvno),
        etypes: Object.keys(entry.keys || {}).map(Number)
          .filter(Number.isFinite),
        retiredAt: entry.retiredAt,
        expiresAt: new Date(self.retainedUntilMs(entry, ttlS)).toISOString()
      };
    });
  }

  // The public `retained` list of an info attribute, as a page lists it:
  // inside both bounds NOW, with the expiry the bounds give now.
  private retainedRows(infoRetained: unknown, nowMs: number,
                       ttlS?: number): Json[] {
    const self = this;
    const { log, stsCrypto } = this.deps;
    log.debug("Entering Krb5PersonKeys.retainedRows().");
    log.debug("Leaving Krb5PersonKeys.retainedRows().");
    return this.withinBounds(infoRetained, nowMs, ttlS).map(function (entry) {
      return {
        kvno: Number(entry.kvno),
        etypes: (Array.isArray(entry.etypes) ? entry.etypes : []).map(
            function (etype) {
          return { etype: Number(etype),
                   name: stsCrypto.krb5EtypeName(Number(etype)) };
        }),
        retiredAt: String(entry.retiredAt || ''),
        expiresAt: new Date(self.retainedUntilMs(entry, ttlS)).toISOString()
      };
    });
  }

  // `{ "18": "<base64>" }` into the `[[etype, bytes]]` pairs the KDC takes, in
  // this KDC's own enctype order and only for enctypes it offers.
  private keyPairs(keys: Json): Array<[number, Uint8Array]> {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.keyPairs().");
    log.debug("Leaving Krb5PersonKeys.keyPairs().");
    return principals.KDC_ETYPES.filter(function (etype) {
      return keys && typeof keys[etype] === 'string';
    }).map(function (etype): [number, Uint8Array] {
      return [etype, Uint8Array.from(Buffer.from(keys[etype], 'base64'))];
    });
  }

  // The retained versions of a record as the KDC's key source hands them
  // over.
  private retainedForKdc(record: Json, nowMs: number, ttlS?: number): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.retainedForKdc().");
    log.debug("Leaving Krb5PersonKeys.retainedForKdc().");
    return this.withinBounds(record.previous, nowMs, ttlS).map(
        function (entry) {
      return { kvno: Number(entry.kvno),
               expiresAt: self.retainedUntilMs(entry, ttlS),
               keys: self.keyPairs(entry.keys) };
    }).filter(function (entry) {
      return entry.keys.length > 0;
    });
  }

  // -------------------------------------------------------------------------
  // THE KDC'S KEY SOURCE — the two functions `principals.setKeySource()`
  // takes. Synchronous, because the principal lookup is: a directory read and
  // a seal opened, no derivation.
  // -------------------------------------------------------------------------
  /**
   * Returns a person's current keys for the KDC, from the sealed record on
   * their entry; keys whose stamp is not the entry's current password hash are
   * stale.
   *
   * @param name - the username
   * @returns `{ state: 'ok', kvno, salt, keys, ... }`, or `{ state, detail }`
   *   with a state of `no-source`, `off`, `unknown`, `none`, `stale` or
   *   `unreadable`
   */
  personKeys(name: string): Json {
    const { log, principals } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.personKeys(). name=' + name);
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). No directory.');
      return { state: 'no-source' };
    }
    if (!this.personKeysEnabled()) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). Switched off.');
      return { state: 'off' };
    }
    if (this.personNameProblem(name)) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). Not a usable name.');
      return { state: 'unusable' };
    }
    const current = directory.readPerson(name);
    if (!current) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). Nobody by that name.');
      return { state: 'unknown' };
    }
    // THE ENTRY'S entryUUID AND ITS ALIASES (2026-11-16, #1612's rule), on
    // every answer about a person who is there: the KDC binds the principal
    // record, and the RID in it, to the entry, so a person made again under
    // the name is not handed the deleted one's SID (`krb5_principals.js`,
    // *A PERSON'S RID IS THE ENTRY'S*).
    const entryUuids = Array.isArray(current.entryUuids)
      ? current.entryUuids.map(String) : [];
    // Answered for the entry's own username (`keyName()`).
    const names = this.namesOf(current, name);
    const own = names.indexOf(name) !== -1;
    if (!own && (!current.keys || !this.isTheirName(current, name))) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). Not the username.');
      return { state: 'unknown' };
    }
    if (!current.keys) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). No keys yet.');
      return { state: 'none', entryUuids: entryUuids };
    }
    const opened = this.openRecord(current.keys);
    if (!opened.ok) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). Unreadable: ' +
                opened.why);
      return { state: 'unreadable', detail: opened.why,
               entryUuids: entryUuids };
    }
    const record = opened.record;
    if (record.name !== name || record.realm !== principals.REALM) {
      // Exact, as Kerberos names are: the salt carries the name as it was,
      // and a key for `Alice` is not a key for `alice`. A case-only
      // mismatch of that principal stays this refusal and records nothing
      // new. A live pseudonym can find the person (#644) and still must
      // not unlock keys sealed under a different name.
      const foldedApart = record.realm === principals.REALM &&
        String(record.name || '').toLowerCase() !==
          String(name || '').toLowerCase();
      if (foldedApart) {
        log.info(this.deps.errorCodes.tag('STS-KRB-0243') + 'krb5-keys: a ' +
                 'principal resolved to a person whose stored keys are ' +
                 'bound to a different name.');
      }
      log.debug('Leaving Krb5PersonKeys.personKeys(). Bound to ' +
                record.name + '@' + record.realm + '.');
      return { state: 'unknown', detail: 'the stored keys are bound to ' +
                                         'another name' };
    }
    if (!current.passwordHash ||
        record.stamp !== this.stampOf(current.passwordHash)) {
      if (!own) {
        log.debug('Leaving Krb5PersonKeys.personKeys(). Not the username, ' +
                  'and an older password.');
        return { state: 'unknown' };
      }
      log.debug('Leaving Krb5PersonKeys.personKeys(). Derived from an older ' +
                'password.');
      return { state: 'stale', entryUuids: entryUuids };
    }
    const keys = this.keyPairs(record.keys);
    if (!keys.length) {
      log.debug('Leaving Krb5PersonKeys.personKeys(). No key for any enctype ' +
                'this KDC offers.');
      return { state: 'none', entryUuids: entryUuids };
    }
    // THE PREVIOUS VERSIONS RIDE BESIDE THE CURRENT KEYS AND NEVER AMONG THEM:
    // `krb5_principals.js` keeps them apart, so pre-authentication can only
    // ever be checked against `keys`.
    const retained = this.retainedForKdc(record, Date.now());
    log.debug('Leaving Krb5PersonKeys.personKeys(). kvno ' + record.kvno +
              ', ' + keys.length + ' key(s), ' + retained.length +
              ' previous version(s).');
    const iterations: Record<string, number> = {};
    for (const pair of keys) {
      const count = this.recordIterations(record, pair[0]);
      if (count) {
        iterations[pair[0]] = count;
      }
    }
    return { state: 'ok', kvno: record.kvno, salt: record.salt, keys: keys,
             iterations: iterations, retained: retained,
             entryUuids: entryUuids };
  }

  // WHO A NAME IS (#2705): the people an NT-ENTERPRISE name could be, for
  // `krb5_principals.js`'s `resolveEnterpriseName()`. `username` is the
  // implicit UPN's question — is there a person under this name, and what
  // is the entry's own spelling of it; `upn` and `mail` go to the
  // directory's hook. Null is "cannot be asked", never "nobody".
  /**
   * The usernames of the people a name could be: by username, by
   * `userPrincipalName` (`upn`) or by `mail`.
   *
   * @param kind - `username`, `upn` or `mail`
   * @param value - the name
   * @returns at most three usernames, or null when the directory cannot
   *   answer
   */
  peopleNamed(kind: string, value: string): string[] | null {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.peopleNamed(). ' + kind);
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.peopleNamed(). No directory.');
      return null;
    }
    if (kind === 'username') {
      if (this.personNameProblem(value)) {
        log.debug('Leaving Krb5PersonKeys.peopleNamed(). Not a name.');
        return [];
      }
      const found = directory.readPerson(value);
      const current = found && this.isTheirName(found, value) ? found : null;
      log.debug('Leaving Krb5PersonKeys.peopleNamed(). ' +
                (current ? 'A person.' : 'Nobody.'));
      return current ? [this.keyName(current, value)] : [];
    }
    if (typeof directory.peopleNamed !== 'function') {
      log.debug('Leaving Krb5PersonKeys.peopleNamed(). No hook.');
      return null;
    }
    const found = directory.peopleNamed(kind, value);
    if (!found) {
      // NOT KNOWN YET IS NOT "NOBODY": the client is told to ask again.
      log.debug('Leaving Krb5PersonKeys.peopleNamed(). Not to be asked yet.');
      throw new Error('the index of ' + kind + ' is not complete yet');
    }
    log.debug('Leaving Krb5PersonKeys.peopleNamed(). ' + found.length);
    return found;
  }

  // WHO ELSE A USER NAME WITH AN '@' COULD BE (#3349), the facts under
  // `krb5_principals.js`'s `userNameRefusal()`. `held` is the entry whose
  // user name this is, in the entry's own spelling. `others` are the user
  // names of the OTHER people the same text names: `implicit` is the user
  // part where the suffix is this realm's own (so the text is that person's
  // implicit UPN), and with `upn` the holders of it as `userPrincipalName`
  // are asked too. Two answers for one entry are one person, told by the DN.
  // A mail is never asked: anybody who can write one could otherwise stop
  // another person's Kerberos.
  /**
   * The person whose user name this is, and the other people the same text
   * names.
   *
   * @param name - the user name
   * @param implicit - the user part, where the suffix is this realm's own
   * @param upn - whether to ask who holds the name as `userPrincipalName`
   * @returns `{ held, others }`, `held` empty for nobody; or null when who
   *   holds the name could not be asked. Throws where the directory could
   *   not be read
   */
  userNameHolders(name: string, implicit: string, upn: boolean): Json | null {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.userNameHolders().');
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.userNameHolders(). No directory.');
      return null;
    }
    const held = directory.readPerson(name);
    if (!held || !this.isTheirName(held, name)) {
      log.debug('Leaving Krb5PersonKeys.userNameHolders(). Nobody\'s.');
      return { held: '', others: [] };
    }
    const asked: string[] = implicit ? [implicit] : [];
    if (upn) {
      const holders = typeof directory.peopleNamed === 'function'
        ? directory.peopleNamed('upn', name) : null;
      if (!holders) {
        log.debug('Leaving Krb5PersonKeys.userNameHolders(). The UPN could ' +
                  'not be asked.');
        return null;
      }
      asked.push(...holders.map(String));
    }
    const others: string[] = [];
    for (const one of asked) {
      const found = directory.readPerson(one);
      if (found && found.dn !== held.dn &&
          (one !== implicit || this.isTheirName(found, one))) {
        others.push(String(found.username || one));
      }
    }
    log.debug('Leaving Krb5PersonKeys.userNameHolders(). ' + others.length +
              ' other(s).');
    return { held: String(held.username || name), others: others };
  }

  // A DISABLED ACCOUNT (2026-09-17): `pwdAccountLockedTime` on the person's
  // entry, which the KDC refuses with KDC_ERR_CLIENT_REVOKED (18) in EVERY
  // mode — so it is asked whether or not this directory holds the person's
  // keys, and before a development-mode KDC would create the principal.
  //
  // A DIRECTORY THAT CANNOT BE READ THROWS, and `krb5_principals.js`'s
  // accountRefusal() makes that a refusal of its own (#2865, #3419): the KDC
  // refuses whom it cannot tell about, and does not call them revoked.
  /**
   * Says whether a person's account is disabled, in every mode.
   *
   * @param name - the username
   * @returns whether it is; throws when the directory cannot be read
   */
  personDisabled(name: string): boolean {
    const { log, audit, errorCodes } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.personDisabled(). name=' + name);
    // EVERY NAME IS ASKED ABOUT (#3349).
    if (!directory || !name) {
      log.debug('Leaving Krb5PersonKeys.personDisabled(). Nothing to ask.');
      return false;
    }
    const current = directory.readPerson(name);
    // In every mode: the account asked about is the one with this username.
    if (current && !this.isTheirName(current, name)) {
      log.debug('Leaving Krb5PersonKeys.personDisabled(). Not the username.');
      return false;
    }
    if (current && current.disabled) {
      log.debug('Leaving Krb5PersonKeys.personDisabled(). Disabled.');
      return true;
    }
    // A REGISTRATION STATUS (#1395), after the disabled attribute and
    // before the service-account test. The KDC still answers
    // KDC_ERR_CLIENT_REVOKED. The audit row is this code, not
    // STS-SVCACCT-0012 and not a bare disabled bit.
    if (RegistrationGate.blocks(name)) {
      // Asked for every ticket, so logged and recorded once a minute.
      const more = LogInterval.due('STS-SREG-0014');
      if (more !== null) {
        log.info(errorCodes.tag('STS-SREG-0014') + 'krb5: ' +
                 name + ' has a registration status that blocks ' +
                 'authentication; refused as a revoked client.' + more);
        audit.audit({
          action: 'authentication.refused', actor: name,
          errorCode: 'STS-SREG-0014', protocol: 'Kerberos',
          channel: 'internal', target: name,
          summary: 'a Kerberos request for ' + name + ' was refused: the ' +
                   'registration status blocks authentication',
          detail: { door: 'kerberos' }
        });
      }
      log.debug('Leaving Krb5PersonKeys.personDisabled(). Registration.');
      return true;
    }
    // A SERVICE ACCOUNT WHOSE POLICY CLOSES THE KERBEROS DOOR (#221) is
    // refused here too, in every mode and with the same KDC_ERR_CLIENT_REVOKED:
    // the KDC (kerberos/krb5_kdc.js) asks this one question about
    // whether a client may have a ticket at all, and "this account may not
    // use Kerberos" is that question's answer. The log says which it was.
    const { credentials } = this.deps;
    const closed = typeof credentials.serviceAccountRefusesDoor ===
                     'function' &&
                   !!credentials.serviceAccountRefusesDoor(name, 'kerberos');
    const again = closed ? LogInterval.due('STS-SVCACCT-0012') : null;
    if (again !== null) {
      log.info(errorCodes.tag('STS-SVCACCT-0012') + 'krb5: ' + name + ' is ' +
               'a service account and this realm\'s service-account policy ' +
               'does not open the Kerberos door to it; refused as a revoked ' +
               'client.' + again);
    }
    log.debug('Leaving Krb5PersonKeys.personDisabled(). ' + closed);
    return closed;
  }

  // -------------------------------------------------------------------------
  // DOES THIS PERSON HOLD, OR OWE, A SECOND FACTOR? (#173, 2026-09-22). Asked
  // by the KDC after pre-authentication verified, for a person-shaped name in
  // its own realm, in BOTH modes — what the answer REFUSES is
  // `mode.issuesTicketsOnPasswordAlone()`'s, at the KDC. The answer is
  // `common/credentials.ts`'s `secondFactorDemand()`, the one the five
  // password-only doors of #101 ask, so the two cannot come to disagree about
  // who is a two-factor account: `{ person, totp, key, holds, required,
  // byUser, needed }`. Nobody by that name, or no directory, answers
  // `needed: false`.
  // -------------------------------------------------------------------------
  /**
   * Says whether a person holds, or owes, a second factor, from
   * `credentials.secondFactorDemand()`.
   *
   * @param name - the username
   * @returns `{ person, totp, key, holds, required, byUser, needed }`
   */
  personSecondFactor(name: string): Json {
    const { log, credentials } = this.deps;
    log.debug('Entering Krb5PersonKeys.personSecondFactor(). name=' + name);
    const none = { person: false, totp: false, key: false, holds: false,
                   required: false, byUser: false, needed: false };
    // Asked for every name, as `personDisabled()` is (#3349).
    if (!this.directory || !name ||
        typeof credentials.secondFactorDemand !== 'function') {
      log.debug('Leaving Krb5PersonKeys.personSecondFactor(). Nothing to ' +
                'ask.');
      return none;
    }
    const answer = credentials.secondFactorDemand(name) || none;
    log.debug('Leaving Krb5PersonKeys.personSecondFactor(). needed=' +
              !!answer.needed);
    return answer;
  }

  // -------------------------------------------------------------------------
  // THE AS-REQ'S RISK, AT THE DOOR (#499; rcbj's decision 2 on the ticket).
  // Asked by the KDC through `principals.decideSignIn()` once a person's
  // pre-authentication verified. The sign-in is assessed with
  // `authn.assessSignIn()` — the call every door makes between the credential
  // and the decision; the client's address is the KDC's ambient audit source
  // — which RECORDS it, so the person's standing is now this sign-in's and
  // the TGS-REQs after it are decided on it. The issuance policy is then
  // asked about the ticket-granting ticket with those facts: no application
  // (the krbtgt is nobody's to put a requirement on), so only a Deny ABOUT
  // RISK can refuse, and a Kerberos client has no way to be asked for a
  // step-up, so a step-up is a refusal (STS-RISK-0017) unless the
  // pre-authentication already met it — an OTP is a second factor, a
  // hardware PKINIT key a security key.
  //
  // Answers `{ refused, errorCode, eText }`, or null: not refused, nobody to
  // assess, development observing, or the engine not loaded (each a module
  // required LAZILY — this file is built long before the risk modules).
  // -------------------------------------------------------------------------
  /**
   * Assesses an AS-REQ's sign-in for risk and asks the issuance policy, once
   * pre-authentication verified.
   *
   * @param name - the username
   * @param detail - `{ indicators, pkinit, hardware, method }`
   * @returns `{ refused, errorCode, eText }` when refused on risk, or null
   */
  async decideSignIn(name: string, detail: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.decideSignIn(). name=' + name);
    const d = detail || {};
    const indicators = Array.isArray(d.indicators) ? d.indicators.map(String)
                                                   : [];
    const otp = indicators.indexOf('otp') >= 0;
    // `sc` beside `hwk` where the evidence said the key is on a smart card
    // (#1955 P1, the KDC's `pkinit-smartcard` indicator).
    const amr = d.pkinit ? (d.hardware
      ? (indicators.indexOf('pkinit-smartcard') >= 0 ? ['hwk', 'sc']
                                                      : ['hwk'])
      : ['swk']) : (otp ? ['pwd', 'otp'] : ['pwd']);
    const acr = otp ? 'mfa' : '1';
    let assessment: Json = null;
    let engine: Json = null;
    let gate: Json = null;
    let authn: Json = null;
    try {
      authn = require('../authn/authn');
      engine = require('../risk/risk_engine');
      gate = require('../common/issuance_gate');
    } catch (e) {
      log.debug('Caught in Krb5PersonKeys.decideSignIn(): ' +
                ((e && e.message) || e));
      // No authn or risk modules in this process: nothing to decide on, and
      // the ticket is issued as before #499.
      authn = null;
    }
    try {
      assessment = authn && gate
        ? await authn.assessSignIn(null, name, 'Kerberos AS-REQ',
          { credential: { kind: d.pkinit ? 'certificate' : 'kerberos-key' } })
        : null;
    } catch (e) {
      log.debug('Caught in Krb5PersonKeys.decideSignIn(): ' +
                ((e && e.message) || e));
      // The risk could not be read, which the gate judges by the mode.
      assessment = { unread: true };
    }
    if (!assessment || !engine || !gate) {
      log.debug('Leaving Krb5PersonKeys.decideSignIn(). Not assessed.');
      return null;
    }
    const answer = gate.check({
      application: '',
      kind: gate.ISSUANCE.KERBEROS_TICKET,
      subject: { kind: 'user', name: name, authenticated: true },
      claims: null,
      risk: engine.factsOf(engine.riskOf(assessment), amr, acr)
    });
    // RISK THAT COULD NOT BE READ: no assessment to settle and no policy's
    // word to pass on. The gate refuses it in product and lets it by in
    // development, as at every other door.
    if (assessment.unread === true) {
      if (answer && answer.allowed) {
        log.debug('Leaving Krb5PersonKeys.decideSignIn(). Not read, allowed.');
        return null;
      }
      log.debug('Leaving Krb5PersonKeys.decideSignIn(). Not read, refused.');
      return { refused: true, errorCode: 'STS-XACML-0363',
               eText: 'authentication failed' };
    }
    const risk = answer && answer.risk ? answer.risk : null;
    const refused = !!(answer && !answer.allowed && risk && !risk.observed);
    const code = risk && risk.action === 'step-up' ? 'STS-RISK-0017'
                                                   : 'STS-RISK-0016';
    engine.settle(this.deps.realms.currentId(), String(assessment.id || ''),
      Object.assign({ decision: risk
        ? (risk.observed ? 'observe:' : '') + String(risk.action) : 'permit',
                      policy: (answer && answer.policy) || '' },
                    refused ? { errorCode: code } : {}));
    if (!refused) {
      log.debug('Leaving Krb5PersonKeys.decideSignIn(). ' + assessment.level +
                ', not refused.');
      return null;
    }
    log.debug('Leaving Krb5PersonKeys.decideSignIn(). Refused on risk.');
    // ASCII only, for the reason every eText from the KDC is; it names
    // neither the level nor the signals, as no refusal on risk does.
    return { refused: true, errorCode: code,
             eText: risk.action === 'step-up'
               ? 'a stronger authentication is required: use FAST with OTP ' +
                 'pre-authentication or PKINIT'
               : 'authentication failed' };
  }

  // What the KDC does about pre-authentication in the AMBIENT realm, for the
  // console and the management API (rule 7). See `Krb5Fast.policy()`.
  /**
   * Describes what the KDC does about pre-authentication in the ambient realm,
   * for the console and the management API.
   *
   * @returns `Krb5Fast.policy()`'s description, with PKINIT's (#179) as
   *   `pkinit`
   */
  preauthPolicy(): Json {
    const { log, fast, pkinit } = this.deps;
    log.debug('Entering Krb5PersonKeys.preauthPolicy().');
    log.debug('Leaving Krb5PersonKeys.preauthPolicy().');
    return Object.assign({}, fast.policy(), { pkinit: pkinit.policy() });
  }

  /**
   * Returns a service principal's stored keys for the KDC; a record bound to
   * another principal or that will not open is treated as none, with a warning.
   *
   * @param spn - the service principal name, without the realm
   * @returns `{ kvno, keys, retained }`, or null
   */
  serviceKeys(spn: string): Json {
    const { log, principals } = this.deps;
    const directory = this.directory;
    log.debug("Entering Krb5PersonKeys.serviceKeys().");
    if (!directory) {
      log.debug("Leaving Krb5PersonKeys.serviceKeys().");
      return null;
    }
    log.debug('Entering Krb5PersonKeys.serviceKeys(). spn=' + spn);
    // ON THE ENTRY THAT IS THE SERVICE (#2668): an application listing the
    // SPN, else the `SPN@REALM` entry — `serviceEntryOf()`.
    const current = this.serviceEntryOf(String(spn));
    if (!current || !current.keys) {
      log.debug('Leaving Krb5PersonKeys.serviceKeys(). None stored.');
      return null;
    }
    if (this.acceptorPasswordWins(String(spn), current.info)) {
      // AN OPERATOR'S OWN krb5.servicePassword WINS over the key this service
      // made for its acceptor while there was none (2026-10-12): the account
      // it builds answers, as it did before any key was stored. A key an
      // operator created is not one of these and still wins over the password.
      log.debug('Leaving Krb5PersonKeys.serviceKeys(). The configured ' +
                'password keys the acceptor.');
      return null;
    }
    const opened = this.openRecord(current.keys);
    if (opened.ok && current.via === 'listed' &&
        opened.record.realm === principals.REALM &&
        opened.record.spn !== String(spn)) {
      // AN APPLICATION KEYED FOR ANOTHER OF ITS SPNs (#2668): no key of this
      // one's, and nothing an operator has to be told about — one entry
      // holds one service key.
      log.debug('Leaving Krb5PersonKeys.serviceKeys(). The application ' +
                'holds ' + opened.record.spn + '\'s key.');
      return null;
    }
    if (!opened.ok || opened.record.spn !== String(spn) ||
        opened.record.realm !== principals.REALM) {
      // Treated as NO stored key — the configured account, if there is one,
      // answers as it did before — and said at warn, because an operator made
      // this key and it has stopped working.
      log.warn('krb5-keys: the stored key for ' + spn + ' cannot be used (' +
               (opened.ok ? 'it is bound to another principal'
                          : opened.why) +
               '). Rotate it at /admin/kerberos/principals.');
      log.debug('Leaving Krb5PersonKeys.serviceKeys(). Unusable.');
      return null;
    }
    const record = opened.record;
    const keys = this.keyPairs(record.keys);
    log.debug('Leaving Krb5PersonKeys.serviceKeys(). kvno ' + record.kvno +
              '.');
    return keys.length
      ? { kvno: record.kvno, keys: keys,
          retained: this.retainedForKdc(record, Date.now()) }
      : null;
  }

  // -------------------------------------------------------------------------
  // THE DERIVATION, which the password observer starts.
  //
  // ONE AT A TIME PER PERSON, chained: two sign-ins racing would otherwise
  // derive twice and write last-wins, and a set racing a verify of the
  // PREVIOUS password could write keys for the old one after the new one's.
  // The chain makes them sequential and the re-read before the write — is the
  // hash still the one this derivation started beside? — makes a superseded
  // one abandon itself. The queues are `inFlight`, above the class.
  // -------------------------------------------------------------------------
  private inFlightKey(name: string): string {
    const { log, realms } = this.deps;
    log.debug("Entering Krb5PersonKeys.inFlightKey().");
    log.debug("Leaving Krb5PersonKeys.inFlightKey().");
    return realms.currentId() + '|' + String(name);
  }

  /**
   * The password observer: after a password is set or verified, derives and
   * stores the person's keys, one derivation at a time per person, when a
   * product KDC needs them.
   *
   * A failure is logged and audited (`STS-KRB-0107`) and changes nothing about
   * the act observed.
   *
   * @param given - names the person; the keys are derived under their own
   *   username (`keyName()`)
   * @param password - the plaintext password
   * @param info - `event` (`set`, `verified` or, since #847, `rehash`)
   *   and `hash`, the stored hash
   */
  observePassword(given: string, password: string, info?: Json): void {
    const self = this;
    const { log, principals, realms, errorCodes, audit } = this.deps;
    log.debug('Entering Krb5PersonKeys.observePassword(). name=' + given);
    const event = (info && info.event) || 'verified';
    const wanted = this.productKdc() && !!this.directory &&
      this.personKeysEnabled() && principals.enabledIn(realms.currentId());
    const entry = wanted && this.directory
      ? this.directory.readPerson(given) : null;
    const name = this.keyName(entry, given);
    if (!wanted || this.personNameProblem(name)) {
      // Nothing to do, and deliberately said at debug: this is called on every
      // verified sign-in in the service.
      log.debug('Leaving Krb5PersonKeys.observePassword(). Not deriving (' +
                (!this.productKdc() ? 'development KDC'
                  : !this.directory ? 'no directory'
                  : !this.personKeysEnabled() ? 'krb5.personKeys is off'
                  : this.personNameProblem(name) ? 'not a principal name'
                  : 'this trust realm has no KDC') + ').');
      return;
    }
    // WHAT THE KEYS WERE AT THE ACT (#2606), read now, before the queue: a
    // clear landing while this waits or derives supersedes it.
    const observed = this.observedKeys(entry);
    const queue = this.inFlightKey(name);
    const previous = inFlight.get(queue) || Promise.resolve();
    const next = previous.then(function () {
      return self.derive(name, password, event,
                         (info && typeof info.hash === 'string' &&
                          info.hash) || null,
                         // #221: a service account's rotation overlap.
                         Number(info && info.retainPreviousMs) || 0,
                         // #820: the hash a rehash replaced.
                         (info && typeof info.previousHash === 'string' &&
                          info.previousHash) || null,
                         // #2236: who made the password act, and when.
                         { initiatingEntity: String((info &&
                             info.initiatingEntity) || ''),
                           atMs: Number(info && info.atMs) || 0 },
                         observed);
    }).catch(function (e) {
      log.error(errorCodes.tag('STS-KRB-0107') + 'krb5-keys: deriving the ' +
                'Kerberos keys for ' + name + ' failed: ' +
                (e.stack || e.message));
      audit.failure('STS-KRB-0107', {
        action: 'service.failure', protocol: 'Kerberos', channel: 'internal',
        target: name + '@' + principals.REALM, outcome: 'error',
        summary: 'Kerberos keys could not be derived for ' + name + ' after ' +
                 'a password was ' + event + '; the ' + event + ' itself ' +
                 'was unaffected'
      });
    });
    inFlight.set(queue, next);
    next.then(function () {
      if (inFlight.get(queue) === next) {
        inFlight.delete(queue);
      }
    });
    log.debug('Leaving Krb5PersonKeys.observePassword(). A derivation is ' +
              'queued.');
  }

  // Every derivation now running, settled — in EVERY realm, which is what a
  // caller of this wants: a test, or a console action that clears keys and
  // must not race a derivation writing them back, cares that nothing is still
  // in flight rather than that one realm's queue is empty.
  /**
   * Returns a promise that settles when every derivation now running, in every
   * realm, has.
   *
   * @returns the promise
   */
  idle(): Promise<unknown[]> {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.idle().");
    log.debug("Leaving Krb5PersonKeys.idle().");
    return Promise.all(Array.from(inFlight.values()));
  }

  // ---------------------------------------------------------------------------
  // A REHASH RE-STAMPS THE KEYS; IT DOES NOT DERIVE THEM (2026-10-22, #820).
  //
  // #847 rehashes a stored password under the policy's algorithm at the first
  // verified sign-in after the policy changed. The hash changes and the
  // PASSWORD does not, and a Kerberos key is string-to-key of the password and
  // the salt, so the keys come out byte for byte the same. Deriving them
  // anyway cost every first sign-in a PBKDF2 per enctype (4,096 iterations
  // for the SHA-1 ones, 32,768 for the SHA-2 ones) on libuv's pool, where it
  // queued in front of every other sign-in's password check: on 8081 the
  // password step went from 206 to 387 ms at p50 with the rehash on.
  //
  // It is re-stamped only when the record's stamp is the hash the rehash
  // REPLACED — so these keys were derived from this same password — under the
  // same salt and with every wanted enctype present. Anything else derives as
  // before: keys from an older password, or a record missing an enctype.
  // Same keys, same kvno, nothing retired, no `update` signal: to a KDC and to
  // a keytab nothing changed.
  // ---------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // A KEY WRITE'S COMPARE, FINISHED BY THE STORE (#2503). Every write of a
  // person's keys here reads the entry, checks it is still the password and
  // the record the keys were built against, and writes, with no await
  // between: atomic in this process. Another request worker or node may
  // have set a password or derived keys that this process has not applied
  // yet, so the write is guarded and the store says whether it stood. Called
  // in the same turn as the write; a directory without `guardWrite` decides
  // in this process, as before.
  // -------------------------------------------------------------------------
  private keyWriteHeld(name: string, compared: string[],
                       written: string[] = KEY_ATTRIBUTES): Promise<boolean> {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.keyWriteHeld(). name=' + name);
    const directory = this.directory;
    if (!directory || typeof directory.guardWrite !== 'function') {
      log.debug('Leaving Krb5PersonKeys.keyWriteHeld(). In this process.');
      return Promise.resolve(true);
    }
    log.debug('Leaving Krb5PersonKeys.keyWriteHeld(). The store decides.');
    return directory.guardWrite(name, compared, written)
      .then(function (verdict) {
        if (verdict && verdict.held) {
          return true;
        }
        log.info('krb5-keys: the Kerberos key write for ' + name + ' did ' +
                 'not hold: another process changed ' +
                 ((verdict && verdict.conflicts) || []).join(', ') +
                 ' first, and what it wrote stands (#2503).');
        return false;
      }, function (e) {
        log.debug('Caught in Krb5PersonKeys.keyWriteHeld(): ' +
                  ((e && e.message) || e));
        return false;
      });
  }

  private async restamp(name: string, record: Json, info: Json,
                        stamp: string): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug('Entering Krb5PersonKeys.restamp(). name=' + name);
    const sealed = this.sealRecord(Object.assign({}, record,
                                                 { stamp: stamp }));
    if (!sealed) {
      log.error(errorCodes.tag('STS-KRB-0108') + 'krb5-keys: the Kerberos ' +
                'keys for ' + name + ' could not be sealed again after its ' +
                'password hash was upgraded, so they were NOT re-stamped; ' +
                'the next verified sign-in derives them. The cause: ' +
                this.deps.keystore.sealProblem() + '.');
      log.debug('Leaving Krb5PersonKeys.restamp(). Not sealed.');
      return { derived: false, why: 'seal' };
    }
    const infoValue = JSON.stringify(Object.assign({}, info || {},
      { kvno: record.kvno, sealed: sealed.sealed, event: 'rehash',
        stamp: stamp }));
    if (!this.directory.writePerson(name, sealed.value, infoValue)) {
      log.error(errorCodes.tag('STS-KRB-0109') + 'krb5-keys: the ' +
                're-stamped Kerberos keys for ' + name + ' could not be ' +
                'written to their entry.');
      log.debug('Leaving Krb5PersonKeys.restamp(). Not written.');
      return { derived: false, why: 'write' };
    }
    if (!(await this.keyWriteHeld(name, KEY_COMPARED))) {
      log.debug('Leaving Krb5PersonKeys.restamp(). Superseded at the store.');
      return { derived: false, why: 'superseded' };
    }
    log.info('krb5-keys: ' + name + '\'s Kerberos keys (kvno ' +
             record.kvno + ') were re-stamped for its upgraded password ' +
             'hash; the password did not change, so neither did the keys.');
    log.debug('Leaving Krb5PersonKeys.restamp().');
    return { derived: false, why: 'restamped', kvno: record.kvno };
  }

  private async derive(name: string, password: string,
                       event: string, hash: string | null,
                       holdMs?: number,
                       previousHash?: string | null,
                       cause?: KeyCause,
                       observed?: ObservedKeys): Promise<Json> {
    const { log, principals, config, errorCodes, audit,
            stsCrypto } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.derive(). name=' + name + ' event=' +
              event);
    const current = directory.readPerson(name);
    if (!current || !current.passwordHash) {
      log.info('krb5-keys: ' + name + ' has no entry or no stored password, ' +
               'so no Kerberos keys were derived.');
      log.debug('Leaving Krb5PersonKeys.derive(). Nothing to key.');
      return { derived: false, why: 'no-password' };
    }
    // BOUND TO THE HASH THE PASSWORD WAS CHECKED AGAINST, not to the one on
    // the entry now. This derivation may have waited behind another in the
    // queue, and a password SET in the meantime — here or, through the change
    // log, on another node — leaves the entry holding a hash `password` does
    // not produce. Stamping that hash on these keys wrote the OLD password's
    // keys as the NEW one's, and the KDC then refused the new password's
    // keytab (sts_kerberos_keytab on the cluster stack, 2026-09-24). The
    // superseded check below catches a change DURING the derivation; this
    // catches one BEFORE it started.
    if (hash && current.passwordHash !== hash) {
      log.info('krb5-keys: the password for ' + name + ' changed before its ' +
               'queued derivation started, so none was made from it; the ' +
               'newer password\'s derivation writes its own.');
      log.debug('Leaving Krb5PersonKeys.derive(). Superseded before it ran.');
      return { derived: false, why: 'superseded' };
    }
    // CLEARED SINCE THE ACT (#2606): an administrator's clear landed while
    // this waited in the queue. See `clearedSince()`.
    if (this.clearedSince(observed, current)) {
      log.info('krb5-keys: ' + name + '\'s Kerberos keys were cleared after ' +
               'the password was ' + event + ' and before its queued ' +
               'derivation started, so none was made from it.');
      log.debug('Leaving Krb5PersonKeys.derive(). Cleared before it ran.');
      return { derived: false, why: 'superseded' };
    }
    const stamp = this.stampOf(current.passwordHash);
    const wanted = principals.KDC_ETYPES.slice();
    const opened: Opened = current.keys ? this.openRecord(current.keys)
                                        : { ok: false };
    const record = opened.ok ? opened.record : null;
    const info = this.parseInfo(current.info);
    if (event === 'rehash' && previousHash && record &&
        record.name === name && record.stamp === this.stampOf(previousHash) &&
        record.salt === this.saltFor(name) &&
        this.iterationsCurrent(record, wanted) &&
        wanted.every(function (etype) {
          return typeof record.keys[etype] === 'string';
        })) {
      log.debug('Leaving Krb5PersonKeys.derive(). A rehash; re-stamped.');
      return this.restamp(name, record, info, stamp);
    }
    // CURRENT means the record holds exactly the enctypes wanted: every one
    // of them, and none besides. The second half is #182's (2026-09-23): a
    // realm that became product holds an rc4-hmac key derived while it was
    // development, which `KDC_ETYPES` no longer lists, and the next verified
    // sign-in re-derives without it — the same password, so the same kvno —
    // rather than leave an RC4 key sealed on the entry. (It is never handed
    // to the KDC meanwhile: `keyPairs()` reads only the enctypes offered.)
    if (event !== 'set' && record && record.name === name &&
        record.stamp === stamp && this.iterationsCurrent(record, wanted) &&
        wanted.every(function (etype) {
          return typeof record.keys[etype] === 'string';
        }) &&
        Object.keys(record.keys || {}).every(function (etype) {
          return wanted.indexOf(Number(etype)) >= 0;
        })) {
      log.debug('Leaving Krb5PersonKeys.derive(). The keys are already ' +
                'current.');
      return { derived: false, why: 'current' };
    }
    // THE KVNO. The same password adding enctypes keeps its version — those
    // keys did not change. A different password is a new key and a new
    // version, and a first key starts at `krb5.kvno`.
    // A KEY RE-DERIVED AT ANOTHER ITERATION COUNT IS ANOTHER KEY (ASVS 5.0.0
    // 11.4.2): the same password under a raised `krb5.s2kIterations` takes
    // the next version, and the old one is retired with its tickets.
    const sameKeys = !!record && this.iterationsCurrent(record, wanted);
    let kvno: number;
    if (record && record.stamp === stamp && sameKeys) {
      kvno = Number(record.kvno);
    } else if (event === 'rehash' && record && record.name === name &&
               sameKeys) {
      // A REHASH (#847): the stored hash was replaced by another hash of the
      // SAME password (`credentials.ts`'s upgrade on sign-in), so every key
      // is the one it was. Same kvno; only the stamp moves to the new hash,
      // and nothing is retired, because nothing changed.
      kvno = Number(record.kvno);
    } else if (record || (info && info.kvno)) {
      kvno = Number((record || info).kvno) + 1;
    } else {
      kvno = Number(config.value('krb5.kvno'));
    }
    const salt = this.saltFor(name);
    const keys: Record<string, string> = {};
    const iterations: Record<string, number> = {};
    for (const etype of wanted) {
      const count = this.wantedIterations(etype);
      const key = await this.deriveKey(etype, password, salt,
                                       this.s2kparamsOf(count));
      keys[etype] = Buffer.from(key).toString('base64');
      if (count) {
        iterations[etype] = count;
      }
    }
    // SUPERSEDED? A newer password landed while this one was being derived.
    const again = directory.readPerson(name);
    if (!again || again.passwordHash !== current.passwordHash) {
      log.info('krb5-keys: the password for ' + name + ' changed while its ' +
               'Kerberos keys were being derived, so these were thrown away; ' +
               'the newer password\'s derivation writes its own.');
      log.debug('Leaving Krb5PersonKeys.derive(). Superseded.');
      return { derived: false, why: 'superseded' };
    }
    // CLEARED WHILE IT RAN (#2606): the clear does not change the password
    // hash, so the check above passes it. `again` is read and the write below
    // is made with no await between them.
    if (this.clearedSince(observed, again)) {
      log.info('krb5-keys: ' + name + '\'s Kerberos keys were cleared while ' +
               'they were being derived, so these were thrown away; the ' +
               'next password set or verified sign-in derives new ones.');
      log.debug('Leaving Krb5PersonKeys.derive(). Cleared while it ran.');
      return { derived: false, why: 'superseded' };
    }
    const nowMs = Date.now();
    const derivedAt = new Date(nowMs).toISOString();
    // THE OUTGOING RECORD IS THE ONE ON THE ENTRY NOW, not the one read before
    // the derivation: an operator's "drop previous versions" may have landed
    // in between, and retiring from the older read would put back what they
    // dropped. `again` is read and this write is made with no await between
    // them.
    const againOpened: Opened = again.keys ? this.openRecord(again.keys)
                                           : { ok: false };
    const outgoing = againOpened.ok && againOpened.record.name === name
      ? againOpened.record : null;
    const previous = this.retire(outgoing, kvno, nowMs, undefined, holdMs);
    const sealed = this.sealRecord({ v: RECORD_VERSION, name: name,
                                     realm: principals.REALM, kvno: kvno,
                                     salt: salt, stamp: stamp,
                                     derivedAt: derivedAt, keys: keys,
                                     iterations: iterations,
                                     previous: previous });
    if (!sealed) {
      log.error(errorCodes.tag('STS-KRB-0108') + 'krb5-keys: the Kerberos ' +
                'keys for ' + name + ' could not be sealed, so they were NOT ' +
                'stored. Storing them in the clear would put a ' +
                'password-equivalent key in every directory dump. The ' +
                'cause: ' + this.deps.keystore.sealProblem() + '.');
      audit.failure('STS-KRB-0108', {
        action: 'service.failure', protocol: 'Kerberos', channel: 'internal',
        target: name + '@' + principals.REALM, outcome: 'error',
        summary: 'Kerberos keys for ' + name + ' could not be sealed and ' +
                 'were not stored: ' + this.deps.keystore.sealProblem()
      });
      log.debug('Leaving Krb5PersonKeys.derive(). Not sealed.');
      return { derived: false, why: 'seal' };
    }
    // AN EXPORTED KEYTAB'S MARK IS CARRIED OVER (#2404, rcbj's option B on
    // the review of #2408): it is on the public info and this write replaces
    // the info whole. It is read off the entry NOW, `again`, for the same
    // reason the outgoing record is.
    const againInfo = this.parseInfo(again.info);
    const exported = againInfo && againInfo.keytab &&
      againInfo.keytab.kvno != null ? againInfo.keytab : null;
    // THE CLEAR GENERATION IS CARRIED ON (#2606), from the entry as it is
    // now, which `clearedSince()` has just found to be the act's.
    const generation = this.clearGenerationOf(again);
    const infoValue = JSON.stringify(Object.assign({
      kvno: kvno, etypes: wanted, derivedAt: derivedAt,
      iterations: iterations,
      sealed: sealed.sealed, event: event, stamp: stamp,
      retained: this.retainedInfo(previous, nowMs)
    }, exported ? { keytab: exported } : {},
    generation ? { clearGeneration: generation } : {}));
    if (!directory.writePerson(name, sealed.value, infoValue)) {
      log.error(errorCodes.tag('STS-KRB-0109') + 'krb5-keys: the Kerberos ' +
                'keys for ' + name + ' could not be written to their entry.');
      audit.failure('STS-KRB-0109', {
        action: 'service.failure', protocol: 'Kerberos', channel: 'internal',
        target: name + '@' + principals.REALM, outcome: 'error',
        summary: 'Kerberos keys for ' + name + ' could not be written to ' +
                 'the directory'
      });
      log.debug('Leaving Krb5PersonKeys.derive(). Not written.');
      return { derived: false, why: 'write' };
    }
    // WHETHER IT STOOD (#2503): `again` above is this process's copy, and a
    // password set or keys derived in another process may not be in it yet.
    if (!(await this.keyWriteHeld(name, KEY_COMPARED))) {
      log.debug('Leaving Krb5PersonKeys.derive(). Superseded at the store.');
      return { derived: false, why: 'superseded' };
    }
    // THE EXPORTED KEYTAB IS SUPERSEDED NOW, AND ONLY NOW: the version it
    // holds was the current one until this write (#2404). Said once, here,
    // because this is the state change; the pages say it from the mark.
    if (exported && outgoing &&
        Number(exported.kvno) === Number(outgoing.kvno) &&
        Number(exported.kvno) < kvno) {
      log.warn(errorCodes.tag('STS-KRB-0265') + 'krb5-keys: ' + name +
               '\'s Kerberos keys moved to kvno ' + kvno + ', so the keytab ' +
               'they exported at kvno ' + exported.kvno + ' no longer signs ' +
               'in. They export a new one from /portal/kerberos.');
      audit.audit({
        action: 'krb5.keytab.superseded', actor: name, protocol: 'Kerberos',
        channel: 'internal', target: name + '@' + principals.REALM,
        outcome: 'success', errorCode: 'STS-KRB-0265',
        summary: 'The keytab ' + name + ' exported at kvno ' +
                 exported.kvno + ' was superseded by kvno ' + kvno +
                 '; it no longer signs in',
        detail: { exportedKvno: Number(exported.kvno), kvno: kvno,
                  event: event }
      });
    }
    audit.audit({
      action: 'krb5.keys.derived', actor: name, protocol: 'Kerberos',
      channel: 'internal', target: name + '@' + principals.REALM,
      summary: 'Kerberos keys for ' + name + ' were derived from the ' +
               'password just ' +
               (event === 'set' ? 'set' : event === 'rehash'
                 ? 'rehashed' : 'verified') + ' (kvno ' + kvno +
               ', ' + wanted.map(stsCrypto.krb5EtypeName).join(', ') + ')',
      // No key, no salt beyond what ETYPE-INFO2 publishes anyway, no
      // password.
      detail: { kvno: kvno, etypes: wanted, event: event,
                sealed: sealed.sealed,
                retainedKvnos: previous.map(function (one) {
                  return one.kvno;
                }) }
    });
    log.info('krb5-keys: ' + name + '@' + principals.REALM + ' now has ' +
             'Kerberos keys at ' +
             'kvno ' + kvno + ' (' + (sealed.sealed ? 'sealed' : 'clear, ' +
             'development key ' +
             'store') + '), derived from the password just ' +
             (event === 'rehash' ? 'rehashed' : event) +
             (previous.length ?
              '; keeping previous kvno ' + previous.map(function (one) {
                return one.kvno;
              }).join(', ') + ' for tickets already issued under it' : '') +
             '.');
    // A FIRST KEY IS CREATED, A NEW PASSWORD'S IS AN UPDATE (#236). The
    // same password gaining or losing an enctype keeps its kvno, and is
    // housekeeping rather than a new credential: nothing is sent for it.
    if (!(record || (info && info.kvno))) {
      this.signalKeys(name, 'create', null, 'derived from the password ' +
                      'just ' + event + ' (kvno ' + kvno + ')', cause);
    } else if (!(record && record.stamp === stamp) && event !== 'rehash') {
      // A REHASH (#847) is the same password re-stamped: no new credential.
      this.signalKeys(name, 'update', null, 'derived from a new password ' +
                      '(kvno ' + kvno + ')', cause);
    }
    log.debug('Leaving Krb5PersonKeys.derive(). kvno ' + kvno + '.');
    return { derived: true, kvno: kvno };
  }

  // -------------------------------------------------------------------------
  // CAEP `credential-change` FOR A PERSON'S KERBEROS KEYS (#236, 2026-09-26).
  // `derive()`, `clearPersonKeys()` and `dropPreviousPersonKeys()` are the
  // only writers of a person's key record, so the event is sent from them
  // (the #145 rule). The type is this service's own URN: long-term keys are
  // derived from a password but held, versioned and cleared on their own,
  // and none of CAEP 1.0 section 3.3.1's values is honest for them
  // (`ssf/account_signals.ts`). Dropping the previous versions is a
  // `revoke` — tickets under them stop being accepted — and clearing is a
  // `delete`. The initiating entity is the administrator where an act names
  // one, and this service otherwise. Required LAZILY.
  //
  // A DERIVATION IS ITS PASSWORD ACT'S CONSEQUENCE (#2236): `cause` is that
  // act's initiating entity and instant, as `credentials.ts` stated them,
  // and the event carries both. Without them the keys of a password the
  // person had just chosen at the sign-in screen went out as a `system`
  // change dated after the sign-in, and the console, acting on every change
  // that is not the person's own, revoked the token it had just been issued
  // (STS-API-0122, then its refresh STS-OAUTH-0214 — the single-node,
  // mariadb and cluster runs). Where the act's initiator is not known, the
  // rule above stands.
  // -------------------------------------------------------------------------
  private signalKeys(name: string, change: string,
                     context: ActContext | null | undefined,
                     why: string, cause?: KeyCause): void {
    const { log, principals } = this.deps;
    log.debug('Entering Krb5PersonKeys.signalKeys(). ' + change);
    const actor = String((context || {}).actor || '');
    const stated = String((cause && cause.initiatingEntity) || '');
    const initiating = !context
      ? (['user', 'admin', 'policy', 'system'].indexOf(stated) >= 0
          ? stated : 'system')
      : (actor && actor === name ? 'user' : 'admin');
    const atMs = Number(cause && cause.atMs) || 0;
    try {
      const signals = require('../ssf/account_signals');
      signals.credentialChanged({ username: name,
        eventTimestamp: !context && atMs > 0 ? Math.floor(atMs / 1000)
                                             : undefined,
        credentialType: signals.KERBEROS_KEY_CREDENTIAL_TYPE,
        changeType: change, initiatingEntity: initiating,
        friendlyName: name + '@' + principals.REALM,
        via: String((context || {}).via || 'Kerberos'),
        reasonAdmin: 'The Kerberos keys of ' + name + ' were ' +
                     (change === 'create' ? 'created'
                       : change === 'update' ? 'replaced'
                       : change === 'revoke' ? 'rotated: their previous ' +
                                               'versions were dropped'
                       : 'cleared') + ' (' + why + ').',
        reasonUser: 'The Kerberos keys of your account were ' +
                    (change === 'create' ? 'created.'
                      : change === 'update' ? 'replaced.'
                      : change === 'revoke' ? 'rotated.' : 'cleared.') });
    } catch (e) {
      log.debug('Caught in Krb5PersonKeys.signalKeys(): ' +
                ((e && e.message) || e));
      // No Shared Signals facade in this process; the keys are written.
    }
    log.debug('Leaving Krb5PersonKeys.signalKeys().');
  }

  // -------------------------------------------------------------------------
  // SERVICE PRINCIPALS.
  // -------------------------------------------------------------------------

  // `HTTP/web.example.com` or `HTTP/web.example.com@EXAMPLE.COM`, refused
  // otherwise with a sentence. The realm, when given, must be this KDC's: a
  // key stored for another realm's principal is a key nothing here would ask
  // for.
  /**
   * Normalises a service principal name, `HTTP/web.example.com` with or without
   * this KDC's realm; krbtgt and other realms are refused.
   *
   * @param raw - the name as given
   * @returns `{ ok: true, components, spn, identifier, ... }`, or `{ ok: false,
   *   error }`
   */
  normaliseSpn(raw: unknown): Json {
    const { log, principals } = this.deps;
    log.debug('Entering Krb5PersonKeys.normaliseSpn().');
    let text = String(raw == null ? '' : raw).trim();
    const at = text.lastIndexOf('@');
    if (at >= 0) {
      const realm = text.slice(at + 1);
      if (realm !== principals.REALM) {
        log.debug('Leaving Krb5PersonKeys.normaliseSpn(). Foreign realm.');
        return { ok: false, error: '"' + text + '" names the realm ' + realm +
                 ', and this KDC is ' + principals.REALM + '.' };
      }
      text = text.slice(0, at);
    }
    const components = text.split('/');
    if (components.length < 2 || components.some(function (c) {
      return !c || /[\s@\\\x00-\x1f]/.test(c);
    }) || text.length > 255) {
      log.debug('Leaving Krb5PersonKeys.normaliseSpn(). Not a service ' +
                'principal name.');
      return { ok: false, error: '"' + text + '" is not a service principal ' +
               'name: one is two or more non-empty components separated by ' +
               '"/", like HTTP/web.example.com, with no spaces and no "@" ' +
               'inside it.' };
    }
    if (components[0].toLowerCase() === 'krbtgt') {
      log.debug('Leaving Krb5PersonKeys.normaliseSpn(). krbtgt.');
      return { ok: false, error: 'krbtgt is the ticket-granting key every ' +
               'TGT in the realm is sealed under: it is not a service ' +
               'principal an operator creates, and has a rotation of its own ' +
               '(rotate-krbtgt and rotate-krbtgt-invalidate).' };
    }
    log.debug('Leaving Krb5PersonKeys.normaliseSpn().');
    return { ok: true, components: components, spn: text,
             identifier: text + '@' + principals.REALM };
  }

  private refusal(code: string, message: string): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering Krb5PersonKeys.refusal().");
    log.debug("Leaving Krb5PersonKeys.refusal().");
    return errorCodes.mark({ ok: false, errors: [message] }, code);
  }

  // -------------------------------------------------------------------------
  // NO KDC IN THIS TRUST REALM, NO KEYS IN IT (2026-09-15).
  //
  // Every act below writes key material for a principal of the AMBIENT
  // realm's KDC, and a realm whose `krb5.enabled` is off has no such KDC: no
  // Kerberos realm name, no principal database, no etypes. Without this guard
  // those acts did not refuse — they SUCCEEDED emptily, which is worse than
  // either: the SPN was stored as `HTTP/web.acme.test@` (the realm name is the
  // empty string), the key list was built from an empty etype list, and the
  // caller was handed a keytab with no entries and told it was created.
  // `observePassword()` has asked the same question since the split; these
  // six had been left with the register's older assumption that there was
  // always exactly one KDC.
  // -------------------------------------------------------------------------
  private noKdcHere(): Json {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.noKdcHere().");
    const state = principals.kerberosRealmOf();
    if (state.enabled && state.active) {
      log.debug("Leaving Krb5PersonKeys.noKdcHere(). This realm has a KDC.");
      return null;
    }
    log.debug("Leaving Krb5PersonKeys.noKdcHere(). No KDC here.");
    return this.refusal('STS-KRB-0128', 'Trust realm "' + state.trustRealm +
      '" has no KDC, so there is nothing here to hold a Kerberos key for: ' +
      (state.reason || 'krb5.enabled is off for it') + '. Give the realm a ' +
      'krb5.realm of its own and turn krb5.enabled on, and its principals ' +
      'become the people and applications in its own directory.');
  }

  // Random keys, sealed, written, and the keytab that carries them. The one
  // function a create and a rotate share, so that they cannot disagree about
  // what a stored service key is.
  //
  // `outgoing` is the opened record a ROTATE replaces (null for a create): its
  // key becomes a previous version, and **THE KEYTAB CARRIES EVERY VERSION
  // STILL KEPT**, current first — what MIT's `ktadd` without `-k` leaves in a
  // keytab, and what a service needs so that a ticket issued under the old
  // kvno a moment before the rotation is still accepted once the new keytab is
  // installed.
  //
  // `holder` is the entry the keys go on (#2668): the application the SPN
  // resolves to, `spn.identifier` when it is the service's own entry.
  // `guarded` asks the store to decide the write (#2503) before the keytab
  // is handed over — an operator's create or rotate, which another request
  // worker or node may be making at the same moment: where the store is
  // shared the answer is then a promise, and a write another process beat
  // is refused with NO keytab, because a keytab whose key the store did not
  // keep opens nothing. Where it is not shared this process is the only
  // writer, the read-check-write above has no await in it, and the answer
  // stays synchronous.
  private mintServiceKeys(spn: Json, kvno: number, act: string,
                          context: ActContext | null | undefined,
                          outgoing?: Json, generated?: string,
                          holder?: string,
                          guarded?: boolean): Json | Promise<Json> {
    const self = this;
    const { log, principals, stsCrypto, keytab, errorCodes } = this.deps;
    const directory = this.directory;
    const holderId = String(holder || spn.identifier);
    log.debug('Entering Krb5PersonKeys.mintServiceKeys(). spn=' + spn.spn +
              ' kvno=' + kvno + ' entry=' + holderId);
    const etypes = principals.KDC_ETYPES.slice();
    const now = new Date();
    const keys: Record<string, string> = {};
    const entries = [];
    etypes.forEach(function (etype) {
      const key = stsCrypto.krb5RandomKey(etype);
      keys[etype] = Buffer.from(key).toString('base64');
      entries.push({ realm: principals.REALM, components: spn.components,
                     nameType: keytab.NAME_TYPE_PRINCIPAL, timestamp: now,
                     kvno: kvno, etype: etype, key: key });
    });
    const kept = this.retire(outgoing || null, kvno, now.getTime());
    kept.forEach(function (version) {
      const made = Date.parse(String(version.createdAt || ''));
      self.keyPairs(version.keys).forEach(function (pair) {
        entries.push({ realm: principals.REALM, components: spn.components,
                       nameType: keytab.NAME_TYPE_PRINCIPAL,
                       timestamp: Number.isFinite(made) ? new Date(made)
                                                        : now,
                       kvno: Number(version.kvno), etype: pair[0],
                       key: pair[1] });
      });
    });
    const current = directory.readService(holderId);
    const previous = this.parseInfo((current || {}).info);
    const sealed = this.sealRecord({ v: RECORD_VERSION, spn: spn.spn,
                                     realm: principals.REALM,
                                     kvno: kvno,
                                     createdAt: now.toISOString(),
                                     keys: keys,
                                     previous: kept });
    if (!sealed) {
      const why = this.deps.keystore.sealProblem();
      log.error(errorCodes.tag('STS-KRB-0108') + 'krb5-keys: the key for ' +
                spn.spn + ' could not be sealed, so nothing was stored: ' +
                why + '.');
      log.debug('Leaving Krb5PersonKeys.mintServiceKeys(). Not sealed.');
      return this.refusal('STS-ADMIN-0607', 'The new key for ' + spn.spn +
                          ' could not be encrypted, so nothing was stored ' +
                          'and no keytab was made: ' + why + '.');
    }
    // A KEY THIS SERVICE MADE FOR ITS OWN ACCEPTOR stays one across a
    // rotation (2026-10-12): `generated` is read where the KDC asks for the
    // key, and an operator's own krb5.servicePassword wins over it.
    const generatedAs = String(generated ||
                               (previous && previous.generated) || '');
    // `spn` (#2668): the principal these keys are, which an entry named
    // otherwise — an application listing it — does not say by its name.
    const info: Json = { spn: spn.spn,
                         kvno: kvno, etypes: etypes, sealed: sealed.sealed,
                         createdAt: previous && previous.createdAt
                           ? previous.createdAt : now.toISOString(),
                         rotatedAt: act === 'rotated' ? now.toISOString() : '',
                         retained: this.retainedInfo(kept, now.getTime()) };
    if (generatedAs) {
      info.generated = generatedAs;
    }
    const write = guarded && this.sharedStore()
      ? this.guardedServiceWrite(current, function (keysValue, infoValue) {
        return directory.writeService(holderId, keysValue, infoValue);
      })
      : null;
    const written = write
      ? write.write(sealed.value, JSON.stringify(info))
      : directory.writeService(holderId, sealed.value, JSON.stringify(info));
    if (!written) {
      log.debug('Leaving Krb5PersonKeys.mintServiceKeys(). Not written.');
      return this.refusal('STS-ADMIN-0607', 'The key for ' + spn.spn +
                          ' could not be written to its application entry ' +
                          holderId + ', so no keytab was made.');
    }
    const finish = function (): Json {
      log.debug('Entering finish().');
      log.debug('Leaving finish().');
      return self.mintedService(spn, kvno, act, context, generated,
                                holderId, entries, kept, etypes, sealed, now);
    };
    if (write) {
      log.debug('Leaving Krb5PersonKeys.mintServiceKeys(). Decided by the ' +
                'store.');
      return write.settle().then(function (held) {
        if (!held) {
          return self.refusal('STS-ADMIN-1105', 'The Kerberos key of ' +
            spn.identifier + ' on ' + holderId + ' was ' + act + ' by ' +
            'another request at the same moment, and the store kept that ' +
            'one, so NO keytab is handed over here: it would hold a key ' +
            'nothing accepts. Look at the principal again; rotate it for a ' +
            'keytab of the key that stands.');
        }
        return finish();
      });
    }
    log.debug('Leaving Krb5PersonKeys.mintServiceKeys(). Written.');
    return finish();
  }

  // A service key that was written (and, guarded, held): the keytab, the
  // audit row, the log line and the answer.
  private mintedService(spn: Json, kvno: number, act: string,
                        context: ActContext | null | undefined,
                        generated: string | undefined, holderId: string,
                        entries: Json[], kept: Json[], etypes: number[],
                        sealed: Json, now: Date): Json {
    const { log, keytab, audit } = this.deps;
    log.debug('Entering Krb5PersonKeys.mintedService(). spn=' + spn.spn);
    const onEntry = holderId === spn.identifier ? ''
      : ' on the application ' + holderId;
    const bytes = keytab.writeKeytab(entries);
    audit.audit({
      action: 'admin.krb5.service.' + act,
      actor: String((context || {}).actor || ''),
      protocol: 'Kerberos', channel: 'internal', target: spn.identifier,
      summary: 'The Kerberos service principal ' + spn.identifier + ' was ' +
               act + onEntry +
               ' with a random key (kvno ' + kvno + ') through the ' +
               String((context || {}).via || 'console'),
      detail: { kvno: kvno, etypes: etypes, application: holderId,
                via: String((context || {}).via || 'console'),
                retainedKvnos: kept.map(function (one) {
                  return one.kvno;
                }) }
    });
    log.info('krb5-keys: ' + spn.identifier + onEntry + ' ' + act +
             ' at kvno ' + kvno +
             (kept.length ? ', keeping previous kvno ' +
               kept.map(function (one) {
                 return one.kvno;
               }).join(', ') : '') +
             (generated
               ? ' for this service\'s own acceptor; no keytab was handed ' +
                 'out (rotate it at /admin/kerberos/principals for one).'
               : '; its keytab was handed to the caller and is not kept.'));
    const retained = this.retainedRows(this.retainedInfo(kept,
                                                         now.getTime()),
                                       now.getTime());
    log.debug("Leaving Krb5PersonKeys.mintedService().");
    return {
      ok: true, act: act, spn: spn.spn, principal: spn.identifier,
      application: holderId,
      kvno: kvno, etypes: etypes, sealed: sealed.sealed, retained: retained,
      keytabKvnos: [kvno].concat(kept.map(function (one) {
        return Number(one.kvno);
      })),
      keytabFilename: spn.spn.replace(/[^A-Za-z0-9.-]+/g, '_') + '.kvno' +
                      kvno + '.keytab',
      keytab: bytes.toString('base64'),
      message: 'The Kerberos service principal ' + spn.identifier + ' was ' +
               act + onEntry +
               ' at kvno ' + kvno + '. Its keytab is in this answer and is ' +
               'not kept: it cannot be downloaded again, only replaced by ' +
               'rotating.' +
               (kept.length
                 ? ' The keytab also carries the previous kvno ' +
                   kept.map(function (one) {
                     return one.kvno;
                   }).join(', ') + ', which this KDC and its acceptor still ' +
                   'accept for tickets already issued under it until ' +
                   retained.map(function (one) {
                     return one.expiresAt;
                   }).join(', ') +
                   ' (krb5.retainedKeyTtlS).'
                 : '')
    };
  }

  // -------------------------------------------------------------------------
  // THE ENTRY THAT HOLDS A SERVICE'S KEYS (#2668, rcbj 2026-12-12): ONE
  // APPLICATION ENTRY IS THE WHOLE APPLICATION ACROSS PROTOCOLS. An
  // application that lists the SPN on `krb5ServicePrincipalName` IS that
  // Kerberos service, so its keys go on THAT entry, and the KDC finds them
  // there; without one, the `SPN@REALM` entry holds them, as before. The
  // registry's one resolution (`applications.kerberosServiceOf()`) decides,
  // the same answer the KDC's delegation side and the map read.
  //
  // THE SPN IS THE WHOLE QUESTION; THERE IS NO `application` PARAMETER. The
  // principal is what a keytab and a ticket name, and the application that
  // lists it is found by the one resolution the KDC uses — so the door that
  // stores a key and the KDC that reads it cannot disagree about where it
  // is. A second, explicit name for the entry could only ever repeat that
  // answer or contradict it; to put a key on an application, list the SPN
  // on it (`POST /admin-api/applications/add`) and create the SPN.
  //
  // A CLAIM TWO ENTRIES MAKE IS REFUSED (STS-ADMIN-1103) at every one of
  // these doors: an `SPN@REALM` entry and an application listing the SPN,
  // or two applications listing it. The KDC still answers by the
  // precedence `kerberosServiceOf()` states (the `SPN@REALM` entry first,
  // and nobody when two applications claim it), so nothing that worked
  // stops; what is refused is putting a key on either side of a conflict.
  // -------------------------------------------------------------------------
  private serviceHolder(spn: Json): Json {
    const { log, applications, principals } = this.deps;
    log.debug('Entering Krb5PersonKeys.serviceHolder(). ' + spn.identifier);
    const resolved: Json = applications.kerberosServiceOf(spn.identifier,
                                                          principals.REALM);
    const conflicting: string[] = (resolved && resolved.conflicting) || [];
    if (conflicting.length) {
      const claimants = (resolved.via === 'entry' ? [spn.identifier] : [])
        .concat(conflicting);
      log.debug('Leaving Krb5PersonKeys.serviceHolder(). Claimed twice.');
      return { ok: false, refusal: this.refusal('STS-ADMIN-1103',
        spn.identifier + ' is claimed by ' + claimants.length +
        ' entries (' + claimants.join(', ') + '): ' +
        (resolved.via === 'entry'
          ? 'an entry of its own, and ' + conflicting.join(', ') +
            ' listing it on krb5ServicePrincipalName'
          : 'applications that each list it on krb5ServicePrincipalName') +
        '. One principal is one service, so its key is not changed until ' +
        'one entry remains: delete the entry ' + spn.identifier +
        ' (once nothing needs the key it holds) or remove the SPN from ' +
        'all but one application.') };
    }
    log.debug('Leaving Krb5PersonKeys.serviceHolder(). ' +
              resolved.identifier + ' (' + resolved.via + ')');
    return { ok: true, identifier: String(resolved.identifier),
             via: String(resolved.via) };
  }

  // The SPN a stored service key is for: the public info's `spn` (#2668),
  // else the sealed record's own; '' when neither says.
  private heldSpnOf(existing: Json): string {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.heldSpnOf().');
    const info = this.parseInfo(existing && existing.info);
    if (info && info.spn) {
      log.debug('Leaving Krb5PersonKeys.heldSpnOf(). From the info.');
      return String(info.spn);
    }
    const opened = existing && existing.keys
      ? this.openRecord(existing.keys) : null;
    log.debug('Leaving Krb5PersonKeys.heldSpnOf().');
    return opened && opened.ok ? String(opened.record.spn || '') : '';
  }

  // A holder that is keyed for ANOTHER of the SPNs it lists: one entry
  // holds one service key (the record's `spn` is what the KDC checks),
  // so it is no key of this SPN's.
  private keyedForAnother(spn: Json, holder: Json, existing: Json): string {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.keyedForAnother().');
    const held = existing && existing.keys ? this.heldSpnOf(existing) : '';
    const out = held && held !== spn.spn && holder.via === 'listed'
      ? held : '';
    log.debug('Leaving Krb5PersonKeys.keyedForAnother(). ' + (out || '-'));
    return out;
  }

  // The stored key of a service, read from the entry that holds it (#2668).
  /**
   * Reads a service principal's stored key from the entry that holds it:
   * the application listing the SPN, else the `SPN@REALM` entry.
   *
   * @param spnText - the SPN, without the realm
   * @returns the directory row with `via` (how the entry was found), or
   *   null
   */
  serviceEntryOf(spnText: string): Json {
    const { log, applications, principals } = this.deps;
    log.debug('Entering Krb5PersonKeys.serviceEntryOf(). ' + spnText);
    if (!this.directory) {
      log.debug('Leaving Krb5PersonKeys.serviceEntryOf(). No directory.');
      return null;
    }
    const identifier = String(spnText) + '@' + principals.REALM;
    let holder = identifier;
    let via = 'none';
    try {
      const resolved = applications.kerberosServiceOf(identifier,
                                                      principals.REALM);
      holder = String(resolved.identifier || identifier);
      via = String(resolved.via || 'none');
    } catch (e) {
      log.debug('Caught in Krb5PersonKeys.serviceEntryOf(): ' +
                ((e && e.message) || e));
      // A registry that cannot answer: the principal's own entry, as before.
      holder = identifier;
    }
    const row = this.directory.readService(holder);
    log.debug('Leaving Krb5PersonKeys.serviceEntryOf(). ' + holder);
    return row ? Object.assign({}, row, { via: via }) : null;
  }

  /**
   * Creates a service principal with a random key and hands its keytab over
   * once; the key is stored sealed and never read back out.
   *
   * @param raw - the service principal name
   * @param context - who acted and through which door
   * @returns `{ ok: true, spn, principal, kvno, etypes, keytab (base64),
   *   keytabFilename, message, ... }`, or a refusal with its code marked
   */
  createServicePrincipal(raw: unknown,
                         context?: ActContext): Json | Promise<Json> {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.createServicePrincipal().');
    // GUARDED (#2668): an operator's create may race another request
    // worker's or node's create of the same service, and the store decides.
    const result = this.createService(raw, context, '', true);
    log.debug('Leaving Krb5PersonKeys.createServicePrincipal().');
    return result;
  }

  // The create an operator asks for and the one this service makes for its
  // own acceptor (`generated` = ACCEPTOR_GENERATED): one path, so they cannot
  // disagree about what a stored service key is.
  private createService(raw: unknown, context: ActContext | null | undefined,
                        generated: string,
                        guarded?: boolean): Json | Promise<Json> {
    const { log, applications, config } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.createService().');
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug('Leaving Krb5PersonKeys.createService(). No KDC in ' +
                'this trust realm.');
      return noKdc;
    }
    const spn = this.normaliseSpn(raw);
    if (!spn.ok) {
      log.debug('Leaving Krb5PersonKeys.createService(). Not an ' +
                'SPN.');
      return this.refusal('STS-ADMIN-0603', spn.error);
    }
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.createService(). No ' +
                'directory.');
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process, so there is nowhere to store a service ' +
                          'principal\'s key.');
    }
    const holder = this.serviceHolder(spn);
    if (!holder.ok) {
      log.debug('Leaving Krb5PersonKeys.createService(). Claimed twice.');
      return holder.refusal;
    }
    // READ, CHECKED AND WRITTEN WITH NO AWAIT BETWEEN: two creates in this
    // process are sequential, and the second finds the first's key.
    const existing = directory.readService(holder.identifier);
    const other = this.keyedForAnother(spn, holder, existing);
    if (other) {
      log.debug('Leaving Krb5PersonKeys.createService(). The entry holds ' +
                'another SPN\'s key.');
      return this.refusal('STS-ADMIN-1104', 'The application ' +
        holder.identifier + ' lists ' + spn.identifier + ' and already ' +
        'holds the key of ' + other + '@' + principals.REALM + '. One ' +
        'entry holds one service key, so ' + spn.spn + ' cannot get one ' +
        'of its own there: delete that key first, or list ' + spn.spn +
        ' on an application of its own.');
    }
    if (existing && existing.keys) {
      log.debug('Leaving Krb5PersonKeys.createService(). Already ' +
                'keyed.');
      return this.refusal('STS-ADMIN-0604', spn.identifier + ' already ' +
                          'holds a stored key' +
                          (holder.identifier === spn.identifier ? ''
                            : ' on the application ' + holder.identifier) +
                          '. Rotate it to get a new ' +
                          'keytab; creating it again would silently strand ' +
                          'every service holding the current one.');
    }
    if (!existing && holder.via === 'listed') {
      // The application that lists it is gone between the resolution and
      // the read; nothing is made in its place.
      log.debug('Leaving Krb5PersonKeys.createService(). The application ' +
                'is gone.');
      return this.refusal('STS-ADMIN-0606', 'The application ' +
                          holder.identifier + ', which lists ' +
                          spn.identifier + ', has no entry any more.');
    }
    if (!existing) {
      // THE APPLICATION ENTRY, in the AMBIENT trust realm since 2026-09-15 —
      // the realm whose KDC will issue tickets for this SPN, which is the
      // realm this request is in. Created through the registry's own door, so
      // it is the same entry a ticket for this SPN would have made.
      const created: Json = applications.createApplication({
        identifier: spn.identifier, kind: 'kerberos-service',
        protocols: ['krb5'],
        fields: { krb5ServicePrincipalName: spn.identifier },
        actor: String((context || {}).actor || '')
      });
      if (!created.ok || !directory.readService(spn.identifier)) {
        log.debug('Leaving Krb5PersonKeys.createService(). No ' +
                  'application entry.');
        return this.refusal('STS-ADMIN-0606',
                            'No application entry could be made for ' +
                            spn.identifier + ': ' +
                            ((created.errors || []).join(' ') ||
                             'the directory did not hold it afterwards') +
                            '.');
      }
    }
    const result = this.mintServiceKeys(spn,
                                        Number(config.value('krb5.kvno')),
                                        'created', context, null, generated,
                                        holder.identifier, !!guarded);
    log.debug('Leaving Krb5PersonKeys.createService().');
    return result;
  }

  /**
   * Replaces a service principal's key with a new random one at the next kvno,
   * keeping the old for the retention window, and hands the keytab over once.
   *
   * @param raw - the service principal name
   * @param context - who acted and through which door
   * @returns the same answer as `createServicePrincipal()`, or a refusal
   */
  rotateServicePrincipal(raw: unknown,
                         context?: ActContext): Json | Promise<Json> {
    const { log, config } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.rotateServicePrincipal().');
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug('Leaving Krb5PersonKeys.rotateServicePrincipal(). No KDC in ' +
                'this trust realm.');
      return noKdc;
    }
    const spn = this.normaliseSpn(raw);
    if (!spn.ok) {
      log.debug('Leaving Krb5PersonKeys.rotateServicePrincipal(). Not an ' +
                'SPN.');
      return this.refusal('STS-ADMIN-0603', spn.error);
    }
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.rotateServicePrincipal(). No ' +
                'directory.');
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process.');
    }
    const holder = this.serviceHolder(spn);
    if (!holder.ok) {
      log.debug('Leaving Krb5PersonKeys.rotateServicePrincipal(). Claimed ' +
                'twice.');
      return holder.refusal;
    }
    const existing = directory.readService(holder.identifier);
    const other = this.keyedForAnother(spn, holder, existing);
    if (!existing || !existing.keys || other) {
      log.debug('Leaving Krb5PersonKeys.rotateServicePrincipal(). Nothing ' +
                'stored.');
      return this.refusal('STS-ADMIN-0605', spn.identifier + ' holds no ' +
                          'stored key to rotate' +
                          (other ? ' (its application ' + holder.identifier +
                                   ' holds the key of ' + other + ')' : '') +
                          '. Create it first.');
    }
    const opened = this.openRecord(existing.keys);
    const info = this.parseInfo(existing.info);
    const was = opened.ok
      ? Number(opened.record.kvno)
      : Number((info && info.kvno) || config.value('krb5.kvno'));
    // A record this process cannot open is rotated with nothing retained: a
    // key that cannot be read is no key a ticket could be opened with.
    const outgoing = opened.ok && opened.record.spn === spn.spn
      ? opened.record : null;
    // GUARDED (#2668), as a create is: a rotation racing another
    // process's create or rotation of the same key hands out no keytab.
    const result = this.mintServiceKeys(spn, was + 1, 'rotated', context,
                                        outgoing, undefined,
                                        holder.identifier, true);
    log.debug('Leaving Krb5PersonKeys.rotateServicePrincipal().');
    return result;
  }

  /**
   * Deletes a service principal's stored key.
   *
   * @param raw - the service principal name
   * @param context - who acted and through which door
   * @returns `{ ok: true, spn, principal, ... }`, or a refusal
   */
  deleteServicePrincipal(raw: unknown, context?: ActContext): Json {
    const { log, audit } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.deleteServicePrincipal().');
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug('Leaving Krb5PersonKeys.deleteServicePrincipal(). No KDC in ' +
                'this trust realm.');
      return noKdc;
    }
    const spn = this.normaliseSpn(raw);
    if (!spn.ok) {
      log.debug('Leaving Krb5PersonKeys.deleteServicePrincipal(). Not an ' +
                'SPN.');
      return this.refusal('STS-ADMIN-0603', spn.error);
    }
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.deleteServicePrincipal(). No ' +
                'directory.');
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process.');
    }
    const holder = this.serviceHolder(spn);
    if (!holder.ok) {
      log.debug('Leaving Krb5PersonKeys.deleteServicePrincipal(). Claimed ' +
                'twice.');
      return holder.refusal;
    }
    const existing = directory.readService(holder.identifier);
    const other = this.keyedForAnother(spn, holder, existing);
    if (!existing || !existing.keys || other) {
      log.debug('Leaving Krb5PersonKeys.deleteServicePrincipal(). Nothing ' +
                'stored.');
      return this.refusal('STS-ADMIN-0605', spn.identifier + ' holds no ' +
                          'stored key' +
                          (other ? ' (its application ' + holder.identifier +
                                   ' holds the key of ' + other + ')' : '') +
                          '.');
    }
    const info = this.parseInfo(existing.info);
    if (!directory.writeService(holder.identifier, null, null)) {
      log.debug('Leaving Krb5PersonKeys.deleteServicePrincipal(). Not ' +
                'written.');
      return this.refusal('STS-ADMIN-0607', 'The stored key for ' +
                          spn.identifier + ' could not be removed from its ' +
                          'application entry.');
    }
    audit.audit({
      action: 'admin.krb5.service.deleted',
      actor: String((context || {}).actor || ''),
      protocol: 'Kerberos', channel: 'internal', target: spn.identifier,
      summary: 'The stored key for the Kerberos service principal ' +
               spn.identifier +
               (holder.identifier === spn.identifier ? ''
                 : ' on the application ' + holder.identifier) +
               ' was deleted through the ' +
               String((context || {}).via || 'console'),
      detail: { kvno: info ? info.kvno : null,
                application: holder.identifier,
                via: String((context || {}).via || 'console') }
    });
    log.debug('Leaving Krb5PersonKeys.deleteServicePrincipal().');
    return { ok: true, spn: spn.spn, principal: spn.identifier,
             application: holder.identifier,
             message: 'The stored key for ' + spn.identifier + ' is gone. ' +
                      'The application entry stays, as every entry this ' +
                      'registry records does; a ticket for that SPN is now ' +
                      'keyed as it was before a key was stored — from ' +
                      'krb5.servicePassword if it is the acceptor\'s own ' +
                      'name, and not at all in product mode otherwise.' };
  }

  /**
   * Clears a person's stored Kerberos keys; the next password set or sign-in
   * derives them again.
   *
   * @param name - the username
   * @param context - who acted and through which door
   * @returns `{ ok: true, cleared, username, ... }`, or a refusal
   */
  clearPersonKeys(name: unknown, context?: ActContext): Json {
    const { log, audit, principals } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.clearPersonKeys(). name=' + name);
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug('Leaving Krb5PersonKeys.clearPersonKeys(). No KDC in this ' +
                'trust realm.');
      return noKdc;
    }
    const who = String(name == null ? '' : name).trim();
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.clearPersonKeys(). No directory.');
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process.');
    }
    if (!who || this.personNameProblem(who)) {
      log.debug('Leaving Krb5PersonKeys.clearPersonKeys(). No usable name.');
      return this.refusal('STS-ADMIN-0608', 'Name the person whose Kerberos ' +
                          'keys to clear, as `username`.');
    }
    const current = directory.readPerson(who);
    if (!current) {
      log.debug('Leaving Krb5PersonKeys.clearPersonKeys(). Nobody by that ' +
                'name.');
      return this.refusal('STS-ADMIN-0608', 'There is nobody called "' + who +
                          '" in this trust realm\'s directory, which is the ' +
                          'one its KDC reads.');
    }
    // A TOMBSTONE IS NOTHING HELD (#2606): only keys, or an info that
    // describes some, are something to clear.
    const heldInfo = this.parseInfo(current.info);
    if (!current.keys &&
        (!current.info || this.infoIsTombstone(heldInfo))) {
      log.debug('Leaving Krb5PersonKeys.clearPersonKeys(). Nothing held.');
      return { ok: true, cleared: false, username: who,
               message: who + ' holds no Kerberos keys, so there was ' +
                        'nothing to clear.' };
    }
    // THE TOMBSTONE, one generation up (#2606): every derivation that read
    // the generation before this write abandons itself when it next looks.
    const generation = this.clearGenerationOf(current) + 1;
    const tombstone = JSON.stringify({ clearGeneration: generation,
                                       clearedAt: new Date().toISOString() });
    if (!directory.writePerson(who, null, tombstone)) {
      log.debug('Leaving Krb5PersonKeys.clearPersonKeys(). Not written.');
      return this.refusal('STS-ADMIN-0607', 'The Kerberos keys on ' + who +
                          '\'s entry could not be removed.');
    }
    audit.audit({
      action: 'admin.krb5.keys.cleared',
      actor: String((context || {}).actor || ''),
      protocol: 'Kerberos', channel: 'internal',
      target: who + '@' + principals.REALM,
      summary: 'The Kerberos keys of ' + who + ' were cleared through the ' +
               String((context || {}).via || 'console'),
      detail: { via: String((context || {}).via || 'console') }
    });
    this.signalKeys(who, 'delete', context || {}, 'cleared through the ' +
                    String((context || {}).via || 'console'));
    log.debug('Leaving Krb5PersonKeys.clearPersonKeys(). Cleared.');
    return { ok: true, cleared: true, username: who,
             message: 'The Kerberos keys of ' + who + ' are cleared, ' +
                      'previous versions included. Their next AS-REQ is ' +
                      'refused with "sign in once"; their next verified ' +
                      'sign-in derives new keys at the next kvno.' };
  }

  // -------------------------------------------------------------------------
  // DROP THE PREVIOUS VERSIONS NOW — an operator ending the window early,
  // which is what somebody does after a compromise: the old password or the
  // old keytab is in the wrong hands, and a ticket issued under it must stop
  // being accepted before its lifetime is out.
  //
  // It REWRITES the record with `previous` empty and the current key
  // untouched, so the person still signs in and the service keeps its current
  // keytab. Somebody holding nothing to drop is answered `dropped: 0` rather
  // than refused, for `clearPersonKeys()`'s reason. A record this process
  // cannot OPEN is refused: rewriting it would mean writing a current key it
  // cannot read.
  //
  // `write(keysValue, infoValue)` is the one thing a person and a service
  // differ in beyond how they are located, so both go through this.
  // -------------------------------------------------------------------------
  private dropPrevious(kind: string, label: string, current: Json,
                       context: ActContext | null | undefined,
                       write: (keysValue: string,
                               infoValue: string) => boolean,
                       ttlS?: number,
                       settle?: () => Promise<boolean>): Json | Promise<Json> {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.dropPrevious(). ' + kind + '=' +
              label);
    if (!current || !current.keys) {
      log.debug('Leaving Krb5PersonKeys.dropPrevious(). No stored key.');
      return this.refusal('STS-ADMIN-0605', label + ' holds no stored ' +
                          'Kerberos key, so there are no previous versions ' +
                          'to drop.');
    }
    const opened = this.openRecord(current.keys);
    if (!opened.ok) {
      log.debug('Leaving Krb5PersonKeys.dropPrevious(). Unreadable.');
      return this.refusal('STS-ADMIN-0607', 'The stored Kerberos key for ' +
                          label + ' cannot be opened on this service (' +
                          opened.why + '), so its previous versions cannot ' +
                          'be dropped without rewriting a key it cannot ' +
                          'read. Clear or rotate it instead.');
    }
    const nowMs = Date.now();
    const stored = Array.isArray(opened.record.previous) ?
                   opened.record.previous : [];
    const live = this.withinBounds(stored, nowMs, ttlS);
    if (!stored.length) {
      log.debug('Leaving Krb5PersonKeys.dropPrevious(). Nothing kept.');
      return { ok: true, dropped: 0, kvnos: [], principal: label,
               message: label + ' keeps no previous key version, so there ' +
                        'was nothing to drop.' };
    }
    const sealed = this.sealRecord(Object.assign({}, opened.record,
                                                 { previous: [] }));
    const info = Object.assign({}, this.parseInfo(current.info) || {},
                               { retained: [] });
    if (!sealed || !write(sealed.value, JSON.stringify(info))) {
      log.debug('Leaving Krb5PersonKeys.dropPrevious(). Not written.');
      return this.refusal('STS-ADMIN-0607', 'The previous Kerberos key ' +
                          'versions of ' + label + ' could not be removed ' +
                          'from its entry' + (sealed ? ''
                            : ': ' + this.deps.keystore.sealProblem()) + '.');
    }
    const kvnos = live.map(function (one) {
      return Number(one.kvno);
    });
    if (settle) {
      // A GUARDED WRITE (#2503): the store decides whether the keys this
      // read are still the stored ones, and the drop is audited and
      // answered only once it has. A derivation or another drop elsewhere
      // first, and nothing here is dropped: the act is refused, and the
      // keys the other process wrote stand.
      const self = this;
      log.debug('Leaving Krb5PersonKeys.dropPrevious(). Decided by the ' +
                'store.');
      return settle().then(function (held) {
        if (!held) {
          return self.refusal('STS-ADMIN-0999', 'The Kerberos keys of ' +
                              label + ' were changed by another request ' +
                              'while their previous versions were being ' +
                              'dropped, so nothing was dropped. Look at ' +
                              'them again and retry.');
        }
        return self.droppedPrevious(kind, label, context, kvnos,
                                    opened.record);
      });
    }
    log.debug('Leaving Krb5PersonKeys.dropPrevious(). Written.');
    return this.droppedPrevious(kind, label, context, kvnos, opened.record);
  }

  // A SERVICE'S (OR THE KRBTGT'S) KEY WRITE, GUARDED (#2503): the write
  // made through `write`, then in the same turn the store asked to decide it
  // against the keys `current` was read with, by the entry's DN. `settle`
  // answers false for a write that was never made.
  private guardedServiceWrite(current: Json,
                              write: (keysValue: string,
                                      infoValue: string) => boolean): {
    current: Json;
    write: (keysValue: string, infoValue: string) => boolean;
    settle: () => Promise<boolean>;
  } {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.guardedServiceWrite().');
    const self = this;
    const attributes = [SERVICE_KEYS_ATTRIBUTE, SERVICE_INFO_ATTRIBUTE];
    let held: Promise<boolean> | null = null;
    log.debug('Leaving Krb5PersonKeys.guardedServiceWrite().');
    return {
      current: current,
      write: function (keysValue, infoValue) {
        const written = write(keysValue, infoValue);
        if (written && current && current.dn) {
          held = self.keyWriteHeld(String(current.dn), attributes,
                                   attributes);
        }
        return written;
      },
      settle: function () {
        return held || Promise.resolve(false);
      }
    };
  }

  // An answer that may be a promise (a guarded write's), finished by `fn`
  // now or once it settles.
  private static whenAnswered(result: Json | Promise<Json>,
                              fn: (one: Json) => Json): Json | Promise<Json> {
    if (result && typeof (result as any).then === 'function') {
      return (result as Promise<Json>).then(fn);
    }
    return fn(result as Json);
  }

  // A drop that was written (and, guarded, held): audited, logged, answered.
  private droppedPrevious(kind: string, label: string,
                          context: ActContext | null | undefined,
                          kvnos: number[], record: Json): Json {
    const { log, audit } = this.deps;
    log.debug('Entering Krb5PersonKeys.droppedPrevious(). ' + kind + '=' +
              label);
    audit.audit({
      action: 'admin.krb5.previous.dropped',
      actor: String((context || {}).actor || ''),
      protocol: 'Kerberos', channel: 'internal', target: label,
      summary: 'The previous Kerberos key versions of ' + label + ' (' +
               (kvnos.length ? 'kvno ' + kvnos.join(', ') : 'none still in ' +
                   'their window') +
               ') were dropped through the ' +
               String((context || {}).via || 'console'),
      detail: { kind: kind, kvnos: kvnos,
                via: String((context || {}).via || 'console') }
    });
    log.info('krb5-keys: dropped the previous key versions of ' + label +
             ' (' + (kvnos.join(', ') || 'only expired ones were left') +
             '); a ticket under any of them is now refused ' +
             'KRB_AP_ERR_BADKEYVER.');
    log.debug('Leaving Krb5PersonKeys.droppedPrevious(). ' + kvnos.length +
              ' dropped.');
    return { ok: true, dropped: kvnos.length, kvnos: kvnos, principal: label,
             currentKvno: Number(record.kvno),
             message: kvnos.length
               ? 'Dropped previous kvno ' + kvnos.join(', ') + ' of ' +
                 label + '. ' +
                 'A ticket issued ' +
                 'under ' + (kvnos.length === 1 ? 'it' : 'any of ' +
                     'them') +
                 ' is now refused KRB_AP_ERR_BADKEYVER; kvno ' +
                 record.kvno +
                 ' is untouched.'
               : label + ' kept only previous versions already past their ' +
                 'window; they are removed from storage now.' };
  }

  /**
   * Drops a person's previous key versions, leaving the current keys.
   *
   * @param name - the username
   * @param context - who acted and through which door
   * @returns the directory write's result, or a refusal; a PROMISE of it
   *   once the write is made, because the store decides it (#2503)
   */
  dropPreviousPersonKeys(name: unknown,
                         context?: ActContext): Json | Promise<Json> {
    const { log, principals } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.dropPreviousPersonKeys(). name=' +
              name);
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousPersonKeys(). No KDC in ' +
                'this trust realm.');
      return noKdc;
    }
    const who = String(name == null ? '' : name).trim();
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousPersonKeys(). No ' +
                'directory.');
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process.');
    }
    if (!who || this.personNameProblem(who)) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousPersonKeys(). No usable ' +
                'name.');
      return this.refusal('STS-ADMIN-0608', 'Name the person whose previous ' +
                          'Kerberos key versions to drop, as `username`.');
    }
    const current = directory.readPerson(who);
    if (!current) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousPersonKeys(). Nobody by ' +
                'that name.');
      return this.refusal('STS-ADMIN-0608', 'There is nobody called "' + who +
                          '" in this trust realm\'s directory, which is the ' +
                          'one its KDC reads.');
    }
    // GUARDED (#2503): the write is the read's previous versions taken out,
    // so it holds only while the stored keys are the ones read here.
    const self = this;
    let held: Promise<boolean> | null = null;
    const result = this.dropPrevious('person', who + '@' + principals.REALM,
      current, context,
      function (keysValue, infoValue) {
        const written = directory.writePerson(who, keysValue, infoValue);
        if (written) {
          held = self.keyWriteHeld(who, KEY_ATTRIBUTES);
        }
        return written;
      }, undefined, function () {
        return held || Promise.resolve(false);
      });
    const answered = function (one: Json): Json {
      if (one.ok) {
        one.username = who;
        if (one.dropped) {
          self.signalKeys(who, 'revoke', context || {}, 'previous kvno ' +
                          one.kvnos.join(', ') + ' dropped');
        }
      }
      return one;
    };
    log.debug('Leaving Krb5PersonKeys.dropPreviousPersonKeys().');
    return Krb5PersonKeys.whenAnswered(result, answered);
  }

  /**
   * Drops a service principal's previous key versions, leaving the current key;
   * for this realm's krbtgt, `dropPreviousKrbtgtKeys()`.
   *
   * @param raw - the service principal name
   * @param context - who acted and through which door
   * @returns the directory write's result, or a refusal
   */
  dropPreviousServiceKeys(raw: unknown,
                          context?: ActContext): Json | Promise<Json> {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.dropPreviousServiceKeys().');
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousServiceKeys(). No KDC in ' +
                'this trust realm.');
      return noKdc;
    }
    // THIS REALM'S KRBTGT IS ACCEPTED HERE TOO (#169): its previous versions
    // are dropped exactly as a service's are, which is how an operator ends a
    // rotation's window early without also invalidating the current key.
    if (this.isOwnKrbtgt(raw)) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousServiceKeys(). krbtgt.');
      return this.dropPreviousKrbtgtKeys(context);
    }
    const spn = this.normaliseSpn(raw);
    if (!spn.ok) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousServiceKeys(). Not an ' +
                'SPN.');
      return this.refusal('STS-ADMIN-0603', spn.error);
    }
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousServiceKeys(). No ' +
                'directory.');
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process.');
    }
    const holder = this.serviceHolder(spn);
    if (!holder.ok) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousServiceKeys(). Claimed ' +
                'twice.');
      return holder.refusal;
    }
    const held = directory.readService(holder.identifier);
    if (this.keyedForAnother(spn, holder, held)) {
      log.debug('Leaving Krb5PersonKeys.dropPreviousServiceKeys(). Another ' +
                'SPN\'s key.');
      return this.refusal('STS-ADMIN-0605', spn.identifier + ' holds no ' +
                          'stored key: its application ' + holder.identifier +
                          ' holds another SPN\'s.');
    }
    // GUARDED (#2503), as a person's drop is: on the entry holding the
    // service's keys (#2668).
    const guarded = this.guardedServiceWrite(
      held, function (keysValue, infoValue) {
        return directory.writeService(holder.identifier, keysValue,
                                      infoValue);
      });
    const result = this.dropPrevious('service', spn.identifier,
      guarded.current, context, guarded.write, undefined, guarded.settle);
    log.debug('Leaving Krb5PersonKeys.dropPreviousServiceKeys().');
    return Krb5PersonKeys.whenAnswered(result, function (one) {
      if (one.ok) {
        one.spn = spn.spn;
        one.application = holder.identifier;
      }
      return one;
    });
  }

  // =========================================================================
  // THE KRBTGT KEY (#169, 2026-09-23).
  //
  // Until this section a realm's krbtgt key was derived at startup from
  // `krb5.krbtgtPassword` at the fixed `krb5.kvno`, was never rotated and
  // kept no previous version — so one leaked krbtgt key let whoever held it
  // forge ticket-granting tickets (a "golden ticket") for as long as the
  // service ran with that setting. It is now a STORED key like a service
  // principal's, on the application entry `krbtgt/<REALM>@<REALM>` under
  // `ou=applications` (every identity maps to an entry), in the same sealed
  // `krb5ServiceKeys` / `krb5ServiceKeyInfo` pair, with `previous` inside the
  // seal. What differs from a service principal is decided here:
  //
  //   * **RANDOM, AND IN PRODUCT FROM THE START.** RFC 3961 random-to-key for
  //     every enctype the KDC offers — no password, which is a weaker key
  //     than the KDC can make and one Active Directory never lets an
  //     operator choose. Product makes it at the realm's first KDC use
  //     (`krbtgtKeys()` below, or `ensureKrbtgtKey()` at startup, which a
  //     cluster makes under a claim so exactly one node's key wins).
  //     Development keeps the password-derived key the fixtures publish
  //     until somebody rotates by hand.
  //   * **NO KEYTAB, EVER.** Nothing reads the key back out: not a view,
  //     not the audit log, not an LDAP search (the attribute is withheld),
  //     and no rotation answers with one — the one party that needs the key
  //     is this KDC.
  //   * **ITS WINDOW IS A TGT'S, RENEWALS INCLUDED** (`krbtgtTtlSeconds()`):
  //     every TGT is sealed under it, so a kept version lives the longer of
  //     the ticket and renew lifetimes plus the skew — the sign-out
  //     horizon's bound (#111) — unless `krb5.retainedKeyTtlS` names a
  //     number.
  //   * **"ROTATE AND INVALIDATE" KEEPS NOTHING** — Active Directory's double
  //     reset in one act: every TGT in the realm is refused
  //     KRB_AP_ERR_BADKEYVER at its next TGS-REQ. It is also the one act
  //     that may replace a record this process cannot OPEN
  //     (`STS-KRB-0161`), because it carries nothing of it forward; every
  //     other path refuses such a record and never rewrites it.
  //
  // WHEN a rotation happens is `krb5_krbtgt_rotation.ts`'s; this is what one
  // IS. Synchronous where the KDC asks (a directory read and a seal opened),
  // asynchronous only where a development rotation derives the key it
  // replaces from the password.
  // =========================================================================
  /**
   * Returns this realm's krbtgt entry name, `krbtgt/<REALM>@<REALM>`.
   *
   * @returns the identifier
   */
  krbtgtIdentifier(): string {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.krbtgtIdentifier().");
    log.debug("Leaving Krb5PersonKeys.krbtgtIdentifier().");
    return 'krbtgt/' + principals.REALM + '@' + principals.REALM;
  }

  // Is `raw` this realm's own krbtgt, as an SPN or a full principal name?
  private isOwnKrbtgt(raw: unknown): boolean {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.isOwnKrbtgt().");
    const text = String(raw == null ? '' : raw).trim();
    log.debug("Leaving Krb5PersonKeys.isOwnKrbtgt().");
    return text === 'krbtgt/' + principals.REALM ||
           text === this.krbtgtIdentifier();
  }

  // Seconds a retired krbtgt version is kept: `krb5.retainedKeyTtlS` when it
  // names a number, and otherwise the longest a TGT sealed under it can
  // still be presented — its lifetime or, renewed, its renew-till — plus the
  // clock skew the KDC allows. A renewal re-seals under the CURRENT key, so
  // the ticket lifetime alone would do for a TGT renewed on time; the renew
  // bound is the one that cannot be wrong, and is the sign-out horizon's.
  /**
   * Returns how long a retired krbtgt version is kept, in seconds: the setting
   * when it names a number, otherwise the longer of the ticket and renew
   * lifetimes plus the clock skew.
   *
   * @returns the seconds
   */
  krbtgtTtlSeconds(): number {
    const { log, config } = this.deps;
    log.debug("Entering Krb5PersonKeys.krbtgtTtlSeconds().");
    const configured = Number(config.value('krb5.retainedKeyTtlS'));
    if (Number.isFinite(configured) && configured > 0) {
      log.debug("Leaving Krb5PersonKeys.krbtgtTtlSeconds(). Configured.");
      return configured;
    }
    log.debug("Leaving Krb5PersonKeys.krbtgtTtlSeconds().");
    return Math.max(Number(config.value('krb5.ticketLifetimeSeconds')) || 0,
                    Number(config.value('krb5.renewLifetimeSeconds')) || 0) +
           (Number(config.value('krb5.clockSkew')) || 0);
  }

  // The entry and what is on it: `{ entry, record, info, unreadable, why }`.
  // A record is only answered when it opens AND names this realm's krbtgt —
  // a value copied from another realm's entry is refused like an unreadable
  // one.
  private readKrbtgt(): Json {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.readKrbtgt().");
    const directory = this.directory;
    const entry = directory ? directory.readService(this.krbtgtIdentifier())
                            : null;
    const info = entry ? this.parseInfo(entry.info) : null;
    if (!entry || !entry.keys) {
      log.debug("Leaving Krb5PersonKeys.readKrbtgt(). None stored.");
      return { entry: entry, record: null, info: info, unreadable: false };
    }
    const opened = this.openRecord(entry.keys);
    const spn = 'krbtgt/' + principals.REALM;
    if (!opened.ok || opened.record.spn !== spn ||
        opened.record.realm !== principals.REALM) {
      log.debug("Leaving Krb5PersonKeys.readKrbtgt(). Unreadable.");
      return { entry: entry, record: null, info: info, unreadable: true,
               why: opened.ok ? 'it is bound to another principal'
                              : opened.why };
    }
    log.debug("Leaving Krb5PersonKeys.readKrbtgt(). kvno " +
              opened.record.kvno + ".");
    return { entry: entry, record: opened.record, info: info,
             unreadable: false };
  }

  // Is the persistence store one several processes share (postgres)? Then a
  // first krbtgt key is made under a claim, never on a KDC's request path.
  private sharedStore(): boolean {
    const { log, persistence } = this.deps;
    log.debug("Entering Krb5PersonKeys.sharedStore().");
    try {
      const store = persistence();
      log.debug("Leaving Krb5PersonKeys.sharedStore().");
      return !!(store && typeof store.clusterStore === 'function' &&
                store.clusterStore());
    } catch (e) {
      log.debug("Caught in Krb5PersonKeys.sharedStore(): " +
                ((e && e.message) || e));
      log.debug("Leaving Krb5PersonKeys.sharedStore(). No store.");
      // No persistence module in this process: nothing is shared.
      return false;
    }
  }

  // -------------------------------------------------------------------------
  // THE ACCEPTOR'S OWN KEY IN PRODUCT (2026-10-12).
  //
  // The acceptor's account is built from `krb5.servicePassword`, and product
  // refuses that password while it is empty or the value printed in this
  // repository (STS-KRB-0060, STS-KRB-0061) — which left a base installation
  // with an acceptor that accepted nothing until an operator invented a
  // password for an SPN no other KDC issues. So where the SPN is usable and
  // only the PASSWORD was refused, product keys the SPN here, exactly as an
  // operator's create-service does — a random key per enctype, sealed on the
  // application entry `<spn>@<REALM>` — marked `generated: acceptor` and with
  // no keytab handed to anybody (a rotation at /admin/kerberos/principals
  // hands one over). It is made once for the cluster, at startup
  // (`ensureAcceptorKeys()`) or when the acceptor first asks
  // (`acceptorKeyMissing()`), the krbtgt key's arrangement (#169).
  //
  // **AN OPERATOR'S OWN PASSWORD STILL WINS**: set krb5.servicePassword to
  // something of their own and the account it builds answers, the generated
  // key left on its entry unread (`acceptorPasswordWins()`). Development is
  // unchanged: `mode.generatesAcceptorKey()` is product's.
  // -------------------------------------------------------------------------
  // The acceptor's SPN where this process should key it, or ''.
  private acceptorKeyWanted(): string {
    const { log, mode, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.acceptorKeyWanted().");
    if (!mode.generatesAcceptorKey() || !this.directory ||
        typeof principals.acceptorAccount !== 'function') {
      log.debug("Leaving Krb5PersonKeys.acceptorKeyWanted(). Not here.");
      return '';
    }
    const state = principals.kerberosRealmOf();
    const account = principals.acceptorAccount() || {};
    if (!state.enabled || !state.active || account.configured ||
        !account.passwordRefused || !account.spn) {
      log.debug("Leaving Krb5PersonKeys.acceptorKeyWanted(). Not wanted.");
      return '';
    }
    log.debug("Leaving Krb5PersonKeys.acceptorKeyWanted(). " + account.spn);
    return String(account.spn);
  }

  // Whether a stored key for `spn` is one this service made for its acceptor
  // AND the configured password now builds the acceptor's account itself.
  private acceptorPasswordWins(spn: string, infoValue: unknown): boolean {
    const { log, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.acceptorPasswordWins().");
    const info = this.parseInfo(infoValue);
    if (!info || info.generated !== ACCEPTOR_GENERATED ||
        typeof principals.acceptorAccount !== 'function') {
      log.debug("Leaving Krb5PersonKeys.acceptorPasswordWins(). No.");
      return false;
    }
    const account = principals.acceptorAccount() || {};
    log.debug("Leaving Krb5PersonKeys.acceptorPasswordWins().");
    return !!account.configured && String(account.spn) === spn;
  }

  // Makes the acceptor's key in the ambient realm now, if it is wanted and
  // there is none (readable or not: a stored record is never replaced here).
  private createAcceptorKey(context: ActContext): Json {
    const { log, principals, realms, errorCodes } = this.deps;
    log.debug("Entering Krb5PersonKeys.createAcceptorKey().");
    const spn = this.acceptorKeyWanted();
    if (!spn) {
      log.debug("Leaving Krb5PersonKeys.createAcceptorKey(). Not wanted.");
      return { ok: true, made: false, why: 'not wanted here' };
    }
    const existing = this.serviceEntryOf(spn);
    if (existing && existing.keys) {
      log.debug("Leaving Krb5PersonKeys.createAcceptorKey(). One is there.");
      return { ok: true, made: false, existing: true, spn: spn };
    }
    // UNGUARDED: this create runs under the acceptor's own claim when the
    // store is shared (`ensureAcceptorKey()`), and answers synchronously.
    const result = this.createService(spn, context,
                                      ACCEPTOR_GENERATED) as Json;
    const realmId = realms.currentId();
    if (!result.ok) {
      if (!acceptorFailureSaid.has(realmId)) {
        acceptorFailureSaid.add(realmId);
        log.error(errorCodes.tag('STS-KRB-0210') + 'krb5-keys: no key could ' +
                  'be made for the acceptor\'s SPN ' + spn + '@' +
                  principals.REALM + ' (' + (result.errors || []).join(' ') +
                  '), so the acceptor accepts no ticket; set ' +
                  'krb5.servicePassword, or create the SPN at ' +
                  '/admin/kerberos/principals. Said once per process.');
      }
      log.debug("Leaving Krb5PersonKeys.createAcceptorKey(). Not made.");
      return { ok: false, made: false, spn: spn,
               why: (result.errors || []).join(' ') };
    }
    acceptorFailureSaid.delete(realmId);
    log.debug("Leaving Krb5PersonKeys.createAcceptorKey(). Made.");
    // The keytab in `result` is dropped here: nobody asked for one.
    return { ok: true, made: true, spn: spn, kvno: result.kvno };
  }

  /**
   * Called by the principal database when the acceptor's account was refused
   * only for its password: keys the SPN at random in product, at once when
   * this process is the store's only writer, under a claim otherwise.
   *
   * @param spn - the acceptor's SPN, without the realm
   * @returns whether a key was made now (false while a claim is making one)
   */
  acceptorKeyMissing(spn: string): boolean {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.acceptorKeyMissing().");
    if (this.acceptorKeyWanted() !== String(spn || '')) {
      log.debug("Leaving Krb5PersonKeys.acceptorKeyMissing(). Not wanted.");
      return false;
    }
    if (this.sharedStore()) {
      // The promise is the claim's business; a failure is logged there.
      this.ensureAcceptorKey().catch(function (e: Json): void {
        log.debug("Caught in a callback in " +
                  "Krb5PersonKeys.acceptorKeyMissing(): " +
                  ((e && e.message) || e));
      });
      log.debug("Leaving Krb5PersonKeys.acceptorKeyMissing(). Being made " +
                "under a claim.");
      return false;
    }
    const made = this.createAcceptorKey({ via: 'first use' });
    log.debug("Leaving Krb5PersonKeys.acceptorKeyMissing().");
    return !!(made.ok && made.made);
  }

  /**
   * Makes a product realm's acceptor key once for the cluster, under a claim,
   * one in flight per realm. Never rejects.
   *
   * @param realmId - the trust realm id; the ambient realm when omitted
   * @returns a promise of `{ ok, made, ... }`
   */
  ensureAcceptorKey(realmId?: string): Promise<Json> {
    const self = this;
    const { log, realms, principals, claims, persistence,
            errorCodes } = this.deps;
    const id = realmId === undefined ? realms.currentId() : String(realmId);
    log.debug("Entering Krb5PersonKeys.ensureAcceptorKey(). realm=" + id);
    const held = acceptorInFlight.get(id);
    if (held) {
      log.debug("Leaving Krb5PersonKeys.ensureAcceptorKey(). In flight.");
      return held;
    }
    const realm = realms.get(id);
    if (!realm) {
      log.debug("Leaving Krb5PersonKeys.ensureAcceptorKey(). No such realm.");
      return Promise.resolve({ ok: false, made: false,
                               why: 'no such realm' });
    }
    const work = Promise.resolve(realms.run(realm, async function ():
        Promise<Json> {
      const spn = self.acceptorKeyWanted();
      if (!spn) {
        return { ok: true, made: false, why: 'not wanted here' };
      }
      const identifier = spn + '@' + principals.REALM;
      const before = self.serviceEntryOf(spn);
      if (before && before.keys) {
        return { ok: true, made: false, existing: true, spn: spn };
      }
      if (!self.sharedStore()) {
        return self.createAcceptorKey({ via: 'startup' });
      }
      const store = persistence();
      const claimed = await claims().claim({ scope: 'krb5.acceptor-create',
        value: identifier, ttlMs: KRBTGT_CREATE_CLAIM_MS, realm: id });
      if (!claimed.ok && claimed.reason === 'used') {
        await Promise.resolve(typeof store.syncNow === 'function'
          ? store.syncNow() : null).catch(function (e: Json): void {
          log.debug("Caught in a callback in " +
                    "Krb5PersonKeys.ensureAcceptorKey(): " +
                    ((e && e.message) || e));
        });
        const after = self.serviceEntryOf(spn);
        if (!(after && after.keys)) {
          log.warn(errorCodes.tag('STS-KRB-0211') + 'krb5-keys: another ' +
                   'node is making the acceptor key of ' + identifier +
                   ' and it has not reached this one yet; the acceptor ' +
                   'refuses here until it does.');
        }
        return { ok: !!(after && after.keys), made: false, lost: true,
                 spn: spn };
      }
      if (!claimed.ok) {
        log.error(errorCodes.tag('STS-KRB-0212') + 'krb5-keys: the acceptor ' +
                  'key of ' + identifier + ' was NOT made: the store could ' +
                  'not be asked whether another node is making it (' +
                  (claimed.why || claimed.reason) + ').');
        return { ok: false, made: false, spn: spn,
                 why: 'the store could not be asked' };
      }
      await Promise.resolve(typeof store.syncNow === 'function'
        ? store.syncNow() : null).catch(function (e: Json): void {
        log.debug("Caught in a callback in " +
                  "Krb5PersonKeys.ensureAcceptorKey(): " +
                  ((e && e.message) || e));
      });
      const made = self.createAcceptorKey({ via: 'startup' });
      await Promise.resolve(typeof store.flush === 'function'
        ? store.flush() : null).catch(function (e: Json): void {
        log.debug("Caught in a callback in " +
                  "Krb5PersonKeys.ensureAcceptorKey(): " +
                  ((e && e.message) || e));
      });
      await Promise.resolve(claims().release(claimed.handle))
        .catch(function (e: Json): void {
          log.debug("Caught in a callback in " +
                    "Krb5PersonKeys.ensureAcceptorKey(): " +
                    ((e && e.message) || e));
        });
      return made;
    })).catch(function (e: Json): Json {
      log.error(errorCodes.tag('STS-KRB-0210') + 'krb5-keys: making the ' +
                'acceptor key of trust realm "' + id + '" failed: ' +
                ((e && e.message) || e));
      return { ok: false, made: false, why: String((e && e.message) || e) };
    }).then(function (answer: Json): Json {
      acceptorInFlight.delete(id);
      return answer;
    });
    acceptorInFlight.set(id, work);
    log.debug("Leaving Krb5PersonKeys.ensureAcceptorKey(). Started.");
    return work;
  }

  /**
   * Gives every product realm with a KDC whose acceptor was refused only for
   * its password a random acceptor key, one realm at a time; awaited at
   * startup before any listener binds. Never rejects.
   *
   * @returns a promise of one result per realm that has a KDC
   */
  async ensureAcceptorKeys(): Promise<Json[]> {
    const { log, realms, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.ensureAcceptorKeys().");
    const out: Json[] = [];
    const list = realms.list();
    for (let i = 0; i < list.length; i++) {
      const realm = list[i];
      if (!principals.enabledIn(realm.id)) {
        continue;
      }
      out.push(Object.assign({ realm: realm.id },
                             await this.ensureAcceptorKey(realm.id)));
    }
    log.debug("Leaving Krb5PersonKeys.ensureAcceptorKeys(). " + out.length +
              " realm(s).");
    return out;
  }

  // -------------------------------------------------------------------------
  // THE KDC'S KEY SOURCE FOR THIS REALM'S KRBTGT — `serviceKeys()`'s shape,
  // `{ kvno, keys, retained }`, or null. Null in development until a
  // rotation by hand stored a key (the principal database then derives the
  // krbtgt from its password, as it always did). In product a realm with none
  // yet is given one HERE when this process is the only writer of its store;
  // behind a shared store the creation is `ensureKrbtgtKey()`'s, under a
  // claim, and this answers null until it lands — the KDC refuses in the
  // meantime rather than make a key another node might be making too.
  // -------------------------------------------------------------------------
  /**
   * The KDC's key source for this realm's krbtgt: the stored random key, made
   * here in product when this process is the store's only writer.
   *
   * @returns `{ kvno, keys, retained }`, or null (development until a rotation
   *   by hand, or while another node makes the first key)
   */
  krbtgtKeys(): Json {
    const { log, principals, realms, errorCodes } = this.deps;
    log.debug("Entering Krb5PersonKeys.krbtgtKeys().");
    if (!this.directory) {
      log.debug("Leaving Krb5PersonKeys.krbtgtKeys(). No directory.");
      return null;
    }
    const got = this.readKrbtgt();
    if (got.record) {
      const keys = this.keyPairs(got.record.keys);
      log.debug("Leaving Krb5PersonKeys.krbtgtKeys(). kvno " +
                got.record.kvno + ".");
      return keys.length
        ? { kvno: Number(got.record.kvno), keys: keys,
            retained: this.retainedForKdc(got.record, Date.now(),
                                          this.krbtgtTtlSeconds()) }
        : null;
    }
    if (got.unreadable) {
      const realmId = realms.currentId();
      if (!krbtgtUnreadableSaid.has(realmId)) {
        krbtgtUnreadableSaid.add(realmId);
        log.error(errorCodes.tag('STS-KRB-0161') + 'krb5-keys: the stored ' +
                  'krbtgt key of ' + principals.REALM + ' cannot be used (' +
                  got.why + '). It is NOT rewritten; the KDC issues no ' +
                  'ticket-granting ticket until "Rotate and invalidate" at ' +
                  '/admin/kerberos/principals replaces it. Said once per ' +
                  'process.');
      }
      log.debug("Leaving Krb5PersonKeys.krbtgtKeys(). Unreadable.");
      return null;
    }
    if (principals.krbtgtFromPassword) {
      log.debug("Leaving Krb5PersonKeys.krbtgtKeys(). Development: derived " +
                "from the password.");
      return null;
    }
    if (this.sharedStore()) {
      // The promise is the claim's business; a failure is logged there.
      this.ensureKrbtgtKey().catch(function (e: Json): void {
        log.debug("Caught in a callback in Krb5PersonKeys.krbtgtKeys(): " +
                  ((e && e.message) || e));
      });
      log.debug("Leaving Krb5PersonKeys.krbtgtKeys(). Being made under a " +
                "claim.");
      return null;
    }
    const made = this.createKrbtgtKey({ via: 'first use' });
    log.debug("Leaving Krb5PersonKeys.krbtgtKeys(). " +
              (made.ok ? 'Made.' : 'Not made.'));
    return made.ok ? this.krbtgtKeys() : null;
  }

  // -------------------------------------------------------------------------
  // THE FIRST KEY: at `krb5.kvno`, nothing kept. Refuses (and changes
  // nothing) where a key, readable or not, is already stored — a creation
  // never replaces anything.
  // -------------------------------------------------------------------------
  /**
   * Makes this realm's first krbtgt key at `krb5.kvno`, keeping nothing; never
   * replaces a stored record.
   *
   * @param context - who acted and through which door
   * @returns `{ ok: true, ... }` (with `existing` when one was already stored),
   *   or a refusal
   */
  createKrbtgtKey(context?: ActContext): Json {
    const { log, config } = this.deps;
    log.debug("Entering Krb5PersonKeys.createKrbtgtKey().");
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug("Leaving Krb5PersonKeys.createKrbtgtKey(). No KDC here.");
      return noKdc;
    }
    if (!this.directory) {
      log.debug("Leaving Krb5PersonKeys.createKrbtgtKey(). No directory.");
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process, so there is nowhere to keep a krbtgt key.');
    }
    const got = this.readKrbtgt();
    if (got.record || got.unreadable) {
      log.debug("Leaving Krb5PersonKeys.createKrbtgtKey(). One is there.");
      return { ok: true, existing: true,
               kvno: got.record ? Number(got.record.kvno) : null };
    }
    const result = this.writeKrbtgt(Number(config.value('krb5.kvno')), [],
                                    'created', context, got.info, false);
    log.debug("Leaving Krb5PersonKeys.createKrbtgtKey().");
    return result;
  }

  // -------------------------------------------------------------------------
  // THE FIRST KEY, ONCE FOR THE CLUSTER. The node that wins the claim
  // catches up with the store, makes the key if it is still absent, and
  // gives the claim back only once the write has committed — so a node that
  // loses reads the winner's key rather than making a second one
  // (`credentials.bootstrapOnce()`'s shape). Without a shared store it is
  // `createKrbtgtKey()`. One in flight per realm. Never rejects.
  // -------------------------------------------------------------------------
  /**
   * Makes a product realm's first krbtgt key once for the cluster, under a
   * claim, one in flight per realm. Never rejects.
   *
   * @param realmId - the trust realm id; the ambient realm when omitted
   * @returns a promise of `{ ok, made, ... }`
   */
  ensureKrbtgtKey(realmId?: string): Promise<Json> {
    const self = this;
    const { log, realms, principals, claims, persistence,
            errorCodes } = this.deps;
    const id = realmId === undefined ? realms.currentId() : String(realmId);
    log.debug("Entering Krb5PersonKeys.ensureKrbtgtKey(). realm=" + id);
    const held = krbtgtInFlight.get(id);
    if (held) {
      log.debug("Leaving Krb5PersonKeys.ensureKrbtgtKey(). In flight.");
      return held;
    }
    const realm = realms.get(id);
    if (!realm) {
      log.debug("Leaving Krb5PersonKeys.ensureKrbtgtKey(). No such realm.");
      return Promise.resolve({ ok: false, why: 'no such realm' });
    }
    const work = Promise.resolve(realms.run(realm, async function ():
        Promise<Json> {
      if (!principals.enabledIn(id) || principals.krbtgtFromPassword ||
          !self.directory) {
        return { ok: true, made: false, why: 'not a product KDC with a ' +
                                             'directory' };
      }
      const before = self.readKrbtgt();
      if (before.record || before.unreadable) {
        return { ok: true, made: false, existing: true };
      }
      if (!self.sharedStore()) {
        return self.createKrbtgtKey({ via: 'startup' });
      }
      const store = persistence();
      const claimed = await claims().claim({ scope: 'krb5.krbtgt-create',
        value: principals.REALM, ttlMs: KRBTGT_CREATE_CLAIM_MS, realm: id });
      if (!claimed.ok && claimed.reason === 'used') {
        await Promise.resolve(typeof store.syncNow === 'function'
          ? store.syncNow() : null).catch(function (e: Json): void {
          log.debug("Caught in a callback in " +
                    "Krb5PersonKeys.ensureKrbtgtKey(): " +
                    ((e && e.message) || e));
        });
        const after = self.readKrbtgt();
        if (!after.record) {
          log.warn(errorCodes.tag('STS-KRB-0162') + 'krb5-keys: another ' +
                   'node is making the krbtgt key of ' + principals.REALM +
                   ' and it has not reached this one yet; its KDC refuses ' +
                   'until it does.');
        }
        return { ok: !!after.record, made: false, lost: true };
      }
      if (!claimed.ok) {
        log.error(errorCodes.tag('STS-KRB-0163') + 'krb5-keys: the krbtgt ' +
                  'key of ' + principals.REALM + ' was NOT made: the store ' +
                  'could not be asked whether another node is making it (' +
                  (claimed.why || claimed.reason) + ').');
        return { ok: false, made: false, why: 'the store could not be asked' };
      }
      await Promise.resolve(typeof store.syncNow === 'function'
        ? store.syncNow() : null).catch(function (e: Json): void {
        log.debug("Caught in a callback in Krb5PersonKeys.ensureKrbtgtKey(): " +
                  ((e && e.message) || e));
      });
      const made = self.createKrbtgtKey({ via: 'startup' });
      await Promise.resolve(typeof store.flush === 'function'
        ? store.flush() : null).catch(function (e: Json): void {
        log.debug("Caught in a callback in Krb5PersonKeys.ensureKrbtgtKey(): " +
                  ((e && e.message) || e));
      });
      await Promise.resolve(claims().release(claimed.handle))
        .catch(function (e: Json): void {
          log.debug("Caught in a callback in " +
                    "Krb5PersonKeys.ensureKrbtgtKey(): " +
                    ((e && e.message) || e));
        });
      return made;
    })).catch(function (e: Json): Json {
      log.error(errorCodes.tag('STS-KRB-0160') + 'krb5-keys: making the ' +
                'krbtgt key of trust realm "' + id + '" failed: ' +
                ((e && e.message) || e));
      return { ok: false, made: false, why: String((e && e.message) || e) };
    }).then(function (answer: Json): Json {
      krbtgtInFlight.delete(id);
      return answer;
    });
    krbtgtInFlight.set(id, work);
    log.debug("Leaving Krb5PersonKeys.ensureKrbtgtKey(). Started.");
    return work;
  }

  // -------------------------------------------------------------------------
  // A ROTATION. `invalidate` keeps nothing — AD's double reset in one act.
  // Otherwise the key it replaces is kept for `krbtgtTtlSeconds()`: the
  // stored one, or in development the key derived from the password, so a
  // TGT sealed under the published key an instant before still opens.
  // -------------------------------------------------------------------------
  /**
   * Rotates this realm's krbtgt key to a new random one, keeping the one it
   * replaces for `krbtgtTtlSeconds()` unless `invalidate` keeps nothing.
   *
   * @param options - `invalidate`, `reason` and `context`
   * @returns a promise of `{ ok: true, kvno, previousKvno, invalidated,
   *   retained, ... }`, or a refusal
   */
  async rotateKrbtgt(options?: Json): Promise<Json> {
    const { log, principals } = this.deps;
    const o = options || {};
    const invalidate = !!o.invalidate;
    log.debug("Entering Krb5PersonKeys.rotateKrbtgt(). invalidate=" +
              invalidate);
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug("Leaving Krb5PersonKeys.rotateKrbtgt(). No KDC here.");
      return noKdc;
    }
    if (!this.directory) {
      log.debug("Leaving Krb5PersonKeys.rotateKrbtgt(). No directory.");
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process, so there is nowhere to keep a krbtgt key.');
    }
    const got = this.readKrbtgt();
    if (got.unreadable && !invalidate) {
      log.debug("Leaving Krb5PersonKeys.rotateKrbtgt(). Unreadable.");
      return this.refusal('STS-KRB-0161', 'The stored krbtgt key of ' +
        principals.REALM + ' cannot be opened on this service (' + got.why +
        '), so it cannot be rotated without dropping a key it cannot read. ' +
        '"Rotate and invalidate" replaces it and keeps nothing.');
    }
    let outgoing: Json = got.record;
    if (!outgoing && !got.unreadable && !invalidate &&
        principals.krbtgtFromPassword) {
      // DEVELOPMENT'S FIRST ROTATION: the key it replaces is the one derived
      // from the password, at the configured kvno — kept, so the TGTs a
      // reader was decrypting with the published password still open.
      const configured = principals.find(['krbtgt', principals.REALM],
                                         principals.REALM);
      if (configured && !configured.directoryKeys) {
        const keys: Record<string, string> = {};
        const etypes = principals.KDC_ETYPES.slice();
        for (let i = 0; i < etypes.length; i++) {
          keys[etypes[i]] = Buffer.from(
            await principals.longTermKey(configured, etypes[i]))
            .toString('base64');
        }
        outgoing = { kvno: Number(configured.kvno), keys: keys,
                     createdAt: '' };
      }
    }
    const base = outgoing ? Number(outgoing.kvno)
      : got.info && Number.isFinite(Number(got.info.kvno))
        ? Number(got.info.kvno)
        : principals.krbtgtFromPassword ? Number(principals.KVNO) : null;
    const kvno = base === null ? Number(this.deps.config.value('krb5.kvno'))
                               : base + 1;
    const nowMs = Number(o.nowMs) || Date.now();
    const kept = invalidate ? []
      : this.retire(outgoing, kvno, nowMs, this.krbtgtTtlSeconds());
    const result = this.writeKrbtgt(kvno, kept,
                                    invalidate ? 'invalidated' : 'rotated',
                                    o.context, got.info, invalidate,
                                    outgoing ? Number(outgoing.kvno) : base,
                                    String(o.reason || 'requested'), nowMs);
    log.debug("Leaving Krb5PersonKeys.rotateKrbtgt(). ok=" + result.ok);
    return result;
  }

  // The one write every krbtgt act makes: random keys for every enctype
  // offered, `kept` as the previous versions, sealed, on the entry — made if
  // it is not there. The audit row names kvnos and enctypes, never a key.
  private writeKrbtgt(kvno: number, kept: Json[], act: string,
                      context: ActContext | null | undefined, priorInfo: Json,
                      invalidated: boolean, previousKvno?: number | null,
                      reason?: string, atMs?: number): Json {
    const { log, principals, stsCrypto, applications, audit,
            errorCodes } = this.deps;
    const directory = this.directory;
    const identifier = this.krbtgtIdentifier();
    log.debug("Entering Krb5PersonKeys.writeKrbtgt(). " + act + " kvno " +
              kvno);
    const ttlS = this.krbtgtTtlSeconds();
    const now = new Date(atMs || Date.now());
    const etypes = principals.KDC_ETYPES.slice();
    const keys: Record<string, string> = {};
    etypes.forEach(function (etype) {
      keys[etype] = Buffer.from(stsCrypto.krb5RandomKey(etype))
        .toString('base64');
    });
    if (!directory.readService(identifier)) {
      // THE ENTRY, through the registry's own door: `krbtgt/<REALM>@<REALM>`
      // is the KDC's own principal, a service principal by kind.
      const created: Json = applications.createApplication({
        identifier: identifier, kind: 'kerberos-service',
        protocols: ['krb5'],
        fields: { krb5ServicePrincipalName: identifier },
        actor: String((context || {}).actor || '')
      });
      if (!created.ok || !directory.readService(identifier)) {
        log.error(errorCodes.tag('STS-KRB-0160') + 'krb5-keys: no entry ' +
                  'could be made for ' + identifier + ': ' +
                  ((created.errors || []).join(' ') || 'the directory did ' +
                   'not hold it afterwards') + '.');
        log.debug("Leaving Krb5PersonKeys.writeKrbtgt(). No entry.");
        return this.refusal('STS-KRB-0160', 'No directory entry could be ' +
                            'made for ' + identifier + ', so no krbtgt key ' +
                            'was stored.');
      }
    }
    const sealed = this.sealRecord({ v: RECORD_VERSION,
                                     spn: 'krbtgt/' + principals.REALM,
                                     realm: principals.REALM, kvno: kvno,
                                     createdAt: now.toISOString(),
                                     keys: keys, previous: kept });
    const why = sealed ? '' : this.deps.keystore.sealProblem();
    const prior = priorInfo || {};
    const info = {
      kvno: kvno, etypes: etypes, sealed: !!(sealed && sealed.sealed),
      krbtgt: true,
      createdAt: prior.createdAt || now.toISOString(),
      keyCreatedAt: now.toISOString(),
      rotatedAt: act === 'created' ? String(prior.rotatedAt || '')
                                   : now.toISOString(),
      invalidatedAt: invalidated ? now.toISOString()
                                 : String(prior.invalidatedAt || ''),
      retained: this.retainedInfo(kept, now.getTime(), ttlS)
    };
    if (!sealed || !directory.writeService(identifier, sealed.value,
                                           JSON.stringify(info))) {
      log.error(errorCodes.tag('STS-KRB-0160') + 'krb5-keys: the krbtgt key ' +
                'of ' + principals.REALM + ' could not be ' +
                (sealed ? 'written' : 'sealed (' + why + ')') +
                '; nothing changed.');
      log.debug("Leaving Krb5PersonKeys.writeKrbtgt(). Not stored.");
      return this.refusal('STS-KRB-0160', 'The new krbtgt key of ' +
                          principals.REALM + ' could not be ' +
                          (sealed ? 'written to its directory entry'
                                  : 'encrypted') +
                          ', so nothing changed' +
                          (sealed ? '' : ': ' + why) + '.');
    }
    krbtgtUnreadableSaid.delete(this.deps.realms.currentId());
    const retainedKvnos = kept.map(function (one) {
      return Number(one.kvno);
    });
    const via = String((context || {}).via || 'scheduler');
    const manual = !!(context && context.actor) || /console|api/.test(via);
    audit.audit({
      action: (manual ? 'admin.' : '') + 'krb5.krbtgt.' + act,
      actor: String((context || {}).actor || ''),
      protocol: 'Kerberos', channel: 'internal', target: identifier,
      summary: 'The krbtgt key of ' + principals.REALM + ' was ' + act +
               ' (kvno ' + kvno + (retainedKvnos.length
                 ? ', keeping kvno ' + retainedKvnos.join(', ') : '') +
               ') through the ' + via,
      detail: { kvno: kvno, previousKvno: previousKvno === undefined
                  ? null : previousKvno,
                etypes: etypes, retainedKvnos: retainedKvnos,
                invalidated: invalidated, reason: String(reason || ''),
                via: via }
    });
    log.info('krb5-keys: the krbtgt key of ' + principals.REALM + ' was ' +
             act + ' at kvno ' + kvno +
             (retainedKvnos.length
               ? '; kvno ' + retainedKvnos.join(', ') + ' is kept for the ' +
                 'TGTs already sealed under it'
               : invalidated ? '; NOTHING is kept, so every TGT issued ' +
                 'before now is refused KRB_AP_ERR_BADKEYVER' : '') + '.');
    const retained = this.retainedRows(info.retained, now.getTime(), ttlS);
    log.debug("Leaving Krb5PersonKeys.writeKrbtgt().");
    return {
      ok: true, act: act, principal: identifier, kvno: kvno,
      previousKvno: previousKvno === undefined ? null : previousKvno,
      etypes: etypes, sealed: info.sealed, retained: retained,
      invalidated: invalidated,
      message: 'The krbtgt key of ' + principals.REALM + ' was ' + act +
               ' at kvno ' + kvno + '. ' +
               (retained.length
                 ? 'TGTs sealed under kvno ' + retained.map(function (one) {
                   return one.kvno;
                 }).join(', ') + ' are still accepted until ' +
                   retained.map(function (one) {
                     return one.expiresAt;
                   }).join(', ') + '.'
                 : invalidated
                   ? 'Nothing was kept: every TGT issued before now is ' +
                     'refused, and everybody runs a fresh AS exchange.'
                   : '') +
               ' No key is shown, here or anywhere.'
    };
  }

  // The public state of this realm's krbtgt, for the console, the API and
  // the rotation job: where the key comes from, its kvno, when it was made
  // and last rotated, and the versions kept. The record is opened only to
  // tell a readable one from an unreadable one; nothing of it is answered.
  /**
   * Returns the public state of this realm's krbtgt: where the key comes from,
   * its kvno, when it was made and last rotated, and the versions kept.
   *
   * @returns the state
   */
  krbtgtState(): Json {
    const { log, principals, stsCrypto } = this.deps;
    log.debug("Entering Krb5PersonKeys.krbtgtState().");
    const kerberos = principals.kerberosRealmOf();
    const ttlS = this.krbtgtTtlSeconds();
    const got = this.directory && kerberos.enabled && kerberos.active
      ? this.readKrbtgt() : { record: null, info: null, unreadable: false };
    const info = got.info || {};
    const nowMs = Date.now();
    const source = got.record ? 'stored'
      : got.unreadable ? 'unreadable'
      : principals.krbtgtFromPassword ? 'password' : 'none';
    const retained = got.record
      ? this.retainedRows(info.retained, nowMs, ttlS) : [];
    const etypes = got.record ? (info.etypes || []).map(Number)
      : source === 'password' ? principals.KDC_ETYPES.slice() : [];
    const openUntil = retained.reduce(function (most: string, one: Json) {
      return one.expiresAt > most ? one.expiresAt : most;
    }, '');
    log.debug("Leaving Krb5PersonKeys.krbtgtState(). " + source);
    return {
      principal: kerberos.enabled && kerberos.active
        ? this.krbtgtIdentifier() : '',
      source: source,
      kvno: got.record ? Number(got.record.kvno)
        : source === 'password' ? Number(principals.KVNO) : null,
      etypes: etypes.map(function (etype: number) {
        return { etype: etype, name: stsCrypto.krb5EtypeName(etype) };
      }),
      sealed: got.record ? !!info.sealed : false,
      createdAt: got.record ? String(info.createdAt || '') : '',
      keyCreatedAt: got.record ? String(info.keyCreatedAt ||
                                        info.createdAt || '') : '',
      rotatedAt: got.record ? String(info.rotatedAt || '') : '',
      invalidatedAt: got.record ? String(info.invalidatedAt || '') : '',
      retained: retained,
      windowOpenUntil: openUntil,
      retainedTtlSeconds: ttlS,
      why: got.unreadable ? String(got.why || '') : ''
    };
  }

  // "Drop previous versions" for the krbtgt: the rotation's window ended now,
  // the current key untouched.
  /**
   * Drops the krbtgt's previous versions, ending the last rotation's window
   * now.
   *
   * @param context - who acted and through which door
   * @returns the directory write's result, or a refusal
   */
  dropPreviousKrbtgtKeys(context?: ActContext): Json | Promise<Json> {
    const { log } = this.deps;
    const directory = this.directory;
    const identifier = this.krbtgtIdentifier();
    log.debug("Entering Krb5PersonKeys.dropPreviousKrbtgtKeys().");
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug("Leaving Krb5PersonKeys.dropPreviousKrbtgtKeys(). No KDC.");
      return noKdc;
    }
    if (!directory) {
      log.debug("Leaving Krb5PersonKeys.dropPreviousKrbtgtKeys(). No " +
                "directory.");
      return this.refusal('STS-ADMIN-0609', 'There is no directory in this ' +
                          'process.');
    }
    // GUARDED (#2503): the krbtgt's entry, as a service's is.
    const guarded = this.guardedServiceWrite(
      directory.readService(identifier), function (keysValue, infoValue) {
        return directory.writeService(identifier, keysValue, infoValue);
      });
    const result = this.dropPrevious('krbtgt', identifier, guarded.current,
      context, guarded.write, this.krbtgtTtlSeconds(), guarded.settle);
    log.debug("Leaving Krb5PersonKeys.dropPreviousKrbtgtKeys().");
    return Krb5PersonKeys.whenAnswered(result, function (one) {
      if (one.ok) {
        one.spn = identifier.replace(/@[^@]*$/, '');
      }
      return one;
    });
  }

  // -------------------------------------------------------------------------
  // WHETHER A KEYTAB CAN BE MADE FOR `name` AT ALL, asked before anything is
  // derived — and by the console's reset BEFORE it changes the person's
  // password, so an administrator is never left having reset a password for a
  // keytab that was then refused. A refusal, or null.
  // -------------------------------------------------------------------------
  /**
   * Says whether a keytab can be made for a person at all, asked before
   * anything is derived or a password reset.
   *
   * @param name - the username
   * @returns a refusal, or null
   */
  personKeytabRefusal(name: unknown): Json {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.personKeytabRefusal(). name=' + name);
    const noKdc = this.noKdcHere();
    if (noKdc) {
      log.debug('Leaving Krb5PersonKeys.personKeytabRefusal(). No KDC in ' +
                'this trust realm.');
      return noKdc;
    }
    const who = String(name == null ? '' : name).trim();
    if (!directory) {
      log.debug('Leaving Krb5PersonKeys.personKeytabRefusal(). No ' +
                'directory.');
      return this.refusal('STS-KRB-0130', 'There is no directory in this ' +
                          'process, so there is nobody to make a keytab for.');
    }
    if (!who || this.personNameProblem(who)) {
      log.debug('Leaving Krb5PersonKeys.personKeytabRefusal(). No usable ' +
                'name.');
      return this.refusal('STS-KRB-0130', 'Name the person whose keytab to ' +
                          'make, as `username`: a single-component name, ' +
                          'which is what a Kerberos user principal is.');
    }
    const entry = directory.readPerson(who);
    if (!entry) {
      log.debug('Leaving Krb5PersonKeys.personKeytabRefusal(). Nobody by ' +
                'that name.');
      return this.refusal('STS-KRB-0130', 'There is nobody called "' + who +
                          '" in this trust realm\'s directory, which is the ' +
                          'one its KDC reads.');
    }
    if (this.personDisabled(this.keyName(entry, who))) {
      log.debug('Leaving Krb5PersonKeys.personKeytabRefusal(). Disabled.');
      return this.refusal('STS-KRB-0134', who + '\'s account is disabled, ' +
                          'and the KDC refuses a disabled account ' +
                          'KDC_ERR_CLIENT_REVOKED whatever key it presents, ' +
                          'so a keytab for it would be a file that cannot ' +
                          'sign in. Enable the account first.');
    }
    if (this.productKdc() && !this.personKeysEnabled()) {
      log.debug('Leaving Krb5PersonKeys.personKeytabRefusal(). Switched ' +
                'off.');
      return this.refusal('STS-KRB-0131', 'krb5.personKeys is off, so this ' +
                          'KDC authenticates no person with keys of their ' +
                          'own and a keytab would sign nobody in.');
    }
    log.debug('Leaving Krb5PersonKeys.personKeytabRefusal(). None.');
    return null;
  }

  // -------------------------------------------------------------------------
  // A PERSON'S KEYTAB (#59, 2026-09-22) — FROM A PASSWORD IN HAND, AND FROM
  // NOTHING ELSE.
  //
  // A keytab is how a client that cannot type a password — a batch job, a
  // cron entry, `kinit -k` on a server — authenticates as a person, and it is
  // exactly as good as that person's password: whoever holds it can get a TGT
  // as them. So the rule this file has kept since it was written holds here
  // too: **A STORED KEY IS NEVER READ BACK OUT.** The keytab is DERIVED, at
  // the moment of asking, from a password the caller has in hand:
  //
  //   * the PORTAL: the person's own current password, typed on the form and
  //     verified by `credentials.verify()` before this is called — which is
  //     also the re-authentication a password-equivalent export needs (a
  //     browser left signed in is not enough);
  //   * the CONSOLE and `/admin-api`: a password an administrator has just SET
  //     for the person (typed, or generated) — so the act is a password
  //     reset, the kvno moves up by one, and the person's old password stops
  //     working. An administrator never learns a password they did not
  //     choose.
  //
  // **THE DERIVED KEY IS COMPARED WITH THE ONE THE KDC HOLDS**, in constant
  // time, before anything is handed over, and a mismatch is a refusal. The
  // stored key is opened for that comparison and for nothing else. What it
  // buys: a keytab that would not work is never handed out — a password
  // written behind the observer, a stale record, a derivation that failed —
  // and the kvno and salt in the keytab are the KDC's own, rather than a guess
  // about them.
  //
  // **ONLY THE CURRENT kvno.** A client keytab is read by `kinit -k`, which
  // needs the key a new AS-REQ is checked against and nothing else; the
  // previous versions this file keeps exist to open tickets ALREADY issued,
  // and a keytab carrying them would be more password-equivalent material for
  // no use.
  //
  // **DEVELOPMENT MODE.** A development KDC does not key a person from their
  // password at all: every user shares `krb5.userPassword` (a service or
  // computer fixture has a literal one of its own, `krb5_principals.js`,
  // which no directory person is). A keytab
  // from the password the caller typed would not open a single AS-REP there,
  // so a development keytab is derived from the password THAT KDC uses for
  // the principal — a development setting the service publishes anyway —
  // and the answer says so. The typed password is then not what the keytab
  // is made from, and nothing pretends otherwise.
  // -------------------------------------------------------------------------
  /**
   * Derives a keytab for a person from a password in hand, at the current kvno
   * only, and compares the derived key with the one the KDC holds before
   * handing it over; a stored key is never read back out.
   *
   * @param name - the username
   * @param password - the password the keytab is derived from
   * @param context - who acted and through which door
   * @returns a promise of `{ ok: true, username, principal, kvno, etypes,
   *   keytab (base64), keytabFilename, ... }`, or a refusal
   */
  async personKeytab(name: unknown, password: unknown,
                     context?: ActContext): Promise<Json> {
    const { log, principals, keytab, audit, stsCrypto,
            realms } = this.deps;
    log.debug('Entering Krb5PersonKeys.personKeytab(). name=' + name);
    const refused = this.personKeytabRefusal(name);
    if (refused) {
      log.debug('Leaving Krb5PersonKeys.personKeytab(). Refused before ' +
                'anything was derived.');
      return refused;
    }
    const asked = String(name).trim();
    // The principal is the entry's own user name in product (`keyName()`).
    const who = this.productKdc() && this.directory
      ? this.keyName(this.directory.readPerson(asked), asked) : asked;
    const via = String((context || {}).via || 'console');
    let made: Json;
    if (this.productKdc()) {
      made = await this.productPersonKeys(who, password);
    } else {
      made = await this.developmentPersonKeys(who);
    }
    if (!made.ok) {
      log.debug('Leaving Krb5PersonKeys.personKeytab(). Refused: ' +
                (made.errors || []).join(' '));
      return made;
    }
    const now = new Date();
    const entries = made.keys.map(function (pair: [number, Uint8Array]) {
      return { realm: principals.REALM, components: [who],
               nameType: keytab.NAME_TYPE_PRINCIPAL, timestamp: now,
               kvno: made.kvno, etype: pair[0], key: pair[1] };
    });
    const bytes = keytab.writeKeytab(entries);
    const etypes = made.keys.map(function (pair: [number, Uint8Array]) {
      return pair[0];
    });
    const principal = who + '@' + principals.REALM;
    audit.audit({
      action: 'krb5.keytab.person',
      actor: String((context || {}).actor || who),
      protocol: 'Kerberos', channel: 'internal', target: principal,
      summary: 'A keytab for ' + principal + ' (kvno ' + made.kvno + ', ' +
               etypes.map(stsCrypto.krb5EtypeName).join(', ') +
               ') was made from ' +
               (made.source === 'password'
                 ? 'a password in hand'
                 : 'the development KDC\'s password for the principal') +
               ' through the ' + via,
      // The kvno, the enctypes and where it came from. Never a key, a salt
      // beyond what ETYPE-INFO2 publishes, the keytab or the password.
      detail: { kvno: made.kvno, etypes: etypes, source: made.source,
                via: via, fingerprint: stsCrypto.digest('sha256', bytes, 'hex')
                  .slice(0, 16) }
    });
    log.info('krb5-keys: a keytab for ' + principal + ' at kvno ' +
             made.kvno + ' was made through the ' + via + ' and handed to ' +
             'the caller; it is not kept.');
    if (made.source === 'password') {
      await this.recordKeytabExport(who, Number(made.kvno), now);
    }
    log.debug('Leaving Krb5PersonKeys.personKeytab(). kvno ' + made.kvno +
              '.');
    return {
      ok: true, username: who, principal: principal,
      realm: principals.REALM, trustRealm: realms.currentId(),
      kvno: made.kvno, etypes: etypes, keytabKvnos: [made.kvno],
      source: made.source,
      keytabFilename: who.replace(/[^A-Za-z0-9.-]+/g, '_') + '.kvno' +
                      made.kvno + '.keytab',
      keytab: bytes.toString('base64'),
      message: 'A keytab for ' + principal + ' at kvno ' + made.kvno +
               ' is in this answer and is not kept: this service cannot ' +
               'show it again. ' +
               (made.source === 'password'
                 ? 'It holds the keys derived from the password, and stops ' +
                   'working when that password changes.'
                 : 'This is a DEVELOPMENT KDC, which keys this principal ' +
                   'from the password on its principal record (krb5.userPassword ' +
                   'for every user) ' +
                   'rather than the person\'s, so that is what the keytab ' +
                   'was derived from.') +
               ' kinit -k -t ' +
               who.replace(/[^A-Za-z0-9.-]+/g, '_') + '.kvno' + made.kvno +
               '.keytab ' + principal + ' uses it.'
    };
  }

  // The keys a PRODUCT KDC holds for a person, re-derived from `password` and
  // checked against them. `{ ok, kvno, keys, source }` or a refusal.
  private async productPersonKeys(who: string, password: unknown):
      Promise<Json> {
    const self = this;
    const { log, principals, stsCrypto } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.productPersonKeys(). name=' + who);
    if (typeof password !== 'string' || !password) {
      log.debug('Leaving Krb5PersonKeys.productPersonKeys(). No password.');
      return this.refusal('STS-KRB-0132', 'A keytab is derived from the ' +
                          'person\'s password, and none was given.');
    }
    // The password was just SET or VERIFIED, and either queued a derivation
    // (`observePassword()`); settle it so that the record read below is the
    // one this password produced.
    await this.idle();
    const current = directory.readPerson(who);
    const opened: Opened = current && current.keys
      ? this.openRecord(current.keys) : { ok: false, why: 'none' };
    if (!opened.ok || opened.record.name !== who ||
        opened.record.realm !== principals.REALM || !current.passwordHash ||
        opened.record.stamp !== this.stampOf(current.passwordHash)) {
      log.debug('Leaving Krb5PersonKeys.productPersonKeys(). No current ' +
                'keys (' + (opened.ok ? 'stale or bound elsewhere'
                                      : opened.why) + ').');
      return this.refusal('STS-KRB-0131', who + ' holds no Kerberos keys ' +
                          'for the password on their entry' +
                          (opened.ok || opened.why === 'none' ? ''
                            : ' (' + opened.why + ')') +
                          ', so the KDC would refuse any keytab. Their keys ' +
                          'are derived when a password is set or verified ' +
                          'here; a password written behind this service (an ' +
                          'ldapmodify) derives none until then.');
    }
    const record = opened.record;
    const pairs = this.keyPairs(record.keys);
    if (!pairs.length) {
      log.debug('Leaving Krb5PersonKeys.productPersonKeys(). No key for an ' +
                'enctype this KDC offers.');
      return this.refusal('STS-KRB-0131', who + '\'s stored keys cover no ' +
                          'enctype in krb5.enctypes; their next verified ' +
                          'sign-in derives the ones it lists.');
    }
    const keys: Array<[number, Uint8Array]> = [];
    for (const pair of pairs) {
      const derived = await self.deriveKey(pair[0], password, record.salt,
        self.s2kparamsOf(self.recordIterations(record, pair[0])));
      const a = Buffer.from(derived);
      const b = Buffer.from(pair[1]);
      if (!stsCrypto.bytesEqualConstantTime(a, b)) {
        log.debug('Leaving Krb5PersonKeys.productPersonKeys(). The password ' +
                  'does not give the stored key.');
        return this.refusal('STS-KRB-0132', 'That password does not give ' +
                            'the Kerberos key the KDC holds for ' + who +
                            ', so no keytab was made.');
      }
      keys.push([pair[0], Uint8Array.from(a)]);
    }
    log.debug('Leaving Krb5PersonKeys.productPersonKeys(). kvno ' +
              record.kvno + '.');
    return { ok: true, kvno: Number(record.kvno), keys: keys,
             source: 'password' };
  }

  // The keys a DEVELOPMENT KDC uses for a person: the principal it answers
  // with — created on first sight, as its AS exchange would — and that
  // principal's own password and salt.
  private async developmentPersonKeys(who: string): Promise<Json> {
    const { log, principals } = this.deps;
    log.debug('Entering Krb5PersonKeys.developmentPersonKeys(). name=' + who);
    const db = principals as unknown as Json;
    const found = db.lookupUser([who]);
    const principal = found && found.principal;
    if (!principal) {
      log.debug('Leaving Krb5PersonKeys.developmentPersonKeys(). No ' +
                'principal.');
      return this.refusal('STS-KRB-0133', 'The development KDC has no ' +
                          'principal ' + who + '@' + principals.REALM +
                          ' and will not make one (' +
                          'a name krb5.unknownUsers keeps unknown), so a ' +
                          'keytab would name nobody it knows.');
    }
    const keys: Array<[number, Uint8Array]> = [];
    for (const etype of db.supportedEtypes(principal)) {
      keys.push([etype, Uint8Array.from(await db.longTermKey(principal,
                                                             etype))]);
    }
    if (!keys.length) {
      log.debug('Leaving Krb5PersonKeys.developmentPersonKeys(). No ' +
                'enctype.');
      return this.refusal('STS-KRB-0133', who + '@' + principals.REALM +
                          ' supports no enctype this KDC offers.');
    }
    log.debug('Leaving Krb5PersonKeys.developmentPersonKeys(). kvno ' +
              principal.kvno + '.');
    return { ok: true, kvno: Number(principal.kvno), keys: keys,
             source: 'development' };
  }

  /**
   * Notes on a person's public key info that they exported a keytab at a
   * key version (#2404), so the pages can warn them when a derivation is
   * about to supersede it and after it has. Caught up with the cluster
   * first and queued behind this person's derivations, then written by
   * `writeKeytabMark()`. Also the backfill's door (`options.backfill`).
   *
   * @param name - the username
   * @param kvno - the key version the keytab holds
   * @param at - when it was made
   * @param options - `{ backfill }`
   * @returns a promise of true when the mark was written
   */
  async recordKeytabExport(name: string, kvno: number, at: Date,
                           options?: Json): Promise<boolean> {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.recordKeytabExport(). name=' + name);
    const self = this;
    // CAUGHT UP FIRST (the review of #2408, S2): another node may have
    // derived new keys a moment ago, and this process's copy of the entry
    // is then older than the store's. The write below carries the keys it
    // reads, so it must read the current ones.
    try {
      const barrier = require('../cluster/cluster_barrier');
      if (barrier && typeof barrier.catchUp === 'function') {
        await barrier.catchUp('a keytab export mark');
      }
    } catch (e) {
      log.debug('Caught in Krb5PersonKeys.recordKeytabExport(): ' +
                ((e && e.message) || e));
    }
    // IN THE PERSON'S QUEUE, behind any derivation of theirs already queued
    // here, so this process never writes a mark beside keys it is replacing.
    const queue = this.inFlightKey(name);
    const previous = inFlight.get(queue) || Promise.resolve();
    const next = previous.then(function () {
      return self.writeKeytabMark(name, kvno, at, options || {});
    });
    inFlight.set(queue, next.catch(function (e) {
      log.debug('Caught in Krb5PersonKeys.recordKeytabExport(): ' +
                ((e && e.message) || e));
    }));
    let written = false;
    try {
      written = !!(await next);
    } catch (e) {
      log.debug('Caught in Krb5PersonKeys.recordKeytabExport(): ' +
                ((e && e.message) || e));
      written = false;
    }
    const settled = inFlight.get(queue);
    Promise.resolve(settled).then(function () {
      if (inFlight.get(queue) === settled) {
        inFlight.delete(queue);
      }
    });
    log.debug('Leaving Krb5PersonKeys.recordKeytabExport(). ' + written);
    return written;
  }

  /**
   * Writes the export mark onto a person's key information as the entry is
   * NOW, read and written with no await between (a compare-and-set within
   * this process): the keys go back exactly as they are read, so a mark
   * never carries an older key generation back over a newer one. A mark at
   * a lower kvno than the one held is never written over it. The store
   * finishes the compare across processes (#2503).
   *
   * @param name - the username
   * @param kvno - the version the keytab holds
   * @param at - when it was made
   * @param options - `{ backfill }`: only where nothing is marked yet
   * @returns true (or a promise of it) when the mark was written and stood
   */
  private writeKeytabMark(name: string, kvno: number, at: Date,
                          options: Json): Promise<boolean> | boolean {
    const { log } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.writeKeytabMark(). name=' + name);
    const current = directory ? directory.readPerson(name) : null;
    const info = current ? this.parseInfo(current.info) : null;
    // No keys, a clear's tombstone (#2606) included: nothing to mark.
    if (!current || !info || !current.keys || this.infoIsTombstone(info)) {
      log.debug('Leaving Krb5PersonKeys.writeKeytabMark(). No keys.');
      return false;
    }
    if (info.keytab && (options.backfill ||
                        Number(info.keytab.kvno) > kvno)) {
      log.debug('Leaving Krb5PersonKeys.writeKeytabMark(). Marked already.');
      return false;
    }
    info.keytab = { kvno: kvno, exportedAt: at.toISOString() };
    const written = directory.writePerson(name, current.keys || null,
                                          JSON.stringify(info));
    log.debug('Leaving Krb5PersonKeys.writeKeytabMark(). ' + written);
    // AND WHETHER IT STOOD (#2503): the keys go back as this process read
    // them, so a derivation in another process meanwhile must win.
    return written ? this.keyWriteHeld(name, KEY_ATTRIBUTES) : false;
  }

  /**
   * Whether every enctype of a key info was derived at the count a new key
   * would get now: when not, the next verified sign-in derives the keys
   * again at the next kvno.
   *
   * @param info - the public key info
   * @returns true when nothing would be derived again for the count
   */
  private infoCountsCurrent(info: Json): boolean {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.infoCountsCurrent().');
    const self = this;
    const recorded = (info && info.iterations) || {};
    const current = (info.etypes || []).every(function (etype: unknown) {
      const wanted = self.wantedIterations(Number(etype));
      if (wanted == null) {
        return true;
      }
      const had = recorded[String(etype)] != null
        ? Number(recorded[String(etype)])
        : self.recordIterations({}, Number(etype));
      return self.countIsCurrent(had, Number(etype));
    });
    log.debug('Leaving Krb5PersonKeys.infoCountsCurrent(). ' + current);
    return current;
  }

  /**
   * The state of the keytab a person exported, for the portal and the
   * console: null when they never exported one here; otherwise the
   * version it holds, when, the current version and `current`,
   * `will-expire` (the next verified sign-in derives the keys again) or
   * `out-of-date` (already superseded).
   *
   * @param info - the public key info
   * @returns the state, or null
   */
  /**
   * Says whether a person with no export mark may still hold a keytab that
   * their next sign-in will supersede (the review of #2408, B1). Exports
   * made before 1.2.0 left no mark, only a `krb5.keytab.person` audit row;
   * `krb5_keytab_backfill.js` turns those into marks. THE RULE: the keys are
   * below the wanted count (so the next verified sign-in derives again),
   * and either the backfill has not been made in this realm yet, or the
   * keys were derived BEFORE the earliest audit row the realm still holds —
   * an export after that derivation could then have been pruned from the
   * log, so whether one was made cannot be known, and the person is warned.
   * A derivation at or after the earliest retained row has every export
   * since it in the log, so a missing mark there means none was made.
   *
   * @param info - the public key info
   * @returns true when the person is warned that a keytab may expire
   */
  mayHaveExported(info: Json): boolean {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.mayHaveExported().');
    if (!info || info.kvno == null || this.infoCountsCurrent(info)) {
      log.debug('Leaving Krb5PersonKeys.mayHaveExported(). Current keys.');
      return false;
    }
    let backfill: Json = null;
    try {
      backfill = require('./krb5_keytab_backfill').state();
    } catch (e) {
      log.debug('Caught in Krb5PersonKeys.mayHaveExported(): ' +
                ((e && e.message) || e));
      backfill = null;
    }
    if (!backfill || !backfill.complete) {
      log.debug('Leaving Krb5PersonKeys.mayHaveExported(). Not backfilled.');
      return true;
    }
    const derived = Date.parse(String(info.derivedAt || ''));
    const horizon = Date.parse(String(backfill.horizon || ''));
    const unknown = !(derived >= horizon);
    log.debug('Leaving Krb5PersonKeys.mayHaveExported(). ' + unknown);
    return unknown;
  }

  keytabExportState(info: Json): Json {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.keytabExportState().');
    const mark = info && info.keytab;
    if (!mark || mark.kvno == null) {
      const unknown = this.mayHaveExported(info);
      log.debug('Leaving Krb5PersonKeys.keytabExportState(). ' +
                (unknown ? 'May have exported.' : 'None.'));
      return unknown ? { exportedKvno: null, exportedAt: '',
                         currentKvno: info.kvno == null ? null
                           : Number(info.kvno),
                         status: 'may-expire' } : null;
    }
    const exported = Number(mark.kvno);
    const current = info.kvno == null ? null : Number(info.kvno);
    const status = current != null && exported < current ? 'out-of-date'
      : (this.infoCountsCurrent(info) ? 'current' : 'will-expire');
    log.debug('Leaving Krb5PersonKeys.keytabExportState(). ' + status);
    return { exportedKvno: exported,
             exportedAt: String(mark.exportedAt || ''),
             currentKvno: current, status: status };
  }

  // What one person's Kerberos account IS, for their page on the console and
  // their own in the portal: the principal, whether this realm has a KDC,
  // which kind, and the PUBLIC half of their keys. Nothing is opened.
  /**
   * Describes one person's Kerberos account: the principal, whether this realm
   * has a KDC and which kind, and the public half of their keys.
   *
   * @param name - the username
   * @returns the description
   */
  personKerberosState(name: unknown): Json {
    const { log, principals, stsCrypto } = this.deps;
    const directory = this.directory;
    log.debug('Entering Krb5PersonKeys.personKerberosState(). name=' + name);
    const who = String(name == null ? '' : name).trim();
    const state = principals.kerberosRealmOf();
    const kdc = !!(state.enabled && state.active);
    const out: Json = {
      kdc: kdc, realm: kdc ? principals.REALM : '',
      trustRealm: state.trustRealm,
      reason: kdc ? '' : (state.reason || 'krb5.enabled is off for it'),
      productKdc: kdc ? this.productKdc() : null,
      personKeys: this.personKeysEnabled(),
      principal: kdc && who ? who + '@' + principals.REALM : '',
      nameUsable: !!who && !this.personNameProblem(who),
      person: false, disabled: false, keys: null, keytab: null
    };
    if (!directory || !out.nameUsable) {
      log.debug('Leaving Krb5PersonKeys.personKerberosState(). No directory ' +
                'or no usable name.');
      return out;
    }
    const current = directory.readPerson(who);
    out.person = !!current;
    if (kdc && current && this.productKdc()) {
      out.principal = this.keyName(current, who) + '@' + principals.REALM;
    }
    out.disabled = !!(current && current.disabled);
    const info = current ? this.parseInfo(current.info) : null;
    // A clear's tombstone describes no keys (#2606).
    if (kdc && info && !this.infoIsTombstone(info)) {
      out.keys = {
        kvno: info.kvno == null ? null : Number(info.kvno),
        etypes: (info.etypes || []).map(function (etype) {
          return { etype: Number(etype),
                   name: stsCrypto.krb5EtypeName(Number(etype)) };
        }),
        derivedAt: info.derivedAt || '', derivedOn: info.event || '',
        sealed: !!info.sealed,
        current: !!current.passwordHash &&
                 info.stamp === this.stampOf(current.passwordHash),
        retained: this.retainedRows(info.retained, Date.now())
      };
      out.keytab = this.productKdc() ? this.keytabExportState(info) : null;
    }
    log.debug('Leaving Krb5PersonKeys.personKerberosState().');
    return out;
  }

  // -------------------------------------------------------------------------
  // WHAT IS HELD, WITHOUT A KEY IN IT — for `/admin/kerberos/principals` and
  // its operation. Built from the PUBLIC info attributes only; nothing is
  // opened.
  // -------------------------------------------------------------------------
  // PAGED BEFORE IT IS DESCRIBED (#352, 2026-09-29). `listPeople()` parsed
  // every person's info attribute, hashed their stored password for the
  // `current` stamp and built their retained versions, then sorted — for a
  // page that shows twenty-five. The work is split so the console can page
  // between the halves: `listPeopleKeys()` is the population, sorted by
  // username exactly as the described rows were (the sort reads nothing the
  // description adds), and `describePeople()` is the per-row half, for the
  // rows shown. `listPeople()` is the two together and answers as it did.
  /**
   * Lists the people holding Kerberos keys as undescribed rows, sorted by
   * username; nothing is parsed or hashed.
   *
   * @returns the rows, by username
   */
  listPeopleKeys(): Json[] {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.listPeopleKeys().');
    if (!this.directory) {
      log.debug('Leaving Krb5PersonKeys.listPeopleKeys(). No directory.');
      return [];
    }
    const collator = new Intl.Collator();
    // A CLEAR'S TOMBSTONE IS NOT A ROW (#2606). Only a row the directory says
    // holds no keys is parsed, so a holder's row still costs nothing here.
    const self = this;
    const rows = this.directory.personKeyInfos().filter(function (one) {
      return one.hasKeys !== false ||
             !self.infoIsTombstone(self.parseInfo(one.info));
    });
    // `a.username.localeCompare(b.username)`, which this collator's compare
    // is by definition, built once rather than per comparison.
    rows.sort(function (a, b) {
      return collator.compare(String(a.username), String(b.username));
    });
    log.debug('Leaving Krb5PersonKeys.listPeopleKeys(). ' + rows.length +
              ' person(s).');
    return rows;
  }

  /**
   * Describes rows `listPeopleKeys()` answered, from the public info
   * attributes only; nothing is opened.
   *
   * @param keyRows - the rows to describe
   * @returns the described rows, in the same order
   */
  describePeople(keyRows: Json[]): Json[] {
    const self = this;
    const { log, principals, stsCrypto } = this.deps;
    log.debug('Entering Krb5PersonKeys.describePeople().');
    const nowMs = Date.now();
    const rows = (keyRows || []).map(function (one) {
      const info = self.parseInfo(one.info) || {};
      return {
        // THE PREVIOUS VERSIONS STILL ACCEPTED for tickets issued under them —
        // kvno, enctypes and expiry, from the public info — inside both bounds
        // as they stand NOW, so a shortened lifetime shows at once.
        retained: self.retainedRows(info.retained, nowMs),
        username: one.username,
        principal: one.username + '@' + principals.REALM,
        kvno: info.kvno == null ? null : Number(info.kvno),
        etypes: (info.etypes || []).map(function (etype) {
          return { etype: Number(etype),
                   name: stsCrypto.krb5EtypeName(Number(etype)) };
        }),
        derivedAt: info.derivedAt || '',
        derivedOn: info.event || '',
        sealed: !!info.sealed,
        // Whether the keys match the password the entry holds NOW. From the
        // public stamp, which is a hint for this page and nothing more — the
        // KDC judges the stamp inside the seal.
        current: !!one.passwordHash &&
                 info.stamp === self.stampOf(one.passwordHash),
        // #2618: false when a key is below krb5.s2kIterations, which a
        // product KDC refuses once the realm's grace has passed.
        iterationsCurrent: !self.infoBelowCount(info)
      };
    });
    log.debug('Leaving Krb5PersonKeys.describePeople(). ' + rows.length +
              ' person(s).');
    return rows;
  }

  /**
   * Lists the people holding Kerberos keys, from the public info attributes
   * only.
   *
   * @returns the rows, by username
   */
  listPeople(): Json[] {
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.listPeople().');
    const rows = this.describePeople(this.listPeopleKeys());
    log.debug('Leaving Krb5PersonKeys.listPeople(). ' + rows.length +
              ' person(s).');
    return rows;
  }

  /**
   * Lists the stored service principals, krbtgt excepted, from the public info
   * attributes only.
   *
   * @returns the rows, by principal
   */
  listServices(): Json[] {
    const self = this;
    const { log, stsCrypto } = this.deps;
    log.debug('Entering Krb5PersonKeys.listServices().');
    if (!this.directory) {
      log.debug('Leaving Krb5PersonKeys.listServices(). No directory.');
      return [];
    }
    const nowMs = Date.now();
    // THE KRBTGT'S ENTRY IS NOT A SERVICE PRINCIPAL ROW (#169): it has its
    // own block (`krbtgtState()`) and no control on the service table applies
    // to it — rotating it there would hand its key out as a keytab.
    const rows = this.directory.serviceKeyInfos().filter(function (one) {
      return !/^krbtgt\//i.test(String(one.identifier));
    }).map(function (one) {
      const info = self.parseInfo(one.info) || {};
      // THE PRINCIPAL IS THE KEY'S, THE APPLICATION THE ENTRY'S (#2668): an
      // application listing the SPN holds the key under its own identifier,
      // and the info's `spn` says which principal it is.
      const application = String(one.identifier);
      const principal = info.spn
        ? String(info.spn) + '@' + principals.REALM : application;
      return {
        retained: self.retainedRows(info.retained, nowMs),
        principal: principal,
        application: application,
        spn: principal.replace(/@[^@]*$/, ''),
        kvno: info.kvno == null ? null : Number(info.kvno),
        etypes: (info.etypes || []).map(function (etype) {
          return { etype: Number(etype),
                   name: stsCrypto.krb5EtypeName(Number(etype)) };
        }),
        createdAt: info.createdAt || '',
        rotatedAt: info.rotatedAt || '',
        sealed: !!info.sealed,
        held: !!one.hasKeys
      };
    });
    rows.sort(function (a, b) {
      return a.principal.localeCompare(b.principal);
    });
    log.debug('Leaving Krb5PersonKeys.listServices(). ' + rows.length +
              ' service principal(s).');
    return rows;
  }
  /**
   * The stored service principals as the scheduled service-key rotation
   * reads them (#2220): `listServices()`'s rows, each with `ownAcceptor`,
   * whether its key is one this service made for its own acceptor and handed
   * to nobody. Not an answer of any API: the console's rows stay as they
   * are.
   *
   * @returns the rows
   */
  servicesForRotation(): Json[] {
    const self = this;
    const { log } = this.deps;
    log.debug('Entering Krb5PersonKeys.servicesForRotation().');
    if (!this.directory) {
      log.debug('Leaving Krb5PersonKeys.servicesForRotation(). No ' +
                'directory.');
      return [];
    }
    const own: Record<string, boolean> = {};
    this.directory.serviceKeyInfos().forEach(function (one) {
      const info = self.parseInfo(one.info) || {};
      own[String(one.identifier)] = info.generated === ACCEPTOR_GENERATED;
    });
    const rows = this.listServices().map(function (row) {
      return Object.assign({}, row, {
        ownAcceptor: !!own[row.application] });
    });
    log.debug('Leaving Krb5PersonKeys.servicesForRotation(). ' +
              rows.length + '.');
    return rows;
  }


  // Replace the value of a withheld attribute for display. `ldap_server.js`
  // calls it with the LOWER-CASED names the store uses.
  /**
   * Replaces a withheld attribute's values for display.
   *
   * @param attribute - the attribute name, lower-cased
   * @param values - the stored values
   * @returns the values to show
   */
  withheldValues(attribute: unknown, values: unknown[]): unknown[] {
    const { log } = this.deps;
    log.debug("Entering Krb5PersonKeys.withheldValues().");
    const lower = DirectorySecrets.typeOf(attribute);
    if (!WITHHELD_ATTRIBUTES.some(function (one) {
      return one.toLowerCase() === lower;
    })) {
      log.debug("Leaving Krb5PersonKeys.withheldValues().");
      return values;
    }
    log.debug("Leaving Krb5PersonKeys.withheldValues().");
    return (values || []).map(function (value) {
      return '(withheld: Kerberos key material, ' +
             String(value || '').length + ' characters, never shown)';
    });
  }

  // -------------------------------------------------------------------------
  // THE TWO SLOTS THIS FILE FILLS — called by `wire()` when the instance is
  // installed; standalone, that is at require time, where the original filled
  // them.
  // -------------------------------------------------------------------------
  /**
   * Fills the two slots: the credential store's password observer and the
   * principal database's key source (with the krbtgt key, the person checks and
   * the FAST provider).
   */
  installSlots(): void {
    const { log, credentials, principals } = this.deps;
    log.debug("Entering Krb5PersonKeys.installSlots().");
    if (typeof credentials.setPasswordObserver === 'function') {
      credentials.setPasswordObserver(this.observePassword.bind(this));
    } else {
      log.warn('krb5-keys: common/credentials.ts offers no ' +
               'setPasswordObserver(), so no person will get Kerberos keys ' +
               'from a password. That is the older credential store and is ' +
               'not an error.');
    }
    if (typeof principals.setKeySource === 'function') {
      // THE FAST PROVIDER RIDES IN THE KEY SOURCE (#173). It is not a key,
      // but it needs the same two things the key source is the KDC's only
      // door to — the directory's people (their second factors) and the
      // credential store (their authenticator codes) — and a second slot
      // would be rule 3e's "a slot by analogy". One object, validated whole
      // by `setKeySource()` as before; the two new members are optional
      // there, so a source without them (the parent project's jobs have
      // none) leaves the KDC exactly as it was. PKINIT (#179) rides beside
      // FAST for the same reason, and is as optional.
      principals.setKeySource({ personKeys: this.personKeys.bind(this),
                                serviceKeys: this.serviceKeys.bind(this),
                                // #169: this realm's random krbtgt key.
                                krbtgtKeys: this.krbtgtKeys.bind(this),
                                // The acceptor's random key in product,
                                // asked for when its password was refused.
                                acceptorKeyMissing:
                                  this.acceptorKeyMissing.bind(this),
                                personDisabled:
                                  this.personDisabled.bind(this),
                                nameStanding: this.nameStanding.bind(this),
                                // #2705: who an enterprise name is.
                                peopleNamed: this.peopleNamed.bind(this),
                                // #3349: who else a user name could be.
                                userNameHolders:
                                  this.userNameHolders.bind(this),
                                personSecondFactor:
                                  this.personSecondFactor.bind(this),
                                // #499: the AS-REQ's risk, at the door.
                                decideSignIn: this.decideSignIn.bind(this),
                                // #2618: an old-count key after the grace.
                                outdatedKeyRefusal:
                                  this.outdatedKeyRefusal.bind(this),
                                fast: this.deps.fast,
                                pkinit: this.deps.pkinit });
    } else {
      log.warn('krb5-keys: kerberos/krb5_principals.js offers no ' +
               'setKeySource(), so stored Kerberos keys are never read. That ' +
               'is the older principal database and is not an error.');
    }
    log.debug("Leaving Krb5PersonKeys.installSlots().");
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
const slot = new InstanceSlot<Krb5PersonKeys>(
  'kerberos/krb5_person_keys',
  () => new Krb5PersonKeys(Krb5PersonKeys.defaultDeps()),
  Krb5PersonKeys.wire,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The Kerberos keys stored on directory entries: people's, service principals'
 * and each realm's krbtgt, and the key source the KDC reads them through. Each
 * other member forwards to the same-named `Krb5PersonKeys` method on the
 * installed instance.
 *
 * @namespace
 */
export = {
  Krb5PersonKeys: Krb5PersonKeys,
  /**
   * Installs the instance the composition root built, which the facades below
   * forward to.
   *
   * @param instance - the instance to install
   */
  installInstance: (instance: Krb5PersonKeys): void => slot.install(instance),
  /**
   * Says whether the installed instance came from the root or the default.
   *
   * @returns `root`, `default` or `none`
   */
  instanceOrigin: (): string => slot.origin(),
  SEAL_LABEL: Krb5PersonKeys.SEAL_LABEL,
  PERSON_KEYS_ATTRIBUTE: Krb5PersonKeys.PERSON_KEYS_ATTRIBUTE,
  PERSON_INFO_ATTRIBUTE: Krb5PersonKeys.PERSON_INFO_ATTRIBUTE,
  SERVICE_KEYS_ATTRIBUTE: Krb5PersonKeys.SERVICE_KEYS_ATTRIBUTE,
  SERVICE_INFO_ATTRIBUTE: Krb5PersonKeys.SERVICE_INFO_ATTRIBUTE,
  ATTRIBUTES: Krb5PersonKeys.ATTRIBUTES,
  WITHHELD_ATTRIBUTES: Krb5PersonKeys.WITHHELD_ATTRIBUTES,
  setDirectory: slot.forward('setDirectory'),
  installed: slot.forward('installed'),
  currentDirectory: slot.forward('currentDirectory'),
  productKdc: slot.forward('productKdc'),
  personKeysEnabled: slot.forward('personKeysEnabled'),
  stampOf: slot.forward('stampOf'),
  deriveKey: slot.forward('deriveKey'),
  wantedIterations: slot.forward('wantedIterations'),
  belowCount: slot.forward('belowCount'),
  infoBelowCount: slot.forward('infoBelowCount'),
  outdatedKeyRefusal: slot.forward('outdatedKeyRefusal'),
  personKeys: slot.forward('personKeys'),
  personDisabled: slot.forward('personDisabled'),
  nameStanding: slot.forward('nameStanding'),
  personSecondFactor: slot.forward('personSecondFactor'),
  preauthPolicy: slot.forward('preauthPolicy'),
  serviceKeys: slot.forward('serviceKeys'),
  observePassword: slot.forward('observePassword'),
  idle: slot.forward('idle'),
  normaliseSpn: slot.forward('normaliseSpn'),
  createServicePrincipal: slot.forward('createServicePrincipal'),
  rotateServicePrincipal: slot.forward('rotateServicePrincipal'),
  deleteServicePrincipal: slot.forward('deleteServicePrincipal'),
  clearPersonKeys: slot.forward('clearPersonKeys'),
  dropPreviousPersonKeys: slot.forward('dropPreviousPersonKeys'),
  dropPreviousServiceKeys: slot.forward('dropPreviousServiceKeys'),
  personKeytabRefusal: slot.forward('personKeytabRefusal'),
  personKeytab: slot.forward('personKeytab'),
  personKerberosState: slot.forward('personKerberosState'),
  recordKeytabExport: slot.forward('recordKeytabExport'),
  retainedVersionsLimit: slot.forward('retainedVersionsLimit'),
  retainedTtlSeconds: slot.forward('retainedTtlSeconds'),
  listPeople: slot.forward('listPeople'),
  listPeopleKeys: slot.forward('listPeopleKeys'),
  describePeople: slot.forward('describePeople'),
  listServices: slot.forward('listServices'),
  /**
   * Forwards to `Krb5PersonKeys.servicesForRotation()` on the installed
   * instance.
   */
  servicesForRotation: slot.forward('servicesForRotation'),
  withheldValues: slot.forward('withheldValues'),
  // THE KRBTGT KEY (#169).
  krbtgtIdentifier: slot.forward('krbtgtIdentifier'),
  krbtgtTtlSeconds: slot.forward('krbtgtTtlSeconds'),
  krbtgtKeys: slot.forward('krbtgtKeys'),
  krbtgtState: slot.forward('krbtgtState'),
  createKrbtgtKey: slot.forward('createKrbtgtKey'),
  ensureKrbtgtKey: slot.forward('ensureKrbtgtKey'),
  // THE ACCEPTOR'S KEY IN PRODUCT (2026-10-12).
  acceptorKeyMissing: slot.forward('acceptorKeyMissing'),
  ensureAcceptorKey: slot.forward('ensureAcceptorKey'),
  ensureAcceptorKeys: slot.forward('ensureAcceptorKeys'),
  rotateKrbtgt: slot.forward('rotateKrbtgt'),
  dropPreviousKrbtgtKeys: slot.forward('dropPreviousKrbtgtKeys')
};
