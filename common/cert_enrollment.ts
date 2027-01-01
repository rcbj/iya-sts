// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cert_enrollment.ts
//
// ---------------------------------------------------------------------------
// WHO MAY BE ISSUED A CERTIFICATE FOR WHOM, AND WHAT GOES IN IT (2026-09-13).
//
// ACME (RFC 8555), EST (RFC 7030) and SCEP (RFC 8894) are three wire formats
// for one act: a client proves who it is, presents a public key, and is handed
// a certificate from this realm's certificate authority. Everything about that
// act that is NOT a wire format lives here, once, and the three protocol
// modules (`acme/`, `est/`, `scep/`) are forbidden from deciding any of it for
// themselves:
//
//   * the IDENTITY RULE — a person may be issued a certificate for their own
//     directory entry and nobody else's, an application for its own entry,
//     and a holder of Admin Write for any person or application in the realm
//     (`authorizeTarget()`);
//   * the PROFILES — the nine leaf profiles of /admin/pki, and the five that
//     are never issued over an enrollment protocol and why (`PROFILES`,
//     `REFUSED_PROFILES`);
//   * the PROOF OF POSSESSION — a PKCS#10 request's signature verified with
//     its own public key, classical and post-quantum (`parseCsr()`);
//   * the CONTENT — subject and subjectAltName are built from the DIRECTORY
//     ENTRY, and a name the request asks for that the entry does not own
//     refuses the request rather than being quietly dropped (`namesFor()`);
//   * WHERE IT IS KEPT — every certificate is written onto the entry it names,
//     and a private key only when this service generated it (`issue()`);
//   * the two protocol CREDENTIALS that are bound to an entry rather than
//     being a password — an ACME External Account Binding key and a SCEP
//     challenge password (`createEab()`, `createScepChallenge()`).
//
// rcbj's four decisions (2026-09-13) are the spine of this file, and each is
// argued where it is applied: keys are kept only when generated here; each
// protocol authenticates in its own native way; the CA, OCSP and KDC profiles
// are refused; and a host name is issued only when it is REGISTERED on the
// entry, so nothing here ever dials an address somebody supplied.
//
// **A LIBRARY, AND IT MUST STAY ONE (rule 3).** It registers no route and it
// reaches the directory through `setDirectory()`, which `ldap/ldap_server.js`
// fills — a require in that direction would drag every `/ldap` route to the
// front of the router. Beyond `common/`'s leaves (helpers, config, audit,
// error_codes, keystore, mode, realms, and crypto.js, through which it reads
// the two PKI modules since #2647 — this service's own since #1280) it
// requires `common/pki.js`, `common/credentials.ts`,
// `common/applications.js`, `admin-ui/admin_rbac.ts`, `oauth-oidc/mtls.js`
// and `cluster/cluster_claims.js` / `cluster_capabilities.js`, all
// libraries.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-16).
//
//   * **`CertEnrollment` TAKES ITS DEPENDENCIES THROUGH ITS CONSTRUCTOR**
//     (`CertEnrollmentDeps`), the modules above among them, so the
//     composition root can build one and a test can build one with stubs.
//     `pki_revocation.js` and `websecurity.ts` were required lazily, inside
//     the function that needed them, and still are: the deps carry a loader
//     for each rather than the module.
//   * **THE DIRECTORY SLOT IS A FIELD OF THE INSTANCE**, filled by
//     `setDirectory()` exactly as the module variable was.
//   * **THE MODULE STILL EXPORTS EVERY NAME IT DID**: the functions, and
//     the tables from the class's static members. Since #50's R2 the
//     composition root builds the instance (`CertEnrollment.defaultDeps()`) and
//     installs it; the module's old export names are FACADES that forward to
//     it, for the JavaScript callers, and a process without the root builds a
//     default when this module finishes loading. `CertEnrollment` is exported
//     beside them for that root.
//   * **THE CAPABILITY ROW IS STILL DECLARED AT REQUIRE TIME**, by `wire()`'s
//     call to `provideCapability()`, which runs when the root installs the
//     instance as it loads the stack (or, without the root, when this module
//     finishes loading).
// ---------------------------------------------------------------------------

import net = require('net');
import asn1js = require('asn1js');
import pkijs = require('pkijs');

import helpers = require('./helpers');
import Classes = require('./domain_classes');
import HttpStatus = require('./http_status');
const { log } = helpers;
import applications = require('./applications');
import audit = require('./audit');
import config = require('./config');
// This service's one cryptographic module (#453): every certificate parse,
// digest, random value, key import and signature check below. A leaf that
// requires nothing here; `helpers.js` above has loaded it already.
import stsCrypto = require('./crypto');
import credentials = require('./credentials');
import enrollmentProfiles = require('./enrollment_profiles');
import errorCodes = require('./error_codes');
import keystore = require('./keystore');
import mode = require('./mode');
import CertificateTrust = require('./certificate_trust');
// The names a leaf gives its holder, defined once (#1827).
import SubjectUrn = require('./subject_urn');
import pki = require('./pki');
import realms = require('./realms');
import holderLock = require('./holder_lock');
import adminRbac = require('../admin-ui/admin_rbac');
import mtls = require('../oauth-oidc/mtls');
import DirectorySecrets = require('../ldap/directory_secrets');
// SEVERAL NODES AGAINST ONE STORE (2026-09-14, #46 section 2): the atomic
// "once" the two entry-bound credentials below are spent through, and the
// capability table this file declares its row in. Both LIBRARIES that reach
// `persistence.js` lazily, so neither can close a cycle from here.
import claims = require('../cluster/cluster_claims');
// CAEP credential-change for a person's certificate issued or revoked (#145).
// A library that sends nothing where Shared Signals is not loaded; it
// requires `helpers` and `crypto` and nothing of this file's.
import accountSignals = require('../ssf/account_signals');
import capabilities = require('../cluster/cluster_capabilities');
import InstanceSlot = require('./instance_slot');
// Which cell minted a credential (#98 D10): a keyed tag appended to an EAB
// key id and a SCEP challenge id. A leaf library; stamps nothing in a
// single-cell service.
import cellLocator = require('./cell_locator');
// A DEVICE AS THE HOLDER (#164 phase 2): the device register, what a
// request's key attestation proves, and the enrolment counters. Three
// libraries; none requires this file.
import devices = require('./devices');
import deviceAttestation = require('./device_attestation');
// YubiKey PIV key attestation and the PIV slot profiles' rules (#1955 P2):
// a library of libraries, which reaches this module back only lazily.
import pivAttestation = require('./piv_attestation');
import deviceRecognition = require('./device_recognition');

/**
 * The three enrollment protocol families: `acme`, `est` and `scep`.
 */
const FAMILIES = ['acme', 'est', 'scep'];

/**
 * Each enrollment family's display name.
 */
const FAMILY_LABELS = { acme: 'ACME', est: 'EST', scep: 'SCEP' };

/**
 * The smallest RSA modulus a certificate request may carry, in bits, in every
 * mode (#35): the floor `acme_jws.ts` holds an account key to.
 */
import CommonProperties = require('./properties');
const MIN_RSA_BITS = CommonProperties.MIN_RSA_BITS;

/**
 * The profiles whose certificate signs an XML message this realm verifies,
 * and so is held to saml.xmlSignatureMinRsaBits as well (#2602). None today:
 * see `rsaFloorFor()`.
 *
 * @type {string[]}
 */
const XML_SIGNING_PROFILES: string[] = [];

// ---------------------------------------------------------------------------
// THE PROFILES.
//
// **NINE ARE ISSUED AND FIVE ARE NOT, AND THE FIVE ARE A DECISION rcbj MADE
// RATHER THAN A GAP** — the argument is beside the lists, which live in the
// leaf `./enrollment_profiles` since 2026-09-26 (#251): `common/realms.js`
// needs the names to keep an EST label and a trust realm apart, and cannot
// require this module. They are DECIDED here, as before.
// ---------------------------------------------------------------------------
/**
 * The leaf profiles a certificate may be issued under.
 */
const PROFILE_IDS = enrollmentProfiles.PROFILE_IDS;

/**
 * The leaf profiles an enrollment protocol never issues, each with its reason.
 */
const REFUSED_PROFILES = enrollmentProfiles.REFUSED_PROFILES;

// What each issued profile REQUIRES of the request or the entry, beyond the
// identity rule. Drawn on the pages from this table.
/**
 * What each profile requires of the request or the entry beyond the identity
 * rule, as drawn on the pages.
 */
const PROFILE_NEEDS = {
  'tls-server': 'at least one dNSName or iPAddress registered on the entry',
  'tls-server-client': 'at least one dNSName or iPAddress registered on ' +
                       'the entry',
  'email': 'a person entry with a mail attribute (the rfc822Name)',
  'smartcard-logon': 'a person entry with userPrincipalName or mail ' +
                     '(the UPN otherName)',
  // THE PIV SLOT PROFILES (#1955 P2). piv-auth names the person's Kerberos
  // principal in an id-pkinit-san and their userPrincipalName where the entry
  // has one; the two S/MIME slots carry the mail address, as `email` does.
  'piv-auth': 'a person entry (the id-pkinit-san; the UPN otherName when ' +
              'it has a userPrincipalName)',
  'piv-sign': 'a person entry with a mail attribute (the rfc822Name)',
  'piv-key-management': 'a person entry with a mail attribute (the ' +
                        'rfc822Name)',
  'piv-card-auth': 'a person entry'
};

// Attribute names, canonical spelling. The directory lower-cases a name when it
// stores it; `ldap/ldap_server.js`'s slot translates back.
/**
 * The host-name attribute on a person and on an application entry.
 */
const ATTRIBUTES = {
  person: {
    certificate: 'stsEnrolledCertificate',
    privateKey: 'stsEnrolledPrivateKey',
    eab: 'stsAcmeEabKey',
    challenge: 'stsScepChallenge',
    hostName: 'stsCertificateHostName'
  },
  application: {
    certificate: 'appEnrolledCertificate',
    privateKey: 'appEnrolledPrivateKey',
    eab: 'appAcmeEabKey',
    challenge: 'appScepChallenge',
    hostName: 'appCertificateHostName'
  }
};

// The domain-model field each key of `ATTRIBUTES` is, the same for a person's
// Credential and an Application (#1390).
const CONCEPT_FIELDS = {
  certificate: 'enrolledCertificate',
  privateKey: 'enrolledPrivateKey',
  eab: 'acmeEabKey',
  challenge: 'scepChallenge',
  hostName: 'certificateHostName'
};

// The attributes a reader of the socket must never see, for
// `ldap/ldap_server.js`'s SECRET_ATTRIBUTES. The certificates and host names
// are public; the private keys and the two credentials are not — an EAB MAC
// key or a SCEP challenge is a working credential, and the challenge record
// holds only a digest but is still an offline guessing target.
/**
 * The attributes no reader of the directory socket may see: server-generated
 * private keys, EAB MAC keys and SCEP challenge records.
 */
const SECRET_ATTRIBUTES = ['stsEnrolledPrivateKey', 'appEnrolledPrivateKey',
                           'stsAcmeEabKey', 'appAcmeEabKey',
                           'stsScepChallenge', 'appScepChallenge'];

// What `read()` is asked for, per kind.
const READ_NAMES = {
  person: ['mail', 'userPrincipalName', 'x509subject', 'entryUUID'].concat(
    Object.keys(ATTRIBUTES.person).map(function (k) {
      return ATTRIBUTES.person[k];
    })),
  application: ['appIdentifier', 'oauthClientId', 'entryUUID'].concat(
    Object.keys(ATTRIBUTES.application).map(function (k) {
      return ATTRIBUTES.application[k];
    }))
};

/**
 * The `urn:sts:` subjectAltName prefix that names a person or an application
 * entry. A person who is a SERVICE ACCOUNT is named
 * `SubjectUrn.SERVICE_ACCOUNT` instead (#1827) — `entryUri()` decides, and `entryFromUri()` reads both.
 */
const URN_PREFIX = { person: SubjectUrn.PERSON,
                     application: SubjectUrn.APPLICATION };

// ---------------------------------------------------------------------------
// THE `device` PROFILE (#164 decision 6c, phase 2, 2026-09-26).
//
// A certificate issued to a DEVICE ENTRY in `ou=devices`, over EST or SCEP —
// not ACME, which decision 6 does not name, and which proves control of a
// NAME rather than possession by a machine somebody owns. It is a profile in
// the enrollment sense and not in /admin/pki's: what goes into the
// certificate is the `tls-client` leaf's key usage and clientAuth, because a
// device certificate's one use here is to be presented on the main port and
// recognised (`common/device_recognition.ts`), and its only name is the
// device's own URN, `urn:sts:device:<id>` — built from the ENTRY, as every
// name here is, and never a host name, an address or a person's mail.
//
//   * **WHO** (the identity rule): the device's OWNER for their own device,
//     or a holder of Admin Write for any — `authorizeDevice()`. A request
//     naming no device makes one, owned by the authenticated entry (or, for
//     an administrator, by the person or application the request's common
//     name names, `targetFromRequest()`'s rule), enrolled `est` or `scep`.
//   * **WHAT IS KEPT**: the certificate is an `x509` key ON THE DEVICE, with
//     its serial and expiry in the key's material and `proof` the family.
//     It is not written onto the owner's entry: it names the device, and the
//     owner holding it is what the device's `owner` says. OCSP and the CRL
//     know it through `pki.issueEnrolled()`'s record like every enrolled
//     certificate. A certificate over a key the device ALREADY holds replaces
//     that key's certificate (a renewal, same key); over a key ANOTHER device
//     holds, it is refused.
//   * **ATTESTATION**: the request's id-aa-attestation attribute
//     (draft-ietf-lamps-csr-attestation), a TPM key attestation, verified by
//     `device_attestation.csrAttestation()`; product refuses a key without a
//     verified, anchored one (`mode.acceptsUnattestedDeviceKeys()`).
//   * **FRESHNESS** (#257): a TPM statement's TPMS_ATTEST extraData must be
//     a nonce EST /nonce issued to the same principal and the same nonce
//     cookie (draft-ietf-lamps-attestation-freshness section 5.1), spent
//     here once across the cluster. A statement that is not — no nonce, an
//     expired, spent or foreign one, or any request over SCEP, which has no
//     nonce operation — is recorded `unproven` in development and REFUSED in
//     product (`mode.requiresFreshKeyAttestation()`, STS-DEVICE-0050). It is
//     asked after the level, so a statement product refuses for its anchor
//     spends nothing.
//   * **RE-ENROLMENT** is a `simpleenroll` naming the device's URN — EST
//     `/simplereenroll` and SCEP RenewalReq find the renewed certificate on a
//     person or application entry, and a device certificate is on neither,
//     so both are refused for it (STS-DEVICE-0025) with the sentence that
//     says what to do instead.
// ---------------------------------------------------------------------------
/**
 * The profile a device entry's certificate is issued under: the data leaf's,
 * which the model reads too (#1579).
 */
const DEVICE_PROFILE = enrollmentProfiles.DEVICE_PROFILE;
/**
 * The families that may issue the device profile: EST and SCEP.
 */
const DEVICE_PROFILE_FAMILIES = ['est', 'scep'];
/**
 * The `urn:sts:` subjectAltName prefix that names a device entry.
 */
const DEVICE_URN_PREFIX = SubjectUrn.DEVICE;
// What a device certificate's extensions are: /admin/pki's tls-client leaf.
const DEVICE_CERTIFICATE_PROFILE = 'tls-client';

// A single-use credential per entry is plenty; a list somebody can grow without
// bound is a list somebody will.
/**
 * The most live EAB keys or SCEP challenges one entry may hold.
 */
const MAX_CREDENTIALS_PER_ENTRY = CommonProperties.MAX_CREDENTIALS_PER_ENTRY;
// AND EVERY EAB KEY AN ENTRY KEEPS, BOUND ONES INCLUDED (ASVS 5.0.0 5.2.4,
// #2373). A key that bound an ACME account is kept for as long as the entry,
// because the account's binding is described by it, and only UNUSED keys
// were counted — so binding each one and making another grew the entry
// without bound. Past this many kept keys no new one is made
// (STS-ENROLL-0098); an entry already holding more keeps them.
/**
 * The most EAB keys, bound or unused, one entry may keep.
 */
const MAX_EAB_KEYS_KEPT_PER_ENTRY =
  CommonProperties.MAX_EAB_KEYS_KEPT_PER_ENTRY;

// The OID of Microsoft's UPN otherName, which is what the smartcard-logon
// profile's subjectAltName carries.
const UPN_OID = '1.3.6.1.4.1.311.20.2.3';


// How long an EAB key's claim is held — see `bindEabOnce()`.
const EAB_CLAIM_TTL_MS = CommonProperties.EAB_CLAIM_TTL_MS;

// What `CertEnrollment` needs from the rest of the service: the modules this
// file used to reach for itself, passed in so that the composition root can
// build one and a test can build one with stubs.
interface CertEnrollmentDeps {
  stsCrypto: typeof stsCrypto;
  net: typeof net;
  asn1js: typeof asn1js;
  pkijs: typeof pkijs;
  log: typeof log;
  helpers: typeof helpers;
  applications: typeof applications;
  audit: typeof audit;
  config: typeof config;
  credentials: typeof credentials;
  errorCodes: typeof errorCodes;
  keystore: typeof keystore;
  mode: typeof mode;
  pki: typeof pki;
  realms: typeof realms;
  adminRbac: typeof adminRbac;
  mtls: typeof mtls;
  claims: typeof claims;
  capabilities: typeof capabilities;
  devices: typeof devices;
  deviceAttestation: typeof deviceAttestation;
  deviceRecognition: typeof deviceRecognition;
  cellLocator: typeof cellLocator;
  // Required when first called, as the JavaScript did: `pki_revocation.js`
  // by `revokeEnrolled()`, and `websecurity.ts` by the throttles
  // (`websecurityModule()`).
  loadRevocation(): typeof import('./pki_revocation');
  loadWebsecurity(): typeof import('./websecurity');
  // `device_enrolment.ts`, whose challenge store holds EST's freshness
  // nonces (#257), by `issueForDevice()`. Lazily: it requires the WebAuthn
  // verifier and the credentials module, which nothing else here needs.
  loadDeviceEnrolment(): typeof import('./device_enrolment');
  // #1827: whether a person is a service account now, which decides the
  // spelling of their name in a leaf. LAZY: a leaf register, reached only
  // when a person's name is written or a `urn:sts:sa:` one is read.
  loadServiceAccounts(): { isServiceAccountName(username: unknown): boolean };
}

/**
 * The core ACME, EST and SCEP issue through: who may be issued a certificate
 * for whom, and what goes in it (rule 3ag).
 *
 * The identity rule, the profiles, proof of possession, names built from the
 * entry, storage on the entry, and the two entry-bound credentials (EAB keys
 * and SCEP challenges).
 */
class CertEnrollment {
  /**
   * The three enrollment families.
   */
  static readonly FAMILIES = FAMILIES;
  /**
   * Each family's display name.
   */
  static readonly FAMILY_LABELS = FAMILY_LABELS;
  /**
   * The profiles a certificate may be issued under.
   */
  static readonly PROFILE_IDS = PROFILE_IDS;
  /**
   * The profiles never issued.
   */
  static readonly REFUSED_PROFILES = REFUSED_PROFILES;
  /**
   * What each profile requires.
   */
  static readonly PROFILE_NEEDS = PROFILE_NEEDS;
  /**
   * The host-name attributes.
   */
  static readonly ATTRIBUTES = ATTRIBUTES;
  /**
   * The attributes withheld from every reader.
   */
  static readonly SECRET_ATTRIBUTES = SECRET_ATTRIBUTES;
  /**
   * The URN prefixes naming a person or an application.
   */
  static readonly URN_PREFIX = URN_PREFIX;
  /**
   * The device profile's id.
   */
  static readonly DEVICE_PROFILE = DEVICE_PROFILE;
  /**
   * The families that may issue the device profile.
   */
  static readonly DEVICE_PROFILE_FAMILIES = DEVICE_PROFILE_FAMILIES;
  /**
   * The URN prefix naming a device.
   */
  static readonly DEVICE_URN_PREFIX = DEVICE_URN_PREFIX;
  /**
   * The most live EAB keys or challenges per entry.
   */
  static readonly MAX_CREDENTIALS_PER_ENTRY = MAX_CREDENTIALS_PER_ENTRY;

  // THE DIRECTORY SLOT — see `setDirectory()`.
  private directory = null;

  /**
   * Builds the enrollment core with no directory installed.
   *
   * @param deps - the modules it uses
   */
  constructor(private readonly deps: CertEnrollmentDeps) {
    deps.log.debug("Entering CertEnrollment.constructor().");
    deps.log.debug("Leaving CertEnrollment.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the modules the load-time instance is built from
   */
  static defaultDeps(): CertEnrollmentDeps {
    log.debug("Entering CertEnrollment.defaultDeps().");
    log.debug("Leaving CertEnrollment.defaultDeps().");
    return {
      stsCrypto: stsCrypto,
      net: net,
      asn1js: asn1js,
      pkijs: pkijs,
      log: log,
      helpers: helpers,
      applications: applications,
      audit: audit,
      config: config,
      credentials: credentials,
      errorCodes: errorCodes,
      keystore: keystore,
      mode: mode,
      pki: pki,
      realms: realms,
      adminRbac: adminRbac,
      mtls: mtls,
      claims: claims,
      capabilities: capabilities,
      devices: devices,
      deviceAttestation: deviceAttestation,
      deviceRecognition: deviceRecognition,
      cellLocator: cellLocator,
      loadRevocation: function () {
        return require('./pki_revocation');
      },
      loadWebsecurity: function () {
        return require('./websecurity');
      },
      loadDeviceEnrolment: function () {
        return require('./device_enrolment');
      },
      loadServiceAccounts: function () {
        return require('./service_accounts');
      }
    };
  }

  // What loading this module did with its instance before R2, run once
  // for whichever instance is installed (#50, R2).
  /**
   * Declares the instance's cluster capability, as loading this module did
   * before #50's R2.
   *
   * @param instance - the installed instance
   */
  static wire(instance: CertEnrollment): void {
    log.debug("Entering CertEnrollment.wire().");
    instance.provideCapability();
    log.debug("Leaving CertEnrollment.wire().");
  }

  // ---------------------------------------------------------------------------
  // A REFUSAL. Every one carries the HTTP status a protocol module should send
  // and an STS code; the sentence is for an operator reading a console reply or
  // a problem document's `detail`, and never contains a secret.
  // ---------------------------------------------------------------------------
  /**
   * Builds a refusal carrying an HTTP status and an error code.
   *
   * @param code - the STS error code
   * @param status - the HTTP status a protocol module should send
   * @param sentence - the reason, for an operator; never a secret
   * @returns `ok: false`, the status and the errors, marked with the code
   */
  refuse(code, status, sentence) {
    const { log, errorCodes } = this.deps;
    log.debug("Entering CertEnrollment.refuse(). code=" + code);
    log.debug("Leaving CertEnrollment.refuse().");
    return errorCodes.mark({ ok: false, status: status, errors: [sentence],
                             why: sentence }, code);
  }

  // ---------------------------------------------------------------------------
  // THE DIRECTORY SLOT (filled by ldap/ldap_server.js at require time).
  //
  //   read(kind, id, names)          -> { dn, attributes: { Name: [values] } }
  //                                     | null. The ambient realm's entry.
  //   write(kind, id, name, values)  -> true | false. `values` replaces the
  //                                     attribute; an empty array removes it.
  //   holders(kind, name)            -> [id] of entries carrying `name`.
  //   certificateHolders(sha256)     -> [{ kind, id, dn }] of the entries
  //                                     storing a certificate whose DER has
  //                                     that SHA-256 in `userCertificate`
  //                                     (#1061). OPTIONAL: a test's stub may
  //                                     leave it out, and then no outside
  //                                     certificate maps to anybody.
  //   pivCardHolders(uuid)           -> [{ kind, id, dn }] of the entries
  //                                     whose stsPivCardUuid holds that card
  //                                     UUID (#1955 P2, D8). OPTIONAL, as
  //                                     certificateHolders is.
  //   certificateBindingHolders(kind, value)
  //                                  -> [{ kind, id, dn }] of the people a
  //                                     certificate sign-in binding names
  //                                     (#2012): `binding` a canonical
  //                                     stsCertificateBinding value, `upn` a
  //                                     userPrincipalName, `mail` an address.
  //                                     OPTIONAL, as certificateHolders is.
  //
  // Validated whole, for `setLogoutReader()`'s reason: half a store is a
  // register that can issue a credential it cannot find again.
  /**
   * The entries of the ambient realm whose stsPivCardUuid holds a FIPS 201
   * card UUID (#1955 P2, D8), through the directory slot; null when the slot
   * offers no such lookup.
   *
   * @param uuid - the card UUID, lower case
   * @returns the holders, or null
   */
  pivCardHolders(uuid) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.pivCardHolders().");
    const directory = this.directory;
    if (!directory || typeof directory.pivCardHolders !== 'function') {
      log.debug("Leaving CertEnrollment.pivCardHolders(). No directory.");
      return null;
    }
    const out = directory.pivCardHolders(String(uuid || '')) || [];
    log.debug("Leaving CertEnrollment.pivCardHolders(). " + out.length + ".");
    return out;
  }

  /**
   * The people of the ambient realm a certificate sign-in binding names
   * (#2012), through the directory slot; null when the slot offers no such
   * lookup.
   *
   * @param kind - `binding`, `upn` or `mail`
   * @param value - the canonical value, lower case
   * @returns the holders, or null
   */
  certificateBindingHolders(kind, value) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.certificateBindingHolders(). " + kind);
    const directory = this.directory;
    if (!directory ||
        typeof directory.certificateBindingHolders !== 'function') {
      log.debug("Leaving CertEnrollment.certificateBindingHolders(). " +
                "No directory.");
      return null;
    }
    const out = directory.certificateBindingHolders(String(kind || ''),
                                                    String(value || '')) || [];
    log.debug("Leaving CertEnrollment.certificateBindingHolders(). " +
              out.length + ".");
    return out;
  }

  // ---------------------------------------------------------------------------
  /**
   * Installs the directory slot the enrollment records are read and written
   * through; filled by `ldap_server.js` and validated whole.
   *
   * @param store - `read(kind, id, names)`, `write(kind, id, name, values)` and
   *   `holders(kind, name)`
   */
  setDirectory(store) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.setDirectory().");
    const given = store || {};
    const missing = ['read', 'write', 'holders'].filter(function (name) {
      return typeof given[name] !== 'function';
    });
    if (missing.length) {
      log.debug("Leaving CertEnrollment.setDirectory(). Incomplete.");
      throw new Error('cert_enrollment.setDirectory() needs read, write and ' +
                      'holders; missing ' + missing.join(', ') + '.');
    }
    self.directory = given;
    log.debug("Leaving CertEnrollment.setDirectory().");
  }

  /**
   * Says whether the directory slot is filled.
   *
   * @returns true when filled
   */
  hasDirectory() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.hasDirectory().");
    log.debug("Leaving CertEnrollment.hasDirectory().");
    return !!self.directory;
  }

  // ---------------------------------------------------------------------------
  // SHAPES.
  // ---------------------------------------------------------------------------
  /**
   * Says whether a name is one of the three enrollment families.
   *
   * @param family - the name
   * @returns true for `acme`, `est` or `scep`
   */
  isFamily(family) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.isFamily().");
    log.debug("Leaving CertEnrollment.isFamily().");
    return FAMILIES.indexOf(String(family)) >= 0;
  }

  /**
   * Says whether a name is an entry kind a certificate may be issued for here.
   *
   * @param kind - the name
   * @returns true for `person` or `application`
   */
  isKind(kind) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.isKind().");
    log.debug("Leaving CertEnrollment.isKind().");
    return kind === 'person' || kind === 'application';
  }

  // An identifier as a directory holds one: printable, bounded, no control
  // characters. The same bar `common/validation.js` sets on a name, applied
  // here as well because this module is also reached from credential kids that
  // were decoded from base64url and never passed a schema.
  /**
   * Says whether an identifier has the shape a directory holds: printable, 1 to
   * 256 characters, no control characters.
   *
   * @param id - the identifier
   * @returns true when well formed
   */
  wellFormedId(id) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.wellFormedId().");
    const text = String(id == null ? '' : id);
    log.debug("Leaving CertEnrollment.wellFormedId().");
    return text.length >= 1 && text.length <= 256 &&
           !/[\u0000-\u001f\u007f]/.test(text);
  }

  /**
   * Returns the `urn:sts:` URI that names an entry.
   *
   * @param entry - the entry's `kind` and `id`
   * @returns the URI
   */
  entryUri(entry) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.entryUri().");
    // A SERVICE ACCOUNT'S NAME SAYS SO (#1827): `urn:sts:sa:<name>` for a
    // person who is one now. This is the name an enrolled leaf carries
    // (`namesFor()`) and the one every console and audit row shows.
    const out = entry.kind === 'person'
      ? SubjectUrn.forPerson(entry.id, this.isServiceAccount(entry.id))
      : SubjectUrn.forHolder(entry.kind, entry.id);
    log.debug("Leaving CertEnrollment.entryUri().");
    return out;
  }

  /**
   * Says whether a person is a service account now, in the ambient realm.
   *
   * @param id - the username
   * @returns true for a service account; false otherwise and where nothing
   *   can say
   */
  isServiceAccount(id) {
    const { log, loadServiceAccounts } = this.deps;
    log.debug("Entering CertEnrollment.isServiceAccount().");
    let out = false;
    try {
      out = loadServiceAccounts().isServiceAccountName(String(id)) === true;
    } catch (e) {
      log.debug("Caught in CertEnrollment.isServiceAccount(): " +
                ((e && e.message) || e));
      out = false;
    }
    log.debug("Leaving CertEnrollment.isServiceAccount(). " + out);
    return out;
  }

  /**
   * Reads a person or application entry out of a `urn:sts:` URI: a person
   * in either spelling, `urn:sts:person:` or a service account's
   * `urn:sts:sa:` (#1827).
   *
   * @param uri - the URI
   * @returns the entry's `kind` and `id`, or null
   */
  entryFromUri(uri) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.entryFromUri().");
    const parsed = SubjectUrn.parse(uri, ['person', 'sa', 'application']);
    const found = parsed && this.wellFormedId(parsed.name)
      ? { kind: parsed.kind, id: parsed.name } : null;
    log.debug("Leaving CertEnrollment.entryFromUri().");
    return found;
  }

  /**
   * Says whether a URI names an entry, in whichever spelling.
   *
   * @param uri - the URI
   * @param entry - the entry's `kind` and `id`
   * @returns true when it names that entry
   */
  namesEntry(uri, entry) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.namesEntry().");
    const out = this.sameEntry(this.entryFromUri(uri), entry);
    log.debug("Leaving CertEnrollment.namesEntry(). " + out);
    return out;
  }

  // ---------------------------------------------------------------------------
  // `urn:sts:sa:` IS A CLAIM ABOUT THE ENTRY (#1827).
  //
  // This service writes `urn:sts:sa:<name>` only for a person who IS a
  // service account (`entryUri()`), and an entry never stops being one. A
  // request or a presented certificate saying it of somebody who is not —
  // or of nobody — is refused, STS-ENROLL-0097, wherever the name chooses an
  // entry: the target of a request, a name it asks for, the credential a
  // re-enrollment presents. `urn:sts:person:` naming a service account is
  // NOT refused: a leaf issued before the entry became one keeps working
  // (rcbj's 1.0.0 rule), and a request asking for it is issued the entry's
  // own name, `urn:sts:sa:`.
  // ---------------------------------------------------------------------------
  /**
   * Refuses a URI that names a person as a service account when the
   * directory does not hold them as one.
   *
   * @param uri - the URI
   * @returns a refusal (STS-ENROLL-0097, 403), or null
   */
  serviceAccountUriRefusal(uri) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.serviceAccountUriRefusal().");
    const parsed = SubjectUrn.parse(uri, ['sa']);
    if (!parsed || this.isServiceAccount(parsed.name)) {
      log.debug("Leaving CertEnrollment.serviceAccountUriRefusal(). None.");
      return null;
    }
    log.debug("Leaving CertEnrollment.serviceAccountUriRefusal(). Refused.");
    return this.refuse('STS-ENROLL-0097', HttpStatus.FORBIDDEN, 'The name "' +
                       String(uri).slice(0, 200) + '" says that "' +
                       parsed.name.slice(0, 200) + '" is a service account, ' +
                       'and in this realm that entry is not one. This ' +
                       'service writes that name only for a service ' +
                       'account.');
  }

  // THE ENTRY A CERTIFICATE NAMES, READ AND NOT BELIEVED (#98 D10). Where a
  // request is served in a service deployed as cells is decided before it is
  // authenticated — a credential is verified, a claim spent and a certificate
  // written only in the cell that holds the entry — so the enrollment
  // families need the entry a presented certificate's `urn:sts:`
  // subjectAltName names without verifying anything: it chooses only WHERE
  // `authenticatePresentedCertificate()` then asks the three real questions.
  /**
   * Reads the one person or application a certificate's `urn:sts:`
   * subjectAltName names, without verifying the certificate.
   *
   * @param certificate - the certificate, as PEM or DER
   * @returns the entry's `kind` and `id`, or null when it names none or
   *   several, or cannot be read
   */
  entryNamedByCertificate(certificate) {
    const { stsCrypto, log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.entryNamedByCertificate().");
    let cert = null;
    try {
      cert = certificate ? stsCrypto.parseCertificate(certificate) : null;
    } catch (e) {
      log.debug("Caught in CertEnrollment.entryNamedByCertificate(): " +
                ((e && e.message) || e));
      cert = null;
    }
    const named = String((cert && cert.subjectAltName) || '').split(/,\s*/)
      .filter(function (one) {
        return one.indexOf('URI:') === 0;
      })
      .map(function (one) {
        return self.entryFromUri(one.slice(4));
      })
      .filter(function (one) {
        return !!one;
      });
    log.debug("Leaving CertEnrollment.entryNamedByCertificate(). " +
              named.length);
    return named.length === 1 ? named[0] : null;
  }

  /**
   * Names an entry in a sentence, such as `person "alice"`.
   *
   * @param entry - the entry's `kind` and `id`
   * @returns the label
   */
  entryLabel(entry) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.entryLabel().");
    log.debug("Leaving CertEnrollment.entryLabel().");
    return (entry.kind === 'person' || entry.kind === 'device'
      ? entry.kind : 'application') + ' "' + entry.id + '"';
  }

  sameEntry(a, b) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.sameEntry().");
    log.debug("Leaving CertEnrollment.sameEntry().");
    return !!(a && b && a.kind === b.kind && String(a.id) === String(b.id));
  }

  // ---------------------------------------------------------------------------
  // THE ENTRY.
  // ---------------------------------------------------------------------------
  /**
   * Reads an entry in the ambient realm.
   *
   * @param kind - `person` or `application`
   * @param id - the entry's identifier
   * @returns `ok`, the entry, its DN, mail, UPN, registered host names and
   *   attributes; or a refusal
   */
  resolveEntry(kind, id) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.resolveEntry(). kind=" + kind + " id=" +
              id);
    if (!self.isKind(kind) || !self.wellFormedId(id)) {
      log.debug("Leaving CertEnrollment.resolveEntry(). Malformed.");
      return self.refuse('STS-ENROLL-0010', 400, 'A certificate is issued ' +
                         'for a person or an application, named by a ' +
                         'printable identifier of at most 256 characters.');
    }
    if (!self.directory) {
      log.debug("Leaving CertEnrollment.resolveEntry(). No directory.");
      return self.refuse('STS-ENROLL-0011', 503, 'No directory is loaded in ' +
                         'this process, so there is no entry a certificate ' +
                         'could be issued for or kept on.');
    }
    let found = null;
    try {
      found = self.directory.read(kind, String(id), READ_NAMES[kind]);
    } catch (e) {
      log.debug("Caught in CertEnrollment.resolveEntry(): " +
                ((e && e.message) || e));
      found = null;
    }
    if (!found) {
      log.debug("Leaving CertEnrollment.resolveEntry(). No such entry.");
      return self.refuse('STS-ENROLL-0012', 404, 'There is no ' +
                         self.entryLabel({ kind: kind, id: id }) + ' in this ' +
                         'realm. A certificate issued over an enrollment ' +
                         'protocol always names an entry that exists, and is ' +
                         'kept on it.');
    }
    const attrs = found.attributes || {};
    const user = kind === 'person' ? Classes.User.fromEntry(attrs) : null;
    const held = self.heldValues({ entry: { kind: kind }, attributes: attrs },
                                 'hostName');
    // THE ENTRY'S `entryUUID` (2026-11-16), so a binding made to a NAME —
    // an ACME account — can tell the entry it was made for from one made
    // again under the name (#1612's rule; `acme/acme.ts`'s `sameHolder()`).
    const uuidName = Object.keys(attrs).filter(function (name) {
      return name.toLowerCase() === 'entryuuid';
    })[0];
    const uuidValue = uuidName ? [].concat(attrs[uuidName])[0] : '';
    log.debug("Leaving CertEnrollment.resolveEntry(). " + found.dn);
    return {
      ok: true,
      entry: { kind: kind, id: String(id) },
      uuid: String(uuidValue || '').toLowerCase(),
      dn: found.dn,
      mail: (user && user.email) || '',
      upn: (user && user.userPrincipalName) || '',
      hostNames: held.map(function (one) {
        return self.normalHostName(one);
      }).filter(function (one) { return !!one; }),
      attributes: attrs
    };
  }

  /**
   * Normalises a host name or IP address: lower-cased, a trailing dot removed,
   * RFC 1123 labels with one leading wildcard allowed.
   *
   * @param value - the host name or address
   * @returns the normalised name, or '' when it is not one
   */
  normalHostName(value) {
    const { net, log } = this.deps;
    log.debug("Entering CertEnrollment.normalHostName().");
    let text = String(value == null ? '' : value).trim().toLowerCase();
    if (net.isIP(text)) {
      log.debug("Leaving CertEnrollment.normalHostName(). An address.");
      return text;
    }
    if (text.endsWith('.')) {
      text = text.slice(0, -1);
    }
    // RFC 1123 labels, with one leading wildcard label allowed as a literal the
    // operator registered — a wildcard is only ever issued if it is written on
    // the entry exactly so.
    const ok = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
      .test(text) && text.length <= 253;
    log.debug("Leaving CertEnrollment.normalHostName().");
    return ok ? text : '';
  }

  // ---------------------------------------------------------------------------
  // AUTHENTICATION. Each answers { ok, principal } where a principal is
  //   { kind, id, admin, via, realm }
  // and `admin` is true only for a person holding Admin Write — in the DEFAULT
  // realm's roster, or in the ambient realm's own (see `adminFor()`).
  // ---------------------------------------------------------------------------

  // **ADMIN IS DECIDED IN THE REALM WHOSE ROSTER GRANTS IT, WITH THE CREDENTIAL
  // CHECKED THERE.** Two rosters can make somebody an administrator here: the
  // DEFAULT realm's, which administers every realm, and since 2026-09-14 (#32)
  // the ambient realm's own, which administers that realm only — and an
  // enrollment in a realm can only name targets in that realm. What NAMES alone
  // would get wrong is a realm with a person of the same name as an
  // administrator elsewhere, so each roster is consulted only after the
  // password verified against the entry in THAT roster's realm. An empty roster
  // (`open`) grants nothing here, as it grants nothing on the LDAP socket:
  // "everybody is an administrator because nobody is" is a bootstrap for the
  // console and not a reason to issue certificates in anybody's name.
  /**
   * Says whether a person is an administrator for enrollment: holds Admin Write
   * in the default realm's roster or the ambient realm's, with the password
   * verified in that roster's realm.
   *
   * An empty roster grants nothing here.
   *
   * @param username - the person
   * @param password - their password
   * @param via - the door, for the log
   * @returns a promise of true when they are
   */
  async adminFor(username, password, via?) {
    const { log, credentials, realms, adminRbac } = this.deps;
    log.debug("Entering CertEnrollment.adminFor(). username=" + username);
    const name = String(username || '');
    if (!name) {
      log.debug("Leaving CertEnrollment.adminFor(). No name.");
      return false;
    }
    let verified: any = false;
    try {
      verified = await realms.run(realms.get(realms.DEFAULT_ID), function () {
        return credentials.verifyAsync(name, String(password || ''),
                                       { via: via, door: 'est' });
      });
    } catch (e) {
      log.debug("Caught in CertEnrollment.adminFor(): " +
                ((e && e.message) || e));
      verified = false;
    }
    let roles = null;
    if (verified && verified.ok) {
      try {
        roles = adminRbac.rolesOf(name, realms.DEFAULT_ID);
      } catch (e) {
        log.debug("Caught in CertEnrollment.adminFor(): " +
                  ((e && e.message) || e));
        roles = null;
      }
    }
    if (roles && roles.write === true && roles.open !== true) {
      log.debug("Leaving CertEnrollment.adminFor(). A service administrator.");
      return true;
    }
    // A REALM'S OWN ADMINISTRATOR (2026-09-14, #32): the same two questions
    // asked of the AMBIENT realm — the password against that realm's entry,
    // then that realm's roster. Its authority is that realm's, and so is every
    // target an enrollment here can name.
    const here = realms.currentId();
    if (here === realms.DEFAULT_ID) {
      log.debug("Leaving CertEnrollment.adminFor(). Not an administrator.");
      return false;
    }
    let local = null;
    try {
      local = await credentials.verifyAsync(name, String(password || ''),
                                            { via: via, door: 'est' });
    } catch (e) {
      log.debug("Caught in CertEnrollment.adminFor(): " +
                ((e && e.message) || e));
      local = null;
    }
    let realmRoles = null;
    if (local && local.ok) {
      try {
        realmRoles = adminRbac.rolesOf(name, here);
      } catch (e) {
        log.debug("Caught in CertEnrollment.adminFor(): " +
                  ((e && e.message) || e));
        realmRoles = null;
      }
    }
    const admin = !!(realmRoles && realmRoles.write === true &&
                     realmRoles.open !== true);
    log.debug("Leaving CertEnrollment.adminFor(). realm admin=" + admin);
    return admin;
  }

  // The same roster question for a principal a console or portal session has
  // ALREADY authenticated — the console gate verified the sign-in, so asking
  // for the password again would be asking for something the caller does not
  // have.
  //
  // **THE ROSTER IS THE AMBIENT REALM'S** (2026-09-14, #32): a portal session
  // is the person of the realm it was signed in through, so it is that realm's
  // roster that says whether they administer it — the default realm's in the
  // default realm, a realm's own anywhere else. Asking the default realm's by
  // name from inside a realm was the collision `adminFor()` describes.
  /**
   * Says whether a principal a session already authenticated holds Admin Write
   * in the ambient realm's roster.
   *
   * @param username - the person
   * @returns true when they do
   */
  sessionIsAdmin(username) {
    const { log, realms, adminRbac } = this.deps;
    log.debug("Entering CertEnrollment.sessionIsAdmin().");
    let roles = null;
    try {
      roles = adminRbac.rolesOf(String(username || ''), realms.currentId());
    } catch (e) {
      log.debug("Caught in CertEnrollment.sessionIsAdmin(): " +
                ((e && e.message) || e));
      roles = null;
    }
    log.debug("Leaving CertEnrollment.sessionIsAdmin().");
    // NOR THE BOOTSTRAP ACCOUNT BEFORE ITS CLAIM, IN PRODUCT (#103): a portal
    // session may have been made by a federation partner or a certificate
    // naming it, and until it has claimed the console with its password its
    // roles open the console alone. `adminFor()` above verifies the password
    // itself, so it IS a password sign-in and asks no such question.
    return !!(roles && roles.write === true && roles.open !== true &&
              roles.claimPending !== true);
  }

  /**
   * Authenticates a person by password, for EST.
   *
   * @param username - the person
   * @param password - their password
   * @param via - the door
   * @returns a promise of `ok` and the principal, or a refusal
   */
  async authenticatePerson(username, password, via?) {
    const { log, credentials, realms } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.authenticatePerson(). username=" +
              username);
    const name = String(username || '');
    if (!self.wellFormedId(name)) {
      log.debug("Leaving CertEnrollment.authenticatePerson(). Malformed.");
      return self.refuse('STS-ENROLL-0013', 401, 'A username is required.');
    }
    const local = self.resolveEntry('person', name);
    let verified = null;
    if (local.ok) {
      try {
        verified = await credentials.verifyAsync(name, String(password || ''),
                                                 { via: via, door: 'est' });
      } catch (e) {
        log.debug("Caught in CertEnrollment.authenticatePerson(): " +
                  ((e && e.message) || e));
        verified = null;
      }
    }
    // `door: 'est'` on all three verifications (#101): EST Basic is a
    // password-only door, so in product a person with a second factor is
    // refused their own password here — an administrator included, whose way
    // to enroll on somebody's behalf is then a realm-issued client
    // certificate — and an app password scoped to `est` is accepted instead.
    // An app password is ONE factor and the principal says it was one.
    const admin = await self.adminFor(name, password, via);
    if (local.ok && verified && verified.ok) {
      log.debug("Leaving CertEnrollment.authenticatePerson(). Verified here.");
      return { ok: true, principal: { kind: 'person', id: name, admin: admin,
                                      via: via, realm: realms.currentId(),
                                      hasEntry: true,
                                      appPassword: verified.appPassword
                                        ? verified.appPassword.name
                                        : undefined } };
    }
    if (admin) {
      // An administrator of the SERVICE with no entry of this name in this
      // realm, or whose entry here has a different password. They may issue for
      // an entry the request names and for nobody as themselves.
      log.debug("Leaving CertEnrollment.authenticatePerson(). An " +
                "administrator only.");
      return { ok: true, principal: { kind: 'person', id: name, admin: true,
                                      via: via, realm: realms.currentId(),
                                      hasEntry: false } };
    }
    log.debug("Leaving CertEnrollment.authenticatePerson(). Refused.");
    // A RIGHT PASSWORD REFUSED FOR WANT OF A SECOND FACTOR is recorded as the
    // verifier's STS-AUTHN-0213, as LDAP and SCIM record it; the answer is the
    // same (2026-11-14, found by #444's D12).
    if (local.ok && verified && verified.reason === 'second-factor-required') {
      return self.refuse('STS-AUTHN-0213', 401,
                         'The password was not accepted.');
    }
    return self.refuse(local.ok ? 'STS-ENROLL-0014' : 'STS-ENROLL-0015', 401,
                       local.ok
                         ? 'The password was not accepted.'
                         : 'The password was not accepted.');
  }

  secretsEqual(presented, expected) {
    const { stsCrypto, log } = this.deps;
    log.debug("Entering CertEnrollment.secretsEqual().");
    const a = stsCrypto.digest('sha256', String(presented || ''));
    const b = stsCrypto.digest('sha256', String(expected || ''));
    log.debug("Leaving CertEnrollment.secretsEqual().");
    return stsCrypto.bytesEqualConstantTime(a, b) && !!expected;
  }

  /**
   * Authenticates an application by its client id and secret, for EST.
   *
   * @param clientId - the client id
   * @param secret - the client secret
   * @param via - the door
   * @returns a promise of `ok` and the principal, or a refusal
   */
  async authenticateApplication(clientId, secret, via?) {
    const { log, applications, mode, realms } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.authenticateApplication(). clientId=" +
              clientId);
    const id = String(clientId || '');
    if (!self.wellFormedId(id)) {
      log.debug("Leaving CertEnrollment.authenticateApplication(). Malformed.");
      return self.refuse('STS-ENROLL-0013', 401, 'A client_id is required.');
    }
    let view = null;
    try {
      view = applications.forClientId(id) || applications.get(id);
    } catch (e) {
      log.debug("Caught in CertEnrollment.authenticateApplication(): " +
                ((e && e.message) || e));
      view = null;
    }
    if (!view || !view.identifier) {
      log.debug("Leaving CertEnrollment.authenticateApplication(). Unknown.");
      return self.refuse('STS-ENROLL-0016', 401, 'The client credentials ' +
                         'were not accepted.');
    }
    const cfg: any = applications.clientConfigOf(view.identifier) || {};
    const expected = String(cfg.client_secret || '');
    if (mode.requiresConfidentialClientAuthentication()) {
      if (!expected || !self.secretsEqual(secret, expected)) {
        log.debug("Leaving CertEnrollment.authenticateApplication(). Secret " +
                  "refused.");
        return self.refuse('STS-ENROLL-0016', 401, 'The client credentials ' +
                           'were not accepted.');
      }
    }
    const entry = self.resolveEntry('application', view.identifier);
    if (!entry.ok) {
      log.debug("Leaving CertEnrollment.authenticateApplication(). No entry.");
      return entry;
    }
    log.debug("Leaving CertEnrollment.authenticateApplication(). Accepted.");
    return { ok: true, principal: { kind: 'application',
                                    id: String(view.identifier), admin: false,
                                    via: via, realm: realms.currentId(),
                                    hasEntry: true } };
  }

  // ---------------------------------------------------------------------------
  // A TLS CLIENT CERTIFICATE AS THE CREDENTIAL (EST re-enrollment).
  //
  // Three checks, and all three are real in both modes:
  //   1. the certificate verifies to THIS REALM's Intermediate and the
  //      service Root, with revocation consulted (`pki.verifyLeaf()`), so a
  //      certificate from another realm — perfectly valid there — is refused
  //      here;
  //   2. it certifies `clientAuth`;
  //   3. its urn:sts: subjectAltName names an entry that exists AND carries
  //      this certificate's serial among its enrolled certificates,
  //      unrevoked. That last clause is what "every certificate maps to an
  //      entry" buys: a certificate the entry does not list is not that
  //      entry's credential.
  // ---------------------------------------------------------------------------
  /**
   * Authenticates the TLS client certificate on a connection: it verifies to
   * this realm's path with revocation consulted, certifies `clientAuth`, and is
   * listed on the entry its URN names.
   *
   * @param req - the request
   * @param via - the door
   * @returns a promise of `ok` and the principal, or a refusal
   */
  async authenticateCertificate(req, via?) {
    const { log, mtls } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.authenticateCertificate().");
    const presented = mtls.peerCertificate(req);
    if (!presented || !presented.raw) {
      log.debug("Leaving CertEnrollment.authenticateCertificate(). None " +
                "presented.");
      return self.refuse('STS-ENROLL-0017', 401, 'No TLS client certificate ' +
                         'was presented.');
    }
    const pem = '-----BEGIN CERTIFICATE-----\n' +
      Buffer.from(presented.raw).toString('base64').replace(/(.{64})/g, '$1\n')
        .replace(/\n$/, '') +
      '\n-----END CERTIFICATE-----\n';
    const answer = await self.authenticatePresentedCertificate(
      pem, via, { clientAuth: true });
    log.debug("Leaving CertEnrollment.authenticateCertificate(). ok=" +
              !!answer.ok);
    return answer;
  }

  // ---------------------------------------------------------------------------
  // THE SAME THREE CHECKS, ON A CERTIFICATE THAT DID NOT ARRIVE ON A TLS
  // CONNECTION (2026-09-13).
  //
  // SCEP's RenewalReq, GetCert and GetCRL are SIGNED by an existing certificate
  // carried inside the CMS SignedData (RFC 8894 section 3.3.1.2): the socket
  // knows nothing about it. It is held to exactly what a TLS client certificate
  // is held to — this realm's path, revocation, an entry that lists it — with
  // one difference, and the caller says when: `clientAuth` is required only
  // where the certificate is being used AS a TLS client credential. A SCEP
  // renewal of an S/MIME certificate is signed by that certificate, which
  // certifies `emailProtection` and has never been a TLS credential.
  // ---------------------------------------------------------------------------
  /**
   * Authenticates a certificate presented inside a message rather than on the
   * connection (SCEP's signed requests), held to what a TLS client certificate
   * is.
   *
   * @param pem - the certificate
   * @param via - the door
   * @param options - `clientAuth`: false where the certificate is not being
   *   used as a TLS client credential
   * @returns a promise of `ok` and the principal, or a refusal
   */
  async authenticatePresentedCertificate(pem, via?, options?) {
    const { stsCrypto, log, realms } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.authenticatePresentedCertificate().");
    const opts = options || {};
    // A site that does not ask for clientAuth is SCEP's renewal, whose signer
    // is held to the variant its codec already asked.
    const verified = await CertificateTrust.realmLeaf('enrollment-credential',
      realms.currentId(), pem, [],
      opts.clientAuth === false ? { variant: 'scep' } : undefined);
    if (!verified.ok) {
      log.debug("Leaving CertEnrollment.authenticatePresentedCertificate(). " +
                "Path refused.");
      return self.refuse('STS-ENROLL-0018', 401, 'The client certificate ' +
                         'does not verify to this realm\'s certificate ' +
                         'authority: ' + verified.why);
    }
    let cert = null;
    try {
      cert = stsCrypto.parseCertificate(pem);
    } catch (e) {
      log.debug("Caught in " +
                "CertEnrollment.authenticatePresentedCertificate(): " +
                ((e && e.message) || e));
      cert = null;
    }
    const ekus = (cert && cert.keyUsage) || [];
    if (opts.clientAuth !== false &&
        ekus.indexOf(stsCrypto.X509_EKU_OIDS.clientAuth) < 0) {
      log.debug("Leaving CertEnrollment.authenticatePresentedCertificate(). " +
                "No clientAuth.");
      return self.refuse('STS-ENROLL-0019', 401, 'The client certificate ' +
                         'does not certify TLS client authentication ' +
                         '(clientAuth).');
    }
    const uris = String((cert && cert.subjectAltName) || '').split(/,\s*/)
      .filter(function (one) { return one.indexOf('URI:') === 0; })
      .map(function (one) { return one.slice(4); });
    const namingUris = uris.filter(function (uri) {
      return !!self.entryFromUri(uri);
    });
    const named = namingUris.map(function (uri) {
      return self.entryFromUri(uri);
    });
    const notOne = named.length === 1
      ? self.serviceAccountUriRefusal(namingUris[0]) : null;
    if (notOne) {
      log.debug("Leaving CertEnrollment.authenticatePresentedCertificate(). " +
                "Not a service account.");
      return notOne;
    }
    if (named.length !== 1) {
      log.debug("Leaving CertEnrollment.authenticatePresentedCertificate(). " +
                "No entry.");
      return self.refuse('STS-ENROLL-0019', 401, 'The client certificate ' +
                         'names no single person or application of this ' +
                         'realm.');
    }
    const serialHex = self.normalSerial(cert.serialNumber);
    const held = self.enrolledOf(named[0]).filter(function (one) {
      return self.normalSerial(one.serialHex) === serialHex;
    })[0];
    if (!held || held.revoked) {
      log.debug("Leaving CertEnrollment.authenticatePresentedCertificate(). " +
                "Not held.");
      return self.refuse('STS-ENROLL-0019', 401, 'The client certificate is ' +
                         'not one the ' + self.entryLabel(named[0]) + ' ' +
                         'holds.');
    }
    log.debug("Leaving CertEnrollment.authenticatePresentedCertificate(). " +
              self.entryLabel(named[0]));
    return { ok: true,
             principal: { kind: named[0].kind, id: named[0].id, admin: false,
                          via: via, realm: realms.currentId(), hasEntry: true,
                          certificateSerial: serialHex,
                          certificateFamily: held.family } };
  }

  // ---------------------------------------------------------------------------
  // THE IDENTITY RULE. The one sentence of rcbj's this file most exists to
  // keep: "Any of the users can only issue key pairs that map to their
  // authenticated user identity", and "an admin user can request one that maps
  // to any user object in the current realm".
  // ---------------------------------------------------------------------------
  /**
   * Applies the identity rule: a principal may be issued a certificate for its
   * own entry, and an administrator for any person or application in the realm.
   *
   * @param principal - the authenticated principal
   * @param target - the entry the certificate is for
   * @returns `ok`, whether it is for the principal itself and whether as an
   *   administrator; or a refusal
   */
  authorizeTarget(principal, target) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.authorizeTarget().");
    if (!principal || !self.isKind(principal.kind) || !target ||
        !self.isKind(target.kind)) {
      log.debug("Leaving CertEnrollment.authorizeTarget(). Malformed.");
      return self.refuse('STS-ENROLL-0020', 403, 'Nobody authenticated, or ' +
                         'nobody was named.');
    }
    if (self.sameEntry(principal, target) && principal.hasEntry !== false) {
      log.debug("Leaving CertEnrollment.authorizeTarget(). Self.");
      return { ok: true, self: true };
    }
    if (principal.kind === 'person' && principal.admin === true) {
      log.debug("Leaving CertEnrollment.authorizeTarget(). An administrator.");
      return { ok: true, self: false, admin: true };
    }
    log.debug("Leaving CertEnrollment.authorizeTarget(). Refused.");
    return self.refuse('STS-ENROLL-0021', 403, 'A certificate may be issued ' +
                       'only for the entry that authenticated — the ' +
                       self.entryLabel(principal) + ' — and this request is ' +
                       'for the ' + self.entryLabel(target) + '. Only a ' +
                       'holder of Admin Write may request a certificate for ' +
                       'somebody else.');
  }

  // ---------------------------------------------------------------------------
  // PROFILES AGAINST SETTINGS.
  // ---------------------------------------------------------------------------
  /**
   * Returns the profiles a family may issue in this realm, from its
   * `allowedProfiles` setting.
   *
   * @param family - the enrollment family
   * @param entry - optional `{ kind, id }`: an application's own
   *   `<family>AllowedProfiles`, where it lists something, REPLACES the
   *   realm's list for it (the five profiles never issued stay refused)
   * @returns the profile ids
   */
  allowedProfiles(family, entry?) {
    const { log, config } = this.deps;
    log.debug("Entering CertEnrollment.allowedProfiles(). family=" + family);
    const raw = config.value(family + '.allowedProfiles');
    const known = PROFILE_IDS.concat(
      DEVICE_PROFILE_FAMILIES.indexOf(String(family)) >= 0
        ? [DEVICE_PROFILE] : []);
    const listed = (Array.isArray(raw) ? raw : String(raw || '').split(','))
      .map(function (one) { return String(one).trim(); })
      .filter(function (one) { return known.indexOf(one) >= 0; });
    // AN APPLICATION'S OWN LIST OVERRIDES THE REALM'S (rcbj, 2026-10-01):
    // where it lists something, it is the whole answer for that application,
    // and the realm's list is not consulted. Only a known profile counts, so
    // the five never issued cannot be listed back in.
    const own = this.applicationProfileList(family, entry).filter(
      function (one) { return known.indexOf(one) >= 0; });
    const chosen = own.length ? own : listed;
    log.debug("Leaving CertEnrollment.allowedProfiles(). " +
              (own.length ? "The application's list." : "The realm's list."));
    return known.filter(function (one) {
      return chosen.indexOf(one) >= 0;
    });
  }

  // An application's own `<family>AllowedProfiles`, or none (2026-10-01).
  /**
   * Returns an application's own allowed-profile list for a family, or an
   * empty list for anything else.
   *
   * @param family - the enrollment family
   * @param entry - `{ kind, id }`, or nothing
   * @returns the profile ids it lists
   */
  applicationProfileList(family, entry?) {
    const { log, applications } = this.deps;
    log.debug("Entering CertEnrollment.applicationProfileList().");
    if (!entry || entry.kind !== 'application') {
      log.debug("Leaving CertEnrollment.applicationProfileList(). None.");
      return [];
    }
    const view = applications.get(String(entry.id));
    const raw = view && view.fields ? view.fields[family + 'AllowedProfiles']
                                    : null;
    log.debug("Leaving CertEnrollment.applicationProfileList().");
    return [].concat(raw == null ? [] : raw).map(String)
      .map(function (one) { return one.trim(); }).filter(Boolean);
  }

  /**
   * Checks that a profile exists, is not refused, and is allowed for a family
   * in this realm.
   *
   * @param family - the enrollment family
   * @param profileId - the profile
   * @param entry - optional `{ kind, id }`: an application's own list,
   *   where it has one, is asked instead of the realm's
   * @param options - `structural: true` asks only whether it is an issued
   *   profile at all, not whether it is allowed
   * @returns `ok` and the profile, or a refusal
   */
  checkProfile(family, profileId, entry?, options?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.checkProfile(). profile=" + profileId);
    const id = String(profileId || '');
    const refused = REFUSED_PROFILES.filter(function (one) {
      return one.id === id;
    })[0];
    if (refused) {
      log.debug("Leaving CertEnrollment.checkProfile(). Refused by design.");
      return self.refuse('STS-ENROLL-0002', 403, 'The "' + id + '" profile ' +
                         'is never issued over an enrollment protocol. ' +
                         refused.why);
    }
    if (id === DEVICE_PROFILE &&
        DEVICE_PROFILE_FAMILIES.indexOf(String(family)) < 0) {
      log.debug("Leaving CertEnrollment.checkProfile(). Device, not here.");
      return self.refuse('STS-DEVICE-0025', 403, 'The "device" profile is ' +
                         'issued over EST and SCEP only (#164 decision 6), ' +
                         'not over ' + FAMILY_LABELS[family] + '.');
    }
    if (PROFILE_IDS.indexOf(id) < 0 && id !== DEVICE_PROFILE) {
      log.debug("Leaving CertEnrollment.checkProfile(). Unknown.");
      return self.refuse('STS-ENROLL-0001', 400, '"' + id + '" is not a ' +
                         'certificate profile. The ' + PROFILE_IDS.length +
                         ' issued over ' + FAMILY_LABELS[family] + ' are: ' +
                         PROFILE_IDS.join(', ') + '.');
    }
    // The application's own list, where it has one, is the list; the realm's
    // is asked otherwise. `options.structural` asks only the four checks
    // above: EST checks a label before it knows whose request it is.
    const ownList = self.applicationProfileList(family, entry).length > 0;
    if (options && options.structural) {
      log.debug("Leaving CertEnrollment.checkProfile(). A profile.");
      return { ok: true, profile: id };
    }
    if (!ownList && self.allowedProfiles(family).indexOf(id) < 0) {
      log.debug("Leaving CertEnrollment.checkProfile(). Not allowed here.");
      return self.refuse('STS-ENROLL-0003', 403, 'The "' + id + '" profile ' +
                         'is not in ' + family + '.allowedProfiles in this ' +
                         'realm.');
    }
    if (ownList && self.allowedProfiles(family, entry).indexOf(id) < 0) {
      log.debug("Leaving CertEnrollment.checkProfile(). Not allowed for " +
                "the application.");
      return self.refuse('STS-ENROLL-0095', 403, 'The "' + id + '" profile ' +
                         'is not in the ' + family + 'AllowedProfiles of ' +
                         'the application "' + String(entry && entry.id) +
                         '".');
    }
    log.debug("Leaving CertEnrollment.checkProfile(). Allowed.");
    return { ok: true, profile: id };
  }

  /**
   * Returns a family's default profile in this realm.
   *
   * @param family - the enrollment family
   * @param entry - optional `{ kind, id }`: an application's own
   *   `<family>DefaultProfile` replaces the realm's, where the list in force
   *   for the application allows it
   * @returns the profile id
   */
  defaultProfile(family, entry?) {
    const { log, config, applications } = this.deps;
    log.debug("Entering CertEnrollment.defaultProfile().");
    const realmDefault = String(config.value(family + '.defaultProfile') ||
                                'tls-client');
    if (entry && entry.kind === 'application') {
      const view = applications.get(String(entry.id));
      const own = String(view && view.fields &&
                         view.fields[family + 'DefaultProfile'] || '').trim();
      if (own && this.allowedProfiles(family, entry).indexOf(own) >= 0) {
        log.debug("Leaving CertEnrollment.defaultProfile(). The " +
                  "application's.");
        return own;
      }
    }
    log.debug("Leaving CertEnrollment.defaultProfile().");
    return realmDefault;
  }

  // ---------------------------------------------------------------------------
  // THE PROFILE OF A REQUEST THAT NAMES NONE, FROM WHAT IT ASKS FOR (#252,
  // rcbj's decision on #207, 2026-09-26).
  //
  // `family.defaultProfile` is `tls-client`, and until this was written a bare
  // `certbot certonly -d www.example.test` was issued a clientAuth-only
  // certificate — a certificate for a web server that no TLS client will accept
  // from one. A request whose identifiers are ALL host names (`dns`, and `ip`,
  // which RFC 8738 makes the same kind of name) is asking for a server
  // certificate whatever it forgot to say, so it gets `tls-server`.
  //
  // THE RULE, WRITTEN DOWN:
  //   * every identifier `dns` or `ip` (and at least one) → `tls-server`, when
  //     `family.allowedProfiles` holds it;
  //   * anything else — a person or application by `permanent-identifier`, an
  //     `email`, or a MIX of host names and those — → `family.defaultProfile`,
  //     as before: a mixed order names an entry as well as a host, and which of
  //     the two it is for is exactly what it did not say;
  //   * a realm whose `allowedProfiles` leaves `tls-server` out has decided it
  //     issues no server certificate, so a host-only order there keeps the
  //     realm default too — the default does not reach past the allowed list;
  //   * a NAMED profile is never replaced: the caller checks it with
  //     `checkProfile()` and uses it, and this is not asked.
  //
  // Only ACME knows the identifiers before it chooses (an EST or SCEP profile
  // is chosen by the path or the realm before a CSR is read), so ACME is the
  // one caller; the rule is here because the profiles are.
  // ---------------------------------------------------------------------------
  /**
   * Chooses the profile for an ACME order that named none: `tls-server` for an
   * order of host names or addresses only, where allowed, else the realm
   * default.
   *
   * @param family - the enrollment family
   * @param types - the identifier types in the order
   * @param entry - optional `{ kind, id }`, the account's entry
   * @returns the profile id
   */
  profileForIdentifiers(family, types, entry?) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.profileForIdentifiers().");
    const list = Array.isArray(types) ? types.map(String) : [];
    const hostsOnly = list.length > 0 && list.every(function (one) {
      return one === 'dns' || one === 'ip';
    });
    if (hostsOnly &&
        this.allowedProfiles(family, entry).indexOf('tls-server') >= 0) {
      log.debug("Leaving CertEnrollment.profileForIdentifiers(). tls-server.");
      return 'tls-server';
    }
    log.debug("Leaving CertEnrollment.profileForIdentifiers(). The realm " +
              "default.");
    return this.defaultProfile(family, entry);
  }

  // ---------------------------------------------------------------------------
  // AN APPLICATION'S OWN RULES (rcbj, 2026-10-01). An application is an
  // enrollment subject like a person; since this date it may also be declared
  // for the ACME, EST and SCEP families and carry overrides for them, on its
  // page's Certificate enrollment tab. For an APPLICATION entry, in order:
  //
  //   1. THE DECLARATION, decided by the issuance policy's protocol rule
  //      (#380) through `issuance_gate.check()` with kind `issue-certificate`
  //      and this family: in product mode, an application declared for some
  //      families and not this one is refused; development refuses nothing,
  //      and one declared for nothing is never refused. Roles are waived and
  //      the device deferred — neither is what this question is about.
  //   2. THE PROFILE: a request that named none (`profileDefaulted`) takes
  //      the application's `<family>DefaultProfile` where the list in force
  //      for it allows it; and any profile must be in that list.
  //   3. EST'S AUTHENTICATION, where the application authenticated itself:
  //      `estBasicAuthentication` and `estCertificateAuthentication` decide
  //      that method for it, and `estServerKeyGeneration` /serverkeygen for
  //      its certificates (`estSwitch()`).
  //   4. THE LIFETIME AND THE CAP: the application's value where it set one.
  //
  // **AN APPLICATION'S VALUE OVERRIDES THE REALM'S (rcbj, 2026-10-01)**, in
  // both directions: it may widen as well as narrow, and an unset value
  // leaves the realm's in force. What no override reaches: the five
  // profiles never issued, a lifetime past the Issuing CA's own expiry, the
  // declaration rule, and `<family>.enabled`. The first version of this
  // (the same day) only narrowed, and rcbj asked for an override.
  //
  // Every refusal is this module's ordinary one, which each protocol already
  // turns into its own specification's error — an RFC 8555 problem document,
  // an RFC 7030 HTTP status, an RFC 8894 failInfo — so nothing here adds a
  // protocol error the specifications do not define. A person's entry is
  // unchanged: the realm's settings, as before.
  // ---------------------------------------------------------------------------
  /**
   * Applies an application subject's declaration and overrides to an
   * enrollment, and answers the profile, lifetime and certificate cap to
   * issue with.
   *
   * @param family - the enrollment family
   * @param entry - the resolved subject, `{ kind, id }`
   * @param asked - the issue request, for its principal, key source and
   *   whether its profile was the default
   * @param profileId - the profile the request is for
   * @returns `{ ok: true, profile, days, cap }`, or a refusal
   */
  applicationRules(family, entry, asked, profileId) {
    const { log, config, applications } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.applicationRules(). family=" + family);
    const realmDays = Number(config.value(family +
                                          '.certificateLifetimeDays'));
    const realmCap = Number(config.value(
      'pki.enrollmentMaxCertificatesPerEntry'));
    const plain = { ok: true, profile: profileId, days: realmDays,
                    cap: realmCap };
    if (!entry || entry.kind !== 'application') {
      log.debug("Leaving CertEnrollment.applicationRules(). Not an " +
                "application.");
      return plain;
    }
    const id = String(entry.id);
    // 1. The declaration.
    const gate = require('./issuance_gate');
    const declared = gate.check({
      application: id,
      presentsClientId: false, kind: gate.ISSUANCE.CERTIFICATE,
      protocolFamilies: [family], rolesWaived: true, deviceDeferred: true,
      subject: { kind: 'application', name: id, authenticated: true },
      claims: null
    });
    if (!declared.allowed) {
      log.debug("Leaving CertEnrollment.applicationRules(). Not declared.");
      return self.refuse('STS-ENROLL-0094', 403, 'The application "' + id +
        '" is not declared for ' + FAMILY_LABELS[family] + ', so no ' +
        'certificate is issued to it over that protocol here.');
    }
    const view = applications.get(id);
    const fields = (view && view.fields) || {};
    const listOf = function (value) {
      log.debug("Entering listOf().");
      log.debug("Leaving listOf().");
      return [].concat(value == null ? [] : value).map(String)
        .map(function (one) { return one.trim(); }).filter(Boolean);
    };
    // 2. The profile.
    const allowed = self.allowedProfiles(family, entry);
    let profile = String(profileId || '');
    const ownDefault = String(fields[family + 'DefaultProfile'] || '').trim();
    if (asked && asked.profileDefaulted && ownDefault &&
        allowed.indexOf(ownDefault) >= 0) {
      profile = ownDefault;
    }
    const own = listOf(fields[family + 'AllowedProfiles']);
    if (own.length && own.indexOf(profile) < 0) {
      log.debug("Leaving CertEnrollment.applicationRules(). Profile not " +
                "allowed for the application.");
      return self.refuse('STS-ENROLL-0095', 403, 'The "' + profile +
        '" profile is not one the application "' + id + '" may be issued ' +
        'over ' + FAMILY_LABELS[family] + ' (' + family +
        'AllowedProfiles: ' + own.join(', ') + ').');
    }
    // 3. EST's authentication, where the application authenticated itself:
    // its own switch, where it set one, decides; the realm's otherwise.
    const principal = (asked && asked.principal) || {};
    const isSelf = principal.kind === 'application' &&
      String(principal.id) === id;
    if (family === 'est' && isSelf) {
      const byCertificate = !!principal.certificateSerial;
      const refusedBy = byCertificate
        ? (!self.estSwitch('certificateAuthentication', entry)
          ? 'certificate authentication (estCertificateAuthentication)' : '')
        : (!self.estSwitch('basicAuthentication', entry)
          ? 'its client id and secret (estBasicAuthentication)' : '');
      if (refusedBy) {
        log.debug("Leaving CertEnrollment.applicationRules(). EST " +
                  "authentication turned off for the application.");
        return self.refuse('STS-ENROLL-0096', 403, 'EST does not accept ' +
          refusedBy + ' for the application "' + id + '".');
      }
    }
    if (family === 'est' && asked && asked.keySource === 'server' &&
        !self.estSwitch('serverKeyGeneration', entry)) {
      log.debug("Leaving CertEnrollment.applicationRules(). Server key " +
                "generation turned off for the application.");
      return self.refuse('STS-ENROLL-0096', 403, 'EST /serverkeygen is not ' +
        'offered to the application "' + id + '" (estServerKeyGeneration).');
    }
    // 4. The lifetime and the cap: its own value, where it set one.
    const ownOr = function (realmValue, attribute) {
      log.debug("Entering ownOr().");
      const mine = Number(String(fields[attribute] || '').trim());
      log.debug("Leaving ownOr().");
      return Number.isFinite(mine) && mine > 0 ? mine : realmValue;
    };
    log.debug("Leaving CertEnrollment.applicationRules().");
    return { ok: true, profile: profile,
             days: ownOr(realmDays, family + 'CertificateLifetimeDays'),
             cap: ownOr(realmCap, 'enrollMaxCertificates') };
  }

  // ONE OF EST'S THREE SWITCHES, FOR AN ENTRY (rcbj, 2026-10-01): an
  // application's own `est<Name>` where it set one, the realm's
  // `est.<name>` otherwise. A person is the realm's.
  /**
   * Answers whether one of EST's switches is on for an entry: the
   * application's own value where it set one, the realm's otherwise.
   *
   * @param name - `basicAuthentication`, `certificateAuthentication` or
   *   `serverKeyGeneration`
   * @param entry - `{ kind, id }`, or nothing for the realm's value
   * @returns true when the switch is on
   */
  estSwitch(name, entry?) {
    const { log, config, applications } = this.deps;
    log.debug("Entering CertEnrollment.estSwitch(). name=" + name);
    const realmValue = config.value('est.' + name) !== false;
    if (!entry || entry.kind !== 'application') {
      log.debug("Leaving CertEnrollment.estSwitch(). The realm's.");
      return realmValue;
    }
    const view = applications.get(String(entry.id));
    const attribute = 'est' + name.charAt(0).toUpperCase() + name.slice(1);
    const raw = String(view && view.fields && view.fields[attribute] || '')
      .trim().toUpperCase();
    log.debug("Leaving CertEnrollment.estSwitch(). raw=" + raw);
    return raw === 'TRUE' ? true : (raw === 'FALSE' ? false : realmValue);
  }

  // ---------------------------------------------------------------------------
  // PKCS#10.
  //
  // **THE PROOF OF POSSESSION IS VERIFIED, WHICH IS MORE THAN THIS SERVICE HAS
  // DONE WITH A CSR BEFORE.** SPIFFE's `signCsr()` reads only the SPKI, and
  // says so, because SPIRE's own server does the same. An enrollment protocol
  // is different: the CSR is the ONLY thing binding the key to the request, and
  // an unverified one lets somebody enroll a public key they do not hold — then
  // present somebody else's certificate as their own. So the signature is
  // checked with the request's own key, for every algorithm `x509.js`
  // can make: RSA and ECDSA through pkijs, Ed25519 through Web Crypto
  // (pkijs cannot read an Ed25519 SPKI), and the post-quantum and composite
  // families through `x509.verifyBytes()`.
  //
  // A KEY-ENCAPSULATION key cannot sign, so it cannot make that proof at all —
  // RFC 9935 section 7 says the same — and is refused unless the caller says
  // the CSR is only a TEMPLATE (EST /serverkeygen, where the key is this
  // service's).
  // ---------------------------------------------------------------------------
  /**
   * Wraps DER bytes as PEM.
   *
   * @param der - the bytes
   * @param label - the PEM label; `CERTIFICATE` when omitted
   * @returns the PEM
   */
  derToPem(der, label?) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.derToPem().");
    log.debug("Leaving CertEnrollment.derToPem().");
    return '-----BEGIN ' + label + '-----\n' +
      Buffer.from(der).toString('base64').replace(/(.{64})/g, '$1\n')
        .replace(/\n$/, '') +
      '\n-----END ' + label + '-----\n';
  }

  asArrayBuffer(bytes) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.asArrayBuffer().");
    const buf = Buffer.from(bytes);
    log.debug("Leaving CertEnrollment.asArrayBuffer().");
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  }

  /**
   * Whether an ASN.1 value is a SEQUENCE with nothing in it, the value
   * ykman gives an extensionRequest that requests nothing (#2290).
   *
   * @param value - an asn1js value, or anything
   * @returns true for an empty SEQUENCE only
   */
  emptySequence(value) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.emptySequence().");
    const empty = !!value && value instanceof asn1js.Sequence &&
      Array.isArray(value.valueBlock.value) &&
      value.valueBlock.value.length === 0;
    log.debug("Leaving CertEnrollment.emptySequence(). " + empty);
    return empty;
  }

  stringOfAsn1(value) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.stringOfAsn1().");
    if (!value || !value.valueBlock) {
      log.debug("Leaving CertEnrollment.stringOfAsn1().");
      return '';
    }
    log.debug("Leaving CertEnrollment.stringOfAsn1().");
    return String(value.valueBlock.value !== undefined
      ? value.valueBlock.value : '');
  }

  /**
   * Parses a PKCS #10 request and checks its proof of possession with the
   * request's own key.
   *
   * A key-encapsulation key is refused unless the request is only a template.
   *
   * @param bytes - the DER request
   * @param options - `template`, for a request whose key this service will
   *   generate
   * @returns a promise of `ok`, the DER, the public key, its algorithm and
   *   kind, and the subject and names requested; or a refusal
   */
  async parseCsr(bytes, options?) {
    const { asn1js, pkijs, log, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.parseCsr().");
    const opts = options || {};
    const der = Buffer.from(bytes || []);
    if (!der.length) {
      log.debug("Leaving CertEnrollment.parseCsr(). Empty.");
      return self.refuse('STS-ENROLL-0030', 400, 'The certificate request is ' +
                         'empty.');
    }
    let csr = null;
    try {
      const asn1 = asn1js.fromBER(self.asArrayBuffer(der));
      if (asn1.offset === -1 || asn1.offset !== der.length) {
        throw new Error('not one complete DER value');
      }
      csr = new pkijs.CertificationRequest({ schema: asn1.result });
    } catch (e) {
      log.debug("Caught in CertEnrollment.parseCsr(): " +
                ((e && e.message) || e));
      log.debug("Leaving CertEnrollment.parseCsr(). Unreadable.");
      return self.refuse('STS-ENROLL-0030', 400, 'The certificate request is ' +
                         'not a readable PKCS#10 CertificationRequest.');
    }
    let spkiPem = '';
    let desc = null;
    try {
      spkiPem = self.derToPem(
        csr.subjectPublicKeyInfo.toSchema().toBER(false), 'PUBLIC KEY');
      desc = await stsCrypto.describePublicKeyPem(spkiPem);
    } catch (e) {
      log.debug("Caught in CertEnrollment.parseCsr(): " +
                ((e && e.message) || e));
      desc = null;
    }
    if (!desc) {
      log.debug("Leaving CertEnrollment.parseCsr(). Unsupported key.");
      return self.refuse('STS-ENROLL-0031', 400, 'The public key in the ' +
                         'request is not one this certificate authority can ' +
                         'certify.');
    }
    // THE STRICTER OF 2048 AND keys.peerRsaMinBits (#3486). ACME, EST and
    // SCEP all read a request through here. 2048 is the absolute floor
    // (NIST SP 800-131A Rev. 2 disallows less); the peer floor is what
    // issue() already refuses under (STS-ENROLL-0099), and a request under
    // it is refused here so it is not accepted and then refused later.
    // Development's peer floor is 2048, so the check is unchanged there.
    // The message names the effective floor. The elliptic curves and the
    // post-quantum families are already held to their lists by
    // describePublicKeyPem() above.
    const rsaFloor = Math.max(MIN_RSA_BITS, Math.floor(Number(
      this.deps.config.value('keys.peerRsaMinBits')) || 0));
    if (desc.kind === 'rsa' && Number(desc.bits || 0) < rsaFloor) {
      log.debug("Leaving CertEnrollment.parseCsr(). A short RSA key.");
      return self.refuse('STS-ENROLL-0031', 400, 'The request carries a ' +
                         Number(desc.bits || 0) + '-bit RSA key, and this ' +
                         'certificate authority certifies an RSA key of at ' +
                         'least ' + rsaFloor + ' bits.');
    }
    const kem = desc.kind === 'pqc' && desc.use && desc.use !== 'sig';
    if (kem && !opts.template) {
      log.debug("Leaving CertEnrollment.parseCsr(). A KEM key.");
      return self.refuse('STS-ENROLL-0032', 400, 'The request carries a ' +
                         String(desc.pqc || 'key-encapsulation') + ' key, ' +
                         'which cannot sign and so cannot prove possession ' +
                         '(RFC 9935 section 7). Ask EST /serverkeygen for ' +
                         'one instead.');
    }
    if (!kem) {
      const proven = await self.proofOfPossession(csr, spkiPem, desc);
      if (!proven) {
        log.debug("Leaving CertEnrollment.parseCsr(). The signature does not " +
                  "verify.");
        return self.refuse('STS-ENROLL-0033', 400, 'The certificate ' +
                           'request\'s signature does not verify with the ' +
                           'public key it carries, so it does not prove ' +
                           'possession of that key.');
      }
    }
    const out = {
      ok: true,
      der: der,
      publicKeyPem: spkiPem,
      keyAlg: self.keyAlgName(desc),
      keyKind: desc.kind,
      subject: '',
      commonName: '',
      challengePassword: '',
      // The TYPE of every attribute the request carries, and nothing of their
      // values (2026-09-13, for EST). RFC 7030 section 4.4.1.2 lets a
      // /serverkeygen template ask for the private key to be encrypted by
      // naming a DecryptKeyIdentifier or AsymmetricDecryptKeyIdentifier
      // attribute, and a server that does not do that MUST refuse the request
      // rather than hand the key back in the clear. Only the types are needed
      // to decide, and exposing them here keeps EST from reading the CSR
      // itself.
      attributeTypes: [],
      // THE KEY ATTESTATION (#164 phase 2): the DER of each
      // id-aa-attestation value (draft-ietf-lamps-csr-attestation section
      // 4.3 — at most one attribute with exactly one value, which the
      // device profile holds it to), read by `device_attestation.ts`.
      attestations: [],
      requested: { uris: [], dns: [], ips: [], emails: [], upns: [] }
    };
    try {
      out.subject = csr.subject.typesAndValues.map(function (tv) {
        return tv.type + '=' + self.stringOfAsn1(tv.value);
      }).join(',');
      csr.subject.typesAndValues.forEach(function (tv) {
        if (tv.type === '2.5.4.3' && !out.commonName) {
          out.commonName = self.stringOfAsn1(tv.value);
        }
      });
      (csr.attributes || []).forEach(function (attribute) {
        out.attributeTypes.push(String(attribute.type));
        if (attribute.type === '1.2.840.113549.1.9.16.2.59') {
          (attribute.values || []).forEach(function (value) {
            out.attestations.push(Buffer.from(value.toBER(false)));
          });
        }
        if (attribute.type === '1.2.840.113549.1.9.7') {
          out.challengePassword =
            self.stringOfAsn1((attribute.values || [])[0]);
        }
        if (attribute.type === '1.2.840.113549.1.9.14') {
          // AN EMPTY extensionRequest REQUESTS NOTHING (#2290). RFC 5280's
          // Extensions is SIZE (1..MAX), but ykman's `piv certificates
          // request` writes the attribute with an empty SEQUENCE, and
          // OpenSSL reads it without complaint. pkijs throws on it, which
          // refused the whole request here as unreadable
          // (STS-ENROLL-0034). A value that is not a SEQUENCE still reaches
          // pkijs and is still refused.
          const first = (attribute.values || [])[0];
          if (self.emptySequence(first)) {
            return;
          }
          const extensions = new pkijs.Extensions({ schema: first });
          (extensions.extensions || []).forEach(function (extension) {
            if (extension.extnID !== '2.5.29.17') {
              return;
            }
            const alt = extension.parsedValue ||
              new pkijs.AltName({ schema: asn1js.fromBER(
                extension.extnValue.valueBlock.valueHexView.slice().buffer)
                .result });
            (alt.altNames || []).forEach(function (name) {
              self.readGeneralName(name, out.requested);
            });
          });
        }
      });
    } catch (e) {
      log.debug("Caught in CertEnrollment.parseCsr(): " +
                ((e && e.message) || e));
      log.debug("Leaving CertEnrollment.parseCsr(). Unreadable attributes.");
      return self.refuse('STS-ENROLL-0034', 400, 'The certificate request\'s ' +
                         'subject or requested extensions could not be read.');
    }
    log.debug("Leaving CertEnrollment.parseCsr(). key=" + out.keyAlg);
    return out;
  }

  // ---------------------------------------------------------------------------
  // THE REALM'S RSA FLOOR, BY PROFILE (#2602, rcbj 2026-12-10).
  //
  // parseCsr()'s 2048 is this authority's floor for anything it certifies;
  // this is the REALM's, read per request in the ambient realm, and a request
  // under it is refused (STS-ENROLL-0099) rather than certified into a
  // certificate the realm itself would refuse. Every enrolled certificate is
  // presented back to this realm — at a sign-in for the clientAuth, PIV and
  // smart-card profiles, at an EST re-enrollment or a SCEP renewal for all of
  // them — where `certificateKeyStrengthProblem()` holds its key to
  // keys.peerRsaMinBits in every mode, so that is every profile's floor.
  // `XML_SIGNING_PROFILES` is where a profile whose certificate signs an XML
  // message this realm verifies would take saml.xmlSignatureMinRsaBits as
  // well, the stricter binding: none does today, since WS-Trust takes only
  // #521's message-signing certificates and a stored one
  // (`tls_client_certificates.js`, #2595), never an enrolled certificate.
  // ---------------------------------------------------------------------------
  /**
   * The RSA floor a certificate under this profile is held to in the ambient
   * realm: the strictest of the floors its uses meet.
   *
   * @param profile - the profile id
   * @returns `{ name, bits }`, the setting that binds and its value
   */
  rsaFloorFor(profile) {
    const { log, config } = this.deps;
    log.debug("Entering CertEnrollment.rsaFloorFor(). " + profile);
    let floor = { name: 'keys.peerRsaMinBits',
                  bits: Math.max(MIN_RSA_BITS, Math.floor(Number(
                    config.value('keys.peerRsaMinBits')) || 0)) };
    if (XML_SIGNING_PROFILES.indexOf(String(profile || '')) >= 0) {
      const xml = Math.floor(Number(
        config.value('saml.xmlSignatureMinRsaBits')) || 0);
      if (xml > floor.bits) {
        floor = { name: 'saml.xmlSignatureMinRsaBits', bits: xml };
      }
    }
    log.debug("Leaving CertEnrollment.rsaFloorFor(). " + floor.bits);
    return floor;
  }

  /**
   * The refusal for an RSA key under the profile's floor, or null.
   *
   * @param profile - the profile id
   * @param keyAlg - the key, as `keyAlgName()` names it
   * @returns a refusal (STS-ENROLL-0099, 400), or null
   */
  rsaFloorRefusal(profile, keyAlg) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.rsaFloorRefusal(). " + keyAlg);
    const rsa = /^rsa-(\d+)$/.exec(String(keyAlg || ''));
    if (!rsa) {
      log.debug("Leaving CertEnrollment.rsaFloorRefusal(). Not RSA.");
      return null;
    }
    const floor = this.rsaFloorFor(profile);
    if (Number(rsa[1]) >= floor.bits) {
      log.debug("Leaving CertEnrollment.rsaFloorRefusal(). At the floor.");
      return null;
    }
    log.debug("Leaving CertEnrollment.rsaFloorRefusal(). Under it.");
    return this.refuse('STS-ENROLL-0099', HttpStatus.BAD_REQUEST,
                       'The request carries a ' +
      rsa[1] + '-bit RSA key, and this realm refuses an RSA key under ' +
      floor.bits + ' bits (' + floor.name + ') wherever a ' +
      String(profile) + ' certificate is used, so it does not certify one. ' +
      'Send a request for an RSA key of at least ' + floor.bits +
      ' bits or an elliptic-curve key.');
  }

  /**
   * The key algorithm a server-generated key takes for this profile: the one
   * asked for, raised to the smallest RSA size the profile's floor admits
   * when it names a smaller RSA key.
   *
   * @param profile - the profile id
   * @param keyAlg - the algorithm asked for, or the family's default
   * @returns an algorithm id `generateCertificateKeyPair()` generates
   */
  admittedKeyAlg(profile, keyAlg) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CertEnrollment.admittedKeyAlg(). " + keyAlg);
    const rsa = /^rsa-(\d+)$/.exec(String(keyAlg || ''));
    const floor = this.rsaFloorFor(profile);
    if (!rsa || Number(rsa[1]) >= floor.bits) {
      log.debug("Leaving CertEnrollment.admittedKeyAlg(). As asked.");
      return String(keyAlg);
    }
    const larger = (stsCrypto.certificateKeyAlgorithmIds() || [])
      .map(function (id) {
        return /^rsa-(\d+)$/.exec(String(id));
      })
      .filter(function (one) {
        return one && Number(one[1]) >= floor.bits;
      })
      .sort(function (a, b) {
        return Number(a[1]) - Number(b[1]);
      });
    const chosen = larger.length ? larger[0][0] : 'ec-p256';
    log.debug("Leaving CertEnrollment.admittedKeyAlg(). Raised to " +
              chosen + ".");
    return chosen;
  }

  // A key described by `describePublicPem()` in the vocabulary /admin/pki and
  // `keyMaterial.KEY_ALGS` use — `rsa-2048`, `ec-p256`, `ed25519`, `ml-dsa-44`.
  /**
   * Names a key in the vocabulary `/admin/pki` uses, such as `rsa-2048`,
   * `ec-p256`, `ed25519` or `ml-dsa-44`.
   *
   * @param desc - the key as `describePublicPem()` described it
   * @returns the name
   */
  keyAlgName(desc) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.keyAlgName().");
    if (desc.id) {
      log.debug("Leaving CertEnrollment.keyAlgName(). Named.");
      return String(desc.id);
    }
    if (desc.kind === 'rsa') {
      log.debug("Leaving CertEnrollment.keyAlgName(). RSA.");
      return 'rsa-' + (desc.bits || 2048);
    }
    if (desc.kind === 'ec') {
      log.debug("Leaving CertEnrollment.keyAlgName(). EC.");
      return 'ec-' +
        String(desc.curve || 'P-256').replace('-', '').toLowerCase();
    }
    log.debug("Leaving CertEnrollment.keyAlgName().");
    return desc.kind === 'okp' ? String(desc.name || 'Ed25519').toLowerCase()
                               : String(desc.kind);
  }

  readGeneralName(name, requested) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.readGeneralName(). type=" +
              (name && name.type));
    if (!name) {
      log.debug("Leaving CertEnrollment.readGeneralName().");
      return;
    }
    switch (name.type) {
      case 1:
        requested.emails.push(String(name.value));
        break;
      case 2:
        requested.dns.push(String(name.value));
        break;
      case 6:
        requested.uris.push(String(name.value));
        break;
      case 7: {
        const raw = Buffer.from(name.value.valueBlock.valueHexView);
        requested.ips.push(self.ipText(raw));
        break;
      }
      case 0: {
        const other = name.value || {};
        const id = other.type || (other.valueBlock && other.valueBlock.value &&
          other.valueBlock.value[0] && other.valueBlock.value[0].valueBlock &&
          other.valueBlock.value[0].valueBlock.toString());
        const inner = other.value ||
          (other.valueBlock && other.valueBlock.value &&
           other.valueBlock.value[1]);
        if (String(id) === UPN_OID) {
          const text = inner && inner.valueBlock && inner.valueBlock.value &&
            inner.valueBlock.value[0]
            ? self.stringOfAsn1(inner.valueBlock.value[0])
            : self.stringOfAsn1(inner);
          requested.upns.push(text);
        } else {
          // An otherName this authority does not issue. Recorded as a URI the
          // entry can never own, so it refuses the request by name.
          requested.uris.push('otherName:' + String(id || 'unknown'));
        }
        break;
      }
      default:
        requested.uris.push('generalName:' + String(name.type));
        break;
    }
    log.debug("Leaving CertEnrollment.readGeneralName().");
  }

  ipText(raw) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.ipText().");
    if (raw.length === 4) {
      log.debug("Leaving CertEnrollment.ipText(). IPv4.");
      return Array.from(raw).join('.');
    }
    if (raw.length === 16) {
      const groups = [];
      for (let i = 0; i < 16; i += 2) {
        groups.push(raw.readUInt16BE(i).toString(16));
      }
      log.debug("Leaving CertEnrollment.ipText(). IPv6.");
      return self.normalHostName(
        groups.join(':').replace(/(^|:)0(:0)+(:|$)/, '::'));
    }
    log.debug("Leaving CertEnrollment.ipText(). Neither.");
    return 'invalid-address';
  }

  async proofOfPossession(csr, spkiPem, desc) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.proofOfPossession(). kind=" + desc.kind);
    try {
      const ok = await pki.csrProofOfPossession(csr, spkiPem, desc);
      log.debug("Leaving CertEnrollment.proofOfPossession(). " + ok);
      return ok;
    } catch (e) {
      log.debug("Caught in CertEnrollment.proofOfPossession(): " +
                ((e && e.message) || e));
      log.debug("Leaving CertEnrollment.proofOfPossession(). Threw, so not " +
                "proven.");
      return false;
    }
  }

  // ---------------------------------------------------------------------------
  // WHICH ENTRY A REQUEST IS FOR.
  //
  // A urn:sts: subjectAltName names it exactly. With none, a principal is
  // asking for itself — except that an ADMINISTRATOR with no URN may name a
  // person or application by the request's common name, which is what an EST
  // client configured with a subject and nothing else sends. More than one URN
  // naming different entries is refused: one certificate maps to one entry.
  // ---------------------------------------------------------------------------
  /**
   * Decides which entry a request is for: the one its `urn:sts:` subjectAltName
   * names, else the principal itself, or for an administrator the entry its
   * common name names.
   *
   * @param requested - the names the request asked for
   * @param commonName - the request's common name
   * @param principal - the authenticated principal
   * @returns `ok`, the target and how it was found; or a refusal
   */
  targetFromRequest(requested, commonName, principal) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.targetFromRequest().");
    const named = [];
    const asked = (requested && requested.uris) || [];
    for (let i = 0; i < asked.length; i++) {
      const notOne = self.serviceAccountUriRefusal(asked[i]);
      if (notOne) {
        log.debug("Leaving CertEnrollment.targetFromRequest(). Not a " +
                  "service account.");
        return notOne;
      }
    }
    asked.forEach(function (uri) {
      const entry = self.entryFromUri(uri);
      if (entry && !named.some(function (one) {
        return self.sameEntry(one, entry);
      })) {
        named.push(entry);
      }
    });
    if (named.length > 1) {
      log.debug("Leaving CertEnrollment.targetFromRequest(). Several.");
      return self.refuse('STS-ENROLL-0022', 400, 'The request names ' +
                         named.length + ' different entries. One certificate ' +
                         'maps to one person or application.');
    }
    if (named.length === 1) {
      log.debug("Leaving CertEnrollment.targetFromRequest(). Named by URN.");
      return { ok: true, target: named[0], by: 'urn' };
    }
    if (principal && principal.admin && commonName &&
        !(principal.kind === 'person' && commonName === principal.id)) {
      const person = self.resolveEntry('person', commonName);
      if (person.ok) {
        log.debug("Leaving CertEnrollment.targetFromRequest(). A person by " +
                  "CN.");
        return { ok: true, target: person.entry, by: 'common-name' };
      }
      const application = self.resolveEntry('application', commonName);
      if (application.ok) {
        log.debug("Leaving CertEnrollment.targetFromRequest(). An " +
                  "application by CN.");
        return { ok: true, target: application.entry, by: 'common-name' };
      }
    }
    if (principal && principal.hasEntry === false) {
      log.debug("Leaving CertEnrollment.targetFromRequest(). An " +
                "administrator named nobody.");
      return self.refuse('STS-ENROLL-0023', 400, 'An administrator with no ' +
                         'entry of their own in this realm must name the ' +
                         'entry the certificate is for, in a urn:sts:person: ' +
                         'or urn:sts:application: subjectAltName or as the ' +
                         'common name.');
    }
    log.debug("Leaving CertEnrollment.targetFromRequest(). Self.");
    return { ok: true,
             target: principal ? { kind: principal.kind, id: principal.id }
                               : null,
             by: 'principal' };
  }

  // ---------------------------------------------------------------------------
  // WHAT GOES IN THE CERTIFICATE.
  //
  // Built from the entry. Every name the request asked for must be OWNED by the
  // entry or the request is refused — silently dropping a name would issue a
  // certificate that does not do what its requester configured, and they would
  // find out at a TLS handshake a week later.
  // ---------------------------------------------------------------------------
  /**
   * Builds the names that go in the certificate from the entry; every name
   * requested must be owned by the entry.
   *
   * @param resolved - the entry as `resolveEntry()` answered
   * @param profileId - the profile
   * @param requested - the names the request asked for
   * @returns `ok` and the names, or a refusal naming the one not owned
   */
  namesFor(resolved, profileId, requested) {
    const { net, log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.namesFor(). profile=" + profileId);
    const entry = resolved.entry;
    const want = requested || {};
    const names = [{ kind: 'uri', value: self.entryUri(entry) }];
    const seen = {};
    const add = function (kind, value) {
      const key = kind + ':' + value;
      if (!seen[key]) {
        seen[key] = true;
        names.push({ kind: kind, value: value });
      }
    };
    seen['uri:' + self.entryUri(entry)] = true;
    const uris = want.uris || [];
    for (let i = 0; i < uris.length; i++) {
      // Either spelling of the entry's own name (#1827); the leaf carries
      // the entry's name as it is now, which is the first name above.
      const notOne = self.serviceAccountUriRefusal(uris[i]);
      if (notOne) {
        log.debug("Leaving CertEnrollment.namesFor(). Not a service " +
                  "account.");
        return notOne;
      }
      if (!self.namesEntry(uris[i], entry)) {
        log.debug("Leaving CertEnrollment.namesFor(). A foreign URI.");
        return self.refuse('STS-ENROLL-0050', 403, 'The request asks for the ' +
                           'name "' + String(uris[i]).slice(0, 200) + '", ' +
                           'which the ' + self.entryLabel(entry) + ' does ' +
                           'not own. Only its own urn:sts: name may be ' +
                           'requested.');
      }
    }
    let hosts = 0;
    const dns = want.dns || [];
    for (let i = 0; i < dns.length; i++) {
      const host = self.normalHostName(dns[i]);
      if (!host || net.isIP(host) || resolved.hostNames.indexOf(host) < 0) {
        log.debug("Leaving CertEnrollment.namesFor(). An unregistered host " +
                  "name.");
        return self.refuse('STS-ENROLL-0051', 403, 'The host name "' +
                           String(dns[i]).slice(0, 253) + '" is not ' +
                           'registered on the ' + self.entryLabel(entry) +
                           '. A host name is issued only when an ' +
                           'administrator has registered it on the entry; ' +
                           'this service never proves control of a name by ' +
                           'dialling it.');
      }
      add('dns', host);
      hosts++;
    }
    const ips = want.ips || [];
    for (let i = 0; i < ips.length; i++) {
      const address = self.normalHostName(ips[i]);
      if (!net.isIP(address) || resolved.hostNames.indexOf(address) < 0) {
        log.debug("Leaving CertEnrollment.namesFor(). An unregistered " +
                  "address.");
        return self.refuse('STS-ENROLL-0051', 403, 'The address "' +
                           String(ips[i]).slice(0, 64) + '" is not ' +
                           'registered on the ' + self.entryLabel(entry) + '.');
      }
      add('ip', address);
      hosts++;
    }
    const emails = want.emails || [];
    for (let i = 0; i < emails.length; i++) {
      if (!resolved.mail ||
          String(emails[i]).toLowerCase() !== resolved.mail.toLowerCase()) {
        log.debug("Leaving CertEnrollment.namesFor(). An address the entry " +
                  "does not hold.");
        return self.refuse('STS-ENROLL-0052', 403, 'The email address "' +
                           String(emails[i]).slice(0, 254) + '" is not the ' +
                           'mail attribute of the ' + self.entryLabel(entry) +
                           '.');
      }
      add('email', resolved.mail);
    }
    const upns = want.upns || [];
    for (let i = 0; i < upns.length; i++) {
      const owned = [resolved.upn, resolved.mail].filter(function (one) {
        return !!one;
      }).map(function (one) { return one.toLowerCase(); });
      if (owned.indexOf(String(upns[i]).toLowerCase()) < 0) {
        log.debug("Leaving CertEnrollment.namesFor(). A UPN the entry does " +
                  "not hold.");
        return self.refuse('STS-ENROLL-0053', 403, 'The user principal name "' +
                           String(upns[i]).slice(0, 254) + '" is neither the ' +
                           'userPrincipalName nor the mail of the ' +
                           self.entryLabel(entry) + '.');
      }
      add('upn', String(upns[i]));
    }
    if ((profileId === 'tls-server' || profileId === 'tls-server-client') &&
        !hosts) {
      log.debug("Leaving CertEnrollment.namesFor(). A server certificate " +
                "naming no host.");
      return self.refuse('STS-ENROLL-0054', 400,
                         'A ' + profileId + ' certificate names at least ' +
                         'one host, and the request names none. ' +
                         (resolved.hostNames.length
                           ? 'The ' + self.entryLabel(entry) + ' has ' +
                             resolved.hostNames.length + ' registered.'
                           : 'The ' + self.entryLabel(entry) +
                             ' has none registered.'));
    }
    if (profileId === 'email' && !emails.length) {
      if (!resolved.mail) {
        log.debug("Leaving CertEnrollment.namesFor(). S/MIME with no mail.");
        return self.refuse('STS-ENROLL-0055', 400, 'An S/MIME certificate ' +
                           'carries the holder\'s email address, and the ' +
                           self.entryLabel(entry) + ' has no mail attribute.');
      }
      add('email', resolved.mail);
    }
    // THE PIV SLOT PROFILES (#1955 P2): a person's only, since a PIV card
    // is somebody's; the S/MIME two carry the mail as `email` does, and
    // piv-auth the Kerberos principal (RFC 4556 section 3.2.2's
    // id-pkinit-san) and the UPN where the entry records one.
    if (pivAttestation.isPivProfile(profileId) && entry.kind !== 'person') {
      log.debug("Leaving CertEnrollment.namesFor(). A PIV profile for an " +
                "application.");
      return self.refuse('STS-ENROLL-0056', 400, 'A ' + profileId +
                         ' certificate is a PIV card holder\'s, and the ' +
                         self.entryLabel(entry) + ' is not a person.');
    }
    if ((profileId === 'piv-sign' || profileId === 'piv-key-management') &&
        !emails.length) {
      if (!resolved.mail) {
        log.debug("Leaving CertEnrollment.namesFor(). A PIV S/MIME slot " +
                  "with no mail.");
        return self.refuse('STS-ENROLL-0055', 400, 'A ' + profileId +
                           ' certificate carries the holder\'s email ' +
                           'address, and the ' + self.entryLabel(entry) +
                           ' has no mail attribute.');
      }
      add('email', resolved.mail);
    }
    if (profileId === 'piv-auth') {
      if (!upns.length && resolved.upn) {
        add('upn', resolved.upn);
      }
      const san = self.pkinitSanFor(entry);
      if (san) {
        names.push(san);
      }
    }
    if (profileId === 'smartcard-logon' && !upns.length) {
      const upn = resolved.upn || resolved.mail;
      if (!upn) {
        log.debug("Leaving CertEnrollment.namesFor(). Smartcard logon with " +
                  "no UPN.");
        return self.refuse('STS-ENROLL-0056', 400, 'A smartcard logon ' +
                           'certificate carries a user principal name, and ' +
                           'the ' + self.entryLabel(entry) + ' has neither ' +
                           'userPrincipalName nor mail.');
      }
      add('upn', upn);
    }
    log.debug("Leaving CertEnrollment.namesFor(). " + names.length + " " +
              "name(s).");
    return { ok: true, names: names };
  }

  // A person's id-pkinit-san (RFC 4556 section 3.2.2): their Kerberos
  // principal `<username>@<REALM>` as a KRB5PrincipalName, the encoding the
  // KDC's own certificate uses (`krb5_pkinit_codec`), both reached lazily: a
  // Kerberos module is never required at this module's load. Null where the
  // realm has no Kerberos realm to name, and the certificate goes without
  // one — the KDC binds an enrolled certificate by its register row first.
  /**
   * The id-pkinit-san a person's piv-auth certificate carries.
   *
   * @param entry - the person's entry
   * @returns the otherName general name, or null
   */
  pkinitSanFor(entry) {
    const { log, realms } = this.deps;
    log.debug("Entering CertEnrollment.pkinitSanFor().");
    let out = null;
    try {
      const realm = String(require('../kerberos/krb5_principals')
        .kerberosRealmOf(realms.currentId()).kerberosRealm || '');
      if (realm) {
        const der = require('../kerberos/krb5_pkinit_codec')
          .encKrb5PrincipalName(realm, { type: 1, name: [String(entry.id)] });
        out = { kind: 'otherName', oid: '1.3.6.1.5.2.2',
                value: Buffer.from(der).toString('base64'),
                label: 'krb5:' + String(entry.id) + '@' + realm };
      }
    } catch (e) {
      log.debug("Caught in CertEnrollment.pkinitSanFor(): " +
                ((e && e.message) || e));
      out = null;
    }
    log.debug("Leaving CertEnrollment.pkinitSanFor(). " +
              (out ? 'One.' : 'None.'));
    return out;
  }

  /**
   * Returns the organisation and country certificates in this realm are issued
   * under.
   *
   * @returns the organisation and country
   */
  organisationOf() {
    const { log, config, pki, realms } = this.deps;
    log.debug("Entering CertEnrollment.organisationOf().");
    let row = null;
    try {
      row = pki.rawRowFor(realms.currentId());
    } catch (e) {
      log.debug("Caught in CertEnrollment.organisationOf(): " +
                ((e && e.message) || e));
      row = null;
    }
    log.debug("Leaving CertEnrollment.organisationOf().");
    return {
      organisation: String((row && row.organisation) ||
                           config.value('pki.organisation') || 'iya-sts'),
      country: String((row && row.country) || '')
    };
  }

  // ---------------------------------------------------------------------------
  // THE RECORDS ON AN ENTRY.
  // ---------------------------------------------------------------------------
  parseJsonValues(values) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.parseJsonValues().");
    const out = [];
    (values || []).forEach(function (value) {
      try {
        const parsed = JSON.parse(String(value));
        if (parsed && typeof parsed === 'object') {
          out.push(parsed);
        }
      } catch (e) {
        log.debug("Caught in CertEnrollment.parseJsonValues(): " +
                  ((e && e.message) || e));
        // A value somebody wrote over LDAP by hand that is not a record. It is
        // left on the entry and not read, rather than failing every reader.
      }
    });
    log.debug("Leaving CertEnrollment.parseJsonValues(). " + out.length + " " +
              "record(s).");
    return out;
  }

  /**
   * One of `ATTRIBUTES`' values on a resolved entry, through the concept the
   * entry is (#1390): a person's are on Credential, an application's on
   * Application, under the same field names. The secret is asked for by
   * name and only that one, because this module reads each of them for
   * itself, and a concept with nothing named keeps none.
   *
   * @param resolved - what `resolveEntry()` answered
   * @param key - the `ATTRIBUTES` key
   * @returns the values, empty when the entry holds none
   */
  heldValues(resolved, key) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.heldValues(). key=" + key);
    const field = CONCEPT_FIELDS[key];
    const options = { secrets: [field] };
    const concept: any = resolved.entry.kind === 'person'
      ? Classes.Credential.fromEntry(resolved.attributes, options)
      : Classes.Application.fromEntry(resolved.attributes, options);
    log.debug("Leaving CertEnrollment.heldValues().");
    return concept[field] || [];
  }

  readAttribute(entry, key) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.readAttribute(). key=" + key);
    const resolved = self.resolveEntry(entry.kind, entry.id);
    if (!resolved.ok) {
      log.debug("Leaving CertEnrollment.readAttribute(). No entry.");
      return null;
    }
    log.debug("Leaving CertEnrollment.readAttribute().");
    return self.heldValues(resolved, key);
  }

  writeAttribute(entry, key, values) {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.writeAttribute(). key=" + key);
    if (!self.directory) {
      log.debug("Leaving CertEnrollment.writeAttribute(). No directory.");
      return false;
    }
    let written = false;
    try {
      written = self.directory.write(entry.kind, entry.id,
                                     ATTRIBUTES[entry.kind][key], values);
    } catch (e) {
      log.error(errorCodes.tag('STS-ENROLL-0041') + 'enrollment: could not ' +
                'write ' + ATTRIBUTES[entry.kind][key] + ' on the ' +
                self.entryLabel(entry) + ': ' + ((e && e.message) || e));
      written = false;
    }
    log.debug("Leaving CertEnrollment.writeAttribute(). written=" + written);
    return !!written;
  }

  sealText(plain, label?, tier?) {
    const { log, keystore } = this.deps;
    log.debug("Entering CertEnrollment.sealText().");
    if (!keystore.persists()) {
      log.debug("Leaving CertEnrollment.sealText(). Nothing outlives the " +
                "process to seal for.");
      return { ok: true, value: String(plain) };
    }
    let sealed = null;
    try {
      // `tier` 'cell' for a PERSON's material (#98): sealed under their home
      // cell's key where there is one; an application's is configuration
      // every cell holds, under the service key.
      sealed = keystore.seal(String(plain), label, tier);
    } catch (e) {
      log.debug("Caught in CertEnrollment.sealText(): " +
                ((e && e.message) || e));
      sealed = null;
    }
    if (!sealed) {
      log.debug("Leaving CertEnrollment.sealText(). Could not seal.");
      return { ok: false };
    }
    log.debug("Leaving CertEnrollment.sealText().");
    return { ok: true, value: sealed };
  }

  // AN ESCROWED KEY (#1955 P2, D7), sealed under the key-encryption key in
  // every mode, under its own data-key class so `/admin/encryption` counts
  // escrowed keys apart; `null` from the keystore is a refusal, never plain.
  sealEscrow(plain) {
    const { log, keystore } = this.deps;
    log.debug("Entering CertEnrollment.sealEscrow().");
    let sealed = null;
    try {
      sealed = keystore.seal(String(plain), 'piv-escrow-key', 'cell');
    } catch (e) {
      log.debug("Caught in CertEnrollment.sealEscrow(): " +
                ((e && e.message) || e));
      sealed = null;
    }
    log.debug("Leaving CertEnrollment.sealEscrow(). " +
              (sealed ? 'Sealed.' : 'Not sealed.'));
    return sealed ? { ok: true, value: sealed } : { ok: false };
  }

  openText(value, label?) {
    const { log, keystore } = this.deps;
    log.debug("Entering CertEnrollment.openText().");
    const text = String(value || '');
    if (!require('./crypto').isEncryptedWithKek(text)) {
      log.debug("Leaving CertEnrollment.openText(). Not sealed.");
      return text;
    }
    let opened = null;
    try {
      opened = keystore.open(text, label);
    } catch (e) {
      log.debug("Caught in CertEnrollment.openText(): " +
                ((e && e.message) || e));
      opened = null;
    }
    log.debug("Leaving CertEnrollment.openText().");
    return opened === null || opened === undefined ? null : String(opened);
  }

  /**
   * Normalises a certificate serial to lower-case hex.
   *
   * @param serial - the serial
   * @returns the hex
   */
  normalSerial(serial) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.normalSerial().");
    log.debug("Leaving CertEnrollment.normalSerial().");
    return String(serial || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase()
      .replace(/^0+(?=.)/, '');
  }

  publicRecord(one) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.publicRecord().");
    const out = Object.assign({}, one);
    delete out.privateKeyPem;
    out.expired = new Date(out.notAfter).getTime() < Date.now();
    out.status = out.revoked ? 'revoked' : (out.expired ? 'expired' : 'valid');
    log.debug("Leaving CertEnrollment.publicRecord().");
    return out;
  }

  // The certificates on an entry, newest first, with no key material.
  /**
   * Lists the certificates on an entry, newest first, with no key material.
   *
   * @param entry - the entry's `kind` and `id`
   * @returns the certificate records
   */
  enrolledOf(entry) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.enrolledOf().");
    const values = self.readAttribute(entry, 'certificate');
    if (!values) {
      log.debug("Leaving CertEnrollment.enrolledOf(). No entry.");
      return [];
    }
    log.debug("Leaving CertEnrollment.enrolledOf().");
    return self.enrolledFrom(values).sort(function (a, b) {
      return String(b.issuedAt).localeCompare(String(a.issuedAt));
    });
  }

  // ---------------------------------------------------------------------------
  // THE RECORDS OUT OF VALUES ALREADY READ, optionally of ONE FAMILY — and
  // the family is decided BEFORE the parse (#352, 2026-09-29).
  //
  // Each value is one JSON record carrying a PEM, a subject, names and a
  // `family`; the SCEP page wanted SCEP's and parsed EST's and ACME's to find
  // out they were not. `ofFamily()` below reads the family off the TEXT, and a
  // value that cannot be of the family asked for is never parsed.
  // ---------------------------------------------------------------------------
  enrolledFrom(values, family?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.enrolledFrom(). family=" + family);
    const wanted = family ? (values || []).filter(function (value) {
      return self.mayBeOfFamily(value, family);
    }) : (values || []);
    const out = self.parseJsonValues(wanted).filter(function (one) {
      return !family || one.family === family;
    }).map(function (one) {
      return self.publicRecord(one);
    });
    log.debug("Leaving CertEnrollment.enrolledFrom(). " + out.length + ".");
    return out;
  }

  // Can this stored value be a record of `family`? **FALSE ONLY WHEN IT
  // CANNOT**, so the answer after the parse is exactly the answer without
  // this test. JSON can spell a key or a string in two ways: literally, or
  // with `\u` escapes. Without a `\u` anywhere in the value, a record whose
  // `family` is `scep` must contain `"family"`, optional whitespace, a colon,
  // optional whitespace and `"scep"` literally — so the absence of that is
  // proof. With one, the value is parsed, whatever it holds. A family is one
  // of three fixed words, so it needs no escaping inside the expression; a
  // name that is not a plain word is not tested and the value is parsed.
  // Hot path for a realm's enrolled certificates: one test per stored value,
  // so no Entering/Leaving pair — two log lines per value would be most of
  // the listing's log.
  mayBeOfFamily(value, family) {
    const text = String(value);
    const word = String(family);
    if (!/^[a-z0-9-]+$/.test(word) || text.indexOf('\\u') >= 0) {
      return true;
    }
    return new RegExp('"family"\\s*:\\s*"' + word + '"').test(text);
  }

  // ---------------------------------------------------------------------------
  // THE SUBJECT'S NAMING ATTRIBUTES, from the entry and the names it owns.
  //
  // **A CERTIFICATE THAT NAMES A HOST HAS THAT HOST AS ITS COMMON NAME, AND
  // THE ENTRY'S IDENTIFIER AS ITS UID (#207, #208, 2026-09-24).** Until then
  // every certificate was `CN=<entry id>`, and a server certificate for
  // `www.example.test` said `CN=alice`. certbot and lego both read a
  // certificate's names back as its CN plus its dNSNames when they renew —
  // so every renewal asked for an order naming `alice`, a host nobody
  // registered, and was refused `rejectedIdentifier`: neither client could
  // renew a single certificate this service had issued it. The CA/Browser
  // Forum's rule is the same one (Baseline Requirements 7.1.4.3: a common
  // name, where present, is one of the subjectAltName values).
  //
  // **THE UID IS WHAT KEEPS THE DN NAMING EXACTLY ONE ENTRY.** A host name
  // may be registered on two entries, and a person's subject DN is written
  // to `x509subject`, which `ldap/ldap_server.js`'s `locateEntry()` reads to
  // turn a certificate's DN into an entry. `CN=www.example.test, O=…` alone
  // would name whichever of the two it met first; with `UID=<entry id>` it
  // names the one it was issued to. A certificate naming no host keeps
  // `CN=<entry id>` as before.
  // ---------------------------------------------------------------------------
  subjectFor(entry, names) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.subjectFor().");
    const host = (names || []).filter(function (one) {
      return one.kind === 'dns';
    }).concat((names || []).filter(function (one) {
      return one.kind === 'ip';
    }))[0];
    if (!host) {
      log.debug("Leaving CertEnrollment.subjectFor(). No host.");
      return [{ name: 'CN', value: entry.id }];
    }
    log.debug("Leaving CertEnrollment.subjectFor(). A host.");
    return [{ name: 'CN', value: host.value },
            { name: 'UID', value: entry.id }];
  }

  // ---------------------------------------------------------------------------
  // ISSUE.
  //
  //   spec.family       'acme' | 'est' | 'scep'
  //   spec.profile      one of PROFILE_IDS
  //   spec.principal    from an authenticate*() call, or a console/portal
  //                     principal built by `sessionPrincipal()`
  //   spec.target       { kind, id }
  //   spec.publicKeyPem the subject's key
  //   spec.requested    { uris, dns, ips, emails, upns }
  //   spec.keySource    'client' | 'server'
  //   spec.privateKeyPem only when keySource === 'server'
  //   spec.via          what to call the door on audit rows
  //   spec.replaces     a serial this certificate supersedes (re-enrollment)
  //   spec.attestations the request's id-aa-attestation values (a device's
  //                     TPM statement, or a YubiKey PIV statement, #1955)
  //   spec.pivAttestation the enrolment form's `{ slotPem, attestationPem }`
  //                     (#1955 P2), in place of a statement in the request
  // ---------------------------------------------------------------------------
  /**
   * Issues a certificate: the identity rule, the profile, the names from the
   * entry, issuance by the family's CA, and the record kept on the entry.
   *
   * @param spec - `family`, `profile`, `principal`, `target`, `publicKeyPem`,
   *   `requested`, `keySource`, `privateKeyPem` (for a server key), `via` and
   *   `replaces`
   * @returns a promise of `ok` and the issued certificate, or a refusal
   *   (audited)
   */
  async issue(spec?) {
    const { stsCrypto, log, helpers, audit, config, errorCodes, pki,
            realms } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.issue().");
    const asked = spec || {};
    const family = String(asked.family || '');
    if (!self.isFamily(family)) {
      log.debug("Leaving CertEnrollment.issue(). Unknown family.");
      return self.refuse('STS-ENROLL-0004', 500, 'Not an enrollment family: ' +
                         family);
    }
    // A REALM BEING REMOVED ISSUES NOTHING NEW (#262), in any family or
    // profile and in both modes — asked before the device door, which is the
    // other way in. 503: the refusal is about the realm, not the request.
    const retiring = realms.retiringRefusal();
    if (retiring) {
      log.info(errorCodes.tag('STS-CORE-0121') + 'enrollment: a ' +
               FAMILY_LABELS[family] + ' certificate was refused. ' +
               retiring.why);
      log.debug("Leaving CertEnrollment.issue(). The realm is being removed.");
      return self.refuse('STS-CORE-0121', 503, retiring.why);
    }
    // THE DEVICE PROFILE is its own door (#164 phase 2): its holder is a
    // device entry, not a person or an application. See `issueForDevice()`.
    if (String(asked.profile || '') === DEVICE_PROFILE) {
      log.debug("Leaving CertEnrollment.issue(). A device certificate.");
      // Under the lock of the key and of the device it names: the look for
      // the key, the certificate and the key's row are one act.
      const named = ((asked.requested || {}).uris || []).map(String)
        .filter(function (uri) {
          return uri.indexOf(DEVICE_URN_PREFIX) === 0;
        })[0];
      let thumbprint = '';
      try {
        thumbprint = self.spkiThumbprintOf(asked.publicKeyPem);
      } catch (e) {
        log.debug("Caught in CertEnrollment.issue(): " +
                  ((e && e.message) || e));
      }
      return self.deps.devices.underLock({
        device: named ? named.slice(DEVICE_URN_PREFIX.length) : '',
        thumbprints: thumbprint ? [thumbprint] : []
      }, function () {
        return self.issueForDevice(asked);
      });
    }
    const auditRefusal = function (refusal) {
      audit.record({
        category: 'protocol', action: 'enrollment.issue.refused',
        protocol: FAMILY_LABELS[family], outcome: 'failure',
        errorCode: errorCodes.codeOf(refusal) || 'STS-ENROLL-0004',
        actor: asked.principal ? String(asked.principal.id) : '',
        target: asked.target ? self.entryUri(asked.target) : '',
        summary: 'a certificate was not issued over ' + FAMILY_LABELS[family] +
                 ': ' + String((refusal.errors || [])[0] || '').slice(0, 300),
        detail: { profile: String(asked.profile || ''),
                  via: String(asked.via || family) }
      });
      return refusal;
    };
    // Asked of the TARGET, so an application's own list is the one in force
    // for it (rcbj, 2026-10-01: its settings override the realm's).
    // A request that named no profile asks for the default IN FORCE FOR THE
    // TARGET — an application's own, where it set one — before the check, or
    // a realm default outside the application's own list would be refused.
    const askedProfile = asked.profileDefaulted
      ? self.defaultProfile(family, asked.target) : asked.profile;
    const profile = self.checkProfile(family, askedProfile, asked.target);
    if (!profile.ok) {
      log.debug("Leaving CertEnrollment.issue(). Profile refused.");
      return auditRefusal(profile);
    }
    const target = asked.target;
    const resolved = self.resolveEntry(target && target.kind,
                                       target && target.id);
    if (!resolved.ok) {
      log.debug("Leaving CertEnrollment.issue(). No entry.");
      return auditRefusal(resolved);
    }
    const allowed = self.authorizeTarget(asked.principal, resolved.entry);
    if (!allowed.ok) {
      log.debug("Leaving CertEnrollment.issue(). Not authorized.");
      return auditRefusal(allowed);
    }
    // AN APPLICATION'S OWN RULES (2026-10-01): its protocol declaration,
    // its profile, lifetime and certificate-cap overrides, and EST's
    // authentication overrides. See applicationRules().
    const rules = self.applicationRules(family, resolved.entry, asked,
                                        profile.profile);
    if (!rules.ok) {
      log.debug("Leaving CertEnrollment.issue(). The application's rules " +
                "refused it.");
      return auditRefusal(rules);
    }
    profile.profile = rules.profile;
    // EST /serverkeygen for an entry that is NOT an application: the realm's
    // switch, asked here because the protocol lets an administrator past its
    // early check when the target may be an application whose own switch
    // turns it on (an application's is asked in applicationRules()).
    if (family === 'est' && asked.keySource === 'server' &&
        resolved.entry.kind !== 'application' &&
        !self.estSwitch('serverKeyGeneration')) {
      log.debug("Leaving CertEnrollment.issue(). Server keys are off.");
      return auditRefusal(self.refuse('STS-EST-0005', 501, 'Server-side ' +
        'key generation is turned off for EST in this realm ' +
        '(est.serverKeyGeneration).'));
    }
    // A PIV-KEY-MANAGEMENT KEY THIS SERVICE GENERATES IS AN ESCROWED ONE
    // (#1955 P2, D7), and only that: off by default, and refused before
    // anything is issued where there is no key-encryption key to seal it
    // under — an escrowed key is never kept in plain, whatever the mode.
    const escrow = profile.profile === 'piv-key-management' &&
      asked.keySource === 'server';
    if (escrow && config.value('piv.keyEscrow') !== true) {
      log.debug("Leaving CertEnrollment.issue(). Escrow is off.");
      return auditRefusal(self.refuse('STS-PIV-0021', 501, 'A ' +
        'piv-key-management key generated by this service is an escrowed ' +
        'key, and this realm does not escrow them (piv.keyEscrow). ' +
        'Generate the key on the card and send its request instead.'));
    }
    if (escrow && !this.deps.keystore.sealed()) {
      log.debug("Leaving CertEnrollment.issue(). Nothing to seal under.");
      return auditRefusal(self.refuse('STS-PIV-0020', 503, 'An escrowed ' +
        'key is kept sealed under the key-encryption key, and none is held ' +
        'here, so no key was generated for escrow.'));
    }
    const names = self.namesFor(resolved, profile.profile, asked.requested);
    if (!names.ok) {
      log.debug("Leaving CertEnrollment.issue(). A name was refused.");
      return auditRefusal(names);
    }
    // UNDER THE REALM'S RSA FLOOR FOR THE PROFILE (#2602): refused rather
    // than certified into a certificate this realm would refuse.
    const underFloor = self.rsaFloorRefusal(profile.profile, asked.keyAlg);
    if (underFloor) {
      log.debug("Leaving CertEnrollment.issue(). Under the RSA floor.");
      return auditRefusal(underFloor);
    }
    // THE PIV ATTESTATION (#1955 P2, `piv_attestation.ts`): read from the
    // request or the form, verified against the request's key, the realm's
    // anchors and its PIN and touch policy. One that does not verify is a
    // refusal; none is `facts: null`, refused only where the realm requires
    // one for a PIV profile.
    const piv = await pivAttestation.evidenceForRequest({
      profile: profile.profile, attestations: asked.attestations,
      pivAttestation: asked.pivAttestation || null,
      publicKeyPem: asked.publicKeyPem, keySource: asked.keySource });
    if (!piv.ok) {
      log.debug("Leaving CertEnrollment.issue(). The PIV attestation " +
                "refused it.");
      return auditRefusal(piv);
    }
    // A DEVICE OR KEY REPORTED LOST OR STOLEN (#3147), before anything is
    // issued: by the request's key, and by the device a PIV attestation
    // names.
    const blocks = require('./device_blocks');
    const refusedDevice = blocks.refusalFor({
      vendor: piv.facts ? 'yubico' : '',
      serial: piv.facts ? String(piv.facts.serial || '') : '',
      keys: asked.keySource === 'server' ? []
        : blocks.DeviceBlocks.spkiKeys(asked.publicKeyPem) });
    if (refusedDevice) {
      log.debug("Leaving CertEnrollment.issue(). A blocked device.");
      return auditRefusal(refusedDevice);
    }
    // Or one that is another person's (#3168).
    const tokens = require('./hardware_tokens');
    const device = { username: resolved.entry.id, vendor: 'yubico',
      serial: piv.facts && resolved.entry.kind === 'person'
        ? String(piv.facts.serial || '') : '' };
    const others = await tokens.sharedRefusalFor(device);
    if (others) {
      log.debug("Leaving CertEnrollment.issue(). Another person's device.");
      return auditRefusal(others);
    }
    const nowMs = Date.now();
    const existing = self.parseJsonValues(
      self.heldValues(resolved, 'certificate'));
    const live = existing.filter(function (one) {
      return new Date(one.notAfter).getTime() > nowMs;
    });
    const cap = rules.cap;
    const replacing = asked.replaces ? self.normalSerial(asked.replaces) : '';
    const counted = live.filter(function (one) {
      return self.normalSerial(one.serialHex) !== replacing;
    });
    // **A RENEWAL MUST BE ABLE TO SUPERSEDE WHAT IT RENEWS, OR IT IS REFUSED
    // (2026-09-28).** The certificate it replaces is revoked `superseded`
    // once the new one is issued, and that revocation used to be awaited and
    // ignored — so when the issued register had lost the old serial (a
    // single-node lost update of the certificate authority row,
    // `sts_scep_sscep`), the renewal succeeded and the old certificate stayed
    // valid and off the CRL, with nothing said. A renewal that leaves the old
    // certificate standing is the one outcome a renewal must not have, so the
    // old certificate is looked for BEFORE anything is issued, and must be
    // this entry's.
    if (replacing) {
      const old = self.findEnrolled(replacing, undefined);
      if (!old || !self.sameEntry(resolved.entry, old.entry)) {
        log.debug("Leaving CertEnrollment.issue(). The certificate it " +
                  "replaces cannot be superseded.");
        return auditRefusal(self.refuse('STS-ENROLL-0092', 409, 'The ' +
          'certificate this request renews (serial ' + replacing + ') is ' +
          'not recorded as issued to the ' + self.entryLabel(resolved.entry) +
          ' in this realm, so it could not be superseded; no certificate ' +
          'was issued.'));
      }
    }
    if (counted.length >= cap) {
      log.debug("Leaving CertEnrollment.issue(). The entry is full.");
      return auditRefusal(self.refuse('STS-ENROLL-0040', 409, 'The ' +
        self.entryLabel(resolved.entry) + ' already holds ' + counted.length +
        ' unexpired enrolled certificate(s), the most ' +
        'pki.enrollmentMaxCertificatesPerEntry allows. Revoke one first.'));
    }
    const org = self.organisationOf();
    const subject = self.subjectFor(resolved.entry, names.names)
      .concat([{ name: 'O', value: org.organisation }])
      .concat(org.country ? [{ name: 'C', value: org.country }] : []);
    const days = rules.days;
    const issued = await pki.issueEnrolled(realms.currentId(), family, {
      subject: subject,
      publicKeyPem: asked.publicKeyPem,
      profile: profile.profile,
      subjectAltName: names.names,
      days: days,
      identifier: resolved.entry.id,
      subjectKind: resolved.entry.kind,
      holderSubject: resolved.entry.kind === 'person'
        ? helpers.subjectForName(resolved.entry.id) : ''
    });
    if (!issued.ok) {
      log.debug("Leaving CertEnrollment.issue(). The authority refused.");
      return auditRefusal(self.refuse(
        errorCodes.codeOf(issued) || 'STS-ENROLL-0042', 503,
        'The ' + FAMILY_LABELS[family] + ' Issuing CA could not issue: ' +
        String((issued.errors || [])[0] || 'unknown reason')));
    }
    let thumbprint = '';
    let subjectDn = '';
    try {
      const cert = stsCrypto.parseCertificate(issued.certificatePem);
      thumbprint = cert.fingerprint256.replace(/:/g, '').toLowerCase();
      subjectDn = helpers.dnRfc4514(cert.subject);
    } catch (e) {
      log.debug("Caught in CertEnrollment.issue(): " + ((e && e.message) || e));
    }
    const record = {
      serialHex: self.normalSerial(issued.serialHex),
      family: family,
      profile: profile.profile,
      subject: subjectDn || String(issued.subject || ''),
      names: names.names.map(function (one) {
        return one.label || one.kind + ':' + one.value;
      }),
      thumbprint: thumbprint,
      keyAlg: String(asked.keyAlg || ''),
      notBefore: issued.notBefore,
      notAfter: issued.notAfter,
      issuedAt: new Date(nowMs).toISOString(),
      requestedBy: asked.principal
        ? { kind: asked.principal.kind, id: String(asked.principal.id),
            admin: !!asked.principal.admin }
        : null,
      via: String(asked.via || family),
      // `attested-hardware` for a key a verified PIV attestation covers
      // (#1955 P2): the design's evidence on the register row, which
      // `attestation` below carries in full.
      keySource: asked.keySource === 'server' ? 'server'
        : (piv.facts ? 'attested-hardware' : 'client'),
      replaces: replacing || null,
      certificatePem: issued.certificatePem,
      chainPem: (issued.issuerChainPem || []).slice()
    };
    if (piv.facts) {
      record['attestation'] = piv.facts;
    }
    if (escrow) {
      // An escrowed key is NOT hardware-bound, and says so (D7).
      record['escrowed'] = true;
    }
    // The private key FIRST, for `person_assertions.write()`'s reason: a
    // certificate on the entry with no key behind it, when this service made
    // the key, is a credential that was issued and lost.
    const kind = resolved.entry.kind;
    if (record.keySource === 'server') {
      // An escrowed key is sealed whatever the mode (above), never kept in
      // plain as `sealText()` does where nothing is persisted.
      const sealed = escrow
        ? self.sealEscrow(asked.privateKeyPem)
        : self.sealText(asked.privateKeyPem, kind === 'person'
          ? 'person-private-key' : 'application-private-key',
          kind === 'person' ? 'cell' : '');
      if (!sealed.ok) {
        log.debug("Leaving CertEnrollment.issue(). The key could not be " +
                  "sealed.");
        return auditRefusal(self.refuse('STS-ENROLL-0043', 503, 'The ' +
                                        'generated private key could not be ' +
                                        'sealed for storage, so the ' +
                                        'certificate was not recorded.'));
      }
      const keys = self.heldValues(resolved, 'privateKey')
        .filter(function (one) {
          return String(one).indexOf(record.serialHex + ':') !== 0;
        }).concat([record.serialHex + ':' + sealed.value]);
      if (!self.writeAttribute(resolved.entry, 'privateKey', keys)) {
        log.debug("Leaving CertEnrollment.issue(). The key was not written.");
        return auditRefusal(self.refuse('STS-ENROLL-0041', 503, 'The ' +
                                        'generated private key could not be ' +
                                        'written onto the ' +
                                        self.entryLabel(resolved.entry) + '.'));
      }
    }
    const kept = existing.filter(function (one) {
      return new Date(one.notAfter).getTime() > nowMs ||
             one.revoked;
    }).map(function (one) {
      return JSON.stringify(one);
    }).concat([JSON.stringify(record)]);
    if (!self.writeAttribute(resolved.entry, 'certificate', kept)) {
      log.debug("Leaving CertEnrollment.issue(). The certificate was not " +
                "written.");
      return auditRefusal(self.refuse('STS-ENROLL-0041', 503, 'The ' +
                                      'certificate was issued but could not ' +
                                      'be written onto the ' +
                                      self.entryLabel(resolved.entry) + '.'));
    }
    // A person's subject DN goes into x509subject as well, which is the
    // attribute every certificate-to-entry lookup here already reads.
    if (kind === 'person' && subjectDn && self.directory) {
      const subjects = Classes.PersonRecord.fromEntry(resolved.attributes)
        .x509subject || [];
      if (subjects.indexOf(subjectDn) < 0) {
        try {
          self.directory.write('person', resolved.entry.id, 'x509subject',
                               subjects.concat([subjectDn]));
        } catch (e) {
          log.debug("Caught in CertEnrollment.issue(): " +
                    ((e && e.message) || e));
        }
      }
    }
    audit.record({
      category: 'protocol', action: 'enrollment.issue',
      protocol: FAMILY_LABELS[family], outcome: 'success',
      actor: asked.principal ? String(asked.principal.id) : '',
      target: self.entryUri(resolved.entry),
      summary: 'a ' + profile.profile + ' certificate was issued over ' +
               FAMILY_LABELS[family] + ' for the ' +
               self.entryLabel(resolved.entry) +
               (allowed.admin ? ' by an administrator' : ''),
      detail: { serialHex: record.serialHex, profile: record.profile,
                keySource: record.keySource, via: record.via,
                notAfter: record.notAfter }
    });
    // THE TOKEN (#1955 P2): a verified PIV attestation records the YubiKey
    // and this certificate on it, a person's only (`namesFor()` refuses a
    // PIV profile for an application; a non-PIV profile's attestation is
    // still the person's key).
    if (piv.facts && kind === 'person') {
      const noted = await tokens.underDevice(device, function () {
        return pivAttestation.recordToken({
          username: resolved.entry.id,
          serialHex: record.serialHex, thumbprint: record.thumbprint,
          family: family,
          profile: record.profile, facts: piv.facts,
          actor: asked.principal ? String(asked.principal.id) : '',
          via: record.via });
      });
      // REPORTED LOST SINCE THE CHECK ABOVE (#3147), or before the block
      // register existed: the certificate is taken back and the request
      // refused.
      const since = blocks.DeviceBlocks.isRefusal(noted) ? noted
        : blocks.refusalFor({ vendor: 'yubico',
                              serial: String(piv.facts.serial || '') });
      if (since) {
        const by = asked.principal ? String(asked.principal.id) : '';
        const known = errorCodes.codeOf(since) === 'STS-HWTOKEN-0018';
        const keys = blocks.DeviceBlocks.certificateKeys(
          issued.certificatePem);
        // ITS KEY IS BLOCKED FIRST where the device is known to be lost, so
        // the sign-in doors refuse it whether or not the revocation works.
        if (known) {
          blocks.block({ reason: 'lost', keys: keys });
        }
        let undone: any = null;
        try {
          undone = await self.revokeEnrolled(record.serialHex,
            // Not a compromise where nobody has said the device is lost.
            known ? 'keyCompromise' : 'cessationOfOperation', by,
            { quiet: true });
        } catch (e) {
          log.debug("Caught in CertEnrollment.issue(): " +
                    ((e && e.message) || e));
          undone = { ok: false, errors: [String((e && e.message) || e)] };
        }
        if (!undone || !undone.ok) {
          if (!known) {
            // Until it is revoked (`revokeEnrolled()` lifts this one) or
            // expires, when its record may be dropped.
            blocks.block({ reason: blocks.DeviceBlocks.UNCHECKED,
                           keys: keys, until: record.notAfter });
          }
          audit.record({
            category: 'protocol', action: 'enrollment.revoke',
            protocol: FAMILY_LABELS[family], outcome: 'failure',
            errorCode: 'STS-HWTOKEN-0023', actor: by,
            target: self.entryUri(resolved.entry),
            summary: 'a certificate refused after it was issued could NOT ' +
                     'be revoked, so it is still valid: ' +
                     String(((undone && undone.errors) || [])[0] ||
                            'no answer').slice(0, 300),
            detail: { serialHex: record.serialHex, family: family }
          });
        }
        log.debug("Leaving CertEnrollment.issue(). Blocked since.");
        return auditRefusal(since);
      }
    }
    // A PERSON's certificate is one of their credentials, and CAEP says so
    // with its issuer and serial (#145); an APPLICATION's is one of its own,
    // said under the application subject (#221 P5).
    if (kind === 'person' || kind === 'application') {
      accountSignals.certificateChanged({
        username: kind === 'person' ? resolved.entry.id : '',
        application: kind === 'application' ? resolved.entry.id : '',
        pem: issued.certificatePem, changeType: 'create',
        friendlyName: profile.profile + ' certificate',
        initiatingEntity: allowed.admin ? 'admin' : 'user',
        via: FAMILY_LABELS[family],
        reasonAdmin: 'A ' + profile.profile + ' certificate was issued to ' +
                     (kind === 'application' ? 'the application ' : '') +
                     resolved.entry.id + ' over ' + FAMILY_LABELS[family] +
                     '.',
        reasonUser: kind === 'application'
          ? 'A certificate was issued to this application.'
          : 'A certificate was issued to you.' });
    }
    if (replacing) {
      const by = asked.principal ? String(asked.principal.id) : '';
      const superseded = await self.revokeEnrolled(replacing, 'superseded',
                                                   by, { quiet: true });
      if (!superseded || superseded.ok === false) {
        // THE CHECK ABOVE PASSED AND THE REVOCATION STILL FAILED — the
        // register moved between the two, or the authority refused. The new
        // certificate is taken back rather than left beside an old one that
        // is still valid, and the request is refused.
        const undone = await self.revokeEnrolled(record.serialHex,
          'cessationOfOperation', by, { quiet: true });
        log.error(errorCodes.tag('STS-ENROLL-0093') + 'cert_enrollment: ' +
                  'the certificate serial ' + replacing + ' could not be ' +
                  'superseded by its renewal ' + record.serialHex + ' (' +
                  String((superseded && superseded.why) || 'no answer') +
                  '); the renewal ' + (undone && undone.ok ? 'was revoked'
                    : 'could NOT be revoked either') + ' and the request ' +
                  'refused.');
        log.debug("Leaving CertEnrollment.issue(). The supersede failed.");
        return auditRefusal(self.refuse('STS-ENROLL-0093', 503, 'The ' +
          'certificate this request renews could not be revoked, so the ' +
          'renewal was taken back; try again.'));
      }
    }
    log.debug("Leaving CertEnrollment.issue(). serial=" + record.serialHex);
    return { ok: true, record: self.publicRecord(record),
             target: resolved.entry, admin: !!allowed.admin };
  }

  // ---------------------------------------------------------------------------
  // THE IDENTITY RULE, FOR A DEVICE (#164 phase 2): the device's owner, or a
  // holder of Admin Write. The owner is read off the device entry, never
  // from the request.
  // ---------------------------------------------------------------------------
  authorizeDevice(principal, device) {
    const { log, devices } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.authorizeDevice().");
    const owner = devices.ownerOf(device.owner) || {};
    if (principal && principal.hasEntry !== false &&
        owner.kind === principal.kind &&
        String(owner.name || '') === String(principal.id || '')) {
      log.debug("Leaving CertEnrollment.authorizeDevice(). The owner.");
      return { ok: true, self: true };
    }
    if (principal && principal.kind === 'person' && principal.admin === true) {
      log.debug("Leaving CertEnrollment.authorizeDevice(). An administrator.");
      return { ok: true, self: false, admin: true };
    }
    log.debug("Leaving CertEnrollment.authorizeDevice(). Refused.");
    return self.refuse('STS-DEVICE-0023', 403, 'A device certificate is ' +
                       'issued to the device\'s owner, or by a holder of ' +
                       'Admin Write, and device ' + device.id + ' is not ' +
                       'the ' + (principal ? self.entryLabel(principal)
                                           : 'requester') + '\'s.');
  }

  // The SHA-256 of a SubjectPublicKeyInfo PEM, base64url — the x509 device
  // key's thumbprint (`crypto.certificateSpkiThumbprint()` over the
  // certificate that will carry this key), asked before anything is issued.
  spkiThumbprintOf(publicKeyPem) {
    const { log, stsCrypto } = this.deps;
    log.debug("Entering CertEnrollment.spkiThumbprintOf().");
    const body = String(publicKeyPem || '').replace(/-----[^-]+-----/g, '')
      .replace(/\s+/g, '');
    log.debug("Leaving CertEnrollment.spkiThumbprintOf().");
    return stsCrypto.digest('sha256', Buffer.from(body, 'base64'),
                            'base64url');
  }

  // ---------------------------------------------------------------------------
  // WAS A TPM STATEMENT MADE NOW (#257)? `attested` is
  // `csrAttestation()`'s answer; `asked` is `issueForDevice()`'s spec, whose
  // `attestationSession.handle` is the EST nonce cookie's (absent over SCEP).
  // Resolves `{ ok, status: 'fresh' | 'unproven' | 'none', detail }`, or the
  // claim store's 503 refusal: a nonce that could not be proved unspent is
  // not believed in either mode.
  // ---------------------------------------------------------------------------
  /**
   * Decides whether a TPM key attestation was made now: its extraData spent
   * as the nonce EST /nonce issued to this principal and cookie.
   *
   * @param family - `est` or `scep`
   * @param asked - `issueForDevice()`'s spec
   * @param attested - `deviceAttestation.csrAttestation()`'s answer
   * @returns a promise of `{ ok, status, detail }` (`status` `fresh`,
   *   `unproven`, or `none` when there is no TPM statement), or a 503
   *   refusal
   */
  async attestationFreshness(family, asked, attested) {
    const { log, loadDeviceEnrolment, errorCodes } = this.deps;
    log.debug("Entering CertEnrollment.attestationFreshness().");
    if (!attested || attested.attestation.format !== 'tcg-tpm2-key' ||
        !Buffer.isBuffer(attested.extraData)) {
      log.debug("Leaving CertEnrollment.attestationFreshness(). None.");
      return { ok: true, status: 'none', detail: '' };
    }
    if (family !== 'est') {
      log.debug("Leaving CertEnrollment.attestationFreshness(). " + family);
      return { ok: true, status: 'unproven', detail: FAMILY_LABELS[family] +
        ' has no nonce operation (draft-ietf-lamps-attestation-freshness ' +
        'defines one for CMP, EST and CMC only), so a TPM statement sent ' +
        'over it cannot be shown to have been made now; enroll over EST ' +
        'after /nonce' };
    }
    const principal = asked.principal || {};
    const spent = await loadDeviceEnrolment().spendAttestationNonce(
      attested.extraData, {
        sessionId: (asked.attestationSession &&
                    asked.attestationSession.handle) || '',
        username: principal.kind && principal.id
          ? String(principal.kind) + ':' + String(principal.id) : '' });
    if (spent.ok) {
      log.debug("Leaving CertEnrollment.attestationFreshness(). Fresh.");
      return { ok: true, status: 'fresh', detail: 'its extraData was the ' +
        'nonce EST /nonce issued to this client, now spent' };
    }
    if (errorCodes.codeOf(spent) === 'STS-DEVICE-0028') {
      log.debug("Leaving CertEnrollment.attestationFreshness(). Store.");
      return Object.assign({ status: HttpStatus.SERVICE_UNAVAILABLE }, spent);
    }
    log.debug("Leaving CertEnrollment.attestationFreshness(). Unproven.");
    return { ok: true, status: 'unproven', detail: 'its extraData is not ' +
      'a live nonce issued to this client: ' +
      String((spent.errors || [])[0] || spent.error || '') };
  }

  // ---------------------------------------------------------------------------
  // A CERTIFICATE FOR A DEVICE (the header's `device` profile). `spec` is
  // `issue()`'s, and `attestations` — the request's id-aa-attestation
  // values — and `attestationSession` — `{ handle }`, EST's nonce cookie
  // (#257), absent over SCEP.
  // ---------------------------------------------------------------------------
  async issueForDevice(spec) {
    const { log, audit, config, errorCodes, pki, realms, mode, devices,
            deviceAttestation, deviceRecognition, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.issueForDevice().");
    const asked = spec || {};
    const family = String(asked.family || '');
    const actor = asked.principal ? String(asked.principal.id) : '';
    const refused = function (refusal) {
      log.debug("Entering refused().");
      audit.record({
        category: 'protocol', action: 'enrollment.issue.refused',
        protocol: FAMILY_LABELS[family], outcome: 'failure',
        errorCode: errorCodes.codeOf(refusal) || 'STS-DEVICE-0023',
        actor: actor, target: '',
        summary: 'a device certificate was not issued over ' +
                 FAMILY_LABELS[family] + ': ' +
                 String((refusal.errors || [])[0] || '').slice(0, 300),
        detail: { profile: DEVICE_PROFILE, via: String(asked.via || family) }
      });
      log.debug("Leaving refused().");
      return refusal;
    };
    const profile = self.checkProfile(family, DEVICE_PROFILE);
    if (!profile.ok) {
      log.debug("Leaving CertEnrollment.issueForDevice(). Profile.");
      return refused(profile);
    }
    const underFloor = self.rsaFloorRefusal(DEVICE_PROFILE, asked.keyAlg);
    if (underFloor) {
      log.debug("Leaving CertEnrollment.issueForDevice(). Under the RSA " +
                "floor.");
      return refused(underFloor);
    }
    if (asked.keySource === 'server') {
      log.debug("Leaving CertEnrollment.issueForDevice(). A server key.");
      return refused(self.refuse('STS-DEVICE-0025', 403, 'A device proves ' +
        'its OWN key: the device profile is not issued over a key this ' +
        'service generated (/serverkeygen).'));
    }
    if (asked.replaces) {
      log.debug("Leaving CertEnrollment.issueForDevice(). A renewal.");
      return refused(self.refuse('STS-DEVICE-0025', 403, 'A device ' +
        'certificate is not re-enrolled: send a simple enrollment for the ' +
        'device profile whose request names the device\'s ' +
        DEVICE_URN_PREFIX + '<id>, over the same key or a new one.'));
    }
    const bundles = asked.attestations || [];
    if (bundles.length > 1) {
      log.debug("Leaving CertEnrollment.issueForDevice(). Two attributes.");
      return refused(self.refuse('STS-DEVICE-0021', 400, 'The request ' +
        'carries ' + bundles.length + ' id-aa-attestation values; ' +
        'draft-ietf-lamps-csr-attestation section 4.3 allows one.'));
    }
    const want = asked.requested || {};
    const deviceIds = (want.uris || []).filter(function (uri) {
      return String(uri).indexOf(DEVICE_URN_PREFIX) === 0;
    }).map(function (uri) {
      return String(uri).slice(DEVICE_URN_PREFIX.length);
    });
    const ownerUris = (want.uris || []).filter(function (uri) {
      return String(uri).indexOf(DEVICE_URN_PREFIX) !== 0;
    });
    const other = (want.dns || []).concat(want.ips || [], want.emails || [],
                                          want.upns || []);
    if (deviceIds.length > 1 || other.length ||
        ownerUris.some(function (uri) {
          return !asked.target || !self.namesEntry(uri, asked.target) ||
                 !!self.serviceAccountUriRefusal(uri);
        })) {
      log.debug("Leaving CertEnrollment.issueForDevice(). Names.");
      return refused(self.refuse('STS-ENROLL-0050', 403, 'A device ' +
        'certificate names one thing, the device\'s own ' +
        DEVICE_URN_PREFIX + '<id>; this request asks for ' +
        (deviceIds.length > 1 ? deviceIds.length + ' devices'
          : 'a name the device does not own') + '.'));
    }
    let device = null;
    let owner = null;
    let admin = false;
    if (deviceIds.length) {
      device = devices.byId(deviceIds[0]);
      if (!device) {
        log.debug("Leaving CertEnrollment.issueForDevice(). No device.");
        return refused(self.refuse('STS-DEVICE-0023', 404, 'There is no ' +
          'device "' + String(deviceIds[0]).slice(0, 64) + '" in this ' +
          'realm.'));
      }
      const allowed = self.authorizeDevice(asked.principal, device);
      if (!allowed.ok) {
        log.debug("Leaving CertEnrollment.issueForDevice(). Not theirs.");
        return refused(allowed);
      }
      admin = !!allowed.admin;
    } else {
      const target = asked.target;
      const resolved = self.resolveEntry(target && target.kind,
                                         target && target.id);
      if (!resolved.ok) {
        log.debug("Leaving CertEnrollment.issueForDevice(). No owner.");
        return refused(resolved);
      }
      const allowed = self.authorizeTarget(asked.principal, resolved.entry);
      if (!allowed.ok) {
        log.debug("Leaving CertEnrollment.issueForDevice(). Not authorized.");
        return refused(allowed);
      }
      owner = resolved.entry;
      admin = !!allowed.admin;
    }
    const attested = await deviceAttestation.csrAttestation({
      bundle: bundles[0] || null, publicKeyPem: asked.publicKeyPem });
    if (!attested.ok) {
      deviceRecognition.noteAttestationRefused('tcg-tpm2-key');
      log.debug("Leaving CertEnrollment.issueForDevice(). Attestation.");
      return refused(errorCodes.mark(Object.assign({ status:
                                                   HttpStatus.BAD_REQUEST },
        attested, { why: attested.error }),
        errorCodes.codeOf(attested) || 'STS-DEVICE-0020'));
    }
    const level = attested.attestation.level;
    if (level !== 'attested' && !mode.acceptsUnattestedDeviceKeys()) {
      deviceRecognition.noteAttestationRefused('unattested');
      log.debug("Leaving CertEnrollment.issueForDevice(). Unattested.");
      return refused(self.refuse('STS-DEVICE-0024', 403, 'This realm ' +
        'certifies a device key only with a TPM key attestation that ' +
        'verified and chained to devices.tpmTrustAnchors: ' +
        attested.attestation.summary));
    }
    const freshness = await self.attestationFreshness(family, asked,
                                                      attested);
    if (!freshness.ok) {
      log.debug("Leaving CertEnrollment.issueForDevice(). Freshness store.");
      return refused(freshness);
    }
    if (freshness.status === 'unproven' &&
        mode.requiresFreshKeyAttestation()) {
      deviceRecognition.noteAttestationRefused('stale');
      log.debug("Leaving CertEnrollment.issueForDevice(). Not fresh.");
      return refused(self.refuse('STS-DEVICE-0050', 403, 'This realm ' +
        'certifies a device key only with a TPM key attestation made for ' +
        'this request, and this one is not shown to be: ' +
        freshness.detail + '.'));
    }
    if (freshness.status !== 'none') {
      attested.attestation.freshness = { status: freshness.status,
                                         detail: freshness.detail };
      attested.attestation.summary = String(attested.attestation.summary) +
        ' Freshness ' + freshness.status.toUpperCase() + ': ' +
        freshness.detail + '.';
    }
    const thumbprint = self.spkiThumbprintOf(asked.publicKeyPem);
    const holder = devices.byKeyThumbprint(thumbprint, 'x509');
    if (holder && (!device || holder.id !== device.id)) {
      log.debug("Leaving CertEnrollment.issueForDevice(). Key taken.");
      return refused(self.refuse('STS-DEVICE-0005', 409, 'That key is ' +
        'already registered to device ' + holder.id + ': a key identifies ' +
        'one device.'));
    }
    let created = false;
    if (!device) {
      const made = devices.create({ owner: owner.id, ownerKind: owner.kind,
        method: family, label: 'enrolled over ' + FAMILY_LABELS[family],
        keys: [] }, actor);
      if (!made.ok) {
        log.debug("Leaving CertEnrollment.issueForDevice(). Not created.");
        return refused(Object.assign({ status: HttpStatus.CONFLICT }, made));
      }
      device = made.device;
      created = true;
    }
    const org = self.organisationOf();
    const issued = await pki.issueEnrolled(realms.currentId(), family, {
      subject: [{ name: 'CN', value: device.id },
                { name: 'O', value: org.organisation }]
        .concat(org.country ? [{ name: 'C', value: org.country }] : []),
      publicKeyPem: asked.publicKeyPem,
      profile: DEVICE_CERTIFICATE_PROFILE,
      subjectAltName: [{ kind: 'uri', value: DEVICE_URN_PREFIX + device.id }],
      days: Number(config.value(family + '.certificateLifetimeDays')),
      identifier: device.id,
      subjectKind: 'device',
      holderSubject: ''
    });
    if (!issued.ok) {
      if (created) {
        // The device this request made, gone again with nothing issued to
        // it: not a removal anybody is told about.
        devices.remove(device.id, undefined, actor, { quiet: true });
      }
      log.debug("Leaving CertEnrollment.issueForDevice(). The authority " +
                "refused.");
      return refused(self.refuse(errorCodes.codeOf(issued) ||
        'STS-ENROLL-0042', 503, 'The ' + FAMILY_LABELS[family] +
        ' Issuing CA could not issue: ' +
        String((issued.errors || [])[0] || 'unknown reason')));
    }
    const renewed = holder ? (holder.keys || []).filter(function (k) {
      return k.kind === 'x509' && k.thumbprint === thumbprint;
    })[0] : null;
    // WHO ACTED, for CAEP's initiating_entity on the credential-change the
    // register sends (#164 phase 4): an administrator, a person (`user`), or
    // an application's own workload (`system`).
    const initiatingEntity = admin ? 'admin'
      : (asked.principal && asked.principal.kind === 'application')
        ? 'system' : 'user';
    if (renewed) {
      devices.removeKey(device.id, renewed.id, actor,
                        { renewal: true, initiatingEntity: initiatingEntity });
    }
    const added = devices.addKey(device.id, {
      kind: 'x509', certificate: issued.certificatePem, proof: family,
      label: FAMILY_LABELS[family] + ' certificate ' +
             self.normalSerial(issued.serialHex),
      attestation: attested.attestation }, actor,
      { renewal: !!renewed, initiatingEntity: initiatingEntity });
    if (!added.ok) {
      log.error(errorCodes.tag('STS-DEVICE-0009') + 'cert_enrollment: a ' +
                'device certificate (serial ' + issued.serialHex + ') was ' +
                'issued for device ' + device.id + ' and could not be ' +
                'recorded on it: ' + String((added.errors || [])[0] || ''));
      return refused(Object.assign({ status: HttpStatus.SERVICE_UNAVAILABLE },
                                   added));
    }
    deviceRecognition.noteEnrolment(family, level,
                                    attested.attestation.format);
    let certThumbprint = '';
    try {
      certThumbprint = stsCrypto.parseCertificate(issued.certificatePem)
        .fingerprint256.replace(/:/g, '').toLowerCase();
    } catch (e) {
      log.debug("Caught in CertEnrollment.issueForDevice(): " +
                ((e && e.message) || e));
    }
    const target = { kind: 'device', id: device.id };
    audit.record({
      category: 'protocol', action: 'enrollment.issue',
      protocol: FAMILY_LABELS[family], outcome: 'success',
      actor: actor, target: self.entryUri(target),
      summary: 'a device certificate was issued over ' +
               FAMILY_LABELS[family] + ' for device ' + device.id +
               (created ? ' (registered by this request)' : '') +
               (admin ? ' by an administrator' : '') + ', ' + level,
      detail: { serialHex: issued.serialHex, profile: DEVICE_PROFILE,
                via: String(asked.via || family), attestation: level,
                format: attested.attestation.format, created: created }
    });
    const record = {
      serialHex: self.normalSerial(issued.serialHex),
      family: family, profile: DEVICE_PROFILE,
      subject: String(issued.subject || ''),
      names: ['uri:' + DEVICE_URN_PREFIX + device.id],
      thumbprint: certThumbprint, keyAlg: String(asked.keyAlg || ''),
      notBefore: issued.notBefore, notAfter: issued.notAfter,
      issuedAt: new Date().toISOString(),
      requestedBy: asked.principal
        ? { kind: asked.principal.kind, id: String(asked.principal.id),
            admin: !!asked.principal.admin } : null,
      via: String(asked.via || family), keySource: 'client', replaces: null,
      certificatePem: issued.certificatePem,
      chainPem: (issued.issuerChainPem || []).slice(),
      device: device.id, attestation: level
    };
    log.debug("Leaving CertEnrollment.issueForDevice(). serial=" +
              record.serialHex);
    return { ok: true, record: self.publicRecord(record), target: target,
             admin: admin, device: device.id, created: created };
  }

  // A key pair generated HERE and certified in one act — EST /serverkeygen and
  // the console's "issue with a server-generated key". The private key is
  // returned ONCE and kept, sealed, on the entry.
  /**
   * Generates a key pair here and certifies it in one act (EST /serverkeygen
   * and the console); the private key is returned once and kept, sealed, on the
   * entry.
   *
   * @param spec - as for `issue()`, with `keyAlg`
   * @returns a promise of the issued certificate with `privateKeyPem`, or a
   *   refusal
   */
  async issueWithServerKey(spec?) {
    const { log, stsCrypto } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.issueWithServerKey().");
    const asked = spec || {};
    const keyAlg = String(asked.keyAlg || 'ec-p256');
    if ((stsCrypto.certificateKeyAlgorithmIds() || []).indexOf(keyAlg) < 0) {
      log.debug("Leaving CertEnrollment.issueWithServerKey(). Unknown " +
                "algorithm.");
      return self.refuse('STS-ENROLL-0035', 400, '"' + keyAlg + '" is not a ' +
                         'key algorithm this service generates. They are ' +
                         stsCrypto.certificateKeyAlgorithmIds().join(', ') +
                         '.');
    }
    let pair = null;
    try {
      pair = await stsCrypto.generateCertificateKeyPair(keyAlg);
    } catch (e) {
      log.debug("Caught in CertEnrollment.issueWithServerKey(): " +
                ((e && e.message) || e));
      pair = null;
    }
    if (!pair) {
      log.debug("Leaving CertEnrollment.issueWithServerKey(). Generation " +
                "failed.");
      return self.refuse('STS-ENROLL-0035', 400, 'A ' + keyAlg + ' key pair ' +
                         'could not be generated.');
    }
    const issued = await self.issue(Object.assign({}, asked, {
      publicKeyPem: pair.publicPem,
      keySource: 'server',
      privateKeyPem: pair.privatePem,
      keyAlg: keyAlg
    }));
    if (!issued.ok) {
      log.debug("Leaving CertEnrollment.issueWithServerKey(). Refused.");
      return issued;
    }
    log.debug("Leaving CertEnrollment.issueWithServerKey().");
    return Object.assign({}, issued, { privateKeyPem: pair.privatePem,
                                       keyAlg: keyAlg });
  }

  // ---------------------------------------------------------------------------
  // FIND AND REVOKE.
  // ---------------------------------------------------------------------------
  /**
   * Finds the entry holding an enrolled certificate by serial.
   *
   * @param serialHex - the serial
   * @param family - the family to look in; every family when omitted
   * @returns the entry, the record and the family, or null
   */
  findEnrolled(serialHex, family) {
    const { log, helpers, pki, realms } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.findEnrolled(). serial=" + serialHex);
    const wanted = self.normalSerial(serialHex);
    if (!wanted) {
      log.debug("Leaving CertEnrollment.findEnrolled(). No serial.");
      return null;
    }
    const families = family ? [String(family)] : FAMILIES;
    for (let f = 0; f < families.length; f++) {
      let issued = [];
      try {
        issued = pki.issuedKeyPairsFor(realms.currentId(), families[f]);
      } catch (e) {
        log.debug("Caught in CertEnrollment.findEnrolled(): " +
                  ((e && e.message) || e));
        issued = [];
      }
      const hit = issued.filter(function (one) {
        return self.normalSerial(one.serialHex) === wanted;
      })[0];
      if (hit && self.isKind(hit.subjectKind)) {
        // THE ENTRY IT WAS ISSUED TO, by its subject where one was recorded, so
        // a rename finds the renamed entry and a name deleted and re-created
        // finds nobody (2026-09-14).
        const renamed = hit.holderSubject
          ? helpers.nameForSubject(hit.holderSubject) : hit.identifier;
        if (!renamed) {
          log.debug("Leaving CertEnrollment.findEnrolled(). Its holder is " +
                    "gone.");
          return null;
        }
        const entry = { kind: hit.subjectKind, id: renamed };
        const record = self.enrolledOf(entry).filter(function (one) {
          return self.normalSerial(one.serialHex) === wanted;
        })[0];
        if (record) {
          log.debug("Leaving CertEnrollment.findEnrolled(). Found.");
          return { entry: entry, record: record, family: families[f] };
        }
      }
    }
    log.debug("Leaving CertEnrollment.findEnrolled(). Not found.");
    return null;
  }

  /**
   * The entries of the ambient realm that store a certificate whose DER has
   * this SHA-256 in `userCertificate` (#1061), through the directory slot.
   *
   * @param sha256 - the digest, hex
   * @returns `[{ kind, id, dn }]`, or null when the directory offers no such
   *   question
   */
  certificateHolders(sha256) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.certificateHolders().");
    const directory = this.directory;
    if (!directory || typeof directory.certificateHolders !== 'function') {
      log.debug("Leaving CertEnrollment.certificateHolders(). No directory.");
      return null;
    }
    const out = directory.certificateHolders(String(sha256 || '')) || [];
    log.debug("Leaving CertEnrollment.certificateHolders(). " + out.length +
              ".");
    return out;
  }

  // -------------------------------------------------------------------------
  // A DEVICE'S CERTIFICATES, REVOKED (#164 phase 4): every x509 key on the
  // device whose certificate THIS service's EST or SCEP Issuing CA issued —
  // `proof` `est` or `scep`, the family whose authority signed it — revoked
  // by that authority for `reason` (an RFC 5280 reason: keyCompromise for a
  // compromised device, cessationOfOperation for one removed, superseded for
  // a re-issue). A certificate an administrator typed in (`proof` `admin`)
  // was issued by somebody else and is not this service's to revoke. The
  // device profile's certificate is kept on the device entry's key rather
  // than on a person's entry, so this — not `revokeEnrolled()`, which finds
  // a certificate by the entry holding it — is the door; it is synchronous
  // because the revocation register is. Answers one row per certificate:
  // `{ serialHex, family, ok, already, why }`.
  // -------------------------------------------------------------------------
  /**
   * Revokes every certificate a device entry holds that this service issued
   * over EST or SCEP.
   *
   * @param device - the device
   * @param reason - the RFC 5280 reason
   * @param by - who revoked them
   * @returns one row per certificate: serial, family, `ok`, `already` and `why`
   */
  revokeDeviceCertificates(device, reason, by?) {
    const { log, audit, realms, loadRevocation } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.revokeDeviceCertificates().");
    const keys = ((device && device.keys) || []).filter(function (key) {
      return key && key.kind === 'x509' && FAMILIES.indexOf(key.proof) >= 0 &&
             key.proof !== 'acme' && key.material && key.material.serial;
    });
    if (!keys.length) {
      log.debug("Leaving CertEnrollment.revokeDeviceCertificates(). None.");
      return [];
    }
    const revocation = loadRevocation();
    const out = keys.map(function (key) {
      const serialHex = self.normalSerial(key.material.serial);
      const done = revocation.revoke(realms.currentId(), key.proof, {
        serialHex: serialHex, reason: reason || 'unspecified',
        subject: String(key.material.subject || ''),
        note: 'issued over ' + FAMILY_LABELS[key.proof] + ' to ' +
              DEVICE_URN_PREFIX + String(device.id) +
              (by ? '; revoked by ' + by : '')
      });
      const ok = !!done && done.ok !== false;
      audit.record({
        category: 'protocol', action: 'enrollment.revoke',
        protocol: FAMILY_LABELS[key.proof],
        outcome: ok ? 'success' : 'failure',
        errorCode: ok ? undefined : 'STS-DEVICE-0032',
        actor: String(by || ''),
        target: DEVICE_URN_PREFIX + String(device.id),
        summary: (ok ? 'a' : 'could not revoke a') + ' device certificate ' +
                 (ok ? 'was revoked' : '') + ' (' + (reason || 'unspecified') +
                 ')',
        detail: { serialHex: serialHex, family: key.proof,
                  already: !!(done && done.already) }
      });
      return { serialHex: serialHex, family: key.proof, ok: ok,
               already: !!(done && done.already),
               why: String((done && (done.why ||
                                     ((done.errors || [])[0]))) || '') };
    });
    log.debug("Leaving CertEnrollment.revokeDeviceCertificates(). " +
              out.length);
    return out.filter(function (row) {
      return row.ok;
    });
  }

  /**
   * Revokes an enrolled certificate by serial.
   *
   * @param serialHex - the serial
   * @param reason - the RFC 5280 reason
   * @param by - who revoked it
   * @param options - `entry` and `family` to hold the revocation to, and
   *   `quiet`
   * @returns a promise of `ok`, the serial, entry, family and reason; or a
   *   refusal
   */
  async revokeEnrolled(serialHex, reason, by?, options?) {
    const { log, audit, errorCodes, realms, loadRevocation } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.revokeEnrolled(). serial=" + serialHex);
    const opts = options || {};
    const found = self.findEnrolled(serialHex, opts.family);
    if (!found) {
      log.debug("Leaving CertEnrollment.revokeEnrolled(). Not found.");
      return self.refuse('STS-ENROLL-0070', 404,
                         'No certificate with that serial was issued over ' +
                         (opts.family ? FAMILY_LABELS[opts.family]
                                      : 'an enrollment protocol') +
                         ' in this realm.');
    }
    if (opts.entry && !self.sameEntry(opts.entry, found.entry)) {
      log.debug("Leaving CertEnrollment.revokeEnrolled(). Not that entry's.");
      return self.refuse('STS-ENROLL-0071', 403, 'That certificate does not ' +
                         'belong to the ' + self.entryLabel(opts.entry) + '.');
    }
    const revocation = loadRevocation();
    const done = revocation.revoke(realms.currentId(), found.family, {
      serialHex: found.record.serialHex,
      reason: reason || 'unspecified',
      subject: found.record.subject,
      note: 'enrolled over ' + FAMILY_LABELS[found.family] + ' for ' +
            self.entryUri(found.entry) + (by ? '; revoked by ' + by : '')
    });
    if (!done || done.ok === false) {
      log.debug("Leaving CertEnrollment.revokeEnrolled(). The CA refused.");
      return self.refuse(errorCodes.codeOf(done) || 'STS-ENROLL-0072', 400,
                         String(((done && done.errors) || [])[0] ||
                                'The revocation was refused.'));
    }
    // ITS KEY MAY BE BLOCKED only because nobody could check its device and
    // this revocation failed then (#3147): done now, so that is lifted.
    try {
      const blocks = require('./device_blocks');
      blocks.releaseUnchecked(blocks.DeviceBlocks.certificateKeys(
        found.record.certificatePem));
    } catch (e) {
      // The certificate is revoked all the same.
      log.error(errorCodes.tag('STS-HWTOKEN-0024') + 'cert_enrollment: ' +
                'the certificate serial ' + found.record.serialHex +
                ' was revoked, and the block on its key could not be ' +
                'lifted: ' + ((e && e.message) || e));
    }
    const values = self.readAttribute(found.entry, 'certificate') || [];
    const at = new Date().toISOString();
    const rewritten = self.parseJsonValues(values).map(function (one) {
      if (self.normalSerial(one.serialHex) ===
            self.normalSerial(found.record.serialHex) &&
          !one.revoked) {
        one.revoked = { at: at, reason: reason || 'unspecified',
                        by: String(by || '') };
      }
      return JSON.stringify(one);
    });
    self.writeAttribute(found.entry, 'certificate', rewritten);
    // Revoked, told to a person's receivers whether or not the audit row is
    // quiet (#145): a certificate superseded by its renewal is still one the
    // person no longer holds, and that act is the system's.
    // An APPLICATION's enrolled certificate is told the same way, under the
    // application subject (#221 P5).
    const holderKind = found.entry ? String(found.entry.kind || '') : '';
    if (holderKind === 'person' || holderKind === 'application') {
      const whose = holderKind === 'application'
        ? { application: String(found.entry.id), username: '' }
        : { username: String(found.entry.id) };
      accountSignals.certificateChanged({ ...whose,
        pem: found.record.certificatePem, changeType: 'revoke',
        friendlyName: String(found.record.profile || '') + ' certificate',
        initiatingEntity: reason === 'superseded' ? 'system'
          : String(by || '') === String(found.entry.id) ? 'user' : 'admin',
        via: FAMILY_LABELS[found.family],
        reasonAdmin: 'A certificate of ' + found.entry.id + ' issued over ' +
                     FAMILY_LABELS[found.family] + ' was revoked (' +
                     (reason || 'unspecified') + ').',
        reasonUser: 'A certificate of yours was revoked.' });
      // REVOKED BECAUSE THE KEY IS KNOWN TO SOMEBODY ELSE (#231): RFC 5280
      // section 5.3.1's `keyCompromise` is a compromise of the credential,
      // which RISC 1.0 section 2.7 says as `credential-compromise` — beside
      // the CAEP `credential-change` above, which says only that it went.
      if (reason === 'keyCompromise') {
        accountSignals.credentialCompromised({ ...whose,
          credentialType: 'x509',
          initiatingEntity: String(by || '') === String(found.entry.id)
            ? 'user' : 'admin',
          via: FAMILY_LABELS[found.family],
          reasonAdmin: 'A certificate of ' + found.entry.id + ' issued over ' +
                       FAMILY_LABELS[found.family] + ' (serial ' +
                       found.record.serialHex + ') was revoked because its ' +
                       'key was compromised.',
          reasonUser: 'A certificate of yours was revoked because its key ' +
                      'may be known to somebody else.' });
      }
    }
    if (!opts.quiet) {
      audit.record({
        category: 'protocol', action: 'enrollment.revoke',
        protocol: FAMILY_LABELS[found.family], outcome: 'success',
        actor: String(by || ''), target: self.entryUri(found.entry),
        summary: 'an enrolled certificate was revoked (' +
                 (reason || 'unspecified') + ')',
        detail: { serialHex: found.record.serialHex, family: found.family }
      });
    }
    log.debug("Leaving CertEnrollment.revokeEnrolled().");
    return { ok: true, serialHex: found.record.serialHex, entry: found.entry,
             family: found.family, reason: reason || 'unspecified' };
  }

  // A server-generated private key held on an entry, opened. For the entry's
  // own holder through the portal and never through a view.
  /**
   * Returns a server-generated private key held on an entry, opened: for the
   * entry's own holder through the portal only.
   *
   * @param entry - the entry
   * @param serialHex - the certificate's serial
   * @param escrowed - true for an escrowed piv-key-management key, which
   *   `sealEscrow()` sealed under its own data-key class
   * @returns the private key PEM, or ''
   */
  serverKeyOf(entry, serialHex, escrowed?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.serverKeyOf().");
    const values = self.readAttribute(entry, 'privateKey') || [];
    const prefix = self.normalSerial(serialHex) + ':';
    const hit = values.filter(function (one) {
      return String(one).indexOf(prefix) === 0;
    })[0];
    log.debug("Leaving CertEnrollment.serverKeyOf().");
    // OPENED AS THE CLASS IT WAS SEALED AS (2026-12-02): the keystore
    // refuses a value read as another class, and an escrowed key is sealed
    // as `piv-escrow-key` (`sealEscrow()`), a served one as the holder's
    // private-key class (`sealText()`).
    return hit
      ? self.openText(String(hit).slice(prefix.length),
                      escrowed ? 'piv-escrow-key'
                        : entry.kind === 'person' ? 'person-private-key'
                          : 'application-private-key')
      : null;
  }

  // ---------------------------------------------------------------------------
  // ESCROWED PIV KEY-MANAGEMENT KEYS (#1955 P2, D7). A piv-key-management key
  // EST /serverkeygen generated while `piv.keyEscrow` was on is kept on the
  // person's entry beside its certificate record (`escrowed: true`), sealed
  // under the key-encryption key (`sealEscrow()`). These two read it back:
  // the list says which certificates have one, never the key; the opening is
  // for the two doors `common/piv_key_escrow.ts` argues — the holder after a
  // fresh sign-in, and an administrator the access-control policy lets
  // recover it — and a revoked certificate's key is still opened, because
  // decrypting old mail after the card is lost is what escrow is for.
  // ---------------------------------------------------------------------------
  /**
   * The escrowed key-management certificates of a person: serial, subject,
   * validity and revocation, never a key.
   *
   * @param username - the person
   * @returns the rows, newest first
   */
  escrowedOf(username) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.escrowedOf().");
    const resolved = self.resolveEntry('person', String(username || ''));
    if (!resolved.ok) {
      log.debug("Leaving CertEnrollment.escrowedOf(). No entry.");
      return [];
    }
    const out = self.parseJsonValues(self.heldValues(resolved, 'certificate'))
      .filter(function (one) {
        return one && one.escrowed === true;
      }).map(function (one) {
        return { serialHex: String(one.serialHex), profile:
                   String(one.profile || ''),
                 subject: String(one.subject || ''),
                 notAfter: String(one.notAfter || ''),
                 issuedAt: String(one.issuedAt || ''),
                 revoked: !!one.revoked };
      }).sort(function (a, b) {
        return b.issuedAt.localeCompare(a.issuedAt);
      });
    log.debug("Leaving CertEnrollment.escrowedOf(). " + out.length);
    return out;
  }

  /**
   * Opens a person's escrowed key-management key, with its certificate.
   *
   * @param username - the person
   * @param serialHex - the certificate's serial
   * @returns `{ ok, privateKeyPem, certificatePem, chainPem, record }`, or a
   *   refusal
   */
  escrowedKeyOf(username, serialHex) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.escrowedKeyOf().");
    const resolved = self.resolveEntry('person', String(username || ''));
    const wanted = self.normalSerial(serialHex);
    const record = resolved.ok ? self.parseJsonValues(
      self.heldValues(resolved, 'certificate')).filter(function (one) {
        return one && one.escrowed === true &&
          self.normalSerial(one.serialHex) === wanted;
      })[0] : null;
    if (!record) {
      log.debug("Leaving CertEnrollment.escrowedKeyOf(). None.");
      return self.refuse('STS-PIV-0022', 404, 'No escrowed ' +
        'piv-key-management key is held for certificate ' +
        String(serialHex || '').slice(0, 64) + ' of ' +
        String(username || '').slice(0, 128) + '.');
    }
    const opened = self.serverKeyOf(resolved.entry, wanted, true);
    if (!opened || !require('./crypto').isEncryptedWithKek(
          String((self.heldValues(resolved, 'privateKey') || [])
            .filter(function (one) {
              return String(one).indexOf(wanted + ':') === 0;
            })[0] || '').slice(wanted.length + 1))) {
      // Not opened, or held in plain — which an escrowed key never is, so a
      // plain value is damage and is not handed out as an escrowed key.
      log.error(errorCodes.tag('STS-PIV-0024') + 'cert_enrollment: the ' +
                'escrowed key of certificate ' + wanted + ' could not be ' +
                'opened.');
      log.debug("Leaving CertEnrollment.escrowedKeyOf(). Not opened.");
      return self.refuse('STS-PIV-0024', 503, 'The escrowed key of ' +
        'certificate ' + wanted + ' could not be opened.');
    }
    log.debug("Leaving CertEnrollment.escrowedKeyOf(). Opened.");
    return { ok: true, privateKeyPem: opened,
             certificatePem: String(record.certificatePem || ''),
             chainPem: (record.chainPem || []).slice(),
             record: { serialHex: wanted, subject: String(record.subject ||
                                                          ''),
                       notAfter: String(record.notAfter || ''),
                       revoked: !!record.revoked } };
  }

  // ---------------------------------------------------------------------------
  // CREDENTIALS BOUND TO AN ENTRY: THE EAB KEY AND THE SCEP CHALLENGE.
  //
  // **THE IDENTIFIER NAMES THE ENTRY**, so neither needs a register of its own
  // and neither needs a scan to find: `eab-p-<base64url(alice)>-<16 hex>`. That
  // prefix is not a secret and knowing it gains nothing — the MAC key or the
  // challenge secret is what authenticates, compared in constant time. A
  // credential is created FOR an entry by somebody entitled to (the person on
  // the portal, an administrator on the console or the API), shown once, and
  // spent once.
  // ---------------------------------------------------------------------------
  //
  // **AND, IN A SERVICE DEPLOYED AS CELLS, THE CELL THAT MINTED IT (#98
  // D10).** The random part carries `cell_locator.ts`'s keyed tag — twelve
  // base64url characters after the sixteen hex digits, nothing a reader can
  // map to a cell — so an ACME newAccount or a SCEP PKCSReq presented at
  // another cell is relayed to the one that minted the credential before
  // anything is verified or spent there. A PERSON's credential is placed by
  // their home instead (the entry the identifier names, through the routing
  // index), which is where it was minted and where it still is if they are
  // ever re-homed; the tag is what places an APPLICATION's, whose entry is
  // the global tier's and whose binding claim (`bindEabOnce()`,
  // `redeemScepChallengeOnce()`) is held in one cell. A single-cell service
  // appends nothing, so its identifiers are what they always were.
  credentialId(prefix, entry) {
    const { stsCrypto, log, cellLocator } = this.deps;
    log.debug("Entering CertEnrollment.credentialId().");
    log.debug("Leaving CertEnrollment.credentialId().");
    return prefix + '-' + (entry.kind === 'person' ? 'p' : 'a') + '-' +
           Buffer.from(entry.id, 'utf8').toString('base64url') + '-' +
           cellLocator.stamp(stsCrypto.randomBytes(8).toString('hex'));
  }

  entryOfCredentialId(prefix, id) {
    const { log, cellLocator } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.entryOfCredentialId().");
    // The random part, and the cell's tag after it when there is one (see
    // `credentialId()`); the tag is `cell_locator.TAG_LENGTH` characters.
    const match = new RegExp('^' + prefix + '-([pa])-([A-Za-z0-9_-]{1,400})-' +
                             '([0-9a-f]{16})(?:[A-Za-z0-9_-]{' +
                             cellLocator.TAG_LENGTH + '})?$')
      .exec(String(id || ''));
    if (!match) {
      log.debug("Leaving CertEnrollment.entryOfCredentialId(). Malformed.");
      return null;
    }
    let decoded = '';
    try {
      decoded = Buffer.from(match[2], 'base64url').toString('utf8');
    } catch (e) {
      log.debug("Caught in CertEnrollment.entryOfCredentialId(): " +
                ((e && e.message) || e));
      decoded = '';
    }
    if (!self.wellFormedId(decoded) ||
        Buffer.from(decoded, 'utf8').toString('base64url') !== match[2]) {
      log.debug("Leaving CertEnrollment.entryOfCredentialId(). Not canonical.");
      return null;
    }
    log.debug("Leaving CertEnrollment.entryOfCredentialId().");
    return { kind: match[1] === 'p' ? 'person' : 'application', id: decoded };
  }

  lifetimeOf(asked, setting) {
    const { log, config } = this.deps;
    log.debug("Entering CertEnrollment.lifetimeOf().");
    const configured = Number(config.value(setting));
    const wanted = Number(asked);
    log.debug("Leaving CertEnrollment.lifetimeOf().");
    return (Number.isInteger(wanted) && wanted >= 60 && wanted <= configured)
      ? wanted : configured;
  }

  liveCredentials(values, nowMs?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.liveCredentials().");
    log.debug("Leaving CertEnrollment.liveCredentials().");
    return self.parseJsonValues(values).filter(function (one) {
      return new Date(one.expiresAt).getTime() > nowMs && !one.usedAt;
    });
  }

  /**
   * Creates an ACME External Account Binding key for an entry.
   *
   * @param spec - `target`, `lifetimeS` and `createdBy`
   * @returns `ok`, the kid, the HMAC key (shown once), the algorithm, the
   *   expiry and the target; or a refusal
   */
  createEab(spec?) {
    const { stsCrypto, log, audit } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.createEab().");
    const asked = spec || {};
    const resolved = self.resolveEntry(asked.target && asked.target.kind,
                                       asked.target && asked.target.id);
    if (!resolved.ok) {
      log.debug("Leaving CertEnrollment.createEab(). No entry.");
      return resolved;
    }
    const nowMs = Date.now();
    const values = self.heldValues(resolved, 'eab');
    // Expired keys are dropped as a new one is made; a key already used to bind
    // an account is kept, because that account's binding is described by it.
    const kept = self.parseJsonValues(values).filter(function (one) {
      return one.boundAccount || new Date(one.expiresAt).getTime() > nowMs;
    });
    if (kept.filter(function (one) { return !one.boundAccount; }).length >=
        MAX_CREDENTIALS_PER_ENTRY) {
      log.debug("Leaving CertEnrollment.createEab(). Too many.");
      return self.refuse('STS-ENROLL-0044', 409, 'The ' +
                         self.entryLabel(resolved.entry) + ' already has ' +
                         MAX_CREDENTIALS_PER_ENTRY + ' unused EAB keys. ' +
                         'Delete one first.');
    }
    if (kept.length >= MAX_EAB_KEYS_KEPT_PER_ENTRY) {
      log.debug("Leaving CertEnrollment.createEab(). Too many kept.");
      return self.refuse('STS-ENROLL-0098', 429, 'The ' +
                         self.entryLabel(resolved.entry) + ' already keeps ' +
                         kept.length + ' EAB keys, bound and unused, and ' +
                         'may keep at most ' + MAX_EAB_KEYS_KEPT_PER_ENTRY +
                         '. Delete one first.');
    }
    const kid = self.credentialId('eab', resolved.entry);
    const hmacKey = stsCrypto.randomBytes(32).toString('base64url');
    const sealed = self.sealText(hmacKey, 'acme-eab-key',
                                 resolved.entry.kind === 'person' ? 'cell'
                                                                  : '');
    if (!sealed.ok) {
      log.debug("Leaving CertEnrollment.createEab(). Could not seal.");
      return self.refuse('STS-ENROLL-0043', 503, 'The EAB key could not be ' +
                         'sealed for storage.');
    }
    const lifetimeS = self.lifetimeOf(asked.lifetimeS, 'acme.eabLifetimeS');
    const record = {
      kid: kid,
      hmacKey: sealed.value,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + lifetimeS * 1000).toISOString(),
      createdBy: String(asked.createdBy || ''),
      boundAccount: null,
      boundAt: null
    };
    if (!self.writeAttribute(resolved.entry, 'eab',
                             kept.concat([record]).map(function (one) {
                               return JSON.stringify(one);
                             }))) {
      log.debug("Leaving CertEnrollment.createEab(). Not written.");
      return self.refuse('STS-ENROLL-0041', 503, 'The EAB key could not be ' +
                         'written onto the ' + self.entryLabel(resolved.entry) +
                         '.');
    }
    audit.record({
      category: 'configuration', action: 'enrollment.eab.create',
      protocol: 'ACME', outcome: 'success', actor: record.createdBy,
      target: self.entryUri(resolved.entry),
      summary: 'an ACME External Account Binding key was created for the ' +
               self.entryLabel(resolved.entry),
      detail: { kid: kid, expiresAt: record.expiresAt }
    });
    self.signalEnrolmentCredential(resolved.entry, 'eab', 'create',
                                   record.createdBy, kid);
    log.debug("Leaving CertEnrollment.createEab().");
    return { ok: true, kid: kid, hmacKey: hmacKey, alg: 'HS256',
             expiresAt: record.expiresAt, target: resolved.entry };
  }

  /**
   * Creates an ACME External Account Binding key under the holder's
   * issuance lock (#2373's follow-up): the 50-key cap is counted and the key
   * written by one door at a time for an entry, on every node, as every
   * other capped credential is (`holder_lock.js`). A second create for the
   * same entry meanwhile is refused STS-PKI-0317 (429).
   *
   * @param spec - as `createEab()`
   * @returns what `createEab()` answers, or the lock's refusal
   */
  async createEabHeld(spec?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.createEabHeld().");
    const target = (spec && spec.target) || {};
    if (!target.id) {
      log.debug("Leaving CertEnrollment.createEabHeld(). No holder named.");
      return self.createEab(spec);
    }
    const lock = await holderLock.acquire({ realm: realms.currentId(),
      kind: 'acme-eab', purpose: 'eab',
      holderKind: String(target.kind || 'person'),
      holder: String(target.id), noun: 'EAB key' });
    if (!lock.ok) {
      log.debug("Leaving CertEnrollment.createEabHeld(). Not locked.");
      return lock.refusal;
    }
    try {
      const out = self.createEab(spec);
      log.debug("Leaving CertEnrollment.createEabHeld().");
      return out;
    } finally {
      await holderLock.release(lock);
    }
  }

  /**
   * Finds an EAB key by kid.
   *
   * @param kid - the key id
   * @returns the entry, the kid, the HMAC key, whether it expired, the bound
   *   account and the expiry; or null
   */
  findEab(kid) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.findEab().");
    const entry = self.entryOfCredentialId('eab', kid);
    if (!entry) {
      log.debug("Leaving CertEnrollment.findEab(). Malformed.");
      return null;
    }
    const values = self.readAttribute(entry, 'eab');
    if (!values) {
      log.debug("Leaving CertEnrollment.findEab(). No entry.");
      return null;
    }
    const record = self.parseJsonValues(values).filter(function (one) {
      return one.kid === String(kid);
    })[0];
    if (!record) {
      log.debug("Leaving CertEnrollment.findEab(). No such key.");
      return null;
    }
    const opened = self.openText(record.hmacKey, 'acme-eab-key');
    if (opened === null) {
      log.debug("Leaving CertEnrollment.findEab(). Could not open.");
      return null;
    }
    log.debug("Leaving CertEnrollment.findEab().");
    return {
      entry: entry,
      kid: record.kid,
      hmacKey: Buffer.from(opened, 'base64url'),
      expired: new Date(record.expiresAt).getTime() <= Date.now(),
      boundAccount: record.boundAccount || null,
      expiresAt: record.expiresAt
    };
  }

  // Spend the key on one account. A second account presenting the same key is
  // refused; the SAME account re-presenting it (a client retrying newAccount)
  // is the idempotent case RFC 8555 section 7.3.1 describes and is answered as
  // such.
  /**
   * Binds an EAB key to one ACME account for life; the same account presenting
   * it again is answered idempotently.
   *
   * @param kid - the key id
   * @param accountThumbprint - the account key's thumbprint
   * @returns the bound record, or a refusal
   */
  bindEab(kid, accountThumbprint) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.bindEab().");
    const entry = self.entryOfCredentialId('eab', kid);
    const values = entry ? self.readAttribute(entry, 'eab') : null;
    if (!values) {
      log.debug("Leaving CertEnrollment.bindEab(). No such key.");
      return self.refuse('STS-ENROLL-0080', 401, 'The External Account ' +
                         'Binding key is not known in this realm.');
    }
    let result = null;
    const rewritten = self.parseJsonValues(values).map(function (one) {
      if (one.kid !== String(kid)) {
        return one;
      }
      if (one.boundAccount && one.boundAccount !== accountThumbprint) {
        result = self.refuse('STS-ENROLL-0081', 401, 'That External Account ' +
                             'Binding key has already bound another account.');
        return one;
      }
      if (new Date(one.expiresAt).getTime() <= Date.now() &&
          !one.boundAccount) {
        result = self.refuse('STS-ENROLL-0082', 401, 'That External Account ' +
                             'Binding key has expired.');
        return one;
      }
      if (!one.boundAccount) {
        one.boundAccount = String(accountThumbprint);
        one.boundAt = new Date().toISOString();
      }
      result = { ok: true, entry: entry };
      return one;
    });
    if (!result) {
      log.debug("Leaving CertEnrollment.bindEab(). No such key.");
      return self.refuse('STS-ENROLL-0080', 401, 'The External Account ' +
                         'Binding key is not known in this realm.');
    }
    if (result.ok) {
      self.writeAttribute(entry, 'eab', rewritten.map(function (one) {
        return JSON.stringify(one);
      }));
    }
    log.debug("Leaving CertEnrollment.bindEab(). ok=" + !!result.ok);
    return result;
  }

  /**
   * Moves a bound EAB key's binding with its account: to the key the account
   * has now, or to a name no key has once the account is deactivated. The
   * directory can outlive the accounts (a store kept only for the process),
   * and the binding is then all that says what became of one (#1590).
   *
   * @param kid - the key id; one that is gone is left gone
   * @param binding - the account's key's thumbprint now, or the mark
   */
  moveEabBinding(kid, binding) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.moveEabBinding().");
    const entry = kid ? self.entryOfCredentialId('eab', kid) : null;
    const values = entry ? self.readAttribute(entry, 'eab') : null;
    const records = values ? self.parseJsonValues(values) : [];
    const bound = records.filter(function (one) {
      return one.kid === String(kid);
    })[0];
    if (bound) {
      bound.boundAccount = String(binding);
      self.writeAttribute(entry, 'eab', records.map(function (one) {
        return JSON.stringify(one);
      }));
    }
    log.debug("Leaving CertEnrollment.moveEabBinding(). " + !!bound);
  }

  // ---------------------------------------------------------------------------
  // BINDING AN EAB KEY ONCE ACROSS THE CLUSTER (2026-09-14, #46 section 2).
  //
  // `bindEab()` reads the key's record off the entry, sees
  // `boundAccount: null`, and writes the account in. Two ACME newAccount
  // requests signed by two DIFFERENT account keys, with one EAB key, arriving
  // at two nodes at once both read null — and RFC 8555 section 7.3.4's "bound
  // to one account" became two accounts, each issued certificates for the
  // entry the key names. The entry is last writer wins, so it even ends up
  // naming only one of them.
  //
  // **THE KEY ID IS CLAIMED BEFORE THE BINDING IS WRITTEN.** The claim lives as
  // long as a claim can (thirty days): its job is the window before every node
  // holds the entry that says the key is bound, and after that the entry's own
  // `boundAccount` refuses a second account as it always did. A bind that is
  // refused after the claim (the key expired under it) gives the claim back.
  //
  // **WHAT IT COSTS**: the SAME account retrying newAccount at a second node
  // before the first node's binding has reached it is refused as a second
  // account (`STS-ENROLL-0081`) rather than answered idempotently — the claim
  // cannot say which account holds it. The client's retry once the entry has
  // replicated finds its account (section 7.3.1) and is answered. A key bound
  // twice is a certificate for somebody else's entry; a retry refused once is a
  // retry.
  // ---------------------------------------------------------------------------
  /**
   * Binds an EAB key through a cluster claim, so two nodes cannot bind one key
   * to two accounts.
   *
   * @param kid - the key id
   * @param accountThumbprint - the account key's thumbprint
   * @returns a promise of the bound record, or a refusal
   */
  bindEabOnce(kid, accountThumbprint) {
    const { log, errorCodes, claims } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.bindEabOnce().");
    const known = self.findEab(kid);
    if (known && known.boundAccount === String(accountThumbprint)) {
      log.debug("Leaving CertEnrollment.bindEabOnce(). Already this " +
                "account's.");
      return Promise.resolve(self.bindEab(kid, accountThumbprint));
    }
    log.debug("Leaving CertEnrollment.bindEabOnce(). Claiming.");
    return claims.claim({ scope: 'acme.eab-bind', value: String(kid),
                          ttlMs: EAB_CLAIM_TTL_MS })
      .then(function (claimed) {
        if (!claimed.ok && claimed.reason === 'used' && known &&
            known.boundAccount) {
          // The binding has already reached this node: the refusal it always
          // was, under the code it always had.
          log.debug("Leaving CertEnrollment.bindEabOnce(). Bound, on the " +
                    "entry.");
          return self.bindEab(kid, accountThumbprint);
        }
        if (!claimed.ok && claimed.reason === 'used') {
          log.warn('cert_enrollment: an External Account Binding key was ' +
                   'presented for a new account while it is being or has ' +
                   'been bound to another, on this node or another. Refused.');
          return self.refuse('STS-ENROLL-0081', 401, 'That External Account ' +
                             'Binding key has already bound another account.');
        }
        if (!claimed.ok) {
          log.error(errorCodes.tag('STS-ENROLL-0091') + 'cert_enrollment: an ' +
                    'External Account Binding key could not be proved ' +
                    'unbound (' + (claimed.why || claimed.reason) + '), so ' +
                    'it was refused.');
          return self.refuse('STS-ENROLL-0091', 503, 'The External Account ' +
                             'Binding key could not be checked just now. Try ' +
                             'again.');
        }
        const bound = self.bindEab(kid, accountThumbprint);
        if (!bound.ok) {
          claims.release(claimed.handle);
        }
        return bound;
      });
  }

  /**
   * Deletes an EAB key.
   *
   * @param kid - the key id
   * @param by - who deleted it
   * @returns `ok`, the kid and the entry; or a refusal
   */
  deleteEab(kid, by?) {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.deleteEab().");
    const entry = self.entryOfCredentialId('eab', kid);
    const values = entry ? self.readAttribute(entry, 'eab') : null;
    const records = values ? self.parseJsonValues(values) : [];
    const left = records.filter(function (one) {
      return one.kid !== String(kid);
    });
    if (!entry || left.length === records.length) {
      log.debug("Leaving CertEnrollment.deleteEab(). No such key.");
      return self.refuse('STS-ENROLL-0080', 404, 'There is no such External ' +
                         'Account Binding key in this realm.');
    }
    self.writeAttribute(entry, 'eab', left.map(function (one) {
      return JSON.stringify(one);
    }));
    audit.record({
      category: 'configuration', action: 'enrollment.eab.delete',
      protocol: 'ACME', outcome: 'success', actor: String(by || ''),
      target: self.entryUri(entry),
      summary: 'an ACME External Account Binding key was deleted',
      detail: { kid: String(kid) }
    });
    self.signalEnrolmentCredential(entry, 'eab', 'delete', by, String(kid));
    log.debug("Leaving CertEnrollment.deleteEab().");
    return { ok: true, kid: String(kid), entry: entry };
  }

  // -------------------------------------------------------------------------
  // CAEP `credential-change` FOR THE TWO ENROLMENT CREDENTIALS (#236,
  // 2026-09-26). `createEab()` / `deleteEab()` and `createScepChallenge()` /
  // `deleteScepChallenge()` are the only writers of the two attributes —
  // the portal's /portal/certificates, the ACME and SCEP console pages and
  // `/admin-api` all come here — so the event is sent here (the #145 rule).
  //
  //   * an EAB key is a MAC key, not a password a person chose: this
  //     service's own URN (`ssf/account_signals.ts`);
  //   * a SCEP challenge password IS a password, so the registered
  //     `password`, with its name as `friendly_name` so a receiver — and
  //     the person's mail notice, which is about THE password — can tell it
  //     from the account's.
  //
  // Binding an EAB key to an account and redeeming a challenge send nothing
  // here: each is followed by the certificate it produced, which `issue()`
  // already sends as `x509`. A person's credential is sent about the
  // person, and an APPLICATION's (#221 P5) about the application. `by` is
  // the actor: the holder themselves is `user`, and anybody else — an
  // unnamed caller of the API included — `admin`: nothing automatic makes or
  // deletes either.
  // -------------------------------------------------------------------------
  private signalEnrolmentCredential(entry, which: 'eab' | 'scep',
                                    change: string, by, id: string): void {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.signalEnrolmentCredential(). " +
              which + " " + change);
    if (!entry || (entry.kind !== 'person' &&
                   entry.kind !== 'application')) {
      log.debug("Leaving CertEnrollment.signalEnrolmentCredential(). Not " +
                "a person's or an application's.");
      return;
    }
    const actor = String(by || '');
    const initiating = actor && actor === String(entry.id) ? 'user' : 'admin';
    const what = which === 'eab' ? 'ACME External Account Binding key'
                                 : 'SCEP challenge password';
    accountSignals.credentialChanged({
      username: entry.kind === 'person' ? String(entry.id) : '',
      application: entry.kind === 'application' ? String(entry.id) : '',
      credentialType: which === 'eab'
        ? accountSignals.ACME_EAB_KEY_CREDENTIAL_TYPE : 'password',
      changeType: change, initiatingEntity: initiating,
      friendlyName: what + ' ' + id,
      via: which === 'eab' ? FAMILY_LABELS.acme : FAMILY_LABELS.scep,
      reasonAdmin: 'An ' + what + ' of ' + entry.id + ' was ' +
                   (change === 'create' ? 'created' : 'deleted') + '.',
      reasonUser: 'An ' + what + ' of yours was ' +
                  (change === 'create' ? 'created' : 'deleted') + '.' });
    log.debug("Leaving CertEnrollment.signalEnrolmentCredential().");
  }

  /**
   * Lists the EAB keys on an entry, without the key material.
   *
   * @param entry - the entry
   * @returns the records
   */
  eabsOf(entry) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.eabsOf().");
    const values = self.readAttribute(entry, 'eab') || [];
    log.debug("Leaving CertEnrollment.eabsOf().");
    return self.eabsFrom(values);
  }

  // `eabsOf()` out of values already read (#352), for the realm listing.
  eabsFrom(values) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.eabsFrom().");
    const nowMs = Date.now();
    log.debug("Leaving CertEnrollment.eabsFrom().");
    return self.parseJsonValues(values).map(function (one) {
      return { kid: one.kid, createdAt: one.createdAt,
               expiresAt: one.expiresAt, createdBy: one.createdBy,
               boundAccount: one.boundAccount || null, boundAt: one.boundAt,
               status: one.boundAccount ? 'bound'
                 : (new Date(one.expiresAt).getTime() <= nowMs ? 'expired'
                                                                 : 'unused') };
    });
  }

  /**
   * Creates a single-use SCEP challenge password for an entry; only a digest is
   * kept.
   *
   * @param spec - `target`, `profile`, `lifetimeS` and `createdBy`
   * @returns `ok`, the id, the challenge (shown once), the profile, the expiry
   *   and the target; or a refusal
   */
  createScepChallenge(spec?) {
    const { stsCrypto, log, audit } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.createScepChallenge().");
    const asked = spec || {};
    const profile = self.checkProfile('scep', asked.profile ||
                                      self.defaultProfile('scep', asked.target),
                                      asked.target);
    if (!profile.ok) {
      log.debug("Leaving CertEnrollment.createScepChallenge(). Profile " +
                "refused.");
      return profile;
    }
    const resolved = self.resolveEntry(asked.target && asked.target.kind,
                                       asked.target && asked.target.id);
    if (!resolved.ok) {
      log.debug("Leaving CertEnrollment.createScepChallenge(). No entry.");
      return resolved;
    }
    const nowMs = Date.now();
    const values = self.heldValues(resolved, 'challenge');
    const kept = self.liveCredentials(values, nowMs);
    if (kept.length >= MAX_CREDENTIALS_PER_ENTRY) {
      log.debug("Leaving CertEnrollment.createScepChallenge(). Too many.");
      return self.refuse('STS-ENROLL-0044', 409, 'The ' +
                         self.entryLabel(resolved.entry) + ' already has ' +
                         MAX_CREDENTIALS_PER_ENTRY + ' unused SCEP ' +
                         'challenges. Delete one first.');
    }
    const id = self.credentialId('scep', resolved.entry);
    const secret = stsCrypto.randomBytes(24).toString('base64url');
    const lifetimeS = self.lifetimeOf(asked.lifetimeS,
                                      'scep.challengeLifetimeS');
    const record = {
      id: id,
      sha256: stsCrypto.digest('sha256', secret, 'hex'),
      profile: profile.profile,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + lifetimeS * 1000).toISOString(),
      createdBy: String(asked.createdBy || ''),
      usedAt: null
    };
    if (!self.writeAttribute(resolved.entry, 'challenge',
                             kept.concat([record]).map(function (one) {
                               return JSON.stringify(one);
                             }))) {
      log.debug("Leaving CertEnrollment.createScepChallenge(). Not written.");
      return self.refuse('STS-ENROLL-0041', 503, 'The challenge could not be ' +
                         'written onto the ' + self.entryLabel(resolved.entry) +
                         '.');
    }
    audit.record({
      category: 'configuration', action: 'enrollment.challenge.create',
      protocol: 'SCEP', outcome: 'success', actor: record.createdBy,
      target: self.entryUri(resolved.entry),
      summary: 'a SCEP challenge password was created for the ' +
               self.entryLabel(resolved.entry) + ' (' + profile.profile + ')',
      detail: { id: id, profile: profile.profile, expiresAt: record.expiresAt }
    });
    self.signalEnrolmentCredential(resolved.entry, 'scep', 'create',
                                   record.createdBy, id);
    log.debug("Leaving CertEnrollment.createScepChallenge().");
    return { ok: true, id: id, challenge: id + '.' + secret,
             profile: profile.profile, expiresAt: record.expiresAt,
             target: resolved.entry };
  }

  // Redeem a challenge password. `peek` checks without spending — SCEP answers
  // a retried PKIOperation for a transaction it already completed, and the
  // protocol module decides whether a retry is that case.
  /**
   * Redeems a SCEP challenge password, spending it.
   *
   * @param challenge - the challenge password
   * @param options - `peek`, to check without spending
   * @returns `ok`, the id, the entry and the profile; or a refusal
   */
  redeemScepChallenge(challenge, options?) {
    const { stsCrypto, log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.redeemScepChallenge().");
    const opts = options || {};
    const text = String(challenge || '');
    const dot = text.lastIndexOf('.');
    const id = dot > 0 ? text.slice(0, dot) : '';
    const secret = dot > 0 ? text.slice(dot + 1) : '';
    const entry = self.entryOfCredentialId('scep', id);
    const values = entry ? self.readAttribute(entry, 'challenge') : null;
    const generic = self.refuse('STS-ENROLL-0083', 401, 'The challenge ' +
                                'password was not accepted.');
    if (!values || !secret || secret.length > 128) {
      log.debug("Leaving CertEnrollment.redeemScepChallenge(). Unknown.");
      return generic;
    }
    const records = self.parseJsonValues(values);
    const record = records.filter(function (one) { return one.id === id; })[0];
    if (!record) {
      log.debug("Leaving CertEnrollment.redeemScepChallenge(). No such " +
                "challenge.");
      return generic;
    }
    const presented = stsCrypto.digest('sha256', secret);
    const expected = Buffer.from(String(record.sha256 || ''), 'hex');
    if (expected.length !== presented.length ||
        !stsCrypto.bytesEqualConstantTime(presented, expected)) {
      log.debug("Leaving CertEnrollment.redeemScepChallenge(). Wrong secret.");
      return generic;
    }
    if (record.usedAt) {
      log.debug("Leaving CertEnrollment.redeemScepChallenge(). Spent.");
      return self.refuse('STS-ENROLL-0084', 401, 'That challenge password ' +
                         'has already been used.');
    }
    if (new Date(record.expiresAt).getTime() <= Date.now()) {
      log.debug("Leaving CertEnrollment.redeemScepChallenge(). Expired.");
      return self.refuse('STS-ENROLL-0085', 401, 'That challenge password ' +
                         'has expired.');
    }
    if (!opts.peek) {
      record.usedAt = new Date().toISOString();
      self.writeAttribute(entry, 'challenge', records.map(function (one) {
        return JSON.stringify(one);
      }));
    }
    log.debug("Leaving CertEnrollment.redeemScepChallenge(). Accepted.");
    return { ok: true, id: id, entry: entry, profile: record.profile };
  }

  // ---------------------------------------------------------------------------
  // A SCEP CHALLENGE, SPENT ONCE ACROSS THE CLUSTER (2026-09-14, #46
  // section 2).
  //
  // `redeemScepChallenge()` is "read `usedAt: null` off the entry, write the
  // time in", and two PKCSReq messages carrying one challenge password — two
  // transactionIDs, so `scep.js`'s transaction guard does not join them — at
  // two nodes both read null and both issued. The challenge is CLAIMED between
  // the look that proves it is right and the write that spends it; the claim
  // lives as long as the challenge could still verify, plus a minute of skew.
  // The synchronous `redeemScepChallenge()` is unchanged and is still what
  // marks the entry, which every page reads.
  // ---------------------------------------------------------------------------
  /**
   * Redeems a SCEP challenge password through a cluster claim, so two nodes
   * cannot both spend it.
   *
   * @param challenge - the challenge password
   * @returns a promise of what `redeemScepChallenge()` answers
   */
  async redeemScepChallengeOnce(challenge) {
    const { log, errorCodes, claims } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.redeemScepChallengeOnce().");
    const peek = self.redeemScepChallenge(challenge, { peek: true });
    if (!peek.ok) {
      log.debug("Leaving CertEnrollment.redeemScepChallengeOnce(). Refused " +
                "on the entry.");
      return peek;
    }
    const record = self.parseJsonValues(
      self.readAttribute(peek.entry, 'challenge') || [])
      .filter(function (one) { return one.id === peek.id; })[0] || {};
    const remaining = new Date(record.expiresAt).getTime() - Date.now();
    const claimed = await claims.claim({
      scope: 'scep.challenge', value: peek.id,
      ttlMs: Math.max(60 * 1000, (remaining || 0) + 60 * 1000)
    });
    if (!claimed.ok && claimed.reason === 'used') {
      log.warn('cert_enrollment: a SCEP challenge password was presented ' +
               'while another request is spending it or has spent it, on ' +
               'this node or another. Refused.');
      log.debug("Leaving CertEnrollment.redeemScepChallengeOnce(). Claimed " +
                "elsewhere.");
      return self.refuse('STS-ENROLL-0084', 401, 'That challenge password ' +
                         'has already been used.');
    }
    if (!claimed.ok) {
      log.error(errorCodes.tag('STS-ENROLL-0091') + 'cert_enrollment: a SCEP ' +
                'challenge password could not be proved unspent (' +
                (claimed.why || claimed.reason) + '), so it was refused.');
      log.debug("Leaving CertEnrollment.redeemScepChallengeOnce(). The store.");
      return self.refuse('STS-ENROLL-0091', 503, 'The challenge password ' +
                         'could not be checked just now. Try again.');
    }
    const spent = self.redeemScepChallenge(challenge);
    if (!spent.ok) {
      claims.release(claimed.handle);
    }
    log.debug("Leaving CertEnrollment.redeemScepChallengeOnce(). ok=" +
              !!spent.ok);
    return spent;
  }

  /**
   * Deletes a SCEP challenge.
   *
   * @param id - the challenge's id
   * @param by - who deleted it
   * @returns `ok`, the id and the entry; or a refusal
   */
  deleteScepChallenge(id, by?) {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.deleteScepChallenge().");
    const entry = self.entryOfCredentialId('scep', id);
    const values = entry ? self.readAttribute(entry, 'challenge') : null;
    const records = values ? self.parseJsonValues(values) : [];
    const left = records.filter(function (one) {
      return one.id !== String(id);
    });
    if (!entry || left.length === records.length) {
      log.debug("Leaving CertEnrollment.deleteScepChallenge(). No such " +
                "challenge.");
      return self.refuse('STS-ENROLL-0083', 404, 'There is no such SCEP ' +
                         'challenge in this realm.');
    }
    self.writeAttribute(entry, 'challenge', left.map(function (one) {
      return JSON.stringify(one);
    }));
    audit.record({
      category: 'configuration', action: 'enrollment.challenge.delete',
      protocol: 'SCEP', outcome: 'success', actor: String(by || ''),
      target: self.entryUri(entry),
      summary: 'a SCEP challenge password was deleted',
      detail: { id: String(id) }
    });
    self.signalEnrolmentCredential(entry, 'scep', 'delete', by, String(id));
    log.debug("Leaving CertEnrollment.deleteScepChallenge().");
    return { ok: true, id: String(id), entry: entry };
  }

  /**
   * Lists the SCEP challenges on an entry, without the digests.
   *
   * @param entry - the entry
   * @returns the records
   */
  scepChallengesOf(entry) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.scepChallengesOf().");
    const values = self.readAttribute(entry, 'challenge') || [];
    log.debug("Leaving CertEnrollment.scepChallengesOf().");
    return self.challengesFrom(values);
  }

  // `scepChallengesOf()` out of values already read (#352).
  challengesFrom(values) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.challengesFrom().");
    const nowMs = Date.now();
    log.debug("Leaving CertEnrollment.challengesFrom().");
    return self.parseJsonValues(values).map(function (one) {
      return { id: one.id, profile: one.profile, createdAt: one.createdAt,
               expiresAt: one.expiresAt, createdBy: one.createdBy,
               usedAt: one.usedAt || null,
               status: one.usedAt ? 'used'
                 : (new Date(one.expiresAt).getTime() <= nowMs ? 'expired'
                                                                 : 'unused') };
    });
  }

  // ---------------------------------------------------------------------------
  // HOST NAMES (an administrator's act).
  // ---------------------------------------------------------------------------
  /**
   * Returns the host names registered on an entry.
   *
   * @param entry - the entry
   * @returns the names
   */
  hostNamesOf(entry) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.hostNamesOf().");
    const resolved = self.resolveEntry(entry.kind, entry.id);
    log.debug("Leaving CertEnrollment.hostNamesOf().");
    return resolved.ok ? resolved.hostNames.slice() : [];
  }

  changeHostName(entry, name, add?, by?) {
    const { log, audit } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.changeHostName(). add=" + add);
    const resolved = self.resolveEntry(entry && entry.kind, entry && entry.id);
    if (!resolved.ok) {
      log.debug("Leaving CertEnrollment.changeHostName(). No entry.");
      return resolved;
    }
    const host = self.normalHostName(name);
    if (!host) {
      log.debug("Leaving CertEnrollment.changeHostName(). Malformed.");
      return self.refuse('STS-ENROLL-0057', 400, '"' +
                         String(name).slice(0, 253) + '" is not a DNS name ' +
                         'or an IP address.');
    }
    const current = resolved.hostNames.slice();
    const has = current.indexOf(host) >= 0;
    if (add && has) {
      log.debug("Leaving CertEnrollment.changeHostName(). Already there.");
      return { ok: true, unchanged: true, hostNames: current };
    }
    if (!add && !has) {
      log.debug("Leaving CertEnrollment.changeHostName(). Not there.");
      return self.refuse('STS-ENROLL-0058', 404, '"' + host + '" is not ' +
                         'registered on the ' +
                         self.entryLabel(resolved.entry) + '.');
    }
    const next = add ? current.concat([host])
                     : current.filter(function (one) { return one !== host; });
    if (!self.writeAttribute(resolved.entry, 'hostName', next)) {
      log.debug("Leaving CertEnrollment.changeHostName(). Not written.");
      return self.refuse('STS-ENROLL-0041', 503, 'The host name could not be ' +
                         'written.');
    }
    audit.record({
      category: 'configuration',
      action: add ? 'enrollment.hostname.add' : 'enrollment.hostname.remove',
      outcome: 'success', actor: String(by || ''),
      target: self.entryUri(resolved.entry),
      summary: 'the host name ' + host + ' was ' +
               (add ? 'registered on' : 'removed from') + ' the ' +
               self.entryLabel(resolved.entry),
      detail: { hostName: host }
    });
    log.debug("Leaving CertEnrollment.changeHostName().");
    return { ok: true, hostNames: next, entry: resolved.entry };
  }

  // ---------------------------------------------------------------------------
  // LISTINGS ACROSS THE REALM, for the console pages and /admin-api.
  // ---------------------------------------------------------------------------
  holdersOf(key) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.holdersOf(). key=" + key);
    const out = [];
    if (!self.directory) {
      log.debug("Leaving CertEnrollment.holdersOf(). No directory.");
      return out;
    }
    ['person', 'application'].forEach(function (kind) {
      let ids = [];
      try {
        ids = self.directory.holders(kind, ATTRIBUTES[kind][key]) || [];
      } catch (e) {
        log.debug("Caught in CertEnrollment.holdersOf(): " +
                  ((e && e.message) || e));
        ids = [];
      }
      ids.forEach(function (id) {
        out.push({ kind: kind, id: String(id) });
      });
    });
    log.debug("Leaving CertEnrollment.holdersOf(). " + out.length + " " +
              "holder(s).");
    return out;
  }

  // ---------------------------------------------------------------------------
  // EVERY HOLDER OF AN ATTRIBUTE WITH ITS VALUES, IN ONE WALK (#352,
  // 2026-09-29): `[{ entry, values }]`, in `holdersOf()`'s order.
  //
  // The four realm listings below were `holdersOf()` — a walk that FOUND the
  // values — and then `readAttribute()` per holder, which is `resolveEntry()`:
  // a second directory lookup, and a copy of eight attributes, to read the
  // one the walk had just seen. The directory's `holdersWithValues()` hands
  // the values back from the walk. Under #349's window each is one
  // statement, where the old shape was one plus one per holder.
  //
  // A directory without `holdersWithValues()` (an older filler, a test's
  // stub) is asked the old way.
  // ---------------------------------------------------------------------------
  holdersWithValuesOf(key) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.holdersWithValuesOf(). key=" + key);
    const out = [];
    if (!self.directory) {
      log.debug("Leaving CertEnrollment.holdersWithValuesOf(). No directory.");
      return out;
    }
    if (typeof self.directory.holdersWithValues !== 'function') {
      self.holdersOf(key).forEach(function (entry) {
        const values = self.readAttribute(entry, key);
        if (values) {
          out.push({ entry: entry, values: values });
        }
      });
      log.debug("Leaving CertEnrollment.holdersWithValuesOf(). " +
                out.length + ", read one by one.");
      return out;
    }
    ['person', 'application'].forEach(function (kind) {
      let rows = [];
      try {
        rows = self.directory.holdersWithValues(kind,
                                                ATTRIBUTES[kind][key]) || [];
      } catch (e) {
        log.debug("Caught in CertEnrollment.holdersWithValuesOf(): " +
                  ((e && e.message) || e));
        rows = [];
      }
      rows.forEach(function (row) {
        out.push({ entry: { kind: kind, id: String(row.id) },
                   values: (row.values || []).slice() });
      });
    });
    log.debug("Leaving CertEnrollment.holdersWithValuesOf(). " + out.length +
              " holder(s).");
    return out;
  }

  /**
   * Lists every enrolled certificate in the ambient realm, newest first.
   *
   * Records of another family are recognised on their text and never parsed
   * (#352).
   *
   * @param family - the family to list; every family when omitted
   * @returns the records, each with its entry
   */
  certificatesInRealm(family) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.certificatesInRealm(). family=" +
              family);
    const out = [];
    self.holdersWithValuesOf('certificate').forEach(function (held) {
      const entryUri = self.entryUri(held.entry);
      self.enrolledFrom(held.values, family).sort(function (a, b) {
        return String(b.issuedAt).localeCompare(String(a.issuedAt));
      }).forEach(function (record) {
        out.push(Object.assign({ entry: held.entry, entryUri: entryUri },
                               record));
      });
    });
    log.debug("Leaving CertEnrollment.certificatesInRealm(). " + out.length +
              ".");
    return out.sort(function (a, b) {
      return String(b.issuedAt).localeCompare(String(a.issuedAt));
    });
  }

  // ---------------------------------------------------------------------------
  // HOW MANY, AND IN WHICH STATE — for the monitors' tiles (#352). They asked
  // `certificatesInRealm()` for the whole list to read its `length`, which
  // built, copied and sorted a row per certificate to count them. This reads
  // the same records and keeps four numbers; the state is `publicRecord()`'s
  // own rule, so a tile and the list beside it cannot disagree.
  // ---------------------------------------------------------------------------
  /**
   * Counts the enrolled certificates of a family in the ambient realm, by
   * state, without building a row for any of them.
   *
   * @param family - the family to count; every family when omitted
   * @returns `{ held, valid, revoked, expired }`
   */
  certificateCountsInRealm(family?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.certificateCountsInRealm(). family=" +
              family);
    const out = { held: 0, valid: 0, revoked: 0, expired: 0 };
    self.holdersWithValuesOf('certificate').forEach(function (held) {
      self.enrolledFrom(held.values, family).forEach(function (record) {
        out.held += 1;
        out[record.status] += 1;
      });
    });
    log.debug("Leaving CertEnrollment.certificateCountsInRealm(). " +
              out.held + ".");
    return out;
  }

  /**
   * Lists every EAB key in the ambient realm, newest first.
   *
   * @returns the records, each with its entry
   */
  eabsInRealm() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.eabsInRealm().");
    const out = [];
    self.holdersWithValuesOf('eab').forEach(function (held) {
      const entryUri = self.entryUri(held.entry);
      self.eabsFrom(held.values).forEach(function (one) {
        out.push(Object.assign({ entry: held.entry, entryUri: entryUri },
                               one));
      });
    });
    log.debug("Leaving CertEnrollment.eabsInRealm().");
    return out.sort(function (a, b) {
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });
  }

  /**
   * Lists every SCEP challenge in the ambient realm, newest first.
   *
   * @returns the records, each with its entry
   */
  challengesInRealm() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.challengesInRealm().");
    const out = [];
    self.holdersWithValuesOf('challenge').forEach(function (held) {
      const entryUri = self.entryUri(held.entry);
      self.challengesFrom(held.values).forEach(function (one) {
        out.push(Object.assign({ entry: held.entry, entryUri: entryUri },
                               one));
      });
    });
    log.debug("Leaving CertEnrollment.challengesInRealm().");
    return out.sort(function (a, b) {
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });
  }

  /**
   * Lists every registered host name in the ambient realm.
   *
   * @returns the names, each with its entry
   */
  hostNamesInRealm() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.hostNamesInRealm().");
    const out = [];
    self.holdersWithValuesOf('hostName').forEach(function (held) {
      // `resolveEntry()`'s reading of the attribute, from the values in hand.
      const names = held.values.map(function (one) {
        return self.normalHostName(one);
      }).filter(function (one) { return !!one; });
      if (names.length) {
        out.push({ entry: held.entry, entryUri: self.entryUri(held.entry),
                   hostNames: names });
      }
    });
    log.debug("Leaving CertEnrollment.hostNamesInRealm().");
    return out;
  }

  // The family's Issuing CA in this realm (and nothing private).
  /**
   * Describes a family's Issuing CA in this realm, with nothing private.
   *
   * @param family - the enrollment family
   * @returns the description
   */
  authorityOf(family) {
    const { log, pki, realms } = this.deps;
    log.debug("Entering CertEnrollment.authorityOf(). family=" + family);
    let described = null;
    try {
      described = pki.describeIssuer(realms.currentId(), family);
    } catch (e) {
      log.debug("Caught in CertEnrollment.authorityOf(): " +
                ((e && e.message) || e));
      described = null;
    }
    log.debug("Leaving CertEnrollment.authorityOf().");
    return described;
  }

  // The CA certificates a client installs: the family Issuing CA, the realm
  // Intermediate and the service Root, leaf-most first. What EST /cacerts and
  // SCEP GetCACert serve and what ACME appends to a certificate chain (without
  // the Root).
  /**
   * Returns the CA certificates a client installs: the family's Issuing CA, the
   * realm Intermediate and the service Root.
   *
   * @param family - the enrollment family
   * @returns `ok` and the three PEMs
   */
  caChainOf(family) {
    const { log, pki, realms } = this.deps;
    log.debug("Entering CertEnrollment.caChainOf(). family=" + family);
    const row = pki.rawRowFor(realms.currentId());
    const issuing = row && row.issuing ? row.issuing[family] : null;
    const roots = pki.trustAnchorsFor(realms.currentId()) || [];
    if (!issuing || !row.intermediate) {
      log.debug("Leaving CertEnrollment.caChainOf(). No CA yet.");
      return { ok: false, issuingPem: '', intermediatePem: '', rootPem: '',
               chainPem: [] };
    }
    log.debug("Leaving CertEnrollment.caChainOf().");
    return { ok: true, issuingPem: issuing.certificatePem,
             intermediatePem: row.intermediate.certificatePem,
             rootPem: roots[0] || '',
             chainPem: [issuing.certificatePem, row.intermediate.certificatePem]
               .concat(roots[0] ? [roots[0]] : []) };
  }

  // Make sure the family CA exists in this realm, topping a branch up that was
  // built before the enrollment use cases did. Answers what `caChainOf()` does.
  /**
   * Makes sure the family's Issuing CA exists in this realm.
   *
   * @param family - the enrollment family
   * @returns a promise of what `caChainOf()` answers
   */
  async ensureAuthority(family) {
    const { log, pki, realms } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.ensureAuthority(). family=" + family);
    let chain = self.caChainOf(family);
    if (chain.ok) {
      log.debug("Leaving CertEnrollment.ensureAuthority(). Present.");
      return chain;
    }
    if (!pki.hasRoot()) {
      log.debug("Leaving CertEnrollment.ensureAuthority(). No Root.");
      return chain;
    }
    try {
      await pki.ensureScope(realms.currentId());
    } catch (e) {
      log.debug("Caught in CertEnrollment.ensureAuthority(): " +
                ((e && e.message) || e));
    }
    chain = self.caChainOf(family);
    log.debug("Leaving CertEnrollment.ensureAuthority(). ok=" + chain.ok);
    return chain;
  }

  // A principal for a console, API or portal session that authenticated
  // elsewhere: the console gate, the /admin-api token gate, or the portal's
  // own sign-in. `admin` asks the roster of the realm the session is in — the
  // default realm's for a session there, the realm's own otherwise.
  /**
   * Builds a principal for a console, API or portal session that authenticated
   * elsewhere.
   *
   * @param username - the person
   * @param via - the door
   * @param opts - `admin`: true or false to decide, else the ambient realm's
   *   roster decides
   * @returns the principal: kind, id, admin, via, realm and whether an entry
   *   exists
   */
  sessionPrincipal(username, via?, opts?) {
    const { log, realms } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.sessionPrincipal().");
    const options = opts || {};
    const name = String(username || '');
    const local = name ? self.resolveEntry('person', name) : { ok: false };
    log.debug("Leaving CertEnrollment.sessionPrincipal().");
    return { kind: 'person', id: name,
             admin: options.admin === true ||
                    (options.admin !== false && self.sessionIsAdmin(name)),
             via: via, realm: realms.currentId(), hasEntry: !!local.ok };
  }

  // ---------------------------------------------------------------------------
  // WHAT A DIRECTORY DUMP OR A SEARCH SHOWS OF THE THREE SECRET ATTRIBUTE
  // FAMILIES — in EVERY mode, which is one step further than a person's signing
  // key goes. A server-generated private key, an EAB MAC key and a challenge
  // digest are read back by THIS module through the directory slot and by
  // nothing else, so withholding them from every page and every search spoils
  // no reader's view — `kerberos/krb5_person_keys.ts`'s argument for
  // `stsKrb5Keys`, made again. In development mode a private key is stored
  // UNSEALED (there is no key-encryption key that outlives the process), and a
  // dump that printed it would hand the key to anybody holding Admin Read.
  // `ldap/ldap_server.js` calls this with the LOWER-CASED names the store uses.
  // ---------------------------------------------------------------------------
  /**
   * Replaces the values of a secret attribute with a sentence, for every
   * directory dump and search, in every mode.
   *
   * @param attribute - the attribute's lower-cased name
   * @param values - its values
   * @returns the values, withheld where the attribute is secret
   */
  withheldValues(attribute, values) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.withheldValues().");
    const lower = DirectorySecrets.typeOf(attribute);
    const secret = SECRET_ATTRIBUTES.some(function (one) {
      return one.toLowerCase() === lower;
    });
    if (!secret) {
      log.debug("Leaving CertEnrollment.withheldValues(). Not withheld.");
      return values;
    }
    log.debug("Leaving CertEnrollment.withheldValues().");
    return (values || []).map(function (value) {
      return '(withheld: certificate-enrollment credential, ' +
             String(value || '').length + ' characters, never shown)';
    });
  }

  // ---------------------------------------------------------------------------
  // THE TWO OWASP CONTROLS EVERY ENROLLMENT ENDPOINT SHARES.
  //
  // `transportRefusal()` — RFC 8555 section 6.1 requires HTTPS for ACME and RFC
  // 7030 section 3.2 puts EST on TLS. Product refuses a request that reached a
  // plain HTTP listener (`mode.requiresEnrollmentTls()`); development answers
  // and logs. SCEP never asks, because its messages are CMS-protected by
  // design.
  //
  // `throttled()` — the web-security window over a family's two limits, counted
  // only for a FAILURE (`websecurity.blocked()` answers without counting, and
  // `attempt()` is called after a refusal): a device fleet enrolling
  // legitimately from one NAT must not be locked out by its own successes.
  // ---------------------------------------------------------------------------
  /**
   * Refuses, in product mode, an ACME or EST request that reached a plain HTTP
   * listener; SCEP never asks.
   *
   * @param req - the request
   * @param family - the enrollment family
   * @returns a refusal, or null
   */
  transportRefusal(req, family) {
    const { log, mode } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.transportRefusal(). family=" + family);
    // `req.protocol` rather than a header: express computes it from the socket,
    // and honours X-Forwarded-Proto only where a proxy is TRUSTED — the request
    // worker trusts the front process (common/request_worker.ts argues why),
    // which writes the header from its OWN `req.protocol`; the main listener
    // sets no `trust proxy` at all, so there it is the socket's scheme whatever
    // `global.trustProxy` says. A header read directly would let any client
    // claim TLS.
    const encrypted = !!(req && req.socket && req.socket.encrypted) ||
      !!(req && req.protocol === 'https');
    if (encrypted) {
      log.debug("Leaving CertEnrollment.transportRefusal(). Over TLS.");
      return null;
    }
    if (!mode.requiresEnrollmentTls()) {
      log.info('enrollment: a ' + FAMILY_LABELS[family] + ' request arrived ' +
               'over plain HTTP; development mode answers it (product mode ' +
               'would refuse it, STS-ENROLL-0060).');
      log.debug("Leaving CertEnrollment.transportRefusal(). Development.");
      return null;
    }
    log.debug("Leaving CertEnrollment.transportRefusal(). Refused.");
    return self.refuse('STS-ENROLL-0060', 403, FAMILY_LABELS[family] + ' is ' +
                       'served over TLS only (RFC 8555 section 6.1, RFC 7030 ' +
                       'section 3.2), and this request did not arrive over ' +
                       'TLS.');
  }

  websecurityModule() {
    const { log, loadWebsecurity } = this.deps;
    log.debug("Entering CertEnrollment.websecurityModule().");
    log.debug("Leaving CertEnrollment.websecurityModule().");
    return loadWebsecurity();
  }

  limitsOf(family) {
    const { log, config } = this.deps;
    log.debug("Entering CertEnrollment.limitsOf().");
    log.debug("Leaving CertEnrollment.limitsOf().");
    return { identity: Number(config.value(family + '.attemptsPerIdentity')),
             address: Number(config.value(family + '.attemptsPerAddress')) };
  }

  // Is this caller over a limit right now? Counts nothing.
  /**
   * Says whether a caller is over a family's limit of refused requests right
   * now; counts nothing.
   *
   * @param family - the enrollment family
   * @param req - the request
   * @param identity - the identity the request named
   * @returns a 429 refusal, or null
   */
  throttled(family, req, identity?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.throttled(). family=" + family);
    const ws = self.websecurityModule();
    let blocked = null;
    try {
      blocked = typeof ws.blocked === 'function'
        ? ws.blocked('enroll-' + family, req, identity || '',
                     self.limitsOf(family))
        : null;
    } catch (e) {
      log.debug("Caught in CertEnrollment.throttled(): " +
                ((e && e.message) || e));
      blocked = null;
    }
    if (blocked && blocked.ok === false) {
      log.debug("Leaving CertEnrollment.throttled(). Blocked.");
      return self.refuse('STS-ENROLL-0061', 429, 'Too many refused ' +
                         FAMILY_LABELS[family] + ' requests. Wait ' +
                         (blocked.retryAfterS || 60) + ' seconds and try ' +
                         'again.');
    }
    log.debug("Leaving CertEnrollment.throttled().");
    return null;
  }

  // The same question against ONE BUDGET FOR THE CLUSTER (2026-09-14, #46):
  // `websecurity.blockedShared()`, which is `blocked()` where no store is
  // shared. Every door in the three families asks this one; `throttled()` stays
  // for a caller that cannot wait.
  /**
   * Asks `throttled()`'s question against one budget for the cluster.
   *
   * @param family - the enrollment family
   * @param req - the request
   * @param identity - the identity the request named
   * @returns a promise of a 429 refusal, or null
   */
  throttledShared(family, req, identity?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.throttledShared(). family=" + family);
    const ws = self.websecurityModule();
    if (typeof ws.blockedShared !== 'function') {
      log.debug("Leaving CertEnrollment.throttledShared(). No shared limiter.");
      return Promise.resolve(self.throttled(family, req, identity));
    }
    log.debug("Leaving CertEnrollment.throttledShared().");
    return ws.blockedShared('enroll-' + family, req, identity || '',
                            self.limitsOf(family)).then(function (blocked) {
      if (blocked && blocked.ok === false) {
        return self.refuse('STS-ENROLL-0061', 429, 'Too many refused ' +
                           FAMILY_LABELS[family] + ' requests. Wait ' +
                           (blocked.retryAfterS || 60) + ' seconds and try ' +
                           'again.');
      }
      return null;
    }, function (e) {
      log.debug("Caught in CertEnrollment.throttledShared(): " +
                ((e && e.message) || e));
      return self.throttled(family, req, identity);
    });
  }

  // Count one refused request against the caller.
  //
  // **IN THE CLUSTER'S WINDOW WHEN ONE IS SHARED (#46), AND NOT AWAITED.**
  // Every caller is a refusal writer that has already decided and is sending;
  // the count is not a decision, `throttledShared()` on the NEXT request is.
  // The count is one statement and lands well before a client can come back.
  /**
   * Counts one refused request against the caller, in the cluster's window
   * where one is shared, without waiting.
   *
   * @param family - the enrollment family
   * @param req - the request
   * @param identity - the identity the request named
   */
  countFailure(family, req, identity?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.countFailure(). family=" + family);
    try {
      const ws = self.websecurityModule();
      const counting = typeof ws.attemptShared === 'function'
        ? ws.attemptShared('enroll-' + family, req, identity || '',
                           self.limitsOf(family))
        : ws.attempt('enroll-' + family, req, identity || '',
                     self.limitsOf(family));
      Promise.resolve(counting).catch(function (e) {
        log.debug("Caught in CertEnrollment.countFailure(): " +
                  ((e && e.message) || e));
      });
    } catch (e) {
      log.debug("Caught in CertEnrollment.countFailure(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving CertEnrollment.countFailure().");
  }

  // ---------------------------------------------------------------------------
  // COUNT A REFUSAL AND DECIDE WHETHER IT IS STILL ANSWERED AS ONE (2026-09-14,
  // #46 follow-up). `countFailure()` above counts after the answer has been
  // chosen, and `throttledShared()` on the next request reads the count — so a
  // burst of concurrent wrong passwords, challenge passwords or bindings all
  // read a count under the limit and were all answered as refusals of the
  // credential. Where the count is SHARED (`websecurity.sharesLimits()`) a
  // refusal writer asks this instead and waits: the one atomic increment's
  // answer is the same on every node, and an increment past the limit is
  // answered with the throttle's 429 rather than with what the credential got
  // wrong — `websecurity.failedShared()` argues it. Resolves to that refusal,
  // or null. Where nothing is shared, `sharesLimits()` is false and the writers
  // keep `countFailure()`, synchronously, exactly as before.
  // ---------------------------------------------------------------------------
  /**
   * Counts one refused request in the shared window and waits for the answer.
   *
   * @param family - the enrollment family
   * @param req - the request
   * @param identity - the identity the request named
   * @returns a promise of the throttle's 429 refusal when the count passed the
   *   limit, or null
   */
  countFailureShared(family, req, identity?) {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.countFailureShared(). family=" + family);
    const ws = self.websecurityModule();
    if (typeof ws.failedShared !== 'function') {
      self.countFailure(family, req, identity);
      log.debug("Leaving CertEnrollment.countFailureShared(). No shared " +
                "limiter.");
      return Promise.resolve(null);
    }
    log.debug("Leaving CertEnrollment.countFailureShared().");
    return ws.failedShared('enroll-' + family, req, identity || '',
                           self.limitsOf(family)).then(function (overLimit) {
      if (!overLimit) {
        return null;
      }
      return self.refuse('STS-ENROLL-0061', 429, 'Too many refused ' +
                         FAMILY_LABELS[family] + ' requests. Wait ' +
                         (overLimit.retryAfterS || 60) + ' seconds and try ' +
                         'again.');
    }, function (e) {
      log.debug("Caught in CertEnrollment.countFailureShared(): " +
                ((e && e.message) || e));
      return null;
    });
  }

  // Whether a refusal writer should wait for `countFailureShared()`.
  /**
   * Says whether a refusal writer should wait for `countFailureShared()`.
   *
   * @returns true when the limits are shared across the cluster
   */
  sharesThrottle() {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering CertEnrollment.sharesThrottle().");
    const ws = self.websecurityModule();
    log.debug("Leaving CertEnrollment.sharesThrottle().");
    return typeof ws.sharesLimits === 'function' && !!ws.sharesLimits();
  }

  // The retry-after of a throttled refusal, for a Retry-After header.
  /**
   * Reads a throttled refusal's retry-after, for a Retry-After header.
   *
   * @param refusal - the refusal
   * @returns the seconds, 60 when it names none
   */
  retryAfterOf(refusal) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.retryAfterOf().");
    const match = /Wait (\d+) seconds/.exec(String((refusal && refusal.why) ||
                                                   ''));
    log.debug("Leaving CertEnrollment.retryAfterOf().");
    return match ? Number(match[1]) : 60;
  }

  // The two halves of `changeHostName()` the pages and the API call by name.
  /**
   * Registers a host name on an entry: an administrator's act.
   *
   * @param entry - the entry
   * @param name - the host name or address
   * @param by - who added it
   * @returns `ok` and the names now held, or a refusal
   */
  addHostName(entry, name, by?) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.addHostName().");
    log.debug("Leaving CertEnrollment.addHostName().");
    return this.changeHostName(entry, name, true, by);
  }

  /**
   * Removes a registered host name from an entry.
   *
   * @param entry - the entry
   * @param name - the host name or address
   * @param by - who removed it
   * @returns `ok` and the names now held, or a refusal
   */
  removeHostName(entry, name, by?) {
    const { log } = this.deps;
    log.debug("Entering CertEnrollment.removeHostName().");
    log.debug("Leaving CertEnrollment.removeHostName().");
    return this.changeHostName(entry, name, false, by);
  }

  // DECLARED AT REQUIRE TIME, for `cluster/cluster.js`'s reason. The row is
  // four fixes and this file holds two of them; the other two are the ACME
  // Replay-Nonce and finalize claims in `acme/acme.ts` (through
  // `acme/acme_store.ts`) and the SPIFFE join token claim in
  // `spiffe/spiffe_api.ts`. The row names this file because the capability is
  // "an enrollment credential is spent once", and this is where they live.
  provideCapability(): void {
    const { log, capabilities } = this.deps;
    log.debug("Entering CertEnrollment.provideCapability().");
    capabilities.provide('enrollment.credentials-once');
    log.debug("Leaving CertEnrollment.provideCapability().");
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
const slot = new InstanceSlot<CertEnrollment>(
  'common/cert_enrollment',
  () => new CertEnrollment(CertEnrollment.defaultDeps()),
  CertEnrollment.wire,
  log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * Certificate enrollment's core: who may be issued a certificate for whom, and
 * what goes in it, for ACME, EST and SCEP (rule 3ag).
 *
 * The exports forward to the instance the composition root installs.
 *
 * @namespace
 */
export = {
  CertEnrollment: CertEnrollment,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: CertEnrollment): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  FAMILIES: CertEnrollment.FAMILIES,
  withheldValues: slot.forward('withheldValues'),
  transportRefusal: slot.forward('transportRefusal'),
  throttled: slot.forward('throttled'),
  throttledShared: slot.forward('throttledShared'),
  countFailure: slot.forward('countFailure'),
  countFailureShared: slot.forward('countFailureShared'),
  sharesThrottle: slot.forward('sharesThrottle'),
  retryAfterOf: slot.forward('retryAfterOf'),
  keyAlgName: slot.forward('keyAlgName'),
  rsaFloorFor: slot.forward('rsaFloorFor'),
  rsaFloorRefusal: slot.forward('rsaFloorRefusal'),
  admittedKeyAlg: slot.forward('admittedKeyAlg'),
  FAMILY_LABELS: CertEnrollment.FAMILY_LABELS,
  PROFILE_IDS: CertEnrollment.PROFILE_IDS,
  REFUSED_PROFILES: CertEnrollment.REFUSED_PROFILES,
  PROFILE_NEEDS: CertEnrollment.PROFILE_NEEDS,
  ATTRIBUTES: CertEnrollment.ATTRIBUTES,
  SECRET_ATTRIBUTES: CertEnrollment.SECRET_ATTRIBUTES,
  URN_PREFIX: CertEnrollment.URN_PREFIX,
  DEVICE_PROFILE: CertEnrollment.DEVICE_PROFILE,
  DEVICE_PROFILE_FAMILIES: CertEnrollment.DEVICE_PROFILE_FAMILIES,
  DEVICE_URN_PREFIX: CertEnrollment.DEVICE_URN_PREFIX,
  MAX_CREDENTIALS_PER_ENTRY: CertEnrollment.MAX_CREDENTIALS_PER_ENTRY,
  setDirectory: slot.forward('setDirectory'),
  hasDirectory: slot.forward('hasDirectory'),
  refuse: slot.forward('refuse'),
  isFamily: slot.forward('isFamily'),
  isKind: slot.forward('isKind'),
  wellFormedId: slot.forward('wellFormedId'),
  entryUri: slot.forward('entryUri'),
  organisationOf: slot.forward('organisationOf'),
  entryFromUri: slot.forward('entryFromUri'),
  namesEntry: slot.forward('namesEntry'),
  serviceAccountUriRefusal: slot.forward('serviceAccountUriRefusal'),
  isServiceAccount: slot.forward('isServiceAccount'),
  entryNamedByCertificate: slot.forward('entryNamedByCertificate'),
  entryOfCredentialId: slot.forward('entryOfCredentialId'),
  entryLabel: slot.forward('entryLabel'),
  resolveEntry: slot.forward('resolveEntry'),
  normalHostName: slot.forward('normalHostName'),
  normalSerial: slot.forward('normalSerial'),
  adminFor: slot.forward('adminFor'),
  sessionIsAdmin: slot.forward('sessionIsAdmin'),
  sessionPrincipal: slot.forward('sessionPrincipal'),
  authenticatePerson: slot.forward('authenticatePerson'),
  authenticateApplication: slot.forward('authenticateApplication'),
  authenticateCertificate: slot.forward('authenticateCertificate'),
  authenticatePresentedCertificate:
    slot.forward('authenticatePresentedCertificate'),
  authorizeTarget: slot.forward('authorizeTarget'),
  allowedProfiles: slot.forward('allowedProfiles'),
  applicationRules: slot.forward('applicationRules'),
  estSwitch: slot.forward('estSwitch'),
  checkProfile: slot.forward('checkProfile'),
  defaultProfile: slot.forward('defaultProfile'),
  profileForIdentifiers: slot.forward('profileForIdentifiers'),
  parseCsr: slot.forward('parseCsr'),
  targetFromRequest: slot.forward('targetFromRequest'),
  namesFor: slot.forward('namesFor'),
  issue: slot.forward('issue'),
  issueWithServerKey: slot.forward('issueWithServerKey'),
  enrolledOf: slot.forward('enrolledOf'),
  findEnrolled: slot.forward('findEnrolled'),
  certificateHolders: slot.forward('certificateHolders'),
  revokeEnrolled: slot.forward('revokeEnrolled'),
  revokeDeviceCertificates: slot.forward('revokeDeviceCertificates'),
  serverKeyOf: slot.forward('serverKeyOf'),
  escrowedOf: slot.forward('escrowedOf'),
  escrowedKeyOf: slot.forward('escrowedKeyOf'),
  pivCardHolders: slot.forward('pivCardHolders'),
  certificateBindingHolders: slot.forward('certificateBindingHolders'),
  createEab: slot.forward('createEab'),
  createEabHeld: slot.forward('createEabHeld'),
  findEab: slot.forward('findEab'),
  bindEab: slot.forward('bindEab'),
  bindEabOnce: slot.forward('bindEabOnce'),
  moveEabBinding: slot.forward('moveEabBinding'),
  deleteEab: slot.forward('deleteEab'),
  eabsOf: slot.forward('eabsOf'),
  createScepChallenge: slot.forward('createScepChallenge'),
  redeemScepChallenge: slot.forward('redeemScepChallenge'),
  redeemScepChallengeOnce: slot.forward('redeemScepChallengeOnce'),
  deleteScepChallenge: slot.forward('deleteScepChallenge'),
  scepChallengesOf: slot.forward('scepChallengesOf'),
  hostNamesOf: slot.forward('hostNamesOf'),
  addHostName: slot.forward('addHostName'),
  removeHostName: slot.forward('removeHostName'),
  certificatesInRealm: slot.forward('certificatesInRealm'),
  certificateCountsInRealm: slot.forward('certificateCountsInRealm'),
  eabsInRealm: slot.forward('eabsInRealm'),
  challengesInRealm: slot.forward('challengesInRealm'),
  hostNamesInRealm: slot.forward('hostNamesInRealm'),
  authorityOf: slot.forward('authorityOf'),
  caChainOf: slot.forward('caChainOf'),
  ensureAuthority: slot.forward('ensureAuthority'),
  derToPem: slot.forward('derToPem')
};
