// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: krb5_principals.js
//
// ---------------------------------------------------------------------------
// The mock KDC's principal database.
//
// A Kerberos KDC is, at bottom, a table of principals and their long-term keys.
// This is that table — one per trust realm, in a persisted store (see ONE
// PRINCIPAL DATABASE PER TRUST REALM below) — with every key derived on first
// use from a password in configuration rather than written down, because a key
// committed to a repository is a key. The stored keys of directory people and
// operator-made services are the exception (KEY SOURCE, below).
//
// **The misconfigured principals are the point, not padding.** A debugger is
// judged on how it renders failure, and the failures worth rendering are the
// ones a real deployment produces: an account whose supported encryption types
// no longer overlap with the client's (which in 2026 means RC4 being disabled),
// an account that is locked out, a password that has expired, a principal that
// does not exist, and a clock outside the tolerance. Each of those has an entry
// here so a test can drive it deliberately rather than by breaking something.
//
// Two facts about salt that this file exists to make concrete, because they are
// where an implementation that works against its own mock stops working against
// Active Directory:
//
//  * **The salt is not the principal name.** AD's default for a USER is the
//    realm followed by the sAMAccountName — `EXAMPLE.COMalice` — with no
//    separator and the realm upper case.
//  * **For a COMPUTER account it is a different shape entirely**: the realm,
//    then the literal `host`, then the short name in lower case, then the DNS
//    domain — `EXAMPLE.COMhostws01.example.com`. An implementation that derives
//    the salt from the principal name works until the first machine account,
//    which is exactly the point at which somebody is debugging a service and
//    not a user.
//
// Both are produced here, and the KDC hands whichever applies to the client in
// PA-ETYPE-INFO2. That is the only way a client can know it.
//
// **Anybody can authenticate, and everybody's password is the same.** See
// USER_PASSWORD below for why Kerberos cannot simply check no password the way
// the rest of this service does not in development mode, and
// findOrCreateUser() for the accounts
// that are not in the table until somebody asks for one.
//
// **ALL OF THAT IS DEVELOPMENT MODE (2026-09-12).** In product mode the fixture
// accounts, their literal passwords, the delegation rules and the second realm
// are not created, nothing is created on demand, and the account
// `krb5.servicePrincipal` names exists only where its password is set to
// something other than the value this repository publishes. See SEEDS_DEMO
// and buildDatabase().
//
// **AND SINCE #169 (2026-09-23) A PRODUCT KRBTGT IS RANDOM.** It is not
// derived from `krb5.krbtgtPassword` at all: the key source's `krbtgtKeys()`
// holds a random key per enctype, sealed on the directory entry
// `krbtgt/<REALM>@<REALM>`, with the PREVIOUS versions a rotation keeps — so
// a TGT sealed an instant before a rotation still opens. Development keeps
// the password-derived krbtgt until somebody rotates it by hand. See THE
// KRBTGT below and `kerberos/krb5_krbtgt_rotation.ts`.
//
// **AND SINCE LATER THE SAME DAY A PRODUCT KDC AUTHENTICATES THE DIRECTORY'S
// PEOPLE.** The sentence here read *what product mode does NOT yet do is give
// the people in the directory Kerberos accounts: a product KDC here
// authenticates nobody*. A person's long-term keys are now derived from their
// real password at the moment a plaintext one is in hand — when it is SET, and
// when a sign-in VERIFIES it — and stored, sealed, on their own directory
// entry. This file does not know how: it offers `setKeySource()`, which
// `krb5_person_keys.js` fills, and a user principal in product mode is resolved
// through it rather than from `krb5.userPassword`. The same slot answers a
// SERVICE principal an operator created with a random key. See KEY SOURCE
// below, and `kerberos/CLAUDE.md`.
// ---------------------------------------------------------------------------

// The codec's byte plumbing; the cryptography is `common/crypto.js`'s
// (#2647 P2), required below.
const kbytes = require('./krb5_bytes.js');
const kpac = require('./krb5_pac.js');
// `common/crypto.js`, for the SHA-256 an on-demand RID is derived from (see
// autoRidFor()) and, since #2647 P2, for every long-term key's
// string-to-key and the etype tables. `helpers.js` below already requires
// it at load, so this adds no file to what this module loads (#453).
const stsCrypto = require('../common/crypto');
const { log } = require('../common/helpers');
const config = require('../common/config');
// The mode. A LEAF (rule 3) that registers nothing and requires only `config`,
// which this module already requires — so it can neither move a route nor
// close a cycle.
const mode = require('../common/mode');
// PER TRUST REALM SINCE 2026-09-15 — the store below is a partition per realm,
// and this is also what `contextOf()` enters to build one. A LEAF that
// registers no route, so this cannot move a route or join a cycle.
const realms = require('../common/realms');
// ERROR CODES. A LEAF requiring nothing, already loaded through
// common/audit.js. Only tag() is used: every failure here happens
// while the principal database is built at require time, before a request or
// an audit ring exists to hold a row.
const errorCodes = require('../common/error_codes');
const cacheRegistry = require('../common/cache_registry');
const logInterval = require('../common/log_interval');
const DomainClasses = require('../common/domain_classes');

// ---------------------------------------------------------------------------
// ONE PRINCIPAL DATABASE PER TRUST REALM (2026-09-15).
//
// Until this date everything below the requires was a constant read at require
// time — `REALM`, the domain SID, the etypes, the kvno, every password —
// because the KDC was one of the socket families a trust realm did not get:
// port 88 has no path to put a realm segment in, so the database was the
// PROCESS's and was pinned to the default trust realm. **The Kerberos realm
// name inside every request is a discriminator the protocol already carries**,
// and the KDC now routes on it: each trust realm whose Kerberos is on has a
// `krb5.realm` of its own, a principal database of its own (a partition of the
// store below) and keys of its own, on the same port.
//
// So those values are a CONTEXT per trust realm — see `contextOf()` below —
// built from that realm's settings inside that realm:
//
//   * **THE DEFAULT REALM'S IS BUILT HERE, AT REQUIRE TIME, EXACTLY AS THE
//     CONSTANTS WERE**, from the process's values, and is never rebuilt — so a
//     process with no realms defined has the database it always had, and the
//     parent project's in-process jobs (which set KRB5_REALM and require this
//     file) see nothing different;
//   * **ANOTHER REALM'S IS BUILT ON FIRST USE**, only while its `krb5.enabled`
//     is on, and REBUILT when a setting it was built from changes on that realm
//     (`realms.onChange`). A realm whose Kerberos is off has an INACTIVE
//     context: no principal, and no name the KDC routes to it.
//
// `REALM`, `KDC_ETYPES` and the rest are still exported under the same names,
// as getters answering for the AMBIENT realm — the realm `realms.run()`
// entered, or the default one outside any. The KDC enters the realm a request
// is for before it looks anything up, which is what makes every reader below
// right without being told which realm it is in.
//
// **TRUSTS ARE RECORDS SINCE #430 (2026-10-19)**, and a trust realm may hold
// them for another trust realm's Kerberos realm — this paragraph read *what a
// realm does not get, by rcbj's decision: a trust with another trust realm*.
// No `krbtgt/<other realm>` is in this database any more: `find()` builds
// the inter-realm principal from the ambient realm's record in
// `kerberos/krb5_trusts.ts` (see THE TRUSTS, below). What stays the DEFAULT
// realm's is the development fixture of a partner's own database
// (PARTNER.COM), which this KDC answers as in development so a referral can
// be walked.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// WHETHER THIS DATABASE CARRIES THE FIXTURE ACCOUNTS, DECIDED ONCE
// (2026-09-12).
//
// Every account below `krbtgt` in DEFINITIONS — alice, bob, the locked and
// expired ones, the computer account, the four delegation services and their
// rules, the whole second realm and its trust — is DEMONSTRATION DATA, and the
// service accounts among them carry passwords written in this file. In
// development that is the point: each one drives a failure a client has to
// render. In product mode (`mode.seedsDemoData()` false) a fixture account with
// a password printed in a public repository is an account anybody can use, and
// a delegation rule nobody configured is a permission nobody granted, so none
// of it is created. What is left is what the service NEEDS: this realm's
// `krbtgt` — keyed at random from the directory since #169, never from a
// password — and the account `krb5.servicePrincipal` names, only where its
// password is not the published default (see `publishedDefault()` below).
//
// **CAPTURED WHEN THE DATABASE IS BUILT AND NOT READ PER REQUEST**, and that is
// the honest shape rather than a shortcut: the database and every long-term key
// in it are built at that moment. For the DEFAULT realm that is require time,
// in the PROCESS's mode, and changing `global.mode` later adds and removes no
// principal. For another trust realm (2026-09-15) it is when that realm's
// Kerberos is turned on, in THAT realm's mode — and a change to the realm's
// `global.mode` rebuilds its database, because a realm's settings are exactly
// what may change under a running process. `realmsServed()` reads the same
// captured value, `ctx.SEEDS_DEMO`, so the database and the realms it answers
// for cannot disagree.
// ---------------------------------------------------------------------------

// The value a setting ships with, read off its row rather than written out a
// second time here. A password equal to it is a password printed in this
// repository, whoever typed it.
/**
 * Returns the value a setting ships with, read off its settings row.
 *
 * @param key - the setting key
 * @returns the default, or undefined for an unknown key
 */
function publishedDefault(key) {
  log.debug("Entering publishedDefault().");
  const row =
      config.SETTINGS.filter(function (one) { return one.key === key; })[0];
  log.debug("Leaving publishedDefault().");
  return row ? row.dflt : undefined;
}

// ---------------------------------------------------------------------------
// The etypes this KDC will use at all, strongest first — `krb5.enctypes`, whose
// default is the literal this line used to carry. arcfour is in that default
// because the workflow has to be able to exercise it — Microsoft is retiring it
// and a debugger whose only story is "that is deprecated" cannot help anybody
// still running it — and taking 23 out is what a hardened deployment does.
// IN DEVELOPMENT MODE ONLY since #182 (2026-09-23): a product realm reads the
// list without it (RFC 8429) — see `configuredEtypes()` and
// `etypePermitted()` below.
//
// A number the Kerberos codec does not implement is REFUSED rather than
// dropped: a list that silently lost an entry would be a KDC offering less than
// its configuration says, and the first symptom would be KDC_ERR_ETYPE_NOSUPP
// for a client that asked for exactly what the operator wrote down.
// ---------------------------------------------------------------------------
/**
 * Parses an enctype list into the numbers the Kerberos codec implements;
 * anything else is a problem rather than dropped.
 *
 * @param list - a comma-separated string or an array of numbers
 * @returns `{ ids, problems }`
 */
function parseEtypes(list) {
  log.debug('Entering parseEtypes().');
  const ids = [];
  const problems = [];
  (Array.isArray(list) ? list : String(list || '').split(',')).forEach(
      function (raw) {
    const text = String(raw).trim();
    if (!text) {
      return;
    }
    const id = Number(text);
    if (!/^\d+$/.test(text) || !stsCrypto.krb5IsSupportedEtype(id)) {
      problems.push(text);
      return;
    }
    if (ids.indexOf(id) === -1) {
      ids.push(id);
    }
  });
  if (!ids.length && !problems.length) {
    problems.push('(an empty list)');
  }
  log.debug('Leaving parseEtypes(). ' + ids.length + ' etype(s), ' +
            problems.length + ' problem(s).');
  return { ids: ids, problems: problems };
}

// The etypes, for the realm being built. FATAL for the DEFAULT realm, whose
// database is built at require time, for `config.js`'s reason: a KDC answering
// with a narrower list than it was configured with is wrong in a way no page
// shows, and a throw out of a require lands as a stack trace whose top frame is
// node's loader. **For another trust realm it is NOT fatal** (2026-09-15): that
// value came from a realm override under a running process, and one realm's
// typo must not stop the service every other realm is on — so the realm's
// context is left inactive, with the sentence as its reason, and its name is
// not routed.
//
// READ THROUGH `mode.valueInForce()` SINCE #182 (2026-09-23): a product realm
// reads the list without `23` (rc4-hmac, which RFC 8429 deprecates) and says
// so once (STS-CORE-0106), so its principals are built with no RC4 etype at
// all. The build is not the only guard — the mode can change under a built
// database — which is what `etypePermitted()` below is for.
function configuredEtypes(realmId) {
  log.debug("Entering configuredEtypes().");
  const parsed = parseEtypes(mode.valueInForce('krb5.enctypes'));
  if (parsed.problems.length) {
    const sentence = 'krb5.enctypes (KRB5_ENCTYPES) names ' +
      parsed.problems.join(', ') + ', which the Kerberos codec here ' +
      'does not implement. It performs 17, 18, 19, 20 and 23 ' +
      '(aes128-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96, ' +
      'aes128-cts-hmac-sha256-128, aes256-cts-hmac-sha384-192, ' +
      'rc4-hmac); DES is decode-only.';
    if (realmId === realms.DEFAULT_ID) {
      log.fatal(errorCodes.tag('STS-KRB-0058') + 'krb5: NOT STARTING. ' +
                sentence);
      process.exit(1);
    }
    log.error(errorCodes.tag('STS-KRB-0058') + 'krb5: realm "' + realmId +
              '" has no KDC: ' + sentence);
    log.debug("Leaving configuredEtypes(). Refused for a realm.");
    return { ids: null, problem: sentence };
  }
  log.debug("Leaving configuredEtypes().");
  return { ids: parsed.ids, problem: '' };
}

// AD's salt for a user account: realm + sAMAccountName, no separator.
/**
 * Returns Active Directory's salt for a user account: the realm and the
 * sAMAccountName, no separator.
 *
 * @param realm - the Kerberos realm
 * @param name - the account name
 * @returns the salt
 */
function userSalt(realm, name) {
  log.debug("Entering userSalt().");
  log.debug("Leaving userSalt().");
  return realm + name;
}

// ---------------------------------------------------------------------------
// One password, and an account for anybody who asks.
//
// Everything else in this service checks no password at all in development
// mode — the username typed at /authn/login becomes the identity and that is
// the end of it. Kerberos cannot be made to work that way, and the reason is
// structural rather than a decision: the password IS the key.
// Pre-authentication is a timestamp encrypted under it, and the AS-REP's
// enc-part is encrypted under it too, so a KDC that accepted any password would
// still have to pick one to encrypt the reply with, and a client that used a
// different one could not read the ticket it was sent.
//
// So the nearest thing the protocol allows is what happens here: ONE password,
// shared by every user account, and an account for every username that turns
// up.
//
//  * Every USER principal in the table below has this password. None of them
//    carries a secret of its own any more — the accounts differ in the
//    BEHAVIOUR they exist to drive (locked, expired, aesonly, rc4only,
//    sensitive, noreauth), which is what they were ever for, and a test no
//    longer has to look a password up before it can drive one.
//  * A username that is not in the table at all is created on first sight by
//    findOrCreateUser(), with AD's user-shaped salt and a PAC identity of its
//    own.
//
// SERVICE, computer and krbtgt principals keep their own distinct passwords,
// and that is deliberate: nobody types them, and krbtgt/EXAMPLE.COM,
// krbtgt/PARTNER.COM and the trust have to hold three DIFFERENT secrets or
// every assertion about which key sealed which ticket would pass for the wrong
// reason.
//
// Read into each realm's context (`ctx.USER_PASSWORD`) when its database is
// built — see contextOf().
// ---------------------------------------------------------------------------

// The usernames that stay unknown, so KDC_ERR_C_PRINCIPAL_UNKNOWN is still
// reachable.
//
// Creating an account for whoever asks removes the obvious way to produce that
// error — name somebody who does not exist — and it is one of the errors most
// worth being able to produce on purpose, because a client that renders it as
// "wrong password" sends a person off to reset a password that was never the
// problem. These names are therefore refused rather than created, and they are
// configurable so a test can name its own.
/**
 * Returns the usernames that stay unknown (`krb5.unknownUsers`), so
 * KDC_ERR_C_PRINCIPAL_UNKNOWN is still reachable.
 *
 * @returns the names, lower-cased
 */
function reservedUnknown() {
  log.debug("Entering reservedUnknown().");
  log.debug("Leaving reservedUnknown().");
  return config.value('krb5.unknownUsers')
    .map(function (name) { return name.toLowerCase(); });
}

// ---------------------------------------------------------------------------
// THE HOSTS THIS MOCK WILL BE A SERVICE FOR, and why services are created on
// demand here when findOrCreateUser()'s own header argues they must not be.
//
// That argument stands and is not being overturned: a KDC that invents a
// service hands back a ticket sealed with a key the service does not hold, and
// the failure then surfaces at the AP exchange as "decrypt integrity check
// failed" — the same message a genuinely wrong key gives, pointing nowhere near
// the missing SPN. What removes it is that the invented key is NOT unknown to
// the service here: this process is both the KDC and the acceptor,
// krb5_service.js looks the presented SPN up in this same table, and so a
// ticket for a host created on demand opens with the key that sealed it. The
// objection was never to creating the principal; it was to creating one nobody
// can decrypt.
//
// WHY IT IS NEEDED. A client derives the SPN from the URL's host — that is what
// RFC 4559 clients do, browsers included — so it asks for HTTP/localhost,
// HTTP/sts or HTTP/127.0.0.1 depending on how this stack was reached, while the
// configured account is HTTP/web.example.com. Every one of those was
// KDC_ERR_S_PRINCIPAL_UNKNOWN, which is a real error with a real cause and
// exactly the wrong first experience of a workflow that is trying to teach the
// protocol rather than this mock's principal table.
//
// WHAT STAYS REFUSED, because the error has to remain reachable on purpose:
// anything whose host matches none of these entries.
// `HTTP/app.elsewhere.invalid` is the case the parent project's
// tests/krb5_tgs_ap.js relies on as the control for its cross-realm
// referrals, and it must keep failing. So must a name in the TRUSTED realm's
// domain, which is answered with a REFERRAL long
// before this is reached — see realmForService() and handleTgsReq().
//
// The matching rule is one list with one rule: a host matches an entry when it
// IS that entry or ends with a dot and that entry. So `example.com` covers
// `web.example.com` and `anything.example.com`, and a bare `localhost` or `sts`
// covers only itself. The default list is the realm's own domain plus the three
// names this project's own defaults reach the mock by; KRB5_SERVICE_DOMAINS
// replaces it entirely, and setting it to an empty string restores the old
// behaviour of creating nothing.
// ---------------------------------------------------------------------------
// config.js derives the default from krb5.realm, and an explicitly empty
// value still creates nothing — the distinction between "unset" and "set to
// nothing" that this expression used to make with `=== undefined` is now the
// distinction between a setting with no value anywhere and one set to ''.
//
// **AND IT IS THE ONE DERIVED SETTING A TRUST REALM'S VALUE MOVES**
// (2026-09-15). Its default is `<krb5.realm lower-cased>,localhost,sts,
// 127.0.0.1`, read where the context is built — inside the realm — so a realm
// named ACME.EXAMPLE.COM is willing to be `HTTP/web.acme.example.com` and not
// another realm's `HTTP/web.example.com`. `tests/config_realm_layer.js` carries
// that decision as the exemption to its rule about derived rows, which is where
// that file says such a decision gets written down.
function serviceDomainsFor() {
  log.debug("Entering serviceDomainsFor().");
  log.debug("Leaving serviceDomainsFor().");
  return config.value('krb5.serviceDomains').map(function (name) {
    return String(name).toLowerCase();
  });
}

// One password for every service created on demand
// (`ctx.AUTO_SERVICE_PASSWORD`), and it is PUBLISHED by GET /krb5/principals
// for the same reason USER_PASSWORD is: a debugger whose accounts are unusable
// without reading the source is worse than one that says what they are. It is
// what lets a reader decrypt a service ticket this service issued — the
// ticket's
// own EncTicketPart, the PAC inside it, the four signatures — which is
// otherwise the one thing a client can never see. The CONFIGURED service
// accounts keep their own separate passwords, so nothing about this weakens an
// assertion about which key sealed which ticket.

// ---------------------------------------------------------------------------
// The domain SID, and the account data that goes into the PAC.
//
// A Kerberos ticket says WHO you are; a Windows service authorizes on the
// groups in the PAC. So every principal here carries the identity a real AD
// account would — a RID, a primary group, group memberships and
// UserAccountControl flags — and the KDC assembles that into a PAC ([MS-PAC])
// inside each ticket it issues. Without it the workflow can show a ticket for
// alice and nothing at all about what alice may do, which is the question
// people actually arrive with.
//
// The domain SID is a fixed made-up one. Real ones are random per domain, and
// the only thing that matters here is that it is the same in every ticket,
// since a service compares SIDs and not names.
//
// Per trust realm (`ctx.DOMAIN_SID`, 2026-09-15): a realm that inherits the
// process's SID and a realm that sets its own are both things worth being able
// to build, and a service authorizing on the PAC is exactly where the
// difference shows.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// The second realm: a development fixture of a PARTNER'S OWN DATABASE.
//
// A cross-realm trust is not a configuration flag: it is a SHARED KEY,
// `krbtgt/<the other realm>@<this realm>`, held by both KDCs. That is the
// whole mechanism, and it is why a referral works at all — the issuing KDC
// seals a ticket-granting ticket with a key the OTHER realm's KDC can open,
// and nothing else passes between them. **THE KEY IS A TRUST RECORD SINCE
// #430** (`kerberos/krb5_trusts.ts`), one per partner in the realm's own
// directory subtree, and the four process-wide settings that built it until
// then (`krb5.trustedRealm`, `krb5.trustPassword`, `krb5.trustedDomainSid`,
// `krb5.trustedKrbtgtPassword`) are retired with no shim.
//
// What stays HERE is the partner's own side, in development only: the
// default realm's KDC also answers as PARTNER.COM — its krbtgt, a user and a
// service — so the whole referral chase is reachable without a second KDC.
// One process serving two realms from one database is a simplification a
// real deployment never makes; it hides finding the other realm's KDC (DNS
// and SRV records) and none of the protocol. Its domain SID differs from this
// realm's, which is the point of having it: SID filtering across a trust is
// about whose domain a SID belongs to. A trust between two TRUST REALMS of
// this process needs none of this — each answers for its own realm.
// ---------------------------------------------------------------------------
/**
 * The development partner realm the default trust realm's KDC also answers
 * as, and the partner of the trust record seeded beside it (#430).
 */
const DEV_PARTNER_REALM = 'PARTNER.COM';
/**
 * The development partner realm's DNS domain.
 */
const DEV_PARTNER_DOMAIN = DEV_PARTNER_REALM.toLowerCase();
/**
 * The development partner realm's domain SID.
 */
const DEV_PARTNER_DOMAIN_SID = 'S-1-5-21-2035427030-2118130302-1178042555';

// ---------------------------------------------------------------------------
// THE TRUSTS (#430), reached LAZILY and inside a `try`. `krb5_trusts.ts` is
// required by nothing at load here, so a process loads it only on the first
// cross-realm name — and a process without it (the parent project's
// in-process Kerberos jobs copied this file's closure, which kept it out
// until #1280) has no trusts and says so, rather than failing at load. Its
// own requires are `common/` leaves already loaded; it reaches this file back
// lazily, which is why this is not a cycle at load.
// ---------------------------------------------------------------------------
let trustsMissingLogged = false;

function trustRegister() {
  log.debug("Entering trustRegister().");
  try {
    const found = require('./krb5_trusts');
    log.debug("Leaving trustRegister().");
    return found;
  } catch (e) {
    log.debug('Caught in trustRegister(): ' + ((e && e.message) || e));
    if (!trustsMissingLogged) {
      trustsMissingLogged = true;
      log.warn(errorCodes.tag('STS-KRB-0225') + 'krb5: the Kerberos trust ' +
               'register (kerberos/krb5_trusts) could not be loaded, so ' +
               'this KDC holds no trust: ' + ((e && e.message) || e));
    }
    log.debug("Leaving trustRegister(). Not loadable.");
    return null;
  }
}

// [MS-SAMR] section 2.2.1.13's USER_ACCOUNT codes — NOT the LDAP
// userAccountControl bits, which share most of these names and none of their
// values.
/**
 * The [MS-SAMR] USER_ACCOUNT codes carried in a PAC, not the LDAP
 * userAccountControl bits.
 */
const UAC = {
  NORMAL_ACCOUNT: 0x00000010,
  WORKSTATION_TRUST_ACCOUNT: 0x00000080,
  SERVER_TRUST_ACCOUNT: 0x00000100,
  DONT_EXPIRE_PASSWORD: 0x00000200,
  ACCOUNT_DISABLED: 0x00000001,
  ACCOUNT_AUTO_LOCKED: 0x00000400,
  TRUSTED_FOR_DELEGATION: 0x00002000,
  NOT_DELEGATED: 0x00004000,
  DONT_REQUIRE_PREAUTH: 0x00010000,
  PASSWORD_EXPIRED: 0x00020000,
  TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION: 0x00040000,
  USE_DES_KEY_ONLY: 0x00008000
};

// Well-known RIDs. 513 is Domain Users, which every account belongs to.
/**
 * Well-known RIDs: Domain Users, Domain Admins, Domain Computers, Domain
 * Controllers and Protected Users.
 */
const RID = {
  DOMAIN_USERS: 513,
  DOMAIN_ADMINS: 512,
  DOMAIN_COMPUTERS: 515,
  DOMAIN_CONTROLLERS: 516,
  PROTECTED_USERS: 525
};

// AD's salt for a computer account: realm + "host" + short name (lower case) +
// the DNS domain. Nothing about this is derivable from the principal string,
// which is why ETYPE-INFO2 exists.
/**
 * Returns Active Directory's salt for a computer account: the realm, `host`,
 * the short name and the DNS domain, lower-cased.
 *
 * @param realm - the Kerberos realm
 * @param shortName - the host's short name
 * @param dnsDomain - the DNS domain
 * @returns the salt
 */
function hostSalt(realm, shortName, dnsDomain) {
  log.debug("Entering hostSalt().");
  log.debug("Leaving hostSalt().");
  return realm + 'host' + String(shortName).toLowerCase() + '.' +
         String(dnsDomain).toLowerCase();
}

// The table. `name` is the principal's components; everything else is the
// behaviour a test may want to drive.
//
// A USER entry carries no `password`: register() gives it USER_PASSWORD, the
// one every user here shares. A service, computer or krbtgt entry names its
// own.
//
// **THE FIRST ENTRY IS INFRASTRUCTURE AND EVERY OTHER ONE IS A FIXTURE** (see
// SEEDS_DEMO above). The HTTP/web entry among the fixtures is REPLACED by the
// account `krb5.servicePrincipal` names when the two are the same name, which
// they are at the default settings — see `configuredServiceDefinition()`.
//
// **BUILT PER REALM, FROM THAT REALM'S NAME** (2026-09-15):
// `definitionsFor(ctx)` returns `{ krbtgt, fixtures, trusted }`, so a realm
// named ACME.EXAMPLE.COM has `alice@ACME.EXAMPLE.COM` salted
// `ACME.EXAMPLE.COMalice` and `HTTP/web.acme.example.com`, and only the DEFAULT
// realm's list carries the development partner realm's own accounts. No list
// carries a trust key since #430: that is a trust record's.
function definitionsFor(ctx) {
  log.debug("Entering definitionsFor(). realm=" + ctx.REALM);
  const REALM = ctx.REALM;
  const DOMAIN = ctx.DOMAIN;
  // PRODUCT'S KRBTGT HAS NO PASSWORD (#169): `directoryKeys` says its key is
  // the key source's, and `register()` then leaves `password` null, so no
  // cache miss can ever derive a krbtgt key from anything.
  const KRBTGT_DEFINITION = ctx.KRBTGT_FROM_PASSWORD ? {
    name: ['krbtgt', REALM],
    type: 2,                                 // NT-SRV-INST
    password: ctx.KRBTGT_PASSWORD,
    salt: userSalt(REALM, 'krbtgt'),
    description: 'the ticket-granting service, whose key seals every TGT'
  } : {
    name: ['krbtgt', REALM],
    type: 2,                                 // NT-SRV-INST
    directoryKeys: true,
    salt: userSalt(REALM, 'krbtgt'),
    description: 'the ticket-granting service, whose key seals every TGT: ' +
                 'a RANDOM key kept sealed on the directory and rotated'
  };

  const DEFINITIONS = [
    KRBTGT_DEFINITION,
    {
      name: ['alice'],
      type: 1,                                   // NT-PRINCIPAL
      salt: userSalt(REALM, 'alice'),
      description: 'an ordinary user; pre-authentication required, as Active ' +
                   'Directory requires it',
      pac: {
        rid: 1104,
        fullName: 'Alice Example',
        groups: [RID.DOMAIN_USERS, RID.DOMAIN_ADMINS],
        userAccountControl: UAC.NORMAL_ACCOUNT,
        // The two well-known SIDs that record HOW an identity was established.
        // A real AD puts the first one in every PAC it issues from a password
        // logon, and a service can refuse an identity the KDC merely asserted —
        // which is why they are here rather than being tidied away as noise.
        extraSids: ['S-1-18-1', 'S-1-5-11']
      }
    },
    {
      name: ['bob'],
      type: 1,
      salt: userSalt(REALM, 'bob'),
      description: 'a second user, for impersonation and delegation cases',
      pac: {
        rid: 1105,
        fullName: 'Bob Example',
        groups: [RID.DOMAIN_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT,
        extraSids: ['S-1-18-1', 'S-1-5-11']
      }
    },
    {
      // The account whose UF_DONT_REQUIRE_PREAUTH is set. A KDC answers its
      // AS-REQ with a ticket rather than with KDC_ERR_PREAUTH_REQUIRED, which
      // is worth being able to SEE: it is the difference between the
      // two-message dance and the one-message one, and a client has to handle
      // both.
      name: ['noreauth'],
      type: 1,
      salt: userSalt(REALM, 'noreauth'),
      requiresPreAuth: false,
      description: 'pre-authentication NOT required, so the AS-REQ is ' +
                   'answered directly',
      pac: {
        rid: 1106,
        groups: [RID.DOMAIN_USERS],
        // The flag that MAKES this account behave differently, in the PAC as
        // well as in the KDC's behaviour. Two views of one setting: a debugger
        // should show both, because seeing DONT_REQUIRE_PREAUTH in the PAC is
        // what explains the exchange the reader just watched happen in one
        // message instead of two.
        userAccountControl: UAC.NORMAL_ACCOUNT | UAC.DONT_REQUIRE_PREAUTH,
        extraSids: ['S-1-18-1', 'S-1-5-11']
      }
    },
    {
      name: ['locked'],
      type: 1,
      salt: userSalt(REALM, 'locked'),
      revoked: true,
      description: 'a disabled or locked-out account (KDC_ERR_CLIENT_REVOKED)',
      pac: {
        rid: 1107,
        groups: [RID.DOMAIN_USERS],
        userAccountControl:
          UAC.NORMAL_ACCOUNT | UAC.ACCOUNT_DISABLED | UAC.ACCOUNT_AUTO_LOCKED
      }
    },
    {
      name: ['expired'],
      type: 1,
      salt: userSalt(REALM, 'expired'),
      passwordExpired: true,
      description: 'a password past its expiry (KDC_ERR_KEY_EXPIRED)',
      pac: {
        rid: 1108,
        groups: [RID.DOMAIN_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT | UAC.PASSWORD_EXPIRED,
        passwordMustChange: new Date('2020-01-01T00:00:00Z')
      }
    },
    {
      // The 2026 case. An account whose msDS-SupportedEncryptionTypes has had
      // RC4 removed will refuse a client that offers only RC4, and the error is
      // KDC_ERR_ETYPE_NOSUPP — which reads as "the KDC is broken" unless you
      // know what it means.
      name: ['aesonly'],
      type: 1,
      salt: userSalt(REALM, 'aesonly'),
      etypes: [18, 17],
      description: 'AES only — offers no RC4, which is what a hardened AD ' +
                   'account looks like',
      pac: {
        rid: 1109,
        groups: [RID.DOMAIN_USERS, RID.PROTECTED_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT
      }
    },
    {
      // ...and its opposite, an old account that has only ever had an RC4 key.
      // On a Windows Server 2025 domain controller this is the one that stops
      // working.
      name: ['rc4only'],
      type: 1,
      salt: userSalt(REALM, 'rc4only'),
      etypes: [23],
      description: 'arcfour-hmac-md5 only — the legacy account that a 2025 ' +
                   'baseline breaks',
      pac: {
        rid: 1110,
        groups: [RID.DOMAIN_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT | UAC.USE_DES_KEY_ONLY
      }
    },
    {
      // "Account is sensitive and cannot be delegated" — [MS-SAMR]'s
      // USER_ACCOUNT code NOT_DELEGATED (0x4000). It is the ONE control that
      // stops unconstrained delegation taking a privileged account's
      // ticket-granting ticket, and it lives on the account being protected
      // rather than on any service. A KDC must refuse to issue this account a
      // forwardable ticket at all, which is what makes the protection work no
      // matter which service the user visits.
      name: ['sensitive'],
      type: 1,
      salt: userSalt(REALM, 'sensitive'),
      notDelegated: true,
      description: 'flagged sensitive and cannot be delegated — the KDC ' +
                   'refuses it a forwardable ticket, so no service can ' +
                   'forward its TGT',
      pac: {
        rid: 1130,
        groups: [RID.DOMAIN_USERS, RID.DOMAIN_ADMINS, RID.PROTECTED_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT | UAC.NOT_DELEGATED
      }
    },
    {
      // A computer account, present so the host-shaped salt is exercised by
      // something rather than only described.
      name: ['host', 'ws01.' + DOMAIN],
      type: 3,                                   // NT-SRV-HST
      password: 'machine-account-password',
      salt: hostSalt(REALM, 'ws01', DOMAIN),
      description: 'a computer account, whose salt is host-shaped rather ' +
                   'than name-shaped',
      pac: {
        rid: 1111,
        // A machine account is not a user: its primary group is Domain
        // Computers and its UAC says WORKSTATION_TRUST_ACCOUNT. An
        // implementation that assumes every PAC describes a person gets this
        // wrong in a way no user account reveals.
        primaryGroupRid: RID.DOMAIN_COMPUTERS,
        groups: [RID.DOMAIN_COMPUTERS],
        userAccountControl: UAC.WORKSTATION_TRUST_ACCOUNT
      }
    },
    {
      // The ordinary service a ticket gets requested for — the AP exchange's
      // target, and the one used as an UNAUTHORIZED delegation target by the
      // tests, since nothing permits the front end to reach it.
      name: ['HTTP', 'web.' + DOMAIN],
      type: 3,
      password: 'service-account-password',
      salt: userSalt(REALM, 'HTTPweb'),
      okAsDelegate: true,
      description: 'an HTTP service principal, flagged ok-as-delegate'
    },
    {
      // -----------------------------------------------------------------------
      // DELEGATION, configured two DIFFERENT WAYS on purpose.
      //
      // `frontend` is trusted for CLASSIC constrained delegation: the
      // permission lives on the FRONT-END account, as msDS-AllowedToDelegateTo,
      // and only a domain admin can set it. `backend-rbcd` authorizes
      // RESOURCE-BASED constrained delegation: the permission lives on the
      // BACK-END account, as msDS-AllowedToActOnBehalfOfOtherIdentity, and
      // whoever controls that object can set it themselves.
      //
      // That difference is the entire security story of RBCD, and it is why
      // both are here. Same protocol messages, same KDC options, opposite
      // direction of trust — and the second one turns "I can write to this
      // computer object" into "I can reach this service as anybody".
      // -----------------------------------------------------------------------
      name: ['HTTP', 'frontend.' + DOMAIN],
      type: 3,
      password: 'frontend-service-password',
      salt: userSalt(REALM, 'HTTPfrontend'),
      okAsDelegate: true,
      // TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION is what lets it get a
      // FORWARDABLE ticket out of S4U2Self — the protocol-transition half.
      // Without it S4U2Self still works and returns a ticket that is not
      // forwardable, so classic S4U2Proxy then fails for a reason that looks
      // nothing like a missing flag on the front-end account.
      trustedToAuthenticateForDelegation: true,
      // Classic constrained delegation: the list of services this one may reach
      // as anybody. Note it names a SERVICE, not an account — and the SPN has
      // to match exactly.
      allowedToDelegateTo: ['HTTP/backend.' + DOMAIN],
      description: 'a front-end service trusted for CLASSIC constrained ' +
                   'delegation (S4U2Self + S4U2Proxy to HTTP/backend), and ' +
                   'for protocol transition',
      pac: {
        rid: 1120,
        groups: [RID.DOMAIN_USERS],
        userAccountControl:
          UAC.NORMAL_ACCOUNT | UAC.TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION |
          UAC.DONT_EXPIRE_PASSWORD
      }
    },
    {
      name: ['HTTP', 'backend.' + DOMAIN],
      type: 3,
      password: 'backend-service-password',
      salt: userSalt(REALM, 'HTTPbackend'),
      description: 'the back-end reached by CLASSIC constrained delegation — ' +
                   'it authorizes nothing itself; the permission is on the ' +
                   'front end',
      pac: { rid: 1121, groups: [RID.DOMAIN_USERS],
             userAccountControl: UAC.NORMAL_ACCOUNT }
    },
    {
      // The same classic configuration as `frontend` MINUS
      // TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION. This account exists because
      // that flag's absence is invisible where it is set: S4U2Self still
      // succeeds and returns a ticket that simply is not forwardable, and
      // classic S4U2Proxy then fails a step later complaining about the
      // evidence. Two accounts differing in exactly one attribute is the only
      // way to show which attribute did it.
      name: ['HTTP', 'notrusted.' + DOMAIN],
      type: 3,
      password: 'notrusted-service-password',
      salt: userSalt(REALM, 'HTTPnotrusted'),
      trustedToAuthenticateForDelegation: false,
      allowedToDelegateTo: ['HTTP/backend.' + DOMAIN],
      description: 'allowed to delegate to HTTP/backend but NOT trusted for ' +
                   'protocol transition, so its S4U2Self ticket is not ' +
                   'forwardable and classic S4U2Proxy fails',
      pac: { rid: 1123, groups: [RID.DOMAIN_USERS],
             userAccountControl: UAC.NORMAL_ACCOUNT }
    },
    {
      name: ['HTTP', 'rbcd.' + DOMAIN],
      type: 3,
      password: 'rbcd-service-password',
      salt: userSalt(REALM, 'HTTPrbcd'),
      // RESOURCE-based: this account names who may act on ITS behalf. The list
      // is on the TARGET, which is the inversion that matters.
      allowedToActOnBehalfOf: ['HTTP/frontend.' + DOMAIN],
      description: 'a back-end that authorizes RESOURCE-BASED constrained ' +
                   'delegation itself, naming HTTP/frontend as permitted to ' +
                   'act on its behalf',
      pac: { rid: 1122, groups: [RID.DOMAIN_USERS],
             userAccountControl: UAC.NORMAL_ACCOUNT }
    }
  ];

  // The development partner realm's own database: its own ticket-granting
  // service, a user and a service to reach — which is the destination a
  // referral is FOR. There is deliberately NO copy of the trust key here.
  //
  // The inter-realm key is krbtgt/PARTNER.COM@EXAMPLE.COM — one key, whose
  // realm is the ISSUING realm — and both sides consult the same TRUST RECORD
  // for it (#430): the issuer to seal the referral, and the target because
  // the arriving ticket's own `realm` field says EXAMPLE.COM, which is what
  // handleTgsReq looks it up by. A second copy would be two secrets that have
  // to stay equal, and the failure when they drift is "the ticket does not
  // decrypt" at the second KDC — a message about a ticket for a problem about
  // a trust. One record cannot drift from itself.
  //
  // What PARTNER.COM does need is its OWN ticket-granting service, whose key is
  // a different secret from the trust: it signs the PAC and seals tickets for
  // its own services. Giving it the trust password would have made the two
  // indistinguishable, and every assertion about which key signed what would
  // have passed for the wrong reason.
  // Its krbtgt password is a literal of this fixture: the setting that held
  // it (`krb5.trustedKrbtgtPassword`) was retired by #430 with the other three.
  const TRUSTED_DEFINITIONS = [
    {
      name: ['krbtgt', DEV_PARTNER_REALM],
      type: 2,
      password: 'partner-krbtgt-password',
      salt: userSalt(DEV_PARTNER_REALM, 'krbtgt'),
      realm: DEV_PARTNER_REALM,
      description: DEV_PARTNER_REALM + "'s own ticket-granting service — NOT " +
                                       "the trust key"
    },
    {
      // A user native to the trusted realm. Without one, the second realm is
      // only ever a referral TARGET and the code path where a ticket-granting
      // ticket is looked up in its own realm is never exercised —
      // krbtgt/PARTNER.COM exists in both databases, so a lookup that defaults
      // to the local realm finds the TRUST key instead of this realm's own, and
      // every ticket issued inside PARTNER.COM would be sealed with the wrong
      // secret. A referral test cannot catch that, because there the ticket's
      // realm and the default happen to agree.
      name: ['carol'],
      type: 1,
      salt: userSalt(DEV_PARTNER_REALM, 'carol'),
      realm: DEV_PARTNER_REALM,
      description: 'a user in ' + DEV_PARTNER_REALM + ', so that realm is a ' +
                   'realm and not just a target',
      pac: {
        rid: 2104,
        fullName: 'Carol Partner',
        groups: [RID.DOMAIN_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT,
        extraSids: ['S-1-18-1', 'S-1-5-11']
      }
    },
    {
      name: ['HTTP', 'app.' + DEV_PARTNER_DOMAIN],
      type: 3,
      password: 'partner-service-password',
      salt: userSalt(DEV_PARTNER_REALM, 'HTTPapp'),
      realm: DEV_PARTNER_REALM,
      description: 'a service in ' + DEV_PARTNER_REALM + ', reachable only ' +
                   'by following a referral',
      pac: {
        rid: 2101,
        groups: [RID.DOMAIN_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT
      }
    }
  ];

  // The development partner's own database is the DEFAULT realm's alone.
  // Another trust realm's KDC reaches a partner only through a trust record
  // (#430), never through a fixture.
  const fixtures = DEFINITIONS.filter(function (def) {
    return def !== KRBTGT_DEFINITION;
  });
  log.debug("Leaving definitionsFor().");
  return { krbtgt: KRBTGT_DEFINITION, fixtures: fixtures,
           trusted: ctx.isDefault ? TRUSTED_DEFINITIONS : [] };
}

// Which realms this KDC answers for, AS THE AMBIENT TRUST REALM. A real KDC
// answers for exactly one; the default realm's answers for two in development
// so the whole referral chase is reachable without a second KDC.
//
// **ONE IN PRODUCT MODE.** The second realm, its krbtgt, its user and its
// service are all fixtures (`ctx.SEEDS_DEMO`), so a KDC that went on answering
// for PARTNER.COM would be answering for a realm it holds nothing in.
// KDC_ERR_WRONG_REALM is the true answer to a request naming it. (Its trust
// RECORD is seeded in development only as well, by `krb5_trusts.ts`.)
//
// **ONE, OR NONE, IN ANOTHER TRUST REALM** (2026-09-15): its own name while its
// Kerberos is on, and nothing while it is off.
/**
 * Returns the Kerberos realms the ambient trust realm's KDC answers for: the
 * default realm's own and, in development, the trusted realm; another realm's
 * own name, or none while its Kerberos is off.
 *
 * @returns the realm names
 */
function realmsServed() {
  log.debug("Entering realmsServed().");
  const ctx = current();
  log.debug("Leaving realmsServed().");
  return servedBy(ctx);
}

function servedBy(ctx) {
  log.debug("Entering servedBy().");
  // `enabledIn()` as well as `active`: the default realm's context is built
  // once and stays active, and `krb5.enabled` is runtime on the service.
  if (!ctx || !ctx.active || !enabledIn(ctx.id)) {
    log.debug("Leaving servedBy(). Inactive.");
    return [];
  }
  log.debug("Leaving servedBy().");
  return ctx.isDefault && ctx.SEEDS_DEMO ? [ctx.REALM, DEV_PARTNER_REALM] :
                                           [ctx.REALM];
}

/**
 * Returns the domain SID of a Kerberos realm this KDC answers for.
 *
 * @param realm - the Kerberos realm
 * @returns the SID
 */
function domainSidFor(realm) {
  log.debug("Entering domainSidFor().");
  const ctx = current();
  log.debug("Leaving domainSidFor().");
  return ctx.isDefault && ctx.SEEDS_DEMO && realm === DEV_PARTNER_REALM ?
    DEV_PARTNER_DOMAIN_SID : ctx.DOMAIN_SID;
}

// Which realm a service principal belongs to, decided from its HOST NAME.
//
// This is the piece that does not look like protocol and is: a client asks for
// HTTP/app.partner.com without knowing which realm that is, and its own KDC has
// to work it out. Windows does it by looking the SPN up in the forest and,
// failing that, by matching the host's DNS suffix against the trusted domains —
// which is exactly the suffix match below, and exactly why a service whose DNS
// name does not match its realm is such a persistent source of "the KDC says
// the principal is unknown" on hosts that plainly exist.
//
// Returns null when nothing claims it, which is a genuine
// KDC_ERR_S_PRINCIPAL_UNKNOWN rather than a referral.
/**
 * Decides which realm a service principal belongs to from its host name's DNS
 * suffix.
 *
 * @param nameComponents - the principal's name components, host last
 * @returns the realm name, or null when nothing claims it
 */
function realmForService(nameComponents) {
  log.debug("Entering realmForService().");
  if (!nameComponents || nameComponents.length < 2) {
    log.debug("Leaving realmForService().");
    return null;
  }
  const ctx = current();
  if (!ctx.active) {
    log.debug("Leaving realmForService(). No KDC in this realm.");
    return null;
  }
  const host = String(nameComponents[nameComponents.length - 1]).toLowerCase();
  // THE TRUST RECORDS' ROUTED SUFFIXES (#430), the most specific match, with
  // this realm's own domain winning over a suffix no longer than it. What
  // comes back is the NEXT HOP — the partner whose record routes the host —
  // which for a transitive trust may not be the service's own realm: that
  // partner's KDC routes it on.
  const register = trustRegister();
  const routed = register ? register.routeHost(host, ctx.DOMAIN) : null;
  if (routed) {
    log.debug("Leaving realmForService(). Routed to " + routed.partner +
              " by the trust record's suffix " + routed.suffix + ".");
    return routed.partner;
  }
  if (host === ctx.DOMAIN || host.endsWith('.' + ctx.DOMAIN)) {
    log.debug("Leaving realmForService().");
    return ctx.REALM;
  }
  log.debug("Leaving realmForService().");
  return null;
}

// Keys are derived once, lazily, and cached: string-to-key is thousands of
// PBKDF2 rounds per etype per principal, and deriving them all at startup would
// make the service slow to start for keys most runs never use.
// -------------------------------------------------------------------------
// PERSISTED (2026-09-06), AND PER TRUST REALM SINCE 2026-09-15.
// It was `realms.sharedMap()` — one row set for the process, `scope: 'shared'`
// — while the KDC was one of the socket families a trust realm did not get.
// Each realm's principal database is now a PARTITION of a `realms.map()`, so a
// realm removed takes its principals with it and `tests/realm_isolation.js`
// holds it to the same rule as every other per-realm store. The map key still
// carries the Kerberos realm (see keyOf()), because the default realm's
// partition holds two Kerberos realms in development.
// -------------------------------------------------------------------------
// **A LONG-TERM KEY IS THE PASSWORD**, which is why every row here is sealed
// before it reaches the store.
//
// ---------------------------------------------------------------------------
// A RESTORED ROW DOES NOT GET TO OVERRIDE THE SETTINGS (2026-09-12).
//
// This store holds two kinds of row, and until this date a restore treated
// them as one. A CONFIGURED principal — krbtgt, the acceptor's account built
// from `krb5.servicePrincipal` / `krb5.servicePassword` / `krb5.serviceSalt`,
// every fixture — is BUILT FROM SETTINGS AND CODE by buildDatabase() at require
// time, and only then written down. A RUNTIME-MADE principal — one
// findOrCreateUser()/findOrCreateService() invented (`autoCreated`), or a
// directory person directoryUser() registered (`directoryKeys`) — exists
// nowhere BUT the store.
//
// The restore put back whole rows. So a configured account came back with the
// password, salt, etypes and kvno it had when the row was written, and a
// changed `krb5.servicePassword` (or `krb5.enctypes`, or `krb5.kvno`) silently
// did not take effect for as long as that row lived. Worse, a process whose
// settings no longer create an account — product mode after a development run,
// a krbtgt refused for its published password, a renamed SPN — had it put
// back anyway, with whatever password it was written with.
//
// **THE RULE, AT THE ONE BOUNDARY BOTH DOORS REACH.** `reconcile` below is
// asked by the store's `restore` and `remove` accessors, which are what the
// startup restore AND the replication applier call — so another process's
// write obeys it exactly as a restart does. **It is asked about the realm the
// row belongs to** (2026-09-15), and answers from that realm's context:
//
//   * a key THIS PROCESS CONFIGURED in that realm (`ctx.configuredKeys`) keeps
//     every field its settings built and takes only RUNTIME_FIELDS from the
//     row. A difference
//     in anything else is LOGGED (STS-KRB-0111), by field name and never by
//     value, so an operator can see that a stored row was stale;
//   * a RUNTIME-MADE row is restored WHOLE — it has no other source;
//   * any other row is NOT restored (STS-KRB-0112): it claims to be configured
//     and this process's settings do not configure it;
//   * a replicated REMOVAL of a configured key is refused (STS-KRB-0113) — a
//     configured account exists because the settings build it, and nothing in
//     this service deletes one.
//
// **WHAT IS RUNTIME STATE ON A CONFIGURED PRINCIPAL IS THE SIGN-OUT, IN THREE
// FIELDS**, and that is a finding rather than a guess: every write to a
// configured principal after buildDatabase() is signOut() (from
// `logout/logout.ts`) or clearSignOut() (the console's development-only
// restore-kerberos, `admin-core/admin_actions.ts`). signOut() writes
// `signedOutAt` and `signOutHorizon`; clearSignOut() writes `signOutClearedAt`
// (#111 — the KDC's AS handler cleared the stamp until then, and no longer
// writes anything here). `revoked` looks like runtime state and is not — it is
// set only by the `locked` fixture's definition and nothing mutates it.
// directoryUser() moves `kvno`, `salt` and `etypes`, but only on a
// `directoryKeys` record, which is restored whole. A field that becomes runtime
// state later is a row added to RUNTIME_FIELDS, in the same commit as its first
// writer — or a restart silently undoes that writer's work.
//
// **ALL THREE ARE INSTANTS, AND ALL THREE MERGE BY THE LATER ONE (#111).** An
// incoming row does not REPLACE them: reconcileRestored() keeps whichever of
// the held and the incoming value is later, for a configured principal and for
// a runtime-made one restored whole alike. A sign-out can therefore never be
// lost to another node's write of the same row that carried an older copy —
// the last-writer-wins race `kerberos/CLAUDE.md` recorded on 2026-09-14, when
// an AS exchange on one node could land its clear after a sign-out committed
// on another. Nothing moves a stamp backwards any more: the undo is a THIRD
// instant (`signOutClearedAt`) that beats a stamp older than itself, rather
// than a null that a max could not tell from "never".
//
// **NOTHING IS WRITTEN BACK.** A stale stored row is corrected the next time
// anything writes that key (a sign-out writes the WHOLE record this process
// holds, which carries the current settings). Rewriting from inside the
// applier would be two processes with different settings exchanging one row
// for ever — the one unbounded failure `persistence/CLAUDE.md` warns about.
// ---------------------------------------------------------------------------
/**
 * The three sign-out fields a principal carries at runtime, each merged as the
 * later instant.
 */
const RUNTIME_FIELDS = ['signedOutAt', 'signOutHorizon',
                        'signOutClearedAt'];

// The keys buildDatabase() registered from settings and code are
// `ctx.configuredKeys`, one set per realm's context. The default realm's is
// filled at require time, before any restore can run, and never shrunk: a
// configured account does not stop being configured while the process that
// configured it is running. Another realm's is filled when its database is
// built and REPLACED when it is rebuilt — see rebuildContext().

// The fields, by name, on which a stored row differs from what this process
// built. JSON on both sides because the stored row has been through JSON —
// `passwordMustChange` is a Date here and an ISO string there, and the key
// cache is non-enumerable so it is compared by neither.
function configDrift(incoming, held) {
  log.debug("Entering configDrift().");
  const names = new Set(Object.keys(held).concat(Object.keys(incoming)));
  const differing = [];
  names.forEach(function (name) {
    if (RUNTIME_FIELDS.indexOf(name) !== -1) {
      return;
    }
    if (JSON.stringify(incoming[name]) !== JSON.stringify(held[name])) {
      differing.push(name);
    }
  });
  log.debug("Leaving configDrift().");
  return differing.sort();
}

// A different principal already holding this row's RID, or null. Asked of a
// runtime-made row on the way in, so that a collision the allocator did not
// make — one left by the allocator before autoRidFor(), or the residual it
// states — is SEEN rather than silently restored beside its twin.
function ridHolderOtherThan(key, rid, partition) {
  log.debug("Entering ridHolderOtherThan().");
  let holder = null;
  (partition || principals).forEach(function (principal, otherKey) {
    if (!holder && otherKey !== key && principal && principal.pac &&
        Number(principal.pac.rid) === Number(rid)) {
      holder = otherKey;
    }
  });
  log.debug("Leaving ridHolderOtherThan().");
  return holder;
}

function reconcileRestored(key, incoming, held, realmId, partition) {
  log.debug('Entering reconcileRestored(). key=' + key + ' realm=' + realmId);
  if (!incoming || typeof incoming !== 'object' ||
      !Array.isArray(incoming.name)) {
    log.warn(errorCodes.tag('STS-KRB-0112') + 'krb5: a stored row under "' +
             key +
             '" is not a principal record, so it was not restored.');
    log.debug('Leaving reconcileRestored(). Not a record.');
    return undefined;
  }
  // THE REALM'S CONTEXT, built now if it has not been. A row for a realm this
  // process has not heard of yet — replication can deliver a principal before
  // the realm it belongs to — has no settings to judge it by, so it is judged
  // as a realm with nothing configured: a runtime-made row is kept whole and
  // waits in the partition the realm will use, and a configured one is not
  // restored, because it will be BUILT when that realm's Kerberos is.
  const ctx = contextOf(realmId);
  // **`held` IS READ AGAIN AFTER THE CONTEXT IS BUILT, AND THAT IS NOT
  // BELT-AND-BRACES** (2026-09-15). The caller evaluates `target.get(key)` on
  // the way in, and for a realm whose database has not been built yet that is
  // `undefined` — then `contextOf()` above BUILDS it, registering exactly the
  // configured principals this row might be one of. Reading the argument would
  // therefore take the branch below on the first restored row of every
  // non-default realm, discarding the row's runtime state: a sign-out stamped
  // on that realm's krbtgt or acceptor account would silently not survive a
  // restart, which is the one field this reconciler exists to carry across.
  const here = partition ? partition.get(key) : held;
  if (ctx.configuredKeys.has(key)) {
    if (!here) {
      // Unreachable while the removal half refuses a configured key, and
      // answered the safe way if it is ever reached: a configured account is
      // built from settings, so there is nothing in the row to build it from.
      log.debug('Leaving reconcileRestored(). Configured and not held.');
      return undefined;
    }
    const differing = configDrift(incoming, here);
    if (differing.length) {
      log.warn(errorCodes.tag('STS-KRB-0111') + 'krb5: the stored row for ' +
               'the configured principal ' + key + ' differs from what this ' +
               'process\'s settings build, in ' + differing.join(', ') + '. ' +
               'The settings were kept; ' +
               'only ' + RUNTIME_FIELDS.join(', ') + ' ' +
               'were merged from the row, each as the later of the two. The ' +
               'stored row is corrected the next ' +
               'time this principal is written.');
    }
    // THE LATER OF THE TWO, NEVER THE ROW'S ALONE (#111) — see the paragraph
    // above RUNTIME_FIELDS.
    mergeSignOut(here, incoming);
    log.debug('Leaving reconcileRestored(). Configured; runtime state merged.');
    return here;
  }
  if (incoming.autoCreated || incoming.directoryKeys) {
    const rid = incoming.pac && incoming.pac.rid;
    const twin = rid === undefined || rid === null ? null :
                 ridHolderOtherThan(key, rid, partition);
    if (twin) {
      log.warn(errorCodes.tag('STS-KRB-0114') +
               'krb5: the restored principal ' +
               key + ' carries RID ' + rid + ', which ' + twin + ' already ' +
               'holds here. Neither was renumbered — an existing account ' +
               'keeps its SID — but a service authorizing on the PAC cannot ' +
               'tell the two apart.');
    }
    // Restored whole — except the sign-out, which is the later of what this
    // process holds and what the row says (#111): another node writing this
    // person's row from a copy taken before a sign-out here must not unstamp
    // them.
    // And as the store merges two copies of a row (mergeRecords()).
    const whole = withKeyCache(mergeRecords(incoming, here));
    log.debug('Leaving reconcileRestored(). Runtime-made; restored whole.');
    return whole;
  }
  log.warn(errorCodes.tag('STS-KRB-0112') + 'krb5: the stored principal ' +
           key +
           ' was not restored: it is not auto-created or directory-keyed, ' +
           'and this process\'s settings do not configure it (a different ' +
           'mode, a refused published password, or a renamed principal).');
  log.debug('Leaving reconcileRestored(). Not configured here.');
  return undefined;
}

function reconcileRemoved(key, held, realmId) {
  log.debug("Entering reconcileRemoved().");
  if (contextOf(realmId).configuredKeys.has(key)) {
    log.warn(errorCodes.tag('STS-KRB-0113') + 'krb5: a stored removal of the ' +
             'configured principal ' + key + ' was refused; it exists ' +
             'because this process\'s settings build it.');
    log.debug("Leaving reconcileRemoved().");
    return false;
  }
  log.debug("Leaving reconcileRemoved().");
  return true;
}

const principals = realms.map({ persist: 'krb5.principals',
                                mergeRow: mergeRecords,
                                reconcile: { restore: reconcileRestored,
                                             remove: reconcileRemoved } });

// ---------------------------------------------------------------------------
// THE LONG-TERM KEYS HELD ON EACH PRINCIPAL (`withKeyCache()`, below),
// DESCRIBED TO `/admin/caches` (#74, rule 3ap). A row is a principal and an
// encryption type — never the key. Only the principals in this register are
// walked; a directory person's principal is built per request and its keys
// go with it.
// ---------------------------------------------------------------------------
// The bound on principals holding keys at once; see noteKeyed() below.
const KerberosProperties = require('./properties');
const MAX_KEYED_PRINCIPALS = KerberosProperties.MAX_KEYED_PRINCIPALS;
/** @type {Map<object, true>} */
const keyedPrincipals = new Map();

const derivedKeyCount = cacheRegistry.register({
  name: 'krb5.long-term-keys',
  title: 'Kerberos long-term keys',
  description: 'Each registered principal\'s long-term keys, derived from ' +
    'its password with string-to-key (or read from the key source) once ' +
    'per encryption type and held for every ticket after it.',
  owner: 'kerberos/krb5_principals.js',
  scope: 'realm',
  // One row per principal and encryption type, and at most
  // MAX_KEYED_PRINCIPALS principals hold keys at once (see noteKeyed()).
  maxEntries: function () {
    return MAX_KEYED_PRINCIPALS * stsCrypto.KRB5_ETYPE_IDS.length;
  },
  bound: 'Enforced: at most ' + MAX_KEYED_PRINCIPALS + ' principals hold ' +
    'keys at once, one row per encryption type; the least recently used ' +
    'has its keys cleared, and derives or reads them again at its next ' +
    'ticket.',
  lifetime: function () {
    return 'No expiry: dropped with the principal, when its record is ' +
      'replaced (a password change or a restore), or when it is the least ' +
      'recently used past the bound; never persisted.';
  },
  entries: function () {
    return cacheRegistry.realmRows(
      realms.list().map(function (r) {
        return r.id;
      }),
      function (id) {
        const out = new Map();
        principals.realmMap(id).forEach(function (principal, name) {
          if (principal && principal.keys instanceof Map) {
            principal.keys.forEach(function (key, etype) {
              out.set(name + ' — ' + stsCrypto.krb5EtypeName(etype), etype);
            });
          }
        });
        return out;
      },
      function (etype, label) {
        return { key: label, validUntil: null, basis: 'held with principal' };
      });
  }
});

// ---------------------------------------------------------------------------
// RIDs FOR THE ACCOUNTS MADE AT RUNTIME, DERIVED FROM THE NAME (2026-09-12).
//
// From 5000 up, well clear of the configured ones (the 1100s here, the 2100s in
// PARTNER.COM, the well-known RIDs below 1000) on purpose: a service
// authorizing on the PAC sees a SID and nothing else, so the range is the only
// way to tell an account that was configured from one that turned up at
// runtime.
//
// **IT HAS BEEN THREE THINGS AND THE FIRST TWO COLLIDED.** A counter
// (`let autoRidNext = 5000`) restarted at 5000 in a process whose store came
// back holding 5000, 5001 and 5002. Its replacement read one above the highest
// RID in the database, which fixed a restart and not a second PROCESS: two
// processes creating accounts in the same instant both read the same highest
// RID before either write replicated, and handed one SID to two accounts. A
// service authorizing on the PAC cannot tell two accounts with one SID apart,
// so that is an impersonation rather than a cosmetic collision.
//
// **NOW A RID IS A FUNCTION OF THE PRINCIPAL'S OWN NAME.** SHA-256 over
// `name@realm`, the first 48 bits reduced into [AUTO_RID_BASE, AUTO_RID_LIMIT),
// then a linear probe past any slot a DIFFERENT principal in this database
// already holds. What that buys, and what the tests pin:
//
//   * two processes creating the SAME name compute the same RID with no
//     coordination at all — which is the concurrent case that actually happens,
//     a client retrying an AS-REQ against two workers;
//   * an EXISTING account keeps whatever RID it has — nothing here renumbers,
//     so a SID already in somebody's ticket, ACL or log still means what it did
//     (every caller asks only when creating, and directoryUser() keeps the RID
//     of a record it replaces);
//   * a configured RID is never produced: the range starts above all of them.
//
// **THE RANGE ENDS AT 2^30**, the size of Active Directory's global RID pool
// (the 31st bit is reserved and unlocked only by an explicit domain operation),
// so a SID minted here is one a real domain could have issued, and nothing
// reading the value as a signed 32-bit integer — [MS-PAC]'s NDR is unsigned,
// not every consumer is — sees a negative. The span is ~1.07 billion slots.
//
// **THE PROBE TERMINATES BY PIGEONHOLE, NOT BY LUCK.** It looks at most one
// slot more than there are principals, and at most that many slots can be
// taken — a JavaScript Map cannot hold a thousandth of the span.
//
// **THE RESIDUAL, AND WHY IT IS NOT A `common/mode.js` ROW.** Two DIFFERENT
// names whose hashes land on the same slot, created in two processes inside one
// replication window, get one RID — as does one name whose probe path differs
// between two processes because one of them already holds a principal on the
// slot and the other has not replicated it yet. Both need two names to meet on
// one slot in ~1.07 billion within ONE replication window
// (`persistence.pollInterval`, and 0.5–1s with LISTEN/NOTIFY): the expected
// number of such meetings among n accounts first created inside one window is
// about n²/2.1e9 — one in two thousand for a thousand simultaneous first
// sign-ins, one in twenty for ten thousand — against a CERTAINTY for any two
// concurrent creations under the allocator this replaced. Accounts created in
// different windows cannot meet at all, because the probe sees the replicated
// one. Runtime-made accounts are, in product mode, a directory person's first
// Kerberos sign-in, so ten thousand inside one second is not a shape a
// deployment produces. And it is not SILENT: a restored or replicated
// runtime-made row whose RID another principal holds is logged as STS-KRB-0114
// (see reconcileRestored()). A collision-proof allocator is a coordinated
// write, which is a store feature this service does not have; the remaining
// window is not worth a design an operator would have to run.
// ---------------------------------------------------------------------------
/**
 * The first RID an account made at runtime may be given.
 */
const AUTO_RID_BASE = KerberosProperties.AUTO_RID_BASE;
/**
 * The end of the RID range runtime-made accounts are drawn from.
 */
const AUTO_RID_LIMIT = KerberosProperties.AUTO_RID_LIMIT;

/**
 * Returns the RID an account made at runtime under a name would be given: a
 * slot derived from the name's hash, probed past RIDs already taken.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns the RID
 */
function autoRidFor(nameComponents, realm, retired) {
  log.debug('Entering autoRidFor().');
  const key = keyOf({ name: (nameComponents || []).map(String),
                      realm: realm || current().REALM });
  const span = AUTO_RID_LIMIT - AUTO_RID_BASE;
  // The RIDs earlier holders of THIS name had (2026-11-16): taken, and
  // counted into the digest, so a person made again under a deleted
  // person's name starts somewhere else and can never land on one of them.
  // None for a name nobody held, whose RID is what it always was.
  const before = ridList(retired);
  // A label in front of the name, so this digest is never the same bytes as
  // any other SHA-256 of a principal name something else computes.
  const digest = stsCrypto.digest('sha256', 'sts-krb5-auto-rid:' + key +
                                  (before.length ? '#' + before.length : ''));
  // 48 bits is an exact integer in a double, and 2^48 mod ~2^30 leaves a bias
  // of about one part in a quarter of a million — nothing a SID can show.
  const start = digest.readUIntBE(0, 6) % span;
  const taken = new Map();
  principals.forEach(function (principal, otherKey) {
    const rid = Number(principal && principal.pac && principal.pac.rid);
    if (otherKey !== key && Number.isFinite(rid) && !taken.has(rid)) {
      taken.set(rid, otherKey);
    }
    // And every RID a deleted holder of another name had (retirePerson()).
    ridList(principal && principal.retiredRids).forEach(function (old) {
      if (!taken.has(old)) {
        taken.set(old, otherKey + ' (a deleted holder)');
      }
    });
  });
  before.forEach(function (old) {
    if (!taken.has(old)) {
      taken.set(old, key + ' (a deleted holder)');
    }
  });
  for (let step = 0; step <= taken.size; step++) {
    const rid = AUTO_RID_BASE + ((start + step) % span);
    if (!taken.has(rid)) {
      if (step) {
        log.info('krb5: ' + key + ' hashes to RID ' + (AUTO_RID_BASE + start) +
                 ', which ' + taken.get(AUTO_RID_BASE + start) + ' holds; it ' +
                 'was given ' + rid + ', ' + step + ' slot(s) on.');
      }
      log.debug('Leaving autoRidFor(). ' + rid);
      return rid;
    }
  }
  log.debug("Leaving autoRidFor().");
  // Unreachable: `taken.size + 1` distinct slots cannot all be among
  // `taken.size` taken ones. Said as code rather than left as a fall-through
  // that would register an account with no RID.
  throw new Error('krb5: no free RID for ' + key + ' after ' +
                  (taken.size + 1) +
                  ' slots, which cannot happen');
}

// ---------------------------------------------------------------------------
// A PERSON'S RID IS THE ENTRY'S, NOT THE NAME'S (2026-11-16, #1612's rule: a
// person deleted and made again under the same name inherits nothing).
//
// A person's principal record, and the RID in it, is kept under
// `name@REALM`, and survived the person's delete — it must, because it
// carries the sign-out stamp that refuses the deleted person's tickets
// (#111). So a person made again under the name found the record and was
// given its RID — the same SID, which a service authorizing on the PAC
// cannot tell from the deleted person's. Three things end that:
//
//   * **A DELETE RETIRES THE RECORD** (`retirePerson()`, reached from
//     `ldap_server.js`'s `forgetPersonHoldings()` in the entry's realm). The
//     record stays, sign-out stamp and all; it is marked `retired`, and its
//     RID joins `retiredRids`. One key, no walk.
//   * **A RETIRED RECORD IS NEVER REUSED.** `directoryUser()`,
//     `certificatePerson()` and a development-mode create each make a NEW
//     record for the next person under the name: a RID from autoRidFor()
//     past every RID the name ever had (so it can never equal a deleted
//     one's in the realm), the sign-out stamps merged from the retired
//     record, and its `retiredRids` carried so the next one avoids them too.
//   * **A PRODUCT RECORD IS BOUND TO ITS ENTRY'S `entryUUID`** (`entryUuid`),
//     which the key source reads beside the keys. A record bound to an entry
//     the name no longer names is retired at its next lookup — a delete whose
//     retirement did not reach this record (another process's, or one that
//     failed) still cannot hand its SID over.
//
// **NOTHING EXISTING IS RENUMBERED.** A record written before this carries
// its RID (persisted with the record since 2026-09-12) and no `entryUuid`; it
// is bound to the entry the name names at its first lookup after the upgrade
// — the lazy migration — and keeps its RID, so an existing person's SID does
// not change. A configured principal (the development fixtures) is built from
// the settings and is never retired. `tests/kerberos_namesake_rid.js` holds
// it.
// ---------------------------------------------------------------------------
// A list of RIDs as finite numbers, once each.
function ridList(values) {
  log.debug("Entering ridList().");
  const out = [];
  (Array.isArray(values) ? values : []).forEach(function (value) {
    const rid = Number(value);
    if (Number.isFinite(rid) && out.indexOf(rid) === -1) {
      out.push(rid);
    }
  });
  log.debug("Leaving ridList().");
  return out;
}

// Marks a record retired, its RID joining the ones its name may never be
// given again. In place; the caller writes it back.
function retireRecord(record) {
  log.debug("Entering retireRecord().");
  if (!record.retired) {
    record.retiredRids = ridList((record.retiredRids || [])
      .concat(record.pac && record.pac.rid !== undefined
        ? [record.pac.rid] : []));
    record.retired = true;
  }
  log.debug("Leaving retireRecord().");
  return record;
}

// Whether a held record belongs to an entry the name no longer names: it is
// bound to one, and that one is not among the entry's UUIDs (its `entryUUID`
// and the aliases a create race left — `ldap_server.js`).
function boundElsewhere(record, entryUuids) {
  log.debug("Entering boundElsewhere().");
  const ids = (entryUuids || []).map(function (one) {
    return String(one).toLowerCase();
  });
  const bound = String((record && record.entryUuid) || '').toLowerCase();
  log.debug("Leaving boundElsewhere().");
  return !!bound && ids.length > 0 && ids.indexOf(bound) === -1;
}

// Whether a held record is bound to no entry yet while the person's entry
// is known: a record written before 2026-11-16, bound at its first lookup.
function unbound(record, entryUuids) {
  log.debug("Entering unbound().");
  log.debug("Leaving unbound().");
  return !!record && !record.entryUuid && !!(entryUuids || [])[0];
}

// TWO COPIES OF ONE NAME'S RECORD (#3419), this process's and the store's, or
// one that arrives: the store's `mergeRow`, so a write is a compare and set.
// A copy whose RID the other lists as retired is the older one, whoever wrote
// last; otherwise `mine` is taken, as every store's later write is. The
// sign-outs are the later of both and the retired RIDs are all of them.
function mergeRecords(mine, theirs) {
  log.debug("Entering mergeRecords().");
  if (!mine || !theirs || mine === theirs) {
    log.debug("Leaving mergeRecords(). One copy.");
    return mine || theirs;
  }
  const older = function (one, other) {
    log.debug("Entering older().");
    log.debug("Leaving older().");
    return !!one.pac && ridList(other.retiredRids)
      .indexOf(Number(one.pac.rid)) !== -1;
  };
  const replaced = older(mine, theirs) && !older(theirs, mine);
  const out = Object.assign({}, replaced ? theirs : mine);
  mergeSignOut(out, replaced ? mine : theirs);
  const retired = ridList((mine.retiredRids || [])
    .concat(theirs.retiredRids || []));
  if (retired.length) {
    out.retiredRids = retired;
  }
  if (out.pac && older(out, out)) {
    out.retired = true;
  }
  log.debug("Leaving mergeRecords(). " + (replaced ? 'The other.' : ''));
  return out;
}

// What a new record for the person under a name takes from the record it
// replaces: the RID when that record is the same person's (not retired), a
// new one past every RID the name had otherwise; the sign-out stamps either
// way (#111); the retired RIDs; and the entry it is bound to.
function successorRid(name, realm, kept) {
  log.debug("Entering successorRid().");
  if (kept && !kept.retired && kept.pac && kept.pac.rid) {
    log.debug("Leaving successorRid(). The same person's.");
    return kept.pac.rid;
  }
  log.debug("Leaving successorRid(). A new one.");
  return autoRidFor([name], realm, kept ? kept.retiredRids : []);
}

function inheritFrom(record, kept, entryUuids) {
  log.debug("Entering inheritFrom().");
  if (kept) {
    mergeSignOut(record, kept);
    const retired = ridList(kept.retiredRids);
    if (retired.length) {
      record.retiredRids = retired;
      // From when the name is this person's, for a ticket with no PAC.
      record.heldSince = kept.retired ? new Date(kdcNowMs())
        : kept.heldSince || null;
    }
  }
  const bound = String((entryUuids || [])[0] || '').toLowerCase();
  if (bound) {
    record.entryUuid = bound;
  }
  log.debug("Leaving inheritFrom().");
  return record;
}

/**
 * Retires the principal record of a person whose directory entry was deleted,
 * in the ambient realm, so the next person under the name gets a RID — a SID
 * — of their own. The record and its sign-out stamps are kept.
 *
 * @param name - the deleted person's username
 * @returns whether a record was retired
 */
function retirePerson(name) {
  log.debug('Entering retirePerson(). name=' + name);
  const ctx = current();
  if (!ctx.active || !name) {
    log.debug('Leaving retirePerson(). No Kerberos here.');
    return false;
  }
  const key = String(name) + '@' + ctx.REALM;
  const record = principals.get(key);
  if (!record || record.retired) {
    log.debug('Leaving retirePerson(). No live record.');
    return false;
  }
  if (ctx.configuredKeys.has(key)) {
    log.info('krb5: ' + key + ' is a configured principal, built from the ' +
             'settings, so the directory delete of ' + name + ' did not ' +
             'retire it.');
    log.debug('Leaving retirePerson(). Configured.');
    return false;
  }
  // WRITTEN BACK THROUGH THE STORE, for signOut()'s reason.
  principals.set(key, retireRecord(record));
  log.info('krb5: ' + key + ' was retired with its directory entry; RID ' +
           record.pac.rid + ' will not be given to anybody made again under ' +
           'the name.');
  log.debug('Leaving retirePerson().');
  return true;
}

// The map key carries the REALM, because two realms are served here and
// krbtgt/PARTNER.COM exists in BOTH of them with different meanings — in
// EXAMPLE.COM it is the trust, and in PARTNER.COM it is that realm's own
// ticket-granting service. Keyed by name alone, the second registration would
// silently overwrite the first and every cross-realm ticket would be sealed
// with the wrong key.
function keyOf(principal) {
  log.debug("Entering keyOf().");
  log.debug("Leaving keyOf().");
  return principal.name.join('/') + '@' + principal.realm;
}

// Into the AMBIENT realm's partition, with that realm's defaults — which is
// the realm `contextOf()` entered while it builds, and the realm the KDC
// entered for the request everywhere else.
function register(def) {
  log.debug('Entering register().');
  const ctx = current();
  const principal = {
    name: def.name,
    type: def.type,
    realm: def.realm || ctx.REALM,
    // A user entry names no password; it gets the one every user shares. A
    // service, computer or krbtgt entry names its own and keeps it — see
    // USER_PASSWORD.
    //
    // **A DIRECTORY-KEYED PRINCIPAL GETS NO PASSWORD AT ALL, AND THAT IS THE
    // SECURITY OF THE FEATURE RATHER THAN A DETAIL OF IT.** Its keys come from
    // the key source (see KEY SOURCE below), and the shared development
    // password left on the record would be a second key for the same account:
    // a cache miss in `longTermKey()` would derive from it, and a product KDC
    // would quietly accept `password!` for every person in the directory.
    password: def.directoryKeys ? null :
      (def.password || ctx.USER_PASSWORD),
    // Whether the long-term keys come from the KEY SOURCE rather than from a
    // password on this record. Persisted with the record (it is not a secret)
    // so a restored principal is never mistaken for one to derive.
    directoryKeys: !!def.directoryKeys,
    salt: def.salt,
    etypes: def.etypes || ctx.KDC_ETYPES.slice(),
    requiresPreAuth: def.requiresPreAuth !== false,
    revoked: !!def.revoked,
    passwordExpired: !!def.passwordExpired,
    // DELEGATION IS NOT HERE SINCE #186: ok-as-delegate, NOT_DELEGATED,
    // protocol transition and the two msDS-* lists are the common controls
    // on the directory's entries (`kerberos/krb5_delegation.ts`), and a
    // fixture's rules are seeds for them (delegationSeeds()).
    description: def.description,
    // Whether findOrCreateUser() made this one at runtime rather than it being
    // configured. Reported by GET /krb5/principals, because a table that grows
    // while a person is reading it is confusing unless it says which entries
    // did that.
    autoCreated: !!def.autoCreated,
    // The PAC identity, with the parts every account shares defaulted here
    // rather than repeated nine times. An account with no `pac` block still
    // gets one, so a principal added later cannot silently produce PAC-less
    // tickets.
    pac: Object.assign({
      rid: 1100,
      primaryGroupRid: RID.DOMAIN_USERS,
      groups: [RID.DOMAIN_USERS],
      userAccountControl: UAC.NORMAL_ACCOUNT,
      extraSids: [],
      fullName: null,
      passwordMustChange: null
    }, def.pac || {}),
    // `krb5.kvno`, the fixed version of every account built from a password
    // in the configuration. A stored-key principal's version is its key
    // record's, set over this by directoryUser() and storedService().
    kvno: ctx.KVNO,
    // WHEN THIS PRINCIPAL LAST SIGNED OUT, as a Date, or null for never.
    //
    // It is the only thing a KDC can honestly do about a credential it has
    // already handed out. A ticket-granting ticket is an encrypted blob in
    // somebody's cache; there is no list of them here and there could not be
    // one on a real KDC either. What a KDC DOES see is the next TGS-REQ that
    // presents it — so a sign-out records an INSTANT, and handleTgsReq()
    // refuses a ticket whose `authtime` is earlier than it with
    // KDC_ERR_TGT_REVOKED (20).
    //
    // BE PRECISE ABOUT WHAT THAT CODE IS, because it is easy to overclaim and
    // this comment used to. RFC 4120 LISTS it in the error table at section
    // 7.5.9 — "TGT has been revoked" — and that is ALL it does: the
    // specification defines no mechanism that emits it, no state a KDC keeps in
    // order to decide it, and no way for anything to cause it. Kerberos has no
    // logout message, no session, and no revocation of any kind; a ticket is
    // valid because it decrypts and its endtime has not passed, and the KDC is
    // not consulted when a service accepts one. Short lifetimes ARE the
    // revocation model.
    //
    // So the instant below is an INVENTION, not an implementation of a spec'd
    // behaviour. What makes it the right invention is that it is the same lever
    // a real KDC has: the TGS exchange is the one moment a KDC is back in the
    // loop, which is why disabling an account in Active Directory bites within
    // the service-ticket lifetime rather than the TGT's. Code 20 is the closest
    // registered code to what is happening and its text says what we mean.
    //
    // Three things it deliberately is not. It is NOT `revoked`, one field up:
    // that is a disabled account and it refuses the AS exchange as well, where
    // this leaves a fresh authentication working — signing out is not being
    // locked out, and conflating them would mean a person could log out and
    // never log back in. It does NOT reach a SERVICE TICKET already in a cache,
    // because the service that accepts one never contacts the KDC; that is a
    // fact about Kerberos rather than a gap here, and /logout says so on the
    // row rather than implying a completeness it has not got. And it is NOT
    // cleared by the next successful AS exchange (#111): it was until
    // 2026-09-23, which put every ticket from before the sign-out back into
    // service the moment the person authenticated again. The two reasons that
    // clear gave — whole seconds, and two clocks — are answered in the
    // comparison instead; see signOut() below.
    signedOutAt: null,
    // Until when the stamp above matters: the latest a ticket authenticated
    // before it could still be presented or renewed. See signOut().
    signOutHorizon: null,
    // The development-only undo, as an instant that beats every stamp not
    // later than itself. See clearSignOut().
    signOutClearedAt: null
  };
  // THE DERIVED-KEY CACHE IS ATTACHED SEPARATELY AND IS NOT ENUMERABLE — see
  // withKeyCache() below for why.
  withKeyCache(principal);
  principals.set(keyOf(principal), principal);
  log.debug('Leaving register().');
  return principal;
}

// ---------------------------------------------------------------------------
// THE ACCOUNT THE ACCEPTOR HOLDS, BUILT FROM `krb5.servicePrincipal`
// (2026-09-12).
//
// It was the fixture entry `['HTTP', 'web.' + DOMAIN]` with a literal password,
// whatever `krb5.servicePrincipal` said — while `krb5_service.js` looked for
// the SETTING's name. At the default settings the two agree
// (HTTP/web.example.com) and nothing could show the gap; set the SPN to
// anything else and the acceptor's own account did not exist, so every ticket
// for it was "another account's SPN" or unknown. That is wrong in every mode,
// which is why this is not behind the mode: the account is made from the name
// the acceptor is configured to be.
//
// At the default settings the definition built here is the fixture entry field
// for field — same name, same password, same salt, same `okAsDelegate`, same
// description — so an unedited development service's database is unchanged.
//
// **IN PRODUCT MODE THE PUBLISHED PASSWORD IS REFUSED**, and so is an empty
// one. `service-account-password` is printed in this file; a service key
// derived from it lets anybody who has read the repository mint a ticket this
// acceptor will accept as anybody. The account is then not created and
// `serviceAccount()` carries the reason, which the acceptor puts in its refusal
// and GET /krb5/service publishes. The salt is `krb5.serviceSalt` when set,
// because an account in a real KDC is salted with its sAMAccountName and
// nothing here can derive that.
//
// `ok-as-delegate` is ON only where the fixtures are. It is advice to a client
// that it may forward a TGT to this service — which is unconstrained delegation
// on the client's side — and a product deployment that wants that says so in
// its KDC rather than inheriting it from a demonstration.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE ACCEPTOR'S SPN FOLLOWS THE REALM'S OWN DOMAIN (2026-09-15).
//
// `krb5.servicePrincipal` is a setting a trust realm carries, and a realm that
// sets one gets exactly that. What this decides is the realm that sets NONE:
// the process's value is `HTTP/web.example.com`, and a realm called
// CORP.BANK.EXAMPLE inheriting it would hold an account in another domain
// entirely — the one name in an otherwise realm-shaped database that still said
// `example.com`, and the name SPNEGO advertises for clients to derive.
//
// So where the service's value is the one this repository SHIPS, a realm builds
// `HTTP/web.<its own domain>` instead, exactly as `krb5.serviceDomains` derives
// its default from the realm name. Where an operator has SET it — on the realm,
// or service-wide to something of their own — that value is theirs and is used
// as it stands.
// ---------------------------------------------------------------------------
function servicePrincipalFor(ctx) {
  log.debug("Entering servicePrincipalFor().");
  const configured = String(config.value('krb5.servicePrincipal') || '').trim();
  const realm = realms.get(ctx.id);
  const own = realm && realm.overrides &&
    Object.prototype.hasOwnProperty.call(realm.overrides,
                                         'krb5.servicePrincipal');
  if (ctx.isDefault || own ||
      configured !== publishedDefault('krb5.servicePrincipal')) {
    log.debug("Leaving servicePrincipalFor(). As configured.");
    return configured;
  }
  log.debug("Leaving servicePrincipalFor(). Derived from the realm's domain.");
  return 'HTTP/web.' + ctx.DOMAIN;
}

// `ctx.serviceAccount` — `{ spn, available, reason }` — is filled here, for the
// realm whose database is being built.
function configuredServiceDefinition(ctx) {
  log.debug('Entering configuredServiceDefinition().');
  const account = ctx.serviceAccount;
  const REALM = ctx.REALM;
  const spn = servicePrincipalFor(ctx);
  account.spn = spn;
  const parts = spn.split('/');
  if (parts.length < 2 ||
      !parts.every(function (part) { return part.length; })) {
    account.reason = 'krb5.servicePrincipal is "' + spn + '", which ' +
      'is not a service/host name — an SPN has at least two components, so ' +
      'no account was created for the acceptor.';
    log.warn(errorCodes.tag('STS-KRB-0059') + 'krb5: ' + account.reason);
    log.debug('Leaving configuredServiceDefinition(). Not an SPN.');
    return null;
  }
  const password = String(config.value('krb5.servicePassword') || '');
  if (!password) {
    // `passwordRefused`, in both refusals below (2026-10-12): the SPN is
    // usable and only the PASSWORD is missing or published, which is the case
    // a product key source answers with a random key of its own
    // (`krb5_person_keys.ts`, `acceptorKeyMissing()`). The mode is asked
    // there, not here.
    account.passwordRefused = true;
    account.reason = 'krb5.servicePassword (KRB5_SERVICE_PASSWORD) ' +
      'is empty, so the ' +
      'account ' + spn + '@' + REALM + ' was not created and ' +
      'the acceptor holds no key to decrypt a ticket with.';
    log.warn(errorCodes.tag('STS-KRB-0060') + 'krb5: ' + account.reason);
    log.debug('Leaving configuredServiceDefinition(). No password.');
    return null;
  }
  if (!ctx.SEEDS_DEMO &&
      password === publishedDefault('krb5.servicePassword')) {
    account.passwordRefused = true;
    account.reason = 'product mode refuses the published default ' +
      'krb5.servicePassword: that value is written in this service\'s ' +
      'source, so a key derived from it would let anybody mint a ticket this ' +
      'acceptor accepts. The ' +
      'account ' + spn + '@' + REALM + ' was NOT created, so ' +
      'the acceptor at /authn/spnego accepts no ticket. ' +
      'Set KRB5_SERVICE_PASSWORD to the password of that SPN\'s account in ' +
      'the KDC that issues its tickets (and KRB5_SERVICE_SALT to its salt), ' +
      'or leave it and let this KDC key the SPN at random, which a product ' +
      'service does by itself where it can store the key.';
    log.warn(errorCodes.tag('STS-KRB-0061') + 'krb5: ' + account.reason);
    log.debug('Leaving configuredServiceDefinition(). Published default ' +
              'refused.');
    return null;
  }
  const host = parts[parts.length - 1];
  const configuredSalt = String(config.value('krb5.serviceSalt') || '');
  account.available = true;
  account.reason = '';
  log.debug('Leaving configuredServiceDefinition(). ' + spn);
  return {
    name: parts,
    type: 3,
    password: password,
    // The convention the fixture always used: realm + the service name + the
    // host's first label, which for HTTP/web.example.com is EXAMPLE.COMHTTPweb.
    salt: configuredSalt ||
      userSalt(REALM, parts.slice(0, -1).join('') + host.split('.')[0]),
    okAsDelegate: ctx.SEEDS_DEMO,
    description: 'an HTTP service principal, flagged ok-as-delegate'
  };
}

// The fixture HTTP/web entry this replaces when the names match.
function sameName(a, b) {
  log.debug("Entering sameName().");
  log.debug("Leaving sameName().");
  return a.join('/') === b.join('/');
}

// ---------------------------------------------------------------------------
// THE KRBTGT.
//
// Its key seals every TGT, so a krbtgt derived from the published
// `krbtgt-mock-password` is a key anybody can forge a ticket-granting ticket
// with — a golden ticket, handed out in the README. Product mode refused to
// create it until #169 (`STS-KRB-0062`, retired) and asked for a password of
// the operator's own instead.
//
// **SINCE #169 (2026-09-23) PRODUCT READS NO PASSWORD FOR IT AT ALL.** The
// krbtgt is registered with `directoryKeys` and no password, and its key is
// the key source's `krbtgtKeys()` — a RANDOM key per enctype, made once per
// realm and kept sealed on the directory, with the previous versions a
// rotation keeps (`storedService()` below builds the principal from it). Until
// a key is stored `find()` answers null for it and the KDC issues nothing,
// saying why through `krbtgtUnavailableReason()`. Development derives it from
// `krb5.krbtgtPassword` as before, so a reader can decrypt a TGT — until a
// rotation BY HAND stores a random one, which then wins exactly as a stored
// service key wins over a configured account.
// ---------------------------------------------------------------------------

// A principal built from settings and code, which a restore may not override.
// See `ctx.configuredKeys` and reconcileRestored() above.
//
// **A REBUILT REALM KEEPS WHAT IS RUNTIME STATE ON IT** (2026-09-15): a
// trust realm's database is rebuilt when a setting it was built from changes,
// and a sign-out instant stamped on a configured account before that must still
// be there after it — so the RUNTIME_FIELDS of a record already held under the
// same key are carried onto the new one.
function registerConfigured(def) {
  log.debug("Entering registerConfigured().");
  const ctx = current();
  const key = keyOf({ name: def.name, realm: def.realm || ctx.REALM });
  const held = principals.get(key);
  const principal = register(def);
  if (held) {
    RUNTIME_FIELDS.forEach(function (field) {
      if (held[field] !== undefined) {
        principal[field] = held[field];
      }
    });
    principals.set(key, principal);
  }
  ctx.configuredKeys.add(key);
  log.debug("Leaving registerConfigured().");
  return principal;
}

function buildDatabase(ctx) {
  log.debug('Entering buildDatabase(). realm=' + ctx.REALM);
  const defs = definitionsFor(ctx);
  const service = configuredServiceDefinition(ctx);
  let serviceRegistered = false;
  // Registered in both modes (#169): from the password in development, and
  // with no password — its key the key source's — in product.
  registerConfigured(defs.krbtgt);
  if (ctx.SEEDS_DEMO) {
    defs.fixtures.forEach(function (def) {
      if (service && !serviceRegistered && sameName(def.name, service.name)) {
        // In place, so the database lists its accounts in the order it always
        // did.
        registerConfigured(service);
        serviceRegistered = true;
        return;
      }
      registerConfigured(def);
    });
    defs.trusted.forEach(registerConfigured);
  } else {
    log.info('krb5: product mode, so the fixture accounts (alice, bob, ' +
             'locked, expired, the computer account, the delegation services ' +
             'and their rules' +
             (ctx.isDefault ? ', and the ' + DEV_PARTNER_REALM + ' realm ' +
                              'and its trust record' : '') + ') were NOT ' +
             'created. This KDC holds krbtgt/' + ctx.REALM + ' (a random ' +
             'key kept sealed on the directory) and ' +
             (ctx.serviceAccount.spn || 'no service account') + ' where ' +
             'its password is configured, and nothing else.');
  }
  if (service && !serviceRegistered) {
    registerConfigured(service);
  }
  log.debug('Leaving buildDatabase().');
}

// ---------------------------------------------------------------------------
// THE CONTEXTS: ONE PER TRUST REALM, BUILT FROM THAT REALM'S SETTINGS
// (2026-09-15).
//
// See the header of this file for why. The mechanics, each of which is what
// something below depends on:
//
//   * **A CONTEXT IS PUT IN THE MAP BEFORE ITS DATABASE IS BUILT**, because
//     building registers principals and register() asks current() for the
//     defaults — which must find the context being built rather than start
//     building it a second time.
//   * **THE DEFAULT REALM'S IS BUILT ONCE, AT REQUIRE TIME**, from the
//     process's values (`realms.run()` there reads no realm layer), and is
//     never rebuilt: its settings are restart-only for the process.
//   * **ANOTHER REALM'S IS BUILT ON FIRST USE WHILE ITS KERBEROS IS ON**, and a
//     realm whose Kerberos is off gets an INACTIVE context — no principal, no
//     name served — which is cached too, so it is not recomputed per request.
//   * **A REALM'S CONTEXT IS REBUILT WHEN ONE OF `BUILT_FROM` CHANGES ON IT**,
//     compared as a signature over the realm's own overrides. A change to any
//     other setting — a runtime row such as krb5.clockSkew, which is read per
//     request — leaves the database alone. A rebuild removes the configured
//     accounts the new settings no longer build (a renamed SPN, a realm turned
//     off) and keeps every runtime-made one; see rebuildContext().
// ---------------------------------------------------------------------------
const contexts = new Map();

const BUILT_FROM = ['krb5.enabled', 'krb5.realm', 'krb5.domainSid',
                    'krb5.krbtgtPassword', 'krb5.servicePrincipal',
                    'krb5.servicePassword', 'krb5.serviceSalt', 'krb5.kvno',
                    'krb5.enctypes', 'krb5.userPassword',
                    'krb5.autoServicePassword', 'global.mode'];

function builtFromSignature(realm) {
  log.debug("Entering builtFromSignature().");
  const own = (realm && realm.overrides) || {};
  log.debug("Leaving builtFromSignature().");
  return JSON.stringify(BUILT_FROM.map(function (key) {
    return [key, own[key] === undefined ? null : own[key]];
  }));
}

function idOf(realmId) {
  log.debug("Entering idOf().");
  log.debug("Leaving idOf().");
  return !realmId || realmId === realms.DEFAULT_ID ? realms.DEFAULT_ID :
                                                     String(realmId);
}

// The Kerberos realm a trust realm answers as: the process's for the default
// realm, and the realm's OWN `krb5.realm` for any other — never an inherited
// one, since two realms answering to one name is a request nothing can route.
// Empty for a realm that names none.
/**
 * Returns the Kerberos realm a trust realm answers as: the process's
 * `krb5.realm` for the default realm, the realm's own override for another.
 *
 * @param realmId - the trust realm id
 * @returns the Kerberos realm name, or the empty string when it names none
 */
function nameOf(realmId) {
  log.debug("Entering nameOf().");
  const id = idOf(realmId);
  if (id === realms.DEFAULT_ID) {
    log.debug("Leaving nameOf(). The default realm.");
    return String(realms.run(realms.DEFAULT_REALM, function () {
      return config.value('krb5.realm');
    }) || '');
  }
  const realm = realms.get(id);
  const raw = realm && realm.overrides ? realm.overrides['krb5.realm'] :
                                         undefined;
  log.debug("Leaving nameOf().");
  return raw === undefined || raw === null ? '' : String(raw).trim();
}

// Whether a trust realm's KDC answers. The default realm reads `krb5.enabled`,
// which is on unless somebody turned the service's Kerberos off. Another realm
// reads its OWN override — as `spiffe_server.js` does for `spiffe.enabled` — so
// clearing it is off rather than an inherited on, and it counts only with a
// name of its own beside it (realms.js refuses the one without the other; a
// realm restored from before that rule is held to it here).
/**
 * Says whether a trust realm's KDC answers: `krb5.enabled` for the default
 * realm, the realm's own override and a name of its own for another.
 *
 * @param realmId - the trust realm id
 * @returns whether it answers
 */
function enabledIn(realmId) {
  log.debug("Entering enabledIn().");
  const id = idOf(realmId);
  if (id === realms.DEFAULT_ID) {
    log.debug("Leaving enabledIn(). The default realm.");
    return !!realms.run(realms.DEFAULT_REALM, function () {
      return config.value('krb5.enabled');
    });
  }
  const realm = realms.get(id);
  const own = (realm && realm.overrides) || {};
  if (!Object.prototype.hasOwnProperty.call(own, 'krb5.enabled')) {
    log.debug("Leaving enabledIn(). Not set on the realm.");
    return false;
  }
  const parsed = config.parseAs('krb5.enabled', own['krb5.enabled']);
  log.debug("Leaving enabledIn().");
  return !!(parsed.ok && parsed.value === true) && !!nameOf(id);
}

function inactiveContext(id, reason) {
  log.debug("Entering inactiveContext(). realm=" + id);
  const name = nameOf(id);
  log.debug("Leaving inactiveContext().");
  return {
    id: id, isDefault: false, active: false, inactiveReason: reason,
    REALM: name, DOMAIN: name.toLowerCase(), SEEDS_DEMO: false,
    KDC_ETYPES: [], KVNO: null, USER_PASSWORD: null,
    AUTO_SERVICE_PASSWORD: null, SERVICE_DOMAINS: [], DOMAIN_SID: '',
    KRBTGT_PASSWORD: null, KRBTGT_FROM_PASSWORD: false,
    serviceAccount: { spn: '', available: false, reason: reason,
                      passwordRefused: false },
    krbtgtReason: reason, configuredKeys: new Set(),
    signature: builtFromSignature(realms.get(id))
  };
}

function buildContext(realm) {
  log.debug("Entering buildContext(). realm=" + realm.id);
  const isDefault = realm.id === realms.DEFAULT_ID;
  const ctx = realms.run(realm, function () {
    const name = isDefault ? String(config.value('krb5.realm')) :
                             nameOf(realm.id);
    const etypes = configuredEtypes(realm.id);
    // Where the krbtgt key comes from, decided in THIS realm's mode when its
    // database is built (#169) — the same capture SEEDS_DEMO is.
    const fromPassword = mode.derivesKrbtgtFromPassword();
    const built = {
      id: realm.id, isDefault: isDefault, active: true, inactiveReason: '',
      REALM: name,
      DOMAIN: name.toLowerCase(),
      SEEDS_DEMO: mode.seedsDemoData(),
      KDC_ETYPES: etypes.ids || [],
      // The key version of every account built from a password in the
      // configuration — see `krb5.kvno`. Stored keys carry their own.
      KVNO: config.value('krb5.kvno'),
      USER_PASSWORD: config.value('krb5.userPassword'),
      AUTO_SERVICE_PASSWORD: config.value('krb5.autoServicePassword'),
      SERVICE_DOMAINS: serviceDomainsFor(),
      DOMAIN_SID: config.value('krb5.domainSid'),
      // Development's only (the `onlyWhile` marker): product reads no
      // password for krbtgt, so it does not ask for one.
      KRBTGT_PASSWORD: fromPassword ?
        mode.valueInForce('krb5.krbtgtPassword') : null,
      KRBTGT_FROM_PASSWORD: fromPassword,
      serviceAccount: { spn: '', available: false, reason: '',
                        passwordRefused: false },
      krbtgtReason: '',
      configuredKeys: new Set(),
      signature: builtFromSignature(isDefault ? null : realm)
    };
    contexts.set(realm.id, built);
    if (!etypes.ids) {
      built.active = false;
      built.inactiveReason = etypes.problem;
      built.serviceAccount.reason = etypes.problem;
      built.krbtgtReason = etypes.problem;
      return built;
    }
    buildDatabase(built);
    return built;
  });
  if (ctx.active) {
    log.info('krb5: principal database for ' +
             (isDefault ? 'realm ' + ctx.REALM
                        : 'Kerberos realm ' + ctx.REALM + ' (trust realm "' +
                          realm.id + '")') + ' — ' +
             Array.from(principals.realmMap(realm.id).keys()).join(', '));
  }
  log.debug("Leaving buildContext().");
  return ctx;
}

// THE CONTEXT FOR A TRUST REALM, built if it has not been. A realm this process
// does not hold — removed, or not yet replicated here — gets an inactive
// context that is NOT cached, so the realm is built properly once it arrives.
function contextOf(realmId) {
  const id = idOf(realmId);
  const held = contexts.get(id);
  if (held) {
    return held;
  }
  log.debug("Entering contextOf(). Building for realm " + id);
  const realm = realms.get(id);
  if (!realm) {
    log.debug("Leaving contextOf(). No such realm here.");
    return inactiveContext(id, 'there is no trust realm "' + id + '" in ' +
                                'this process');
  }
  if (!enabledIn(id)) {
    const off = inactiveContext(id, 'Kerberos is off in trust realm "' + id +
      '" (krb5.enabled, with a krb5.realm of its own)');
    contexts.set(id, off);
    log.debug("Leaving contextOf(). Kerberos is off there.");
    return off;
  }
  log.debug("Leaving contextOf().");
  return buildContext(realm);
}

// The AMBIENT realm's context. On the hot path — the KDC asks it several times
// for every request it answers — so no Entering/Leaving pair here, which would
// drown the log; contextOf() logs the one call that builds anything.
function current() {
  return contextOf(realms.currentId());
}

// A REBUILD, for a realm whose `BUILT_FROM` settings changed. The configured
// accounts the new settings no longer build are removed from the realm's
// partition, through the journalling view so every other process sees it; a
// runtime-made account — somebody who authenticated, a directory person — is
// kept, because nothing but the store holds it.
function rebuildContext(realm, old) {
  log.debug("Entering rebuildContext(). realm=" + realm.id);
  contexts.delete(realm.id);
  const fresh = contextOf(realm.id);
  const partition = principals.realmMap(realm.id);
  let removed = 0;
  old.configuredKeys.forEach(function (key) {
    if (!fresh.configuredKeys.has(key) && partition.has(key)) {
      partition.delete(key);
      removed++;
    }
  });
  // **AND EVERY ROW FOR A KERBEROS REALM THIS ONE NO LONGER ANSWERS AS.** The
  // supported way to rename a realm's Kerberos realm is to turn it off, rename
  // it and turn it on, and the runtime-made principals — a directory person
  // keyed at their first sign-in, a service created on demand — are keyed
  // `name@OLD.REALM`. Pruning only the CONFIGURED keys left those behind: rows
  // `find()` can never reach again, carrying a salt and a kvno for a realm that
  // no longer exists, listed on /admin/kerberos/principals beside the live ones
  // and re-journalled for ever. A realm serves exactly one Kerberos realm, so
  // any row naming another is dead by construction.
  if (fresh.active) {
    const served = servedBy(fresh);
    partition.forEach(function (principal, key) {
      if (principal && served.indexOf(String(principal.realm)) === -1) {
        partition.delete(key);
        removed++;
      }
    });
  }
  log.info('krb5: trust realm "' + realm.id + '" changed a setting its ' +
           'principal database is built from, so the database was rebuilt: ' +
           (fresh.active ? 'Kerberos realm ' + fresh.REALM + ', ' +
                           fresh.configuredKeys.size + ' configured account(s)'
                         : 'no KDC (' + fresh.inactiveReason + ')') +
           (removed ? '; ' + removed + ' account(s) the new settings no ' +
                      'longer build, or naming a Kerberos realm this one no ' +
                      'longer answers as, were removed' : '') + '.');
  log.debug("Leaving rebuildContext().");
  return fresh;
}

realms.onChange(function (id, what) {
  log.debug("Entering a realms.onChange listener in krb5_principals.js.");
  const realmId = idOf(id);
  if (realmId === realms.DEFAULT_ID) {
    log.debug("Leaving the listener. The default realm is never rebuilt.");
    return;
  }
  const held = contexts.get(realmId);
  const realm = realms.get(realmId);
  if (what === 'remove' || !realm) {
    contexts.delete(realmId);
    log.debug("Leaving the listener. The realm is gone.");
    return;
  }
  // **A REALM THAT ARRIVES WITH KERBEROS ON IS BUILT NOW, NOT ON FIRST USE**
  // (2026-09-15). A realm restored from the store or replicated from another
  // node is created before its principals are restored — persistence restores
  // realms, then the directory, then what was minted — so building here means
  // the reconciler below almost never has to build one WHILE a row is being
  // restored. It still can (a realm whose rows arrive before the realm does),
  // and that path is correct; what it is not is free, because registering a
  // configured principal is a write, and a write during a replicated apply is
  // journalled. Doing it here moves those writes to the moment the realm
  // appears, where they are exactly the writes a realm's first start makes.
  if (!held && enabledIn(realmId)) {
    contextOf(realmId);
    log.debug("Leaving the listener. Built for a realm that arrived.");
    return;
  }
  if (!held || builtFromSignature(realm) === held.signature) {
    log.debug("Leaving the listener. Nothing it was built from changed.");
    return;
  }
  rebuildContext(realm, held);
  log.debug("Leaving the listener. Rebuilt.");
});

// ROUTING (2026-09-15): the trust realm a Kerberos realm name in a request is
// for, or null when no realm whose Kerberos is on answers to it. Compared
// EXACTLY, as the KDC always compared a request's realm: Kerberos names are
// case-sensitive on the wire, and realms.js refuses two realms whose names
// differ only in case, so an exact miss is a genuine miss.
//
// The default realm is asked first — for its own name and, in development, the
// trusted realm it answers for. A restored or replicated realm that shares a
// name with another (realms.js judges neither) loses to the first, and that is
// LOGGED ONCE per name rather than on every request that meets it.
const collisionsLogged = new Set();

/**
 * Routes a Kerberos realm name in a request to the trust realm whose KDC
 * answers for it, compared exactly; a name two realms claim goes to the first,
 * logged once.
 *
 * @param krbName - the Kerberos realm name
 * @returns the trust realm, or null
 */
function trustRealmFor(krbName) {
  log.debug("Entering trustRealmFor(). name=" + krbName);
  const name = String(krbName || '');
  if (!name) {
    log.debug("Leaving trustRealmFor(). No name.");
    return null;
  }
  if (servedBy(contexts.get(realms.DEFAULT_ID)).indexOf(name) !== -1) {
    log.debug("Leaving trustRealmFor(). The default realm.");
    return realms.DEFAULT_REALM;
  }
  const matching = realms.list().filter(function (realm) {
    return realm.id !== realms.DEFAULT_ID && nameOf(realm.id) === name &&
           enabledIn(realm.id);
  });
  if (matching.length > 1 && !collisionsLogged.has(name)) {
    collisionsLogged.add(name);
    log.warn(errorCodes.tag('STS-KRB-0127') + 'krb5: the Kerberos realm ' +
             name + ' is claimed by trust realms ' +
             matching.map(function (realm) {
               return '"' + realm.id + '"';
             }).join(', ') + '; requests naming it reach "' +
             matching[0].id + '" only. Give the others a name of their own.');
  }
  log.debug("Leaving trustRealmFor(). " +
            (matching.length ? matching[0].id : 'none'));
  return matching.length ? matching[0] : null;
}

// The Kerberos realms a trust realm's KDC answers for, by id.
/**
 * Returns the Kerberos realms a trust realm's KDC answers for.
 *
 * @param realmId - the trust realm id
 * @returns the realm names
 */
function servedIn(realmId) {
  log.debug("Entering servedIn().");
  log.debug("Leaving servedIn().");
  return servedBy(contextOf(realmId));
}

buildContext(realms.DEFAULT_REALM);

// ---------------------------------------------------------------------------
// SIGNING OUT, WHICH IS A STATEMENT ABOUT TICKETS AND NOT ABOUT THE ACCOUNT.
//
// `signOut()` stamps the instant described on `signedOutAt` above;
// `clearSignOut()` is the console's DEVELOPMENT-ONLY undo (restore-kerberos,
// refused in product through `mode.opensTestControls()`). `signedOutAt()` is
// the reader the KDC's handlers call, and it answers with the DATE rather than
// a boolean so that the refusal can say when — "the ticket was issued at X and
// this principal signed out at Y" is a sentence somebody can act on, and
// "revoked" on its own is not.
//
// **NOTHING CLEARS THE STAMP ON A FRESH AUTHENTICATION ANY MORE (#111,
// 2026-09-23).** The KDC's AS handler did, and that re-accepted every
// ticket-granting ticket from before the sign-out — a renewal of one included,
// because a renewal keeps `authtime` — the moment the person ran `kinit`
// again, for up to the renew-till of the oldest. The two reasons it gave are
// answered where they arose instead:
//
//   * **WHOLE SECONDS.** `authtime` is a KerberosTime and carries none; the
//     stamp has milliseconds. The KDC compares `authtime` with the stamp
//     rounded UP to the next whole second (`signOutBoundary()`), and an AS
//     exchange for a principal whose boundary is still ahead waits for it
//     before it takes `authtime` — at most one second. Every ticket
//     authenticated before the sign-out is refused and every one authenticated
//     after it is accepted, with no hole either way.
//   * **ONE CLOCK.** The stamp is taken on the KDC's clock (`kdcNowMs()`, which
//     applies `krb5.clockOffset` exactly as the KDC's `now()` does), so the two
//     instants compared are on the same clock. CHANGING `krb5.clockOffset`
//     between a sign-out and a TGS-REQ moves one side of the comparison and not
//     the other; that is what the offset is for, and it is stated rather than
//     corrected.
//
// **AND THE STAMP IS BOUNDED.** No ticket authenticated before the sign-out can
// outlive `signedOutAt + max(krb5.ticketLifetimeSeconds,
// krb5.renewLifetimeSeconds) + krb5.clockSkew`: it was issued before the stamp,
// its renew-till cannot pass that, and every renewal after the sign-out is
// refused. That instant is stored beside the stamp as `signOutHorizon` — the
// later of the one already stored and the one today's settings give — and past
// it the stamp answers as none. Nothing is swept: an expired stamp is inert on
// the row until the next sign-out overwrites it, so no scheduler job is owed.
//
// It creates nothing. A name nobody has ever authenticated as has no principal
// here, and stamping one into existence would put an account in the database
// because somebody typed a name at a logout screen — the opposite of
// findOrCreateUser()'s rule, which creates a CLIENT because an AS-REQ named
// one. So a sign-out for an unknown principal is reported as having reached
// nothing, and /logout prints that rather than a success it did not have.
// ---------------------------------------------------------------------------

// The KDC's clock, in milliseconds: `krb5_kdc.js`'s `now()` without the Date.
// Read per call, for that function's reason — the offset is settable at
// runtime. No Entering/Leaving pair: it is on the hot path, under every
// reader of a stamp, beside asDate().
function kdcNowMs() {
  // As IN FORCE (#181): the offset is development's, 0 in a product realm.
  return Date.now() +
    (Number(mode.valueInForce('krb5.clockOffset')) || 0) * 1000;
}

// The first whole second at or after a stamp — the smallest `authtime` a
// ticket can carry and still be newer than the sign-out. KerberosTime is
// truncated to the second on the wire (krb5_asn1.js), so an authtime earlier
// than the stamp is always earlier than this and one taken at or after this is
// never refused. Hot path, for kdcNowMs()'s reason.
/**
 * Returns the first whole second at or after a sign-out stamp, the smallest
 * `authtime` a ticket can carry and still be newer than it.
 *
 * @param stamp - the sign-out instant, a Date or an ISO string
 * @returns the boundary, or null
 */
function signOutBoundary(stamp) {
  const at = asDate(stamp);
  if (!at) {
    return null;
  }
  return new Date(Math.ceil(at.getTime() / 1000) * 1000);
}

// The latest a ticket authenticated before `atMs` can still be presented or
// renewed, on today's settings.
function horizonAfter(atMs) {
  log.debug("Entering horizonAfter().");
  const longest = Math.max(Number(config.value('krb5.ticketLifetimeSeconds')),
                           Number(config.value('krb5.renewLifetimeSeconds')));
  const skew = Number(config.value('krb5.clockSkew'));
  log.debug("Leaving horizonAfter().");
  return new Date(atMs + (longest + skew) * 1000);
}

/**
 * Stamps a principal as signed out on the KDC's clock, so a TGS-REQ presenting
 * a ticket authenticated before it is refused KDC_ERR_TGT_REVOKED until no such
 * ticket can still be valid. Written through the store; creates nothing.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @param at - the instant, now by default
 * @returns the principal, or null when there is none
 */
function signOut(nameComponents, realm, at) {
  log.debug("Entering signOut(). principal=" +
            (nameComponents || []).join('/'));
  const principal = find(nameComponents, realm);
  if (!principal) {
    log.debug("Leaving signOut(). No such principal.");
    return null;
  }
  // On the KDC's clock (#111), the one `authtime` is taken on.
  principal.signedOutAt = asDate(at) || new Date(kdcNowMs());
  // The later of the stored horizon and today's: a stamp moved forward by a
  // second sign-out must not shorten the life of the first one's refusal
  // because the lifetimes were lowered in between.
  principal.signOutHorizon = laterOf(principal.signOutHorizon,
    horizonAfter(principal.signedOutAt.getTime()));
  // WRITTEN BACK THROUGH THE STORE, and not merely mutated (2026-09-08). The
  // principal is an object HELD in `principals`, so stamping a field on it
  // changes this process's memory and nothing else: `realms.map()`
  // journals a write when `set()` is called, so an in-place mutation is
  // invisible to the persistence store, never becomes a change row and never
  // reaches another process. With request workers that is a global sign-out
  // that worked on the worker it ran on — and `GET /admin-api/sessions`, which
  // fans out, went on listing the Kerberos ticket as live from a worker that
  // had never heard about it. The same write was lost in one process too: it
  // simply never persisted.
  principals.set(keyOf(principal), principal);
  log.info('krb5: ' + principal.name.join('/') + '@' + principal.realm + ' ' +
      'signed out at ' +
           principal.signedOutAt.toISOString() + '. A TGS-REQ presenting a ' +
           'ticket authenticated before that is now refused ' +
           'KDC_ERR_TGT_REVOKED (20), whatever AS exchanges follow, until ' +
           asDate(principal.signOutHorizon).toISOString() + ', when no such ' +
           'ticket can still be valid. A service ticket already in a cache ' +
           'still works against the service that accepts it — nothing ' +
           'contacts this KDC on that exchange.');
  log.debug("Leaving signOut(). Stamped " +
            principal.signedOutAt.toISOString() + ".");
  return principal;
}

// DEVELOPMENT ONLY, and it is the caller's to refuse in product
// (`admin-core/admin_actions.ts`, `mode.opensTestControls()`). It does not
// null the stamp: a null cannot win a merge by the later instant, so another
// node's copy would put the stamp straight back. It writes `signOutClearedAt`
// instead — an instant that beats every stamp not later than itself, and loses
// to the next sign-out.
/**
 * Clears a principal's sign-out, the console's development-only undo, by
 * writing a later cleared-at instant rather than removing the stamp.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns the sign-out instant that was cleared, or null when none was in
 *   force
 */
function clearSignOut(nameComponents, realm) {
  log.debug("Entering clearSignOut(). principal=" +
            (nameComponents || []).join('/'));
  const principal = find(nameComponents, realm);
  const was = principal ? effectiveSignOut(principal) : null;
  if (!was) {
    log.debug("Leaving clearSignOut(). Nothing was stamped.");
    return null;
  }
  // Never earlier than the stamp it clears, whatever the clock offset did in
  // between — a clear that lost to its own stamp would be no clear at all.
  principal.signOutClearedAt = new Date(Math.max(kdcNowMs(), was.getTime()));
  // Through the store, for signOut()'s reason above — and this direction
  // matters just as much: a CLEARED stamp that never replicated would leave
  // another process refusing every TGS-REQ from somebody who has signed back
  // in, with KDC_ERR_TGT_REVOKED and nothing anywhere to explain it.
  principals.set(keyOf(principal), principal);
  log.info('krb5: the sign-out instant on ' + principal.name.join('/') + '@' +
           principal.realm +
           ' (' + was.toISOString() + ') is cleared; tickets issued before ' +
                                      'it are accepted again.');
  log.debug("Leaving clearSignOut(). Cleared.");
  return was;
}

// ---------------------------------------------------------------------------
// THE STAMP AS A `Date`, WHATEVER IT IS ON THE ENTRY (2026-09-08).
//
// `principals` is persisted and replicated, and both of those round-trip a
// value through JSON — where a `Date` becomes an ISO STRING and comes back as
// one. Every reader of this field calls `.toISOString()` or `.getTime()` on
// it, so a principal that arrived from the store or from another process blew
// up in whichever handler read it first. It surfaced as `logout: the krb5
// family could not be read while terminating: already.getTime is not a
// function` — and, because `/admin-api/sessions` reads that inventory, as an
// HTML 500 where two jobs expected JSON.
//
// Coerced on the way OUT rather than repaired on the way in: a restore and a
// replicated apply are two different doors and there will be a third, and the
// one thing every reader shares is this accessor. Callers reading the field
// directly are the two below and `logout.js`'s row builder, which take a
// principal from `find()` and are given the same treatment.
//
// No Entering/Leaving pair on asDate(): it is on the hot path — every reader
// of the stamp calls it, the TGS handler on every request it answers — and a
// pair of lines there would be most of the Kerberos log on a busy run.
// ---------------------------------------------------------------------------
function asDate(value) {
  if (!value) {
    return null;
  }
  if (value instanceof Date) {
    return value;
  }
  const at = new Date(value);
  // An unparseable stamp is treated as no stamp. The alternative is an
  // Invalid Date, which formats as "Invalid Date" and compares false against
  // everything — a principal that is signed out and cannot be seen to be.
  return isNaN(at.getTime()) ? null : at;
}

// The later of two instants, as whichever VALUE was later (a Date or the ISO
// string a stored row carries), or null when neither is one. The merge every
// sign-out field obeys (#111). Hot path, for asDate()'s reason: the applier
// calls it for every replicated principal.
function laterOf(a, b) {
  const x = asDate(a);
  const y = asDate(b);
  if (!x) {
    return y ? b : null;
  }
  if (!y) {
    return a;
  }
  return y.getTime() > x.getTime() ? b : a;
}

// `target`'s three sign-out fields become the later of its own and `other`'s.
/**
 * Makes each of a record's three sign-out fields the later of its own and
 * another record's.
 *
 * @param target - the record changed in place
 * @param other - the other record
 * @returns the target
 */
function mergeSignOut(target, other) {
  log.debug("Entering mergeSignOut().");
  RUNTIME_FIELDS.forEach(function (field) {
    target[field] = laterOf(target[field], other && other[field]);
  });
  log.debug("Leaving mergeSignOut().");
  return target;
}

// The stamp IN FORCE on a record, as a Date, or null: none was made, the
// development-only undo is later than it, or its horizon has passed on the
// KDC's clock. A record with a stamp and no horizon is one a test wrote by
// hand; it is held to be in force, the stricter reading. Hot path, for
// asDate()'s reason — every TGS-REQ and every AS-REQ asks.
function effectiveSignOut(principal) {
  const at = asDate(principal && principal.signedOutAt);
  if (!at) {
    return null;
  }
  const cleared = asDate(principal.signOutClearedAt);
  if (cleared && cleared.getTime() >= at.getTime()) {
    return null;
  }
  const horizon = asDate(principal.signOutHorizon);
  if (horizon && kdcNowMs() >= horizon.getTime()) {
    return null;
  }
  return at;
}

// EACH REALM OF THIS SERVICE ANSWERS FOR ITS OWN PEOPLE (#3440). This is the
// realm a ticket's client is of, where it is not the ambient one; null for the
// ambient one, and for one that is not served here, which cannot be asked. It
// is asked in its own context, once: there the client is of the ambient realm.
function clientsRealm(crealm) {
  log.debug("Entering clientsRealm().");
  const home = crealm && crealm !== current().REALM ? trustRealmFor(crealm)
    : null;
  log.debug("Leaving clientsRealm().");
  return home && contextOf(home.id).REALM === crealm ? home : null;
}

// A NAME clientsRealm() DOES NOT RESOLVE IS NOT ALWAYS A STRANGER'S. A realm
// of this service whose Kerberos is off or has another name now, or that this
// process has not built yet, says "not now" (29); one that was removed, or a
// name in another spelling than the realm's own, says no (12). Told by the
// realms this process holds and by the trust records, which say whether a
// partner is a realm of this service: the record for the name, or the one
// that routes it and then that partner's own. Null for a realm of another
// service, which answers for its people itself.
function unservedRefusal(crealm) {
  log.debug("Entering unservedRefusal().");
  const refused = function (code, errorCode, eText) {
    log.debug("Entering refused(). " + code);
    log.debug("Leaving refused().");
    return { code: code, errorCode: errorCode, eText: eText };
  };
  const later = function (why) {
    log.debug("Entering later().");
    const more = logInterval.due('STS-KRB-0272');
    if (more !== null) {
      log.warn(errorCodes.tag('STS-KRB-0272') + 'krb5: a ticket of the ' +
               'realm ' + crealm + ' is refused for now: ' + why + '.' + more);
    }
    log.debug("Leaving later().");
    return refused(29, 'STS-KRB-0272', 'the client\'s realm cannot be ' +
                                       'asked; try again');
  };
  const named = realms.list().filter(function (realm) {
    return nameOf(realm.id).toUpperCase() === crealm.toUpperCase();
  });
  const off = named.filter(function (realm) {
    return nameOf(realm.id) === crealm;
  })[0];
  if (off) {
    log.debug("Leaving unservedRefusal(). By name.");
    return later('the trust realm "' + off.id + '" does not serve it now');
  }
  const recordNow = function () {
    log.debug("Entering recordNow().");
    const register = trustRegister();
    log.debug("Leaving recordNow().");
    return register ? register.recordFor(crealm) ||
      register.recordFor(register.nextHopForRealm(crealm)) : null;
  };
  const seen = new Set();
  let asking = realms.current();
  while (asking && !seen.has(asking.id)) {
    seen.add(asking.id);
    let record = null;
    try {
      record = realms.run(asking, recordNow);
    } catch (e) {
      log.debug("Caught in unservedRefusal(): " + ((e && e.message) || e));
      log.debug("Leaving unservedRefusal(). Unreadable.");
      return later('the trust records cannot be read (' +
                   ((e && e.message) || e) + ')');
    }
    if (record && record.type !== 'trust-realm') {
      log.debug("Leaving unservedRefusal(). Another service's.");
      return null;
    }
    const partnerId = String((record && record.partnerTrustRealm) || '');
    if (record && record.partnerRealm === crealm) {
      log.debug("Leaving unservedRefusal(). A realm of this service.");
      return realms.acceptsRows(partnerId)
        ? later('the trust realm "' + partnerId + '" does not serve it now')
        : refused(12, 'STS-CORE-0121', 'the client\'s realm was removed');
    }
    asking = record ? realms.get(partnerId) : null;
  }
  log.debug("Leaving unservedRefusal(). By its spelling.");
  return named.length ? refused(12, 'STS-KRB-0228', 'the client\'s realm is ' +
    'not spelled as it is served') : null;
}
function withRecordOf(nameComponents, realm, fn) {
  log.debug("Entering withRecordOf().");
  const read = function () {
    log.debug("Entering read().");
    log.debug("Leaving read().");
    return fn(find(nameComponents, realm));
  };
  const home = clientsRealm(realm);
  log.debug("Leaving withRecordOf().");
  return home ? realms.run(home, read) : read();
}

/**
 * Returns the sign-out instant in force for a principal, asked of the realm
 * it is of: none when it was cleared or its horizon has passed.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns the instant, or null
 */
function signedOutAt(nameComponents, realm) {
  log.debug("Entering signedOutAt().");
  log.debug("Leaving signedOutAt().");
  return withRecordOf(nameComponents, realm, effectiveSignOut);
}

// Until when the stamp in force matters, or null when none is in force.
/**
 * Returns until when the sign-out in force for a principal matters.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns the horizon, or null when no sign-out is in force
 */
function signOutHorizon(nameComponents, realm) {
  log.debug("Entering signOutHorizon().");
  log.debug("Leaving signOutHorizon().");
  return withRecordOf(nameComponents, realm, function (principal) {
    return effectiveSignOut(principal) ? asDate(principal.signOutHorizon)
      : null;
  });
}

// WAS A SERVICE TICKET ISSUED BEFORE ITS CLIENT SIGNED OUT? Asked by the two
// places that take one: this service's acceptor, and S4U2Proxy of its evidence.
// By when it was ISSUED (`starttime`), where the TGS holds a TGT to its
// `authtime`: a ticket a service got in somebody's name (S4U2Self, S4U2Proxy)
// carries the SERVICE's authtime, which says nothing of the person and would
// refuse every such ticket until the service signed in again. It lets nothing
// older through, because the KDC issues and renews nothing from a sign-in
// that a sign-out ended. In whole seconds, as signOutBoundary() says.
/**
 * Returns the sign-out a service ticket was issued before, or null when there
 * is none, it was issued since, or `logout.kerberosSignOut` is off.
 *
 * @param ticketPart - the decrypted EncTicketPart
 * @returns the sign-out instant, or null
 */
function signedOutSinceIssue(ticketPart) {
  log.debug("Entering signedOutSinceIssue().");
  if (!config.value('logout.kerberosSignOut')) {
    log.debug("Leaving signedOutSinceIssue(). Off.");
    return null;
  }
  const stamp = signedOutAt(ticketPart.cname.name, ticketPart.crealm);
  const issued = ticketPart.starttime || ticketPart.authtime;
  log.debug("Leaving signedOutSinceIssue().");
  return stamp && issued && issued < signOutBoundary(stamp) ? stamp : null;
}

// KERBEROS KEYS AND TICKETS ARE ONLY UNDER A PERSON'S OWN USERNAME (#3419).
// Asked of the directory each time, so every process and node answers alike
// whatever record it holds. A service, a principal of a realm that is not
// served here and one this KDC has no person's record for are not a directory
// person's names. A realm that is served here is asked in its own context.
/**
 * Says why a ticket's client is refused: its name is no person's username,
 * or the ticket is not of the person whose username it is, or their own
 * realm, another one of this service, issues them nothing.
 *
 * @param ticketPart - the decrypted EncTicketPart
 * @returns `{ code, errorCode, eText }`, or null when it is not refused
 */
function ticketNameRefusal(ticketPart) {
  log.debug("Entering ticketNameRefusal().");
  const crealm = String(ticketPart.crealm || '');
  if (crealm && crealm !== current().REALM) {
    const home = clientsRealm(crealm);
    const refusal = home ? realms.run(home, function () {
      return ownNameRefusal(ticketPart) || ownIssuanceRefusal(ticketPart);
    }) : unservedRefusal(crealm);
    log.debug("Leaving ticketNameRefusal(). Another realm's.");
    return refusal;
  }
  log.debug("Leaving ticketNameRefusal().");
  return ownNameRefusal(ticketPart);
}

/**
 * Says why a person a service names may have no ticket: asked, as
 * ticketNameRefusal() is, in the person's own realm where it is served here.
 *
 * @param nameComponents - the person's name components
 * @param realm - the person's Kerberos realm
 * @returns null, or `{ code, errorCode, eText }`
 */
function namedPersonRefusal(nameComponents, realm) {
  log.debug("Entering namedPersonRefusal().");
  const home = clientsRealm(realm);
  const asked = function () {
    log.debug("Entering asked().");
    log.debug("Leaving asked().");
    return userNameRefusal(nameComponents) ||
      ownIssuanceRefusal({ cname: { name: nameComponents } });
  };
  const own = realm === current().REALM;
  log.debug("Leaving namedPersonRefusal().");
  return own ? asked() : home ? realms.run(home, asked)
    : unservedRefusal(realm);
}

/**
 * Says why an acceptor takes no ticket of this client: ticketNameRefusal()'s
 * reasons, and a disabled account of the acceptor's own realm.
 *
 * @param ticketPart - the ticket's EncTicketPart
 * @returns null, or `{ code, errorCode, eText }`
 */
function acceptedClientRefusal(ticketPart) {
  log.debug("Entering acceptedClientRefusal().");
  log.debug("Leaving acceptedClientRefusal().");
  return ticketNameRefusal(ticketPart) ||
    accountRefusal(ticketPart.cname && ticketPart.cname.name,
                   ticketPart.crealm);
}

// ---------------------------------------------------------------------------
// A TICKET OF A PERSON WHOSE HOME IS ANOTHER CELL (#3440). What the four
// questions above are answered from is in that cell, so it is asked them, with
// `homeAsker()`, which `krb5_home.ts` installs: this module knows nothing of
// cells. It answers null where the question is this process's own to answer.
// ---------------------------------------------------------------------------
let homeAsker = null;

/**
 * Installs what asks another cell.
 *
 * @param fn - `async (question)`, answering null or `{ refusal }`
 * @throws when it is not a function
 */
function setHomeAsker(fn) {
  log.debug("Entering setHomeAsker().");
  if (fn !== null && typeof fn !== 'function') {
    log.debug("Leaving setHomeAsker(). Not a function.");
    throw new Error('krb5_principals: setHomeAsker() takes a function.');
  }
  homeAsker = fn;
  log.debug("Leaving setHomeAsker().");
}

/**
 * Asks a ticket's client's home cell about them.
 *
 * @param ticketPart - the ticket's EncTicketPart; for a person who is only
 *   named, its `crealm` and `cname`
 * @param opts - `issued`, the instant a sign-out is compared with, none being
 *   asked about without it; `signedOut`, the error code of that refusal;
 *   `account`, to ask whether the account is disabled in the realm's own; and
 *   `named`, for a person who is only named
 * @returns a promise of null where this process answers, else `{ refusal }`,
 *   null or `{ code, errorCode, eText }`
 */
async function refusalAtHome(ticketPart, opts) {
  log.debug("Entering refusalAtHome().");
  const o = opts || {};
  const name = (ticketPart.cname && ticketPart.cname.name) || [];
  if (!homeAsker || name.length !== 1 || !name[0]) {
    log.debug("Leaving refusalAtHome(). Answered here.");
    return null;
  }
  const at = function (when) {
    log.debug("Entering at().");
    log.debug("Leaving at().");
    return when ? asDate(when).toISOString() : '';
  };
  const answer = await homeAsker({
    crealm: String(ticketPart.crealm || ''), name: String(name[0]),
    authtime: at(ticketPart.authtime), issued: at(o.issued),
    rid: o.named ? null : ridOfTicket(ticketPart),
    account: !!o.account, named: !!o.named });
  const refusal = answer && answer.refusal;
  if (refusal && refusal.code === 20) {
    log.debug("Leaving refusalAtHome(). Signed out.");
    return { refusal: { code: 20, errorCode: o.signedOut,
      eText: 'the client signed out after this ticket was issued; ' +
             'authenticate again to get a new one' } };
  }
  log.debug("Leaving refusalAtHome().");
  return answer;
}

/**
 * Answers refusalAtHome()'s question in the person's home cell, in the realm
 * that asks.
 *
 * @param question - what the other cell asked
 * @returns null, or `{ code, errorCode, eText }`; 20 is a sign-out
 */
function answerAtHome(question) {
  log.debug("Entering answerAtHome().");
  const part = { crealm: question.crealm, cname: { name: [question.name] },
                 authtime: asDate(question.authtime), rid: question.rid };
  if (question.named) {
    log.debug("Leaving answerAtHome(). A person named.");
    return namedPersonRefusal(part.cname.name, part.crealm);
  }
  const refusal = question.account ? acceptedClientRefusal(part)
    : ticketNameRefusal(part);
  part.starttime = asDate(question.issued);
  if (!refusal && part.starttime && signedOutSinceIssue(part)) {
    log.debug("Leaving answerAtHome(). Signed out.");
    return { code: 20, errorCode: '', eText: '' };
  }
  log.debug("Leaving answerAtHome().");
  return refusal;
}

// What the issuance gate (`common/issuance_gate.js`) asks before any policy,
// asked in the client's own realm for a ticket shown to another: whether the
// realm is being removed, and whether the account is disabled. Two facts of
// that realm, read by key.
function ownIssuanceRefusal(ticketPart) {
  log.debug("Entering ownIssuanceRefusal().");
  const retiring = realms.retiringRefusal();
  if (retiring) {
    log.debug("Leaving ownIssuanceRefusal(). Being removed.");
    return { code: 12, errorCode: 'STS-CORE-0121', eText: retiring.why };
  }
  log.debug("Leaving ownIssuanceRefusal().");
  return accountRefusal(ticketPart.cname && ticketPart.cname.name);
}

// ticketNameRefusal() in the client's own realm.
function ownNameRefusal(ticketPart) {
  log.debug("Entering ownNameRefusal().");
  const components = (ticketPart.cname && ticketPart.cname.name) || [];
  if (!personShaped(components, ticketPart.crealm) || !keySource ||
      typeof keySource.nameStanding !== 'function') {
    log.debug("Leaving ownNameRefusal(). Not a directory person.");
    return null;
  }
  const ctx = current();
  const name = String(components[0]);
  const key = name + '@' + ctx.REALM;
  let refused = false;
  try {
    const found = keySource.nameStanding(name);
    const record = principals.get(key);
    if (found.standing === 'nobody') {
      refused = !!record && !!record.directoryKeys &&
                !record.storedServiceKey;
    } else if (!ctx.configuredKeys.has(key)) {
      refused = found.standing === 'other' ||
                !isHolders(ticketPart, name, record, found);
    }
  } catch (e) {
    log.debug("Caught in ownNameRefusal(): " + ((e && e.message) || e));
    const more = logInterval.due('STS-KRB-0272');
    if (more !== null) {
      log.error(errorCodes.tag('STS-KRB-0272') + 'krb5: the directory could ' +
                'not be asked whose name ' + name + ' is (' +
                ((e && e.message) || e) + '); the ticket is refused.' + more);
    }
    log.debug("Leaving ownNameRefusal(). Unreadable.");
    // KDC_ERR_SVC_UNAVAILABLE, which a client retries: nothing is known
    // about its principal.
    return { code: 29, errorCode: 'STS-KRB-0272',
             eText: 'the directory cannot be read; try again' };
  }
  if (!refused) {
    log.debug("Leaving ownNameRefusal(). None.");
    return null;
  }
  const more = logInterval.due('STS-KRB-0103');
  if (more !== null) {
    log.info(errorCodes.tag('STS-KRB-0103') + 'krb5: a ticket of ' + key +
             ' is refused: it is not under a person\'s own username.' + more);
  }
  log.debug("Leaving ownNameRefusal(). Refused.");
  return { code: 6, errorCode: 'STS-KRB-0103',
           eText: PERSON_REFUSALS.unknown.eText };
}

// Whether a ticket is of the person whose username it carries: by the RID in
// its PAC, which is the entry's, or for a ticket that says none by when it was
// issued. `found` is the directory's answer for the name.
function isHolders(ticketPart, name, record, found) {
  log.debug("Entering isHolders().");
  const unmade = !!record && (!!record.retired ||
                              boundElsewhere(record, found.entryUuids));
  const rid = ridOfTicket(ticketPart);
  if (rid !== null && record) {
    // The person's own record may not be made yet: the RID it will have is
    // the one to compare with.
    const held = !unmade ? record.pac && record.pac.rid
      : successorRid(name, current().REALM,
                     retireRecord(Object.assign({}, record)));
    log.debug("Leaving isHolders(). By RID.");
    return Number(held) === rid;
  }
  // By the sign-in: a renewal keeps `authtime` and has a later `starttime`.
  const issued = asDate(ticketPart.authtime);
  const since = [record && record.heldSince, createdAt(found.created)]
    .map(asDate).filter(Boolean);
  // In whole seconds, as a ticket's times are, and from the next one where
  // the record says since when.
  const next = record && (record.heldSince ||
                          ridList(record.retiredRids).length) ? 1000 : 0;
  log.debug("Leaving isHolders(). By time.");
  return !unmade && (!issued || since.every(function (at) {
    return issued.getTime() >=
      Math.floor(at.getTime() / 1000) * 1000 + next;
  }));
}

// A directory's GeneralizedTime as a Date, or null.
function createdAt(value) {
  log.debug("Entering createdAt().");
  const m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z$/
    .exec(String(value || ''));
  log.debug("Leaving createdAt().");
  return m ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]))
    : null;
}

// The RID in a ticket's PAC, or null: no PAC, one that cannot be read, or one
// about somebody the ticket does not name (an S4U2Self referral).
function ridOfTicket(ticketPart) {
  log.debug("Entering ridOfTicket().");
  if (ticketPart.rid !== undefined) {
    // What another cell read (refusalAtHome()).
    log.debug("Leaving ridOfTicket(). As told.");
    return ticketPart.rid;
  }
  let rid = null;
  try {
    const pacs = kpac.findPacs(ticketPart.authorizationData || []);
    const pac = pacs.length ? kpac.parsePac(pacs[0].bytes) : null;
    const client = pac && kpac.bufferOfType(pac, kpac.TYPE.CLIENT_INFO);
    const info = pac && kpac.bufferOfType(pac, kpac.TYPE.LOGON_INFO);
    if (client && client.parsed && info && info.parsed &&
        String(client.parsed.name).split('@')[0] ===
          String(ticketPart.cname.name[0]).split('@')[0]) {
      rid = Number(info.parsed.userId);
    }
  } catch (e) {
    log.debug("Caught in ridOfTicket(): " + ((e && e.message) || e));
  }
  log.debug("Leaving ridOfTicket().");
  return Number.isFinite(rid) ? rid : null;
}

/**
 * Says whether a name finds a person whose username it is not. Throws where
 * the directory cannot be read.
 *
 * @param name - a principal's name
 * @returns whether it is another spelling
 */
function isOtherSpelling(name) {
  log.debug("Entering isOtherSpelling().");
  const other = !!name && !!keySource &&
    typeof keySource.nameStanding === 'function' &&
    keySource.nameStanding(String(name)).standing === 'other';
  log.debug("Leaving isOtherSpelling(). " + other);
  return other;
}

// Retires the record of a name that is another spelling of somebody's
// username. A name nobody has keeps its record, which a delete retires
// (retirePerson()).
function retireUnlessOwn(name) {
  log.debug("Entering retireUnlessOwn().");
  const ctx = current();
  const key = name + '@' + ctx.REALM;
  const record = principals.get(key);
  if (!record || record.retired || !record.directoryKeys ||
      record.storedServiceKey || ctx.configuredKeys.has(key)) {
    log.debug("Leaving retireUnlessOwn(). Nothing to retire.");
    return;
  }
  let other = false;
  try {
    other = isOtherSpelling(name);
  } catch (e) {
    // Not known, so the record stays; the next lookup asks again.
    log.debug("Caught in retireUnlessOwn(): " + ((e && e.message) || e));
  }
  if (other) {
    // WRITTEN BACK THROUGH THE STORE, for signOut()'s reason; mergeRecords()
    // keeps a fresher one another node wrote.
    principals.set(key, retireRecord(record));
  }
  log.debug("Leaving retireUnlessOwn(). " + other);
}

// Every principal currently carrying one, for the console and for /logout's
// inventory. Read off the database rather than kept in a second list beside it,
// which is the one-store rule this service applies everywhere else.
/**
 * Returns every principal with a sign-out in force, for the console and
 * `/logout`'s inventory.
 *
 * @returns the rows: `name`, `realm`, `principal`, `signedOutAt` and `horizon`
 */
function signedOutPrincipals() {
  log.debug("Entering signedOutPrincipals().");
  // Built first, for `all()`'s reason: this reads the realm's partition.
  current();
  const out = [];
  principals.forEach(function (principal) {
    const inForce = effectiveSignOut(principal);
    if (inForce) {
      out.push({ name: principal.name.slice(0), realm: principal.realm,
                 principal: principal.name.join('/') + '@' + principal.realm,
                 signedOutAt: inForce,
                 horizon: asDate(principal.signOutHorizon) });
    }
  });
  log.debug("Leaving signedOutPrincipals(). " + out.length + " principal(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THE DERIVED LONG-TERM KEYS ARE A CACHE, AND THEY MUST NOT BE PERSISTED
// (2026-09-08).
//
// `longTermKey()` derives one key per etype from `password` + `salt` and keeps
// it in a `Map` on the principal. That was harmless while a principal only ever
// lived in this process's memory. `principals` is a PERSISTED, REPLICATED store
// though — and since `signOut()` began writing the principal back, every
// principal round-trips through JSON, where a `Map` becomes `{}` and a `Buffer`
// becomes `{"type":"Buffer","data":[…]}`. The next `longTermKey()` then called
// `.has` on a plain object: `principal.keys.has is not a function`, which took
// out the whole AS exchange with `KRB_ERR_GENERIC could not decode the
// request` — a message that points at the client's bytes and had nothing to do
// with them.
//
// So the cache is attached NON-ENUMERABLY. `JSON.stringify` skips it, which
// fixes both halves at once: nothing derived is written down (the stored form
// carries the password and the salt, so a cache adds exposure without adding
// anything), and no reader can be handed a broken one. A principal that arrives
// from the store or from another process simply has no cache, and gets an empty
// one here — the keys are re-derived on demand, which is what a cache means.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE AUTHENTICATOR REPLAY CACHE, DESCRIBED FROM HERE (#74, rule 3ap). It
// lives in `krb5_service.js`, which was the parent project's and not edited
// in this repository until #1280, so it is described from outside and NOT
// COUNTED (the arrangement stands). That module requires this one, so it is
// required lazily, when the page is drawn.
// Its value is the millisecond an authenticator was seen; the window is twice
// `krb5.clockSkew`.
// ---------------------------------------------------------------------------
cacheRegistry.register({
  name: 'krb5.authenticator-replay',
  title: 'Kerberos authenticators',
  description: 'Each authenticator the protected service accepted, so a ' +
    'captured AP-REQ cannot be presented twice. Per trust realm: the realm ' +
    'whose Kerberos realm issued the ticket.',
  owner: 'kerberos/krb5_service.js',
  scope: 'realm',
  kind: 'replay',
  persisted: true,
  counted: false,
  hitMeaning: 'an authenticator already seen, so the request was refused',
  settings: ['krb5.replayCacheMaxEntries', 'krb5.clockSkew'],
  maxEntries: function () {
    return Number(config.value('krb5.replayCacheMaxEntries')) || null;
  },
  bound: 'Enforced: krb5.replayCacheMaxEntries per realm. A full cache ' +
    'REFUSES the next authenticator rather than forget a live one, which ' +
    'would reopen its replay.',
  lifetime: function () {
    return 'Twice krb5.clockSkew (' +
      2 * Number(config.value('krb5.clockSkew')) + ' s) after it was ' +
      'seen. Refuses new authenticators when full rather than forgetting ' +
      'one.';
  },
  // What the acceptor's own pruneReplayCache() drops — an Authenticator
  // seen more than twice the clock skew ago — in every realm (#49 P5). The
  // acceptor was the parent project's and not edited here until #1280; its
  // map is exported, and this is the same test it applies.
  eject: function (now) {
    const service = require('./krb5_service.js');
    return cacheRegistry.realmMapEjector(realms, service.replayCache,
      function (seenAt, key, at) {
        const windowMs = 2 * Number(config.value('krb5.clockSkew')) * 1000;
        return at - Number(seenAt) > windowMs;
      })(now);
  },
  entries: function () {
    const service = require('./krb5_service.js');
    const windowMs = 2 * Number(config.value('krb5.clockSkew')) * 1000;
    return cacheRegistry.realmRows(
      realms.list().map(function (r) {
        return r.id;
      }),
      function (id) {
        return service.replayCache.realmMap(id);
      },
      function (seenAt, key) {
        return { key: key, validUntil: Number(seenAt) + windowMs };
      });
  }
});

// ---------------------------------------------------------------------------
// THE BOUND ON HELD KEYS (2026-09-18). Keys hang off the principal they
// belong to, so what is bounded is HOW MANY PRINCIPALS HOLD KEYS AT ONCE,
// least recently used first. Past MAX_KEYED_PRINCIPALS the one used longest
// ago has its keys cleared — not the principal, which is a record — and the
// next ticket for it gets them back the way the first one did: derived again
// with string-to-key, or read again from the directory entry or keytab that
// holds them (`longTermKey()` and `directoryUser()`, the only two places keys
// are attached to a principal this database holds). Process-wide, keyed by
// the principal OBJECT, so two realms' principals of one name are two rows.
// ---------------------------------------------------------------------------
// MAX_KEYED_PRINCIPALS and `keyedPrincipals` are declared above the cache's
// registration, which reads the first while this file loads.

// Hot path: called on every long-term key lookup, so no Entering/Leaving pair
// — it would put two log lines on every ticket.
function noteKeyed(principal) {
  keyedPrincipals.delete(principal);
  let evicted = 0;
  while (keyedPrincipals.size >= MAX_KEYED_PRINCIPALS) {
    const oldest = keyedPrincipals.keys().next().value;
    keyedPrincipals.delete(oldest);
    if (oldest && oldest.keys instanceof Map) {
      evicted += oldest.keys.size;
      oldest.keys.clear();
    }
  }
  keyedPrincipals.set(principal, true);
  if (evicted) {
    derivedKeyCount.evicted(evicted);
  }
}

function withKeyCache(principal) {
  log.debug("Entering withKeyCache().");
  if (!principal) {
    log.debug("Leaving withKeyCache().");
    return principal;
  }
  if (!(principal.keys instanceof Map)) {
    Object.defineProperty(principal, 'keys', {
      value: new Map(), enumerable: false, writable: true, configurable: true
    });
  }
  log.debug("Leaving withKeyCache().");
  return principal;
}

// ---------------------------------------------------------------------------
// KEY SOURCE (2026-09-12): WHERE A LONG-TERM KEY COMES FROM WHEN IT IS NOT A
// PASSWORD IN THIS FILE.
//
// Two kinds of principal keep their keys somewhere other than this database:
//
//   * A PERSON, in product mode. Their password is a scrypt hash on their
//     directory entry, and a Kerberos key cannot be derived from a hash — so
//     `krb5_person_keys.js` derives the keys when a plaintext password is in
//     hand (set, or verified at a sign-in) and stores them, sealed, on that
//     entry. This file asks for them by name.
//   * A SERVICE an operator created at `/admin/kerberos/principals`, with a
//     RANDOM key rather than a password, stored on its application entry
//     under `ou=applications`. Asked for by SPN, in EVERY mode, and preferred
//     over an account this file built from `krb5.servicePassword` — which is
//     what lets an operator give the acceptor's own SPN a real keytab.
//
// **AN INVERTED HOOK, AND RULE 3e's TEST ANSWERS YES THREE WAYS ROUND.** The
// source reads the directory, which is `ldap/ldap_server.js` at 21, and the
// credential store, which is `common/credentials.ts`; this file is required by
// `krb5_kdc.js` at 15. A require from here to either would register every
// `/ldap` route ahead of the KDC's own (rule 1). And the source requires THIS
// file, so a require back closes a cycle. The third reason is history: **the
// parent project's in-process Kerberos jobs load this file, `krb5_kdc.js` and
// `krb5_service.js` and copied their require closure into an image** — a
// require from here to the source would have dragged `common/credentials.ts`,
// `common/keystore.js` and the directory into that copy set for a feature
// those jobs never use (an obligation until #1280; the slot stands).
//
// ONE OBJECT, VALIDATED WHOLE, for `admin.js`'s `setLogoutReader()` reason: a
// source that answered services and not people would give a product KDC a
// keytab path and leave every person refused with nothing saying why.
//
// `krbtgtKeys()` (#169) is an OPTIONAL member, like #173's two: this realm's
// random krbtgt key and its kept versions, in `serviceKeys()`'s shape. A
// source without it — the parent project's jobs have none — leaves a
// development krbtgt derived from its password, and a product one absent.
//
// **A PROCESS WITH NO SOURCE BEHAVES EXACTLY AS IT DID**, which is every
// in-process caller that never loads the directory: development mode keys users
// from `krb5.userPassword`, and product mode refuses a user with a sentence
// saying the source is missing rather than one about reserved names.
// ---------------------------------------------------------------------------
let keySource = null;

/**
 * Installs the key source: the directory-backed provider of person and service
 * keys (and optionally the krbtgt key, second-factor answers and FAST).
 * Validated whole; one missing `personKeys` or `serviceKeys` refuses it.
 *
 * @param source - the key source
 * @returns whether it was installed
 */
function setKeySource(source) {
  log.debug('Entering setKeySource().');
  const needed = ['personKeys', 'serviceKeys'];
  const missing = needed.filter(function (name) {
    return !source || typeof source[name] !== 'function';
  });
  if (missing.length) {
    log.error(errorCodes.tag('STS-KRB-0100') +
              'krb5: setKeySource() was given something without ' +
              missing.join(', ') + ', so it was refused whole. A product KDC ' +
              'will authenticate no person and no stored service key will be ' +
              'used.');
    log.debug('Leaving setKeySource(). Refused.');
    return false;
  }
  keySource = source;
  log.debug('Leaving setKeySource(). Installed.');
  return true;
}

// Whether a name, in a realm, is one the PERSON half of the source answers:
// product mode, one component, this KDC's own realm. The realm check is not
// caution — the source reads the AMBIENT trust realm's directory, whose people
// are this Kerberos realm's users; a name in the trusted realm is nobody there.
function personShaped(nameComponents, realm) {
  log.debug("Entering personShaped().");
  const ctx = current();
  log.debug("Leaving personShaped().");
  return ctx.active && !ctx.SEEDS_DEMO && Array.isArray(nameComponents) &&
         nameComponents.length === 1 && !!nameComponents[0] &&
         (realm || ctx.REALM) === ctx.REALM;
}

// ---------------------------------------------------------------------------
// THE SIGN-IN'S RISK, DECIDED AT THE DOOR (#499; rcbj's decision 2). Asked by
// the KDC once an AS-REQ's pre-authentication has verified, before a ticket
// is built: the source (`krb5_person_keys.ts`) assesses the sign-in with the
// risk engine, records it — so the person's standing is THIS sign-in's, which
// is what the TGS-REQs after it are decided on — and asks the issuance policy.
// Answers `{ refused: true, errorCode, eText }` when the policy refused it on
// risk, and null otherwise. One component, this KDC's own realm; a source
// without the function (the parent project's in-process jobs have none)
// refuses nobody; one that threw refuses in product.
// ---------------------------------------------------------------------------
/**
 * Asks the key source to assess an AS-REQ's sign-in for risk and decide on it,
 * after pre-authentication verified.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @param detail - `{ indicators, pkinit, hardware, method }` of the
 *   pre-authentication
 * @returns `{ refused, errorCode, eText }` when refused on risk, or null
 */
async function decideSignIn(nameComponents, realm, detail) {
  log.debug('Entering decideSignIn().');
  const ctx = current();
  if (!keySource || typeof keySource.decideSignIn !== 'function' ||
      !Array.isArray(nameComponents) || nameComponents.length !== 1 ||
      !nameComponents[0] || (realm || ctx.REALM) !== ctx.REALM) {
    log.debug('Leaving decideSignIn(). Not asked.');
    return null;
  }
  let answer = null;
  try {
    answer = await keySource.decideSignIn(String(nameComponents[0]),
                                          detail || {});
  } catch (e) {
    log.debug('Caught in decideSignIn(): ' + ((e && e.message) || e));
    // The decision could not be made, which the mode judges, as the issuance
    // gate does: refused in product, issued in development.
    answer = require('../common/mode').failsOpenOnPolicyFault() ? null
      : { refused: true, errorCode: 'STS-XACML-0363',
          eText: 'authentication failed' };
  }
  log.debug('Leaving decideSignIn(). ' +
            (answer && answer.refused ? 'Refused.' : 'Not refused.'));
  return answer && answer.refused ? answer : null;
}

// ---------------------------------------------------------------------------
// IS THIS PERSON'S ACCOUNT DISABLED? (2026-09-17). Asked by the KDC before an
// AS-REQ or an S4U2Self is answered, in BOTH modes — a development KDC that
// would create the principal on the spot still refuses a person an
// administrator disabled. One component, this KDC's own realm; the source is
// `krb5_person_keys.ts`, which reads `pwdAccountLockedTime` off the entry.
// A source without the function (an older one, or none) disables nobody; a
// source that THROWS is a person nobody could tell about, and is refused
// (#2865) — it answered false until then, which let a disabled person in
// while the directory could not be read.
// ---------------------------------------------------------------------------
/**
 * Says why a person's account gets no ticket, asked before an AS-REQ or an
 * S4U2Self is answered, in both modes: it is disabled, or the directory
 * cannot say.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns `{ code, errorCode, eText }`, or null; null without a key source
 */
function accountRefusal(nameComponents, realm) {
  log.debug('Entering accountRefusal().');
  const ctx = current();
  if (!keySource || typeof keySource.personDisabled !== 'function' ||
      !Array.isArray(nameComponents) || nameComponents.length !== 1 ||
      !nameComponents[0] || (realm || ctx.REALM) !== ctx.REALM) {
    log.debug('Leaving accountRefusal(). Not asked.');
    return null;
  }
  let disabled = false;
  try {
    disabled = !!keySource.personDisabled(String(nameComponents[0]));
  } catch (e) {
    log.debug('Caught in accountRefusal(): ' + ((e && e.message) || e));
    const more = logInterval.due('STS-KRB-0272');
    if (more !== null) {
      log.error(errorCodes.tag('STS-KRB-0272') + 'krb5: whether ' +
                String(nameComponents[0]) + '\'s account is disabled could ' +
                'not be read from the directory (' +
                ((e && e.message) || e) + '); refused until it answers.' +
                more);
    }
    log.debug('Leaving accountRefusal(). Unreadable.');
    return { code: 29, errorCode: 'STS-KRB-0272',
             eText: 'the directory cannot be read; try again' };
  }
  log.debug('Leaving accountRefusal(). ' + disabled);
  return disabled ? { code: 18, errorCode: 'STS-KRB-0129',
                      eText: 'the account is disabled' } : null;
}

/**
 * Says whether a person gets no ticket for their account: `accountRefusal()`
 * as a yes or no.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns whether it is disabled, or cannot be told
 */
function personDisabled(nameComponents, realm) {
  log.debug('Entering personDisabled().');
  const refused = !!accountRefusal(nameComponents, realm);
  log.debug('Leaving personDisabled(). ' + refused);
  return refused;
}

// Whether a name's suffix is this realm's own: its Kerberos realm's name or
// its DNS domain, ignoring case.
function ownSuffix(suffix) {
  log.debug('Entering ownSuffix().');
  const wanted = String(suffix || '').toLowerCase();
  const own = [current().DOMAIN, realms.domainOf(realms.current())]
    .map(function (one) {
      return String(one || '').toLowerCase();
    });
  log.debug('Leaving ownSuffix().');
  return !!wanted && own.indexOf(wanted) !== -1;
}

/**
 * The user names whose principal is written like a user name's: `x` beside
 * `x@<this realm>`, by the Kerberos realm's name and by the DNS domain. The
 * directory asks it before a new user name is written, so that the first
 * holder of a name keeps it.
 *
 * @param name - a user name
 * @returns the other names; none where the ambient trust realm has no KDC,
 *   or where the name cannot be a Kerberos name
 */
function namesWrittenAlike(name) {
  log.debug('Entering namesWrittenAlike().');
  const text = String(name == null ? '' : name).trim();
  const id = realms.currentId();
  if (!text || /[\s/=,\\\x00-\x1f]/.test(text) || !enabledIn(id)) {
    log.debug('Leaving namesWrittenAlike(). No principal.');
    return [];
  }
  const own = [id === realms.DEFAULT_ID ? config.value('krb5.realm')
                                        : nameOf(id),
               realms.domainOf(realms.current())].map(function (one) {
    return String(one || '').toLowerCase();
  }).filter(function (one, i, all) {
    return !!one && all.indexOf(one) === i;
  });
  const out = own.map(function (suffix) {
    return text + '@' + suffix;
  });
  const at = text.lastIndexOf('@');
  if (at > 0 && own.indexOf(text.slice(at + 1).toLowerCase()) !== -1) {
    out.push(text.slice(0, at));
  }
  log.debug('Leaving namesWrittenAlike(). ' + out.length);
  return out;
}

// ---------------------------------------------------------------------------
// A USER NAME WITH AN '@' THAT ALSO NAMES SOMEBODY ELSE (#3349). A user name
// may be an address, and a principal of one component is that USER NAME and
// nothing else. The same text can be read a second way, though, and one name
// must never reach two people, so two cases are refused with
// KDC_ERR_PRINCIPAL_NOT_UNIQUE:
//
//   * ITS SUFFIX IS A TRUSTED REALM'S NAME. `bob@PARTNER.COM` is that
//     realm's bob, and the entry under the name is that person's (#3215).
//     This KDC gives no ticket under it, whether or not there is an entry.
//     The realm is compared IGNORING CASE, where every other comparison of
//     a realm here is exact: the entry is found ignoring case, so in any
//     case it is the same entry.
//   * IT IS ANOTHER PERSON'S PRINCIPAL. `alice@<this realm>` beside a person
//     `alice` reads as alice wherever a service prints a principal. For an
//     NT-ENTERPRISE name (`upn`) another person's `userPrincipalName` is
//     refused too; an ordinary name never asks for a UPN, so there it is no
//     second reading. A mail never refuses anybody.
//
// ASKED AT EACH REQUEST, before anything else is read of the name: a trust
// added later, or two entries from before `namesWrittenAlike()` was asked of
// new ones, are decided here, and taking the conflict away ends it. A
// name without '@' costs nothing. "Could not be asked" is refused as that.
// The client is told that the name is not unique, never who else holds it;
// the log says who.
// ---------------------------------------------------------------------------
/**
 * Says why a user name holding an '@' may have no ticket: it also names
 * another person, or somebody of a trusted realm.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @param upn - whether the request read the name as a UPN (NT-ENTERPRISE)
 * @returns null, or `{ outcome: 'refused', code, errorCode, eText }`
 */
function userNameRefusal(nameComponents, realm, upn) {
  log.debug('Entering userNameRefusal().');
  const ctx = current();
  const text = Array.isArray(nameComponents) && nameComponents.length === 1
    ? String(nameComponents[0] || '') : '';
  const at = text.lastIndexOf('@');
  if (at === -1 || !ctx.active || (realm || ctx.REALM) !== ctx.REALM) {
    log.debug('Leaving userNameRefusal(). Nothing to ask.');
    return null;
  }
  const notUnique = function (why) {
    log.debug('Entering notUnique().');
    // Once a minute (`log_interval.ts`): anybody can ask for such a name.
    const more = logInterval.due('STS-KRB-0282');
    if (more !== null) {
      log.info(errorCodes.tag('STS-KRB-0282') + 'krb5: the user name ' + text +
               ' is refused: ' + why + '.' + more);
    }
    log.debug('Leaving notUnique().');
    return { outcome: 'refused', code: 8, errorCode: 'STS-KRB-0282',
             eText: 'the name ' + text + ' is not unique, so it has no ' +
                    'ticket in this realm' };
  };
  try {
    const own = ownSuffix(text.slice(at + 1));
    const register = own ? null : trustRegister();
    const partner = register ? register.partnerNamed(text.slice(at + 1)) : '';
    if (partner) {
      log.debug('Leaving userNameRefusal(). A trusted realm\'s name.');
      return notUnique('its suffix is the trusted realm ' + partner);
    }
    if ((!own && !upn) || !keySource ||
        typeof keySource.userNameHolders !== 'function') {
      log.debug('Leaving userNameRefusal(). One reading.');
      return null;
    }
    const found = keySource.userNameHolders(text, own ? text.slice(0, at)
                                                      : '', !!upn);
    if (!found) {
      throw new Error('who holds the name could not be asked');
    }
    if (found.held && found.others.length) {
      log.debug('Leaving userNameRefusal(). Another person\'s too.');
      return notUnique('it is the user name of ' + found.held + ' and also ' +
                       'names ' + found.others.join(', '));
    }
  } catch (e) {
    log.debug('Caught in userNameRefusal(): ' + ((e && e.message) || e));
    const more = logInterval.due('STS-KRB-0275');
    if (more !== null) {
      log.error(errorCodes.tag('STS-KRB-0275') + 'krb5: the directory could ' +
                'not be asked who ' + text + ' is (' +
                ((e && e.message) || e) + ').' + more);
    }
    log.debug('Leaving userNameRefusal(). Unreadable.');
    return { outcome: 'refused', code: 29, errorCode: 'STS-KRB-0275',
             eText: 'the directory could not be asked who ' + text + ' is' };
  }
  log.debug('Leaving userNameRefusal(). None.');
  return null;
}

// ---------------------------------------------------------------------------
// AN NT-ENTERPRISE NAME (#2705; RFC 6806 section 5, [MS-SFU] 3.1.5.1.1.1).
//
// An enterprise name is ONE component, `user@suffix` — a user principal name
// — in the realm the client sent it to. MIT's `kvno -U bob@EXAMPLE.COM` (and
// `kinit -E`) sends one, and so does a Windows service doing S4U2Self for a
// UPN. Until #2705 nothing here read the name type: the component
// `bob@EXAMPLE.COM` was looked up as a username, created on first sight in
// development (an account nobody may impersonate, so the S4U2Proxy after it
// failed on a non-forwardable ticket) and unknown in product.
//
// It is resolved to the PERSON the directory says it names, in this order,
// the first that names anybody winning:
//
//   0. an entry whose USER NAME is the whole text (#3349), unless
//      `userNameRefusal()` refuses it;
//   1. an entry whose `userPrincipalName` is the name, ignoring case — AD's
//      explicit UPN, and the name `common/certificate_binding.ts`'s `upn`
//      method matches;
//   2. the implicit UPN, `<username>@<this realm>`: a suffix that is this
//      Kerberos realm's name or the trust realm's DNS domain, and a person
//      under the user part (AD's `sAMAccountName@<domain>`);
//   3. an entry whose `mail` is the name — the identity rule certificate
//      enrollment's `smartcard-logon` keeps (the UPN is the entry's
//      `userPrincipalName`, or its mail where it has none);
//   4. a suffix a trust record routes (`routeHost()`, the most specific)
//      is a REFERRAL to that partner, RFC 6806 section 5's "the KDC ... MAY
//      return a referral" — the directory having said nobody here holds it;
//   5. this realm's own suffix with nobody in the directory: the user part,
//      looked up as any other name is (development creates it, product
//      refuses it).
//
// A step that names TWO people is refused (KDC_ERR_PRINCIPAL_NOT_UNIQUE),
// never settled by the next step: an ambiguous name is not one person. A
// name with no `@` is the user part itself — MIT before 1.20 parses a bare
// `kvno -U bob` as an enterprise name too. Anything else is
// KDC_ERR_C_PRINCIPAL_UNKNOWN.
//
// The CANONICAL name is what the KDC answers with, in the AS-REP and its
// ticket and in the S4U2Self ticket and the reply's PA-S4U-X509-USER: MIT's
// client accepts a changed client name for an enterprise request
// (`verify_as_reply()`'s `canon_req`) and takes the S4U2Self reply's
// checksummed name as the user it then expects in the ticket
// (`verify_s4u2self_reply()`), so the name the client asked by never reaches
// a ticket.
//
// Answers null when there is nothing to do — not an enterprise name, or a
// realm this KDC's ambient database is not — or one of
// `{ outcome: 'person', name, realm, how }`,
// `{ outcome: 'referral', realm, suffix }` and
// `{ outcome: 'refused', code, errorCode, eText }`.
// ---------------------------------------------------------------------------
/**
 * Resolves an NT-ENTERPRISE client name (RFC 6806 section 5) to the person
 * it names, a referral, or a refusal.
 *
 * @param principal - `{ type, name }`
 * @param realm - the realm the name was sent in; the ambient KDC's own by
 *   default
 * @returns null when the name is not an enterprise name of this realm, or
 *   the outcome
 */
function resolveEnterpriseName(principal, realm) {
  log.debug('Entering resolveEnterpriseName().');
  const ctx = current();
  if (!principal || Number(principal.type) !==
        KerberosProperties.NT_ENTERPRISE ||
      !ctx.active || (realm || ctx.REALM) !== ctx.REALM) {
    log.debug('Leaving resolveEnterpriseName(). Nothing to resolve.');
    return null;
  }
  const components = Array.isArray(principal.name) ? principal.name : [];
  const text = components.length === 1 ? String(components[0] || '') : '';
  const refused = function (code, errorCode, eText) {
    log.debug('Entering refused(). ' + errorCode);
    log.debug('Leaving refused().');
    // error-code: none — each caller names its code, STS-KRB-0273..0275
    return { outcome: 'refused', code: code, errorCode: errorCode,
             eText: eText };
  };
  const person = function (username, how) {
    log.debug('Entering person(). ' + how);
    log.info('krb5: the enterprise name ' + text + ' is ' + username + '@' +
             ctx.REALM + ' (' + how + ').');
    log.debug('Leaving person().');
    return { outcome: 'person', name: { type: 1, name: [String(username)] },
             realm: ctx.REALM, how: how };
  };
  if (!text) {
    log.debug('Leaving resolveEnterpriseName(). Not one component.');
    return refused(6, 'STS-KRB-0273', 'an NT-ENTERPRISE name is one ' +
                   'component, user@suffix (RFC 6806 section 5); this one ' +
                   'has ' + components.length);
  }
  const at = text.lastIndexOf('@');
  if (at === -1) {
    log.debug('Leaving resolveEnterpriseName(). A bare name.');
    return person(text, 'a bare name');
  }
  const user = text.slice(0, at);
  const suffix = text.slice(at + 1).toLowerCase();
  if (!user || !suffix) {
    log.debug('Leaving resolveEnterpriseName(). An empty half.');
    return refused(6, 'STS-KRB-0273', 'the NT-ENTERPRISE name ' + text +
                   ' has an empty user or suffix');
  }
  // Who the directory says holds a name: an array of usernames, or null
  // where there is no source. Throws where it cannot be asked, an index that
  // is not complete yet included.
  const ask = function (kind, value) {
    log.debug('Entering ask(). ' + kind);
    if (!keySource || typeof keySource.peopleNamed !== 'function') {
      log.debug('Leaving ask(). No source.');
      return null;
    }
    const found = keySource.peopleNamed(kind, value);
    log.debug('Leaving ask(). ' + (found ? found.length : 'not asked'));
    return found ? found.map(String) : null;
  };
  const own = ownSuffix(suffix);
  try {
    // A USER NAME IS FIRST (#3349), and is refused where the same text also
    // names another person.
    const exact = ask('username', text);
    if (exact && exact.length) {
      const refusal = userNameRefusal([text], ctx.REALM, true);
      log.debug('Leaving resolveEnterpriseName(). A user name.');
      return refusal || person(exact[0], 'the user name');
    }
    const upn = ask('upn', text);
    if (upn && upn.length > 1) {
      log.debug('Leaving resolveEnterpriseName(). Two UPNs.');
      return refused(8, 'STS-KRB-0274', 'the userPrincipalName ' + text +
                     ' is held by more than one person');
    }
    if (upn && upn.length === 1) {
      log.debug('Leaving resolveEnterpriseName(). By UPN.');
      return person(upn[0], 'userPrincipalName');
    }
    const implicit = own ? ask('username', user) : null;
    if (implicit && implicit.length === 1) {
      log.debug('Leaving resolveEnterpriseName(). Implicit.');
      return person(implicit[0], 'the implicit UPN');
    }
    const mail = ask('mail', text);
    if (mail && mail.length > 1) {
      log.debug('Leaving resolveEnterpriseName(). Two addresses.');
      return refused(8, 'STS-KRB-0274', 'the address ' + text + ' is the ' +
                     'mail of more than one person, so it names nobody');
    }
    if (mail && mail.length === 1) {
      log.debug('Leaving resolveEnterpriseName(). By mail.');
      return person(mail[0], 'mail');
    }
  } catch (e) {
    log.debug('Caught in resolveEnterpriseName(): ' +
              ((e && e.message) || e));
    const more = logInterval.due('STS-KRB-0275');
    if (more !== null) {
      log.error(errorCodes.tag('STS-KRB-0275') + 'krb5: the directory could ' +
                'not be asked who ' + text + ' is (' +
                ((e && e.message) || e) + ').' + more);
    }
    log.debug('Leaving resolveEnterpriseName(). Unreadable.');
    return refused(29, 'STS-KRB-0275', 'the directory could not be asked ' +
                   'who ' + text + ' is');
  }
  if (!own) {
    const register = trustRegister();
    const routed = register ? register.routeHost(suffix, ctx.DOMAIN) : null;
    if (routed && routed.partner) {
      log.info('krb5: the enterprise name ' + text + ' is routed to ' +
               routed.partner + ' by the trust record\'s suffix ' +
               routed.suffix + '.');
      log.debug('Leaving resolveEnterpriseName(). A referral.');
      return { outcome: 'referral', realm: String(routed.partner),
               suffix: String(routed.suffix) };
    }
    log.debug('Leaving resolveEnterpriseName(). Nobody.');
    return refused(6, 'STS-KRB-0273', 'no person here has the ' +
                   'userPrincipalName or mail ' + text + ', ' + suffix +
                   ' is not this realm\'s, and no trust routes it');
  }
  log.debug('Leaving resolveEnterpriseName(). The user part.');
  return person(user, 'the implicit UPN');
}

// ---------------------------------------------------------------------------
// IS THIS PERSON'S KEY BELOW THE ITERATION COUNT, PAST THE GRACE? (#2618,
// rcbj's decision 1). Asked by the KDC after pre-authentication, before an
// AS-REP is sealed in the person's long-term key, for a principal keyed
// from the directory: the source (`krb5_person_keys.ts`) answers
// `{ errorCode, eText }` when the key of the reply's enctype was derived
// below krb5.s2kIterations and the realm's grace has passed, null
// otherwise. A source without the function, one that threw, a principal
// not keyed from the directory (a fixture, a service, a keyless PKINIT
// person) or one of another realm refuses nobody: this check only takes
// away what it can show is outdated.
// ---------------------------------------------------------------------------
/**
 * Asks whether an AS-REQ answered with this person's key of `etype` is
 * refused because that key is below the iteration count a new one gets
 * and the realm's grace has passed.
 *
 * @param client - the client principal record
 * @param etype - the enctype the reply would be encrypted in
 * @returns `{ errorCode, eText }`, or null
 */
function outdatedKeyRefusal(client, etype) {
  log.debug('Entering outdatedKeyRefusal().');
  const ctx = current();
  if (!keySource || typeof keySource.outdatedKeyRefusal !== 'function' ||
      !client || !client.directoryKeys || client.keyless ||
      !Array.isArray(client.name) || client.name.length !== 1 ||
      !client.name[0] || client.realm !== ctx.REALM) {
    log.debug('Leaving outdatedKeyRefusal(). Not asked.');
    return null;
  }
  const held = client.iterations && client.iterations[etype] != null
    ? Number(client.iterations[etype]) : null;
  let answer = null;
  try {
    answer = keySource.outdatedKeyRefusal(String(client.name[0]),
                                          Number(etype), held) || null;
  } catch (e) {
    log.error(errorCodes.tag('STS-KRB-0269') + 'krb5: asking whether ' +
              client.name[0] + '\'s key is below the iteration count ' +
              'threw, so it is used: ' + ((e && e.message) || e));
    answer = null;
  }
  log.debug('Leaving outdatedKeyRefusal(). ' + (answer ? 'Refused.' :
                                                'Answered.'));
  return answer;
}

// ---------------------------------------------------------------------------
// DOES THIS PERSON HOLD, OR OWE, A SECOND FACTOR? (#173, 2026-09-22). Asked by
// the KDC AFTER pre-authentication verified a password alone, for the same
// names `personDisabled()` is asked about: one component, this KDC's own
// realm. The answer is the source's (`krb5_person_keys.ts`, which asks
// `common/credentials.ts`): `{ person, totp, key, holds, required, byUser,
// needed }`. A source without the function, or none, answers `needed: false`
// — which is every process that never loads the directory, the parent
// project's in-process jobs among them.
// ---------------------------------------------------------------------------
const NO_SECOND_FACTOR = Object.freeze({ person: false, totp: false,
  key: false, holds: false, required: false, byUser: false, needed: false });

/**
 * Says whether a person holds, or owes, a second factor, asked after a password
 * alone verified; a source that throws is answered as needed.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns `{ person, totp, key, holds, required, byUser, needed }`
 */
function personSecondFactor(nameComponents, realm) {
  log.debug('Entering personSecondFactor().');
  const ctx = current();
  if (!keySource || typeof keySource.personSecondFactor !== 'function' ||
      !Array.isArray(nameComponents) || nameComponents.length !== 1 ||
      !nameComponents[0] || (realm || ctx.REALM) !== ctx.REALM) {
    log.debug('Leaving personSecondFactor(). Not asked.');
    return NO_SECOND_FACTOR;
  }
  let answer = NO_SECOND_FACTOR;
  try {
    answer = keySource.personSecondFactor(String(nameComponents[0])) ||
             NO_SECOND_FACTOR;
  } catch (e) {
    // A source that threw cannot say the person owes nothing. Answered as
    // NEEDED, so a product KDC refuses the password alone rather than issue on
    // a question it could not ask: the caller refuses, and says why.
    log.error(errorCodes.tag('STS-KRB-0154') + 'krb5: asking whether ' +
              nameComponents[0] + ' holds a second factor threw, so a ' +
              'password alone is treated as not enough: ' +
              ((e && e.message) || e));
    answer = Object.assign({}, NO_SECOND_FACTOR, { person: true,
                                                   needed: true,
                                                   unreadable: true });
  }
  log.debug('Leaving personSecondFactor(). needed=' + !!answer.needed);
  return answer;
}

// THE FAST PROVIDER (#173): `krb5_fast.ts`'s instance, handed over INSIDE the
// key source, or null — which is what a process without the directory has,
// and a KDC without it neither advertises nor accepts FAST, exactly as
// before.
/**
 * Returns the FAST provider handed over inside the key source.
 *
 * @returns the `krb5_fast.ts` instance, or null
 */
function preauthProvider() {
  log.debug('Entering preauthProvider().');
  log.debug('Leaving preauthProvider().');
  return (keySource && keySource.fast &&
          typeof keySource.fast.openAsRequest === 'function')
    ? keySource.fast : null;
}

// THE PKINIT PROVIDER (#179), handed over inside the key source beside FAST
// and for FAST's reason: `krb5_kdc.js` reaches it here and requires nothing
// new. Null without a key source — the parent project's in-process jobs —
// so PA-PK-AS-REQ stays unknown padata there, as it always was.
/**
 * Returns the PKINIT provider handed over inside the key source.
 *
 * @returns the `krb5_pkinit.ts` instance, or null
 */
function pkinitProvider() {
  log.debug('Entering pkinitProvider().');
  log.debug('Leaving pkinitProvider().');
  return (keySource && keySource.pkinit &&
          typeof keySource.pkinit.checkRequest === 'function')
    ? keySource.pkinit : null;
}

// The e-texts, one per state the source can report. No em dash and nothing
// non-ASCII, for handleAsReq()'s reason: a KerberosString is a GeneralString
// and a client decoding it as Latin-1 renders UTF-8 as mojibake in the one
// field whose whole job is to be read by a person.
const PERSON_REFUSALS = {
  'no-source': { errorCode: 'STS-KRB-0101',
    eText: 'this KDC has no directory to read Kerberos keys from, so no user ' +
           'principal can authenticate in product mode' },
  'off': { errorCode: 'STS-KRB-0102',
    eText: 'krb5.personKeys is off, so no directory person has Kerberos keys ' +
           'on this KDC' },
  'unknown': { errorCode: 'STS-KRB-0103',
    // True of a name that differs from somebody's only in case, too.
    eText: 'no such principal: there is nobody by that name, spelled ' +
           'exactly so, in the directory' },
  'unusable': { errorCode: 'STS-KRB-0283',
    // Said of the characters, before anybody is looked up.
    eText: 'this cannot be the Kerberos name of a person: it holds a space, ' +
           'one of / \\ = , or a control character, or is too long' },
  'none': { errorCode: 'STS-KRB-0104',
    eText: 'this principal has no Kerberos keys yet - sign in once with the ' +
           'password, or reset it' },
  'stale': { errorCode: 'STS-KRB-0104',
    eText: 'this principal\'s Kerberos keys were derived from a password it ' +
           'no longer has - sign in once with the current password, or reset ' +
           'it' },
  'unreadable': { errorCode: 'STS-KRB-0105',
    eText: 'this principal\'s stored Kerberos keys cannot be opened on this ' +
           'KDC - reset the password to derive new ones' }
};

// ---------------------------------------------------------------------------
// A PERSON AS A PRINCIPAL. `{ principal, refusal }`.
//
// **THE PRINCIPAL IS A RECORD IN THIS DATABASE AND THE KEYS ARE NOT.** It is
// registered here — a name, a salt, the etypes and kvno the stored keys carry,
// a RID and no password — so that everything else a principal is used for
// works unchanged: `signOut()` stamps it, `handleTgsReq()` finds it, and
// `/krb5/principals` lists it. The KEYS go into the non-enumerable cache and
// nowhere else, so they are never persisted with the record, never replicated
// and never published; they are fetched afresh from the source on every lookup,
// which is what makes a password change reach the very next AS-REQ.
// ---------------------------------------------------------------------------
function directoryUser(name) {
  log.debug('Entering directoryUser(). name=' + name);
  const REALM = current().REALM;
  if (!keySource) {
    log.info('krb5: product mode and no key source is installed, so ' + name +
             '@' + REALM + ' cannot authenticate.');
    log.debug('Leaving directoryUser(). No source.');
    return { principal: null, refusal: PERSON_REFUSALS['no-source'] };
  }
  let answer = null;
  try {
    answer = keySource.personKeys(name) || {};
  } catch (e) {
    // A source that threw is a source with nothing to offer. Refused, with the
    // unreadable sentence, rather than let through: the alternative for a
    // PRODUCT KDC is no key at all, and there is no permissive answer to that.
    log.error(errorCodes.tag('STS-KRB-0105') + 'krb5: reading the Kerberos ' +
              'keys for ' + name + ' threw: ' + e.message);
    answer = { state: 'unreadable' };
  }
  if (answer.state !== 'ok') {
    const refusal = PERSON_REFUSALS[answer.state] || PERSON_REFUSALS.unreadable;
    log.info('krb5: ' + name + '@' + REALM + ' was refused before ' +
             'pre-authentication (' + (answer.state || 'unknown state') +
             '): ' + refusal.eText +
             (answer.detail ? ' — ' + answer.detail : ''));
    retireUnlessOwn(name);
    log.debug('Leaving directoryUser(). ' + answer.state);
    return { principal: null, refusal: refusal };
  }
  const key = name + '@' + REALM;
  let record = principals.get(key);
  const wantedEtypes = answer.keys.map(function (pair) { return pair[0]; });
  // A RECORD BOUND TO ANOTHER ENTRY is a deleted person's (see *A PERSON'S
  // RID IS THE ENTRY'S*): retired here, so the branch below makes this
  // person's own.
  if (record && !record.retired && boundElsewhere(record, answer.entryUuids)) {
    log.info('krb5: ' + key + ' was bound to a deleted entry; the person ' +
             'now under the name gets a RID of their own.');
    retireRecord(record);
  }
  if (!record || !record.directoryKeys || record.retired) {
    const kept = record || null;
    record = register({
      name: [name],
      type: 1,
      realm: REALM,
      salt: answer.salt,
      etypes: wantedEtypes,
      directoryKeys: true,
      description: 'a person in the directory, keyed from their own password',
      pac: {
        rid: successorRid(name, REALM, kept),
        groups: [RID.DOMAIN_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT,
        // S-1-18-1 says the identity came from a password logon, which is
        // exactly what the keys this principal holds were derived from.
        extraSids: ['S-1-18-1', 'S-1-5-11']
      }
    });
    // The sign-out, all three of its fields (#111): a person re-keyed after
    // signing out is still signed out. And the retired RIDs and the entry.
    inheritFrom(record, kept, answer.entryUuids);
    record.kvno = answer.kvno;
    record.iterations = answer.iterations || null;
    principals.set(key, record);
    log.info('krb5: ' + key + ' is keyed from the directory (kvno ' +
             answer.kvno + ', ' + wantedEtypes.length + ' etype(s)).');
  } else if (record.kvno !== answer.kvno || record.salt !== answer.salt ||
             record.etypes.join(',') !== wantedEtypes.join(',') ||
             JSON.stringify(record.iterations || null) !==
               JSON.stringify(answer.iterations || null) ||
             unbound(record, answer.entryUuids)) {
    // WRITTEN BACK THROUGH THE STORE when it moved, for signOut()'s reason:
    // a field mutated in place is invisible to persistence and to every other
    // process. A record from before 2026-11-16 is bound to its entry here,
    // the lazy migration, and keeps its RID.
    record.kvno = answer.kvno;
    record.salt = answer.salt;
    record.etypes = wantedEtypes;
    record.iterations = answer.iterations || null;
    inheritFrom(record, null, answer.entryUuids);
    principals.set(key, record);
  }
  withKeyCache(record);
  record.keys = new Map(answer.keys);
  // Keyed now, so not the keyless record certificatePerson() made (#179).
  record.keyless = false;
  noteKeyed(record);
  attachRetained(record, answer);
  log.debug('Leaving directoryUser(). kvno ' + record.kvno + '.');
  return { principal: record, refusal: null };
}

// ---------------------------------------------------------------------------
// A PERSON WITH NO KERBEROS KEYS YET, FOR PKINIT (#179, 2026-10-05).
//
// `directoryUser()` refuses a person whose keys were never derived — nobody
// has typed their password at a door that derives them — or were derived
// from a password they no longer have, and the refusal tells them to sign in
// once. That is right for a password, and wrong for a CERTIFICATE: PKINIT
// needs no long-term key at all (the reply key is agreed by Diffie-Hellman),
// and a person whose only credential is a smart card may never sign in with
// a password anywhere. So the KDC asks this, for those two states only, when
// PKINIT is on: the same registered record a keyed person gets — the PAC, the
// sign-out instant, everything the TGS reads — with NO keys and `keyless`
// set. The KDC asks only for a request that brings no password: one that
// does keeps the "sign in once" refusal, the useful sentence for somebody
// typing one. Any other state (unknown, off, unreadable) is refused as
// before. Null when the name is not a directory person's.
// ---------------------------------------------------------------------------
/**
 * Returns a directory person whose Kerberos keys are absent or stale as a
 * keyless principal, for PKINIT; null otherwise.
 *
 * @param nameComponents - the client name
 * @param realm - the Kerberos realm
 * @returns the principal, `keyless` set, or null
 */
function certificatePerson(nameComponents, realm) {
  log.debug('Entering certificatePerson().');
  if (!keySource || !personShaped(nameComponents, realm)) {
    log.debug('Leaving certificatePerson(). Not a directory person.');
    return null;
  }
  const name = String(nameComponents[0]);
  let answer = null;
  try {
    answer = keySource.personKeys(name) || {};
  } catch (e) {
    log.debug('Caught in certificatePerson(): ' + ((e && e.message) || e));
    answer = { state: 'unreadable' };
  }
  if (answer.state !== 'none' && answer.state !== 'stale') {
    log.debug('Leaving certificatePerson(). State ' + answer.state + '.');
    return null;
  }
  const REALM = current().REALM;
  const key = name + '@' + REALM;
  let record = principals.get(key);
  if (record && !record.retired && boundElsewhere(record, answer.entryUuids)) {
    log.info('krb5: ' + key + ' was bound to a deleted entry; the person ' +
             'now under the name gets a RID of their own.');
    retireRecord(record);
  }
  if (!record || record.retired) {
    const kept = record || null;
    record = register({
      name: [name],
      type: 1,
      realm: REALM,
      salt: REALM + name,
      etypes: offeredEtypes(current()),
      directoryKeys: true,
      description: 'a person in the directory with no Kerberos keys, ' +
                   'authenticated by a certificate (PKINIT)',
      pac: {
        rid: successorRid(name, REALM, kept),
        groups: [RID.DOMAIN_USERS],
        userAccountControl: UAC.NORMAL_ACCOUNT,
        // S-1-18-1 would say a password logon; this one was a certificate,
        // which is what S-1-18-1's sibling for a key-trust logon is not
        // either, so the authentication-authority SID is left out.
        extraSids: ['S-1-5-11']
      }
    });
    inheritFrom(record, kept, answer.entryUuids);
    principals.set(key, record);
  } else if (unbound(record, answer.entryUuids)) {
    // The lazy migration, as directoryUser() makes it.
    inheritFrom(record, null, answer.entryUuids);
    principals.set(key, record);
  }
  withKeyCache(record);
  record.keys = new Map();
  record.keyless = true;
  log.info('krb5: ' + key + ' has no Kerberos keys (' + answer.state + '); ' +
           'it may authenticate with a certificate (PKINIT) and nothing else.');
  log.debug('Leaving certificatePerson().');
  return record;
}

// ---------------------------------------------------------------------------
// PREVIOUS KEY VERSIONS (2026-09-12). The key source hands over, beside the
// current keys, the previous versions `krb5_person_keys.js` still keeps after a
// password change or a rotation; they are attached NON-ENUMERABLY, for the key
// cache's reason, and in a property of their own — **never in `keys`**, which
// is the cache pre-authentication and every issuance read. So an old password
// can never sign in and nothing is ever ISSUED under an old kvno: the one
// reader is `retainedKeyFor()`, which a caller decrypting a ticket ALREADY
// sealed under that kvno asks by number.
// ---------------------------------------------------------------------------
function attachRetained(principal, answer) {
  log.debug("Entering attachRetained().");
  const versions = ((answer && answer.retained) || []).map(function (version) {
    return { kvno: Number(version.kvno), expiresAt: Number(version.expiresAt),
             keys: new Map(version.keys) };
  });
  Object.defineProperty(principal, 'retainedKeys', {
    value: versions, enumerable: false, writable: true, configurable: true
  });
  log.debug("Leaving attachRetained().");
}

// The key for `etype` at the PREVIOUS key version `kvno` of a stored-key
// principal, or null: `{ key, kvno, expiresAt }`. Read afresh from the source,
// for `longTermKey()`'s reason — a drop or an expiry must reach the very next
// ticket — and checked against the clock here as well as by the source, so a
// version that expires between the two reads is not used. A principal built
// from a password in the configuration has no previous versions: its key does
// not change when its number does.
/**
 * Returns the key of a stored-key principal at a previous key version, read
 * afresh from the source and checked against the clock.
 *
 * @param principal - the principal
 * @param etype - the enctype
 * @param kvno - the previous key version
 * @returns `{ key, kvno, expiresAt }`, or null
 */
function retainedKeyFor(principal, etype, kvno) {
  log.debug("Entering retainedKeyFor().");
  if (!principal || !principal.directoryKeys || kvno === null ||
      kvno === undefined || !etypePermitted(etype)) {
    log.debug("Leaving retainedKeyFor().");
    return null;
  }
  log.debug('Entering retainedKeyFor(). ' + keyOf(principal) + ' kvno=' + kvno);
  const fresh = principal.storedServiceKey
    ? storedService(principal.name, principal.realm)
    : (principal.type === 1 ?
       directoryUser(String(principal.name[0])).principal : null);
  const nowMs = Date.now();
  const version = ((fresh && fresh.retainedKeys) || []).filter(function (one) {
    return one.kvno === Number(kvno) && one.expiresAt > nowMs &&
           one.keys.has(etype);
  })[0];
  if (!version) {
    log.debug('Leaving retainedKeyFor(). Not kept.');
    return null;
  }
  log.debug('Leaving retainedKeyFor(). Kept until ' +
            new Date(version.expiresAt).toISOString() + '.');
  return { key: version.keys.get(etype), kvno: version.kvno,
           expiresAt: version.expiresAt };
}

// Which previous versions a stored-key principal still keeps, as numbers — for
// the sentence a refusal carries.
/**
 * Returns the previous key versions a stored-key principal still keeps.
 *
 * @param principal - the principal
 * @returns the version numbers
 */
function retainedKvnosOf(principal) {
  log.debug("Entering retainedKvnosOf().");
  log.debug("Leaving retainedKvnosOf().");
  return ((principal && principal.retainedKeys) || []).filter(function (one) {
    return one.expiresAt > Date.now();
  }).map(function (one) { return one.kvno; });
}

// The whole lookup an AS exchange makes, with the REASON beside a refusal.
// `findOrCreateUser()` is this with the reason thrown away, for S4U2Self in
// krb5_kdc.js and the in-process tests.
/**
 * Looks up the client of an AS exchange: a directory person in product mode,
 * the database (created on demand in development) otherwise, with the reason
 * for a refusal.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns `{ principal, refusal }`; `refusal` is `{ errorCode, eText }`
 */
function lookupUser(nameComponents, realm) {
  log.debug('Entering lookupUser().');
  if (personShaped(nameComponents, realm)) {
    const answer = directoryUser(String(nameComponents[0]));
    log.debug('Leaving lookupUser(). From the directory.');
    return answer;
  }
  const principal = findOrCreateUserInDatabase(nameComponents, realm);
  log.debug('Leaving lookupUser(). From the database.');
  return { principal: principal, refusal: null };
}

// ---------------------------------------------------------------------------
// A STORED SERVICE KEY, AS A PRINCIPAL. Null when there is none.
//
// **NOT REGISTERED**, where a directory person is: a service principal is never
// signed out and never auto-created, so there is nothing a record would carry
// that the application entry does not. It is built afresh per lookup over the
// configured account where one exists — so a stored key for the acceptor's own
// SPN keeps that account's PAC identity and replaces only its KEY — and over
// a plain service shape where none does. (Its delegation was never the
// record's to keep: since #186 it is the application entry's.)
//
// **THIS REALM'S OWN KRBTGT IS ASKED TOO, SINCE #169 (2026-09-23)**, through
// the key source's `krbtgtKeys()` rather than `serviceKeys()`: the krbtgt key
// is not an operator's to create or replace from the service-principal
// controls, and has a rotation of its own (`krb5_krbtgt_rotation.ts`). A
// stored krbtgt key is built over the CONFIGURED krbtgt record, and carries
// its previous versions like any stored key, so `ticketKeyFor()` opens a TGT
// sealed under a kept kvno and refuses one under a kvno neither current nor
// kept with KRB_AP_ERR_BADKEYVER. `krbtgt/<another realm>` — the inter-realm
// trust key — is never asked: it is a secret shared with the partner and not
// this realm's to rotate.
// ---------------------------------------------------------------------------
function storedService(nameComponents, realm) {
  log.debug("Entering storedService().");
  const ctx = current();
  const REALM = ctx.REALM;
  const krbtgt = Array.isArray(nameComponents) &&
    String(nameComponents[0]).toLowerCase() === 'krbtgt';
  if (!keySource || !ctx.active || !Array.isArray(nameComponents) ||
      nameComponents.length < 2 ||
      (krbtgt && (nameComponents.length !== 2 ||
                  String(nameComponents[1]) !== REALM ||
                  typeof keySource.krbtgtKeys !== 'function')) ||
      (realm || REALM) !== REALM) {
    log.debug("Leaving storedService().");
    return null;
  }
  log.debug('Entering storedService(). spn=' + nameComponents.join('/'));
  let answer = null;
  try {
    answer = krbtgt ? keySource.krbtgtKeys()
                    : keySource.serviceKeys(nameComponents.join('/'));
  } catch (e) {
    // Reported and treated as no stored key: the configured account, if any,
    // still answers — which is what the service did before a key was stored.
    log.error(errorCodes.tag('STS-KRB-0106') + 'krb5: reading the stored key ' +
              'for ' + nameComponents.join('/') + ' threw: ' + e.message);
    log.debug('Leaving storedService(). The source threw.');
    return null;
  }
  if (!answer || !answer.keys || !answer.keys.length) {
    log.debug('Leaving storedService(). None stored.');
    return null;
  }
  const base = principals.get(nameComponents.join('/') + '@' + REALM);
  const principal = Object.assign({
    name: nameComponents.map(String),
    type: 3,
    realm: REALM,
    requiresPreAuth: true,
    revoked: false,
    passwordExpired: false,
    description: 'a service principal with a stored random key',
    autoCreated: false,
    pac: { rid: 1100, primaryGroupRid: RID.DOMAIN_COMPUTERS,
           groups: [RID.DOMAIN_COMPUTERS],
           userAccountControl: UAC.WORKSTATION_TRUST_ACCOUNT, extraSids: [],
           fullName: null, passwordMustChange: null },
    signedOutAt: null,
    signOutHorizon: null,
    signOutClearedAt: null
  }, base || {});
  principal.password = null;
  principal.directoryKeys = true;
  principal.storedServiceKey = true;
  principal.salt = principal.salt ||
    userSalt(REALM, nameComponents.join(''));
  principal.kvno = answer.kvno;
  principal.etypes = answer.keys.map(function (pair) { return pair[0]; });
  Object.defineProperty(principal, 'keys', {
    value: new Map(answer.keys), enumerable: false, writable: true,
    configurable: true
  });
  attachRetained(principal, answer);
  log.debug('Leaving storedService(). kvno ' + principal.kvno + '.');
  return principal;
}

// ---------------------------------------------------------------------------
// THE INTER-REALM PRINCIPALS (#430). `undefined` when the name is not an
// inter-realm krbtgt at all (find() then reads the database as before),
// `null` when it is one this realm holds no usable record for, and the
// principal otherwise. A HOT PATH — every krbtgt lookup comes through, this
// realm's own TGT's included — so no Entering/Leaving pair here, which would
// drown the log; the register logs the one call that builds a principal.
// ---------------------------------------------------------------------------
function trustPrincipalFor(nameComponents, realm, ctx) {
  if (!Array.isArray(nameComponents) || nameComponents.length !== 2 ||
      String(nameComponents[0]) !== 'krbtgt') {
    return undefined;
  }
  const lookupRealm = String(realm || ctx.REALM);
  const other = String(nameComponents[1]);
  if (other === lookupRealm ||
      (lookupRealm !== ctx.REALM && other !== ctx.REALM)) {
    return undefined;
  }
  const register = trustRegister();
  return register ? register.trustPrincipal(nameComponents, lookupRealm,
                                            ctx.REALM) : null;
}

/**
 * Says why an inter-realm `krbtgt/X@R` name has no principal here although a
 * trust record names it (disabled, or the key is not held); '' otherwise.
 *
 * @param nameComponents - `['krbtgt', X]`
 * @param realm - R
 * @returns the sentence, or ''
 */
function trustUnavailableReason(nameComponents, realm) {
  log.debug("Entering trustUnavailableReason().");
  const ctx = current();
  const register = trustRegister();
  const why = register && ctx.active ?
    register.unavailableReason(nameComponents, String(realm || ctx.REALM),
                               ctx.REALM) : '';
  log.debug("Leaving trustUnavailableReason().");
  return why;
}

// `realm` defaults to the ambient KDC's own, so every single-realm caller
// works unchanged. A caller that means "in the realm this ticket came from"
// has to say so — and in handleTgsReq that is the difference between opening a
// cross-realm ticket-granting ticket and failing to.
/**
 * Finds a principal: a stored service key first, then the database. Creates
 * nothing.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns the principal, or null
 */
function find(nameComponents, realm) {
  log.debug("Entering find().");
  const ctx = current();
  // A trust realm whose Kerberos is off holds no principal (2026-09-15).
  if (!nameComponents || !nameComponents.length || !ctx.active) {
    log.debug("Leaving find().");
    return null;
  }
  // AN INTER-REALM KEY IS A TRUST RECORD'S (#430): `krbtgt/X@R` with X not
  // R is the outgoing key of this realm's record for X when R is ours, and
  // the incoming key of its record for R when X is ours. Never the
  // database's: no inter-realm principal is registered here any more. See
  // trustPrincipalFor().
  const interRealm = trustPrincipalFor(nameComponents, realm, ctx);
  if (interRealm !== undefined) {
    log.debug("Leaving find(). An inter-realm key.");
    return interRealm ? withKeyCache(interRealm) : null;
  }
  // A STORED SERVICE KEY WINS over the database, and is asked first. See
  // storedService().
  const stored = storedService(nameComponents, realm);
  if (stored) {
    log.debug("Leaving find().");
    return stored;
  }
  // EVERY READER COMES THROUGH HERE, which is why the cache is repaired here
  // rather than at each of the two places that use it.
  const held = withKeyCache(
    principals.get(nameComponents.join('/') + '@' +
                   (realm || ctx.REALM))) || null;
  // A PRODUCT KRBTGT WITH NO STORED KEY (#169) — none made yet, or a record
  // this process cannot open — is NO krbtgt: the record holds no password to
  // derive from, and answering it would put a principal with no key in front
  // of every issuance. `krbtgtUnavailableReason()` says why.
  if (held && held.directoryKeys && held.type === 2 &&
      String(held.name[0]) === 'krbtgt' && held.realm === ctx.REALM &&
      String(held.name[1]) === ctx.REALM) {
    log.debug("Leaving find(). The krbtgt has no stored key.");
    return null;
  }
  // A DIRECTORY PERSON IS READ AGAIN FROM THE SOURCE (2026-09-12). Their
  // record's key cache holds whatever the LAST AS lookup found, so a TGS naming
  // them — as the service a ticket is for, or the ticket being presented —
  // would otherwise issue or decrypt under the kvno before a password change.
  // Refused by the source (no keys, stale, unreadable), the record is still
  // returned, for sign-out and the PAC, with an EMPTY cache: every key use then
  // asks the source again and is refused.
  if (held && held.directoryKeys && !held.storedServiceKey &&
      personShaped(nameComponents, realm)) {
    const fresh = directoryUser(String(nameComponents[0])).principal;
    if (fresh) {
      log.debug("Leaving find().");
      return fresh;
    }
    held.keys = new Map();
    attachRetained(held, null);
  }
  log.debug("Leaving find().");
  return held;
}

// ---------------------------------------------------------------------------
// The account for whoever asks: find(), and create the user if there is nothing
// there.
//
// This is what makes "any username authenticates" true, and it is deliberately
// NOT what find() does, because the difference between the two is the
// difference between a user and a service:
//
//  * A CLIENT principal is created. That is the AS exchange's cname, and the
//    user S4U2Self names — the two places where a person or a front-end says
//    who somebody is.
//  * A SERVICE principal is not, and must not be. KDC_ERR_S_PRINCIPAL_UNKNOWN
//    for a service nobody registered is the most common Kerberos failure there
//    is (a missing or misspelled SPN), and a KDC that invented the service
//    instead would hand back a ticket sealed with a key the service does not
//    hold — a failure that then surfaces at the AP exchange as "decrypt
//    integrity check failed", which is the same message a genuinely wrong key
//    gives and points nowhere near the missing SPN.
//
// The shape of the name is what tells them apart, which is exactly how Kerberos
// itself distinguishes them: one component is a user, two or more is
// service/host. So only a single-component name is created here.
//
// Names are compared exactly, so `Alice` and `alice` are two accounts with two
// salts. That is MIT's behaviour rather than AD's (AD folds case on the
// sAMAccountName), and it is left alone because a case-sensitive mock cannot
// teach a client the habit of assuming case folding that MIT realms will then
// not honour.
//
// The map grows by one entry per distinct username seen, and nothing evicts.
// Bounded in practice because only development mode creates accounts (below),
// where a store rarely outlives its test run; each entry is a name, a salt and
// lazily-derived keys.
// ---------------------------------------------------------------------------
/**
 * Finds a user principal, creating a single-component one on demand where the
 * mode allows; `lookupUser()` without the reason.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns the principal, or null
 */
function findOrCreateUser(nameComponents, realm) {
  log.debug("Entering findOrCreateUser().");
  log.debug("Leaving findOrCreateUser().");
  // PRODUCT MODE RESOLVES A PERSON FROM THE DIRECTORY (2026-09-12). See
  // lookupUser(), which is this plus the reason for a refusal.
  return lookupUser(nameComponents, realm).principal;
}

function findOrCreateUserInDatabase(nameComponents, realm) {
  log.debug('Entering findOrCreateUser().');
  const inRealm = realm || current().REALM;
  const existing = find(nameComponents, inRealm);
  if (existing && !existing.retired) {
    log.debug('Leaving findOrCreateUser(). ' + keyOf(existing) + ' was ' +
        'already known.');
    return existing;
  }
  // A RETIRED RECORD (2026-11-16) is a deleted person's: the next person
  // under the name is created below, with a RID of their own — see *A
  // PERSON'S RID IS THE ENTRY'S*.
  const retired = existing || null;
  if (realmsServed().indexOf(inRealm) === -1) {
    // Not our realm, so not our account to invent. handleAsReq refuses a
    // foreign realm before it gets here; this is for any caller that does not.
    log.debug('Leaving findOrCreateUser(). ' + inRealm + ' is not a realm ' +
        'this KDC serves.');
    return null;
  }
  // PRODUCT MODE CREATES NOBODY (2026-09-06). An AS-REQ naming a principal
  // this KDC has never heard of is answered KDC_ERR_C_PRINCIPAL_UNKNOWN, which
  // is what a real KDC does and what makes the principal database a statement
  // about the deployment rather than a log of every name anybody has tried.
  //
  // It is checked HERE and not at the caller for the reason every predicate in
  // common/mode.js is centralised: every user lookup reaches this function —
  // the AS exchange through lookupUser(), S4U2Self through findOrCreateUser()
  // — and a check at each caller is another chance to forget.
  if (!mode.autoCreates()) {
    log.info('krb5: product mode, so ' + (nameComponents || []).join('/') +
             '@' + inRealm + ' was NOT created on demand. Principals must be ' +
             'provisioned ahead of time.');
    log.debug('Leaving findOrCreateUser(). Product mode creates nobody.');
    return null;
  }
  if (!nameComponents || nameComponents.length !== 1 || !nameComponents[0]) {
    log.debug('Leaving findOrCreateUser(). ' +
      (nameComponents || []).join('/') +
      ' is service-shaped, and services are not created on demand.');
    return null;
  }
  const name = String(nameComponents[0]);
  if (reservedUnknown().indexOf(name.toLowerCase()) !== -1) {
    log.info('krb5: ' + name + ' is a reserved name and stays unknown, so ' +
      'KDC_ERR_C_PRINCIPAL_UNKNOWN can still be produced on purpose');
    log.debug('Leaving findOrCreateUser(). reserved.');
    return null;
  }
  const created = register({
    name: [name],
    type: 1,                                   // NT-PRINCIPAL
    realm: inRealm,
    salt: userSalt(inRealm, name),
    autoCreated: true,
    description: 'created on first sight — every username authenticates ' +
                 'here, with the one password every user shares',
    pac: {
      rid: successorRid(name, inRealm, retired),
      groups: [RID.DOMAIN_USERS],
      userAccountControl: UAC.NORMAL_ACCOUNT,
      // The same two well-known SIDs the configured users carry: S-1-18-1 says
      // the identity came from a password logon rather than being asserted, and
      // S-1-5-11 is Authenticated Users. An account created here went through
      // the same AS exchange as alice, so it would be wrong for its PAC to say
      // otherwise.
      extraSids: ['S-1-18-1', 'S-1-5-11']
    }
  });
  if (retired) {
    // Written back with what it carries over: the stamps and the retired
    // RIDs.
    principals.set(keyOf(created), inheritFrom(created, retired, []));
  }
  log.debug('krb5: created ' + keyOf(created) + ' on demand — RID ' +
    created.pac.rid +
    ', salt ' + JSON.stringify(created.salt) + ', the shared user password');
  log.debug('Leaving findOrCreateUser(). created.');
  return created;
}

// ---------------------------------------------------------------------------
// The service account for a host this mock is willing to be, created on first
// sight. See THE HOSTS THIS MOCK WILL BE A SERVICE FOR, above
// serviceDomainsFor(), for why this exists and what it must not do.
//
// Called only AFTER the referral path has had its say, so a name in the trusted
// realm's domain has already been answered with a ticket-granting ticket for
// that realm rather than created here. Returns null for everything it declines,
// and every caller treats null as KDC_ERR_S_PRINCIPAL_UNKNOWN exactly as
// before.
// ---------------------------------------------------------------------------
/**
 * Finds a service principal, or creates the service account for a host this KDC
 * will be a service for.
 *
 * @param nameComponents - the principal's name components
 * @param realm - the Kerberos realm; the ambient KDC's own by default
 * @returns the principal, or null (KDC_ERR_S_PRINCIPAL_UNKNOWN)
 */
function findOrCreateService(nameComponents, realm) {
  log.debug('Entering findOrCreateService().');
  const ctx = current();
  const inRealm = realm || ctx.REALM;
  const existing = find(nameComponents, inRealm);
  if (existing) {
    log.debug('Leaving findOrCreateService(). ' + keyOf(existing) + ' was ' +
        'known.');
    return existing;
  }
  if (realmsServed().indexOf(inRealm) === -1) {
    log.debug('Leaving findOrCreateService(). ' + inRealm + ' is not served ' +
        'here.');
    return null;
  }
  // PRODUCT MODE CREATES NOTHING (2026-09-06) — see findOrCreateUser(). A
  // service principal invented on demand is how a TGS-REQ for any name at all
  // gets a ticket, which is exactly the mock behaviour product mode removes.
  if (!mode.autoCreates()) {
    log.info('krb5: product mode, so the service principal ' +
             (nameComponents || []).join('/') + '@' + inRealm + ' was NOT ' +
             'created on demand.');
    log.debug('Leaving findOrCreateService(). Product mode creates nothing.');
    return null;
  }
  if (!nameComponents || nameComponents.length < 2 ||
      !nameComponents.every(function (part) {
        return part && String(part).length;
      })) {
    // One component is a user (findOrCreateUser's job), and an empty component
    // is not a name at all.
    log.debug('Leaving findOrCreateService(). Not service-shaped.');
    return null;
  }
  const host = String(nameComponents[nameComponents.length - 1]).toLowerCase();
  const matched = ctx.SERVICE_DOMAINS.filter(function (entry) {
    return host === entry || host.endsWith('.' + entry);
  })[0];
  if (!matched) {
    log.info('krb5: ' + nameComponents.join('/') + ' names a host this ' +
      'service is not willing to be (' + host + ' matches none of ' +
      (ctx.SERVICE_DOMAINS.join(', ') || '(nothing configured)') + '), so ' +
      'it ' +
      'stays KDC_ERR_S_PRINCIPAL_UNKNOWN');
    log.debug('Leaving findOrCreateService(). Host not covered.');
    return null;
  }
  // The salt is AD's for a service account: realm + sAMAccountName, and the
  // sAMAccountName of a service is not its SPN. Real deployments make it the
  // account's own name, which nothing in the SPN reveals — so this is a
  // convention of the mock's, published like every other salt in GET
  // /krb5/principals and in ETYPE-INFO2, and NOT something a client should ever
  // try to derive. Same shape as the configured HTTP/web.example.com entry,
  // which salts as REALM + "HTTPweb".
  const short = String(nameComponents[nameComponents.length - 1]).split('.')[0];
  const created = register({
    name: nameComponents.map(String),
    type: 3,                                   // NT-SRV-HST
    realm: inRealm,
    password: ctx.AUTO_SERVICE_PASSWORD,
    salt: userSalt(inRealm, nameComponents.slice(0, -1).join('') + short),
    autoCreated: true,
    description: 'created on first sight because ' + host + ' matches ' +
                 matched +
                 ' — the shared auto-service password, published by this ' +
                 'endpoint',
    pac: {
      rid: autoRidFor(nameComponents.map(String), inRealm),
      groups: [RID.DOMAIN_COMPUTERS],
      userAccountControl: UAC.WORKSTATION_TRUST_ACCOUNT
    }
  });
  log.debug('krb5: created the service ' + keyOf(created) +
    ' on demand — salt ' +
    JSON.stringify(created.salt) + ', the shared auto-service password. This ' +
    'process is also the acceptor, so the ticket it seals is one it can open.');
  log.debug('Leaving findOrCreateService(). created.');
  return created;
}

// The long-term key for one etype. Derived on demand and cached.
//
// **A DIRECTORY-KEYED PRINCIPAL IS NEVER DERIVED**, whatever its record says:
// its keys come from the key source and a miss is asked of the source again
// and then REFUSED. Deriving would mean a password, and the only password this
// file could reach for is the shared development one — see register().
/**
 * Returns a principal's long-term key for an enctype, derived from its password
 * on demand and cached; a directory-keyed principal's comes from the key source
 * and is never derived.
 *
 * @param principal - the principal
 * @param etype - the enctype
 * @returns a promise of the key
 * @throws Error for an enctype the mode withholds, or a directory-keyed
 *   principal with no stored key of that type
 */
async function longTermKey(principal, etype) {
  log.debug("Entering longTermKey().");
  // BEFORE THE CACHE (#182): a key derived while the realm was in development
  // may still be cached, and product uses no RC4 key — derived, stored or
  // cached. A caller that meets this throw refuses the way it refuses any
  // key it cannot have: pre-authentication, a ticket that will not open.
  if (!etypePermitted(etype)) {
    log.debug("Leaving longTermKey(). Withheld by the mode.");
    throw new Error('krb5: ' + stsCrypto.krb5EtypeName(etype) +
                    ' is not used in product mode (RFC 8429 deprecates ' +
                    'it), so no key of that type is derived or used for ' +
                    keyOf(principal));
  }
  withKeyCache(principal);
  if (principal.keys.has(etype)) {
    derivedKeyCount.hit();
    noteKeyed(principal);
    log.debug("Leaving longTermKey().");
    return principal.keys.get(etype);
  }
  derivedKeyCount.miss();
  // A GENERATED TRUST KEY (#430) is put back from the record's material
  // after the bound cleared this principal's cache; it has no password.
  if (principal.trustKeyMaterial instanceof Map && !principal.password) {
    const material = principal.trustKeyMaterial.get(etype);
    if (material) {
      principal.keys.set(etype, material);
      noteKeyed(principal);
      log.debug("Leaving longTermKey(). A generated trust key.");
      return material;
    }
    throw new Error('krb5: the trust key ' + keyOf(principal) + ' was ' +
                    'generated without a ' + stsCrypto.krb5EtypeName(etype) +
                    ' key');
  }
  if (principal.directoryKeys) {
    const again = principal.storedServiceKey
      ? storedService(principal.name, principal.realm)
      : (principal.type === 1 ?
         directoryUser(String(principal.name[0])).principal : null);
    if (again && again.keys && again.keys.has(etype)) {
      log.debug("Leaving longTermKey().");
      return again.keys.get(etype);
    }
    throw new Error('krb5: ' + keyOf(principal) + ' holds no stored key for ' +
                    stsCrypto.krb5EtypeName(etype) +
                    ', and a directory-keyed principal is never derived ' +
                    'from a password here');
  }
  const profile = stsCrypto.krb5Etype(etype);
  const key = await stsCrypto.krb5StringToKey(profile.id, principal.password,
                                              kbytes.utf8(principal.salt),
                                              null);
  principal.keys.set(etype, key);
  noteKeyed(principal);
  log.debug('krb5: derived the ' + profile.name + ' key for ' +
            keyOf(principal) +
            ' with salt ' + JSON.stringify(principal.salt));
  log.debug("Leaving longTermKey().");
  return key;
}

// ---------------------------------------------------------------------------
// MAY THIS ENCTYPE BE USED AT ALL, in the ambient realm's mode (#182,
// 2026-09-23)? `krb5.enctypes` marks `23` (rc4-hmac) — and the DES, 3DES and
// rc4-hmac-exp numbers the codec does not implement — as development's
// (`common/mode.js`, `usesBrokenAlgorithms()`), and this asks the SAME marker
// about one number, so there is one list of what product withholds and it is
// the settings row's. It is asked at every place a key is chosen, derived or
// used, not only where the database is built: a realm switched to product
// under a database built in development still holds RC4 in its etype lists
// and in its key caches, and the READ is the guard (#104's rule).
//
// Hot: asked for every etype a request names and every key used. It is one
// table lookup and a predicate, so it logs no Entering/Leaving pair — one per
// enctype per request would drown the log.
// ---------------------------------------------------------------------------
/**
 * Says whether an enctype may be used at all in the ambient realm's mode;
 * product withholds RC4.
 *
 * @param etype - the enctype
 * @returns whether it may
 */
function etypePermitted(etype) {
  return mode.allowsValue('krb5.enctypes', [String(etype)]);
}

// The etypes this realm's KDC offers NOW: the configured list, less what the
// mode withholds. `KDC_ETYPES` below answers this, so the person-key register,
// a new service key and the pages all see the same list the KDC negotiates
// with.
function offeredEtypes(ctx) {
  log.debug("Entering offeredEtypes().");
  log.debug("Leaving offeredEtypes().");
  return (ctx.KDC_ETYPES || []).filter(etypePermitted);
}

// What this principal can offer, in the KDC's preference order rather than the
// order the definition happened to list — and never an etype the mode
// withholds (#182), whatever the principal was built with.
/**
 * Returns the enctypes a principal can offer, in the KDC's preference order,
 * never one the mode withholds.
 *
 * @param principal - the principal
 * @returns the enctypes
 */
function supportedEtypes(principal) {
  log.debug("Entering supportedEtypes().");
  log.debug("Leaving supportedEtypes().");
  return offeredEtypes(current()).filter(function (id) {
    return principal.etypes.indexOf(id) !== -1;
  });
}

// The etypes a request named that this realm's mode withholds, when those are
// ALL it named — the one case the KDC refuses with its own code
// (STS-KRB-0156) rather than as an ordinary mismatch, because the fix is on
// the client and the sentence has to say so. Empty otherwise.
/**
 * Returns the enctypes a request named that the mode withholds, when those are
 * all it named.
 *
 * @param requested - the request's enctypes
 * @returns the withheld enctypes, or an empty list
 */
function onlyWithheldEtypes(requested) {
  log.debug("Entering onlyWithheldEtypes().");
  const list = Array.isArray(requested) ? requested : [];
  const withheld = list.filter(function (id) {
    return !etypePermitted(id);
  });
  log.debug("Leaving onlyWithheldEtypes().");
  return list.length && withheld.length === list.length ? withheld : [];
}

// Negotiate: the FIRST etype the client asked for that this principal supports.
// The client's order is its preference and a KDC honours it — which is why the
// debugger's etype list is ordered and why that order is worth displaying.
/**
 * Chooses the first enctype the client asked for that the principal supports.
 *
 * @param principal - the principal
 * @param requested - the client's enctypes, in its order of preference
 * @returns the enctype, or null
 */
function chooseEtype(principal, requested) {
  log.debug("Entering chooseEtype().");
  const supported = supportedEtypes(principal);
  for (const id of requested || []) {
    if (supported.indexOf(id) !== -1) {
      log.debug("Leaving chooseEtype().");
      return id;
    }
  }
  log.debug("Leaving chooseEtype().");
  return null;
}

// ---------------------------------------------------------------------------
// Whether PA-ETYPE-INFO2 carries s2kparams, and why this is a switch rather
// than a constant.
//
// s2kparams is OPTIONAL (RFC 4120 section 5.2.7.5). When it is absent the
// client applies the etype's own default, which for the AES profiles is the
// 4096 iterations RFC 3962 section 4 specifies.
//
// This mock used to send it always. Real Active Directory does not: a capture
// from Windows Server 2025 on 2026-08-16 shows the field omitted entirely
// (tests/captures/windows-server-2025.json in the debugger repository). That
// difference matters more than it looks, because it is the direction that
// hides a bug: a client which REQUIRES s2kparams -- dereferences it, or
// refuses an entry without one -- passed every test against this mock and
// would then fail against every real domain in the world, reporting a wrong
// password. The mock was teaching the client a habit no real KDC supports.
//
// So the default is now AD's behaviour, and the old behaviour is one env var
// away so that both paths stay covered:
//
//   KRB5_S2KPARAMS=omit   (default) no s2kparams, as Active Directory does
//   KRB5_S2KPARAMS=send             an explicit 4096, as this mock used to
//
// The KEY DERIVATION is unaffected either way: longTermKey() above passes null
// s2kparams and therefore already uses the profile default, so what changes is
// only what the KDC advertises. A person's key derived at another count
// (`krb5.s2kIterations`, 2026-12-01) is advertised with its count in either
// mode — see etypeInfo2For().
// ---------------------------------------------------------------------------
/**
 * Says whether PA-ETYPE-INFO2 carries s2kparams (`krb5.s2kparams`).
 *
 * @returns `send` or `omit`
 */
function s2kparamsMode() {
  log.debug("Entering s2kparamsMode().");
  log.debug("Leaving s2kparamsMode().");
  return String(config.value('krb5.s2kparams')).toLowerCase() === 'send'
    ? 'send' : 'omit';
}

// THE s2kparams A PRINCIPAL'S KEY OF ONE ENCTYPE WAS DERIVED WITH (ASVS 5.0.0
// 11.4.2): the four-octet count a person's record carries
// (`krb5_person_keys.ts`, `krb5.s2kIterations`), or null where the key was
// made at the enctype's default (or the enctype has no count). Every check
// that derives a key from a password and compares it with the KEY HELD — the
// PA-OTP PIN (`krb5_fast.ts`) — derives with this, or a person whose keys
// were made at a raised count is refused with the right password.
/**
 * Returns the s2kparams a principal's key of one enctype was derived with:
 * the count as four octets, or null for the enctype's default.
 *
 * @param principal - the principal
 * @param etype - the enctype
 * @returns the octets, or null
 */
function keyS2kparams(principal, etype) {
  log.debug("Entering keyS2kparams(). etype=" + etype);
  if (etype === 23) {
    log.debug("Leaving keyS2kparams(). rc4-hmac has no count.");
    return null;
  }
  const profile = stsCrypto.krb5Etype(etype);
  const stored = principal && principal.iterations
    ? Number(principal.iterations[etype]) : NaN;
  if (!(stored > 0) || stored === profile.defaultIterations) {
    log.debug("Leaving keyS2kparams(). The default.");
    return null;
  }
  log.debug("Leaving keyS2kparams(). " + stored);
  return new Uint8Array([(stored >>> 24) & 255, (stored >>> 16) & 255,
                         (stored >>> 8) & 255, stored & 255]);
}

// The ETYPE-INFO2 entries for a principal, each with the salt the client must
// use. arcfour carries NO salt, and that absence is meaningful — its
// string-to-key ignores the salt entirely.
//
// WITH `requested` — the etype list of the AS-REQ being answered — ONLY THE
// ENCTYPES THAT REQUEST ASKED FOR, IN ITS ORDER (#204, 2026-09-26). A client
// reads ETYPE-INFO2 to choose the key it pre-authenticates with, and every
// client there is takes the FIRST entry (Samba's raw tests, MIT, Heimdal);
// RFC 4120 section 3.1.3 has the KDC answer with the first etype of the
// client's list it holds a key for. This used to list every enctype the
// principal holds in the KDC's order, so a client that asked for rc4-hmac
// alone, or aes128 first, was told to use aes256 — derived a key the KDC then
// refused against the enctype it had negotiated, KDC_ERR_PREAUTH_FAILED for a
// right password. Samba's kdc_tests.test_arc4_hmac_md5 found it. So the first
// entry here is always what chooseEtype() picked. Without `requested` (a
// caller with no request in hand) it is every supported etype, as before.
/**
 * Returns the ETYPE-INFO2 entries for a principal, each with its salt and
 * s2kparams; with `requested`, only the enctypes the request asked for, in its
 * order.
 *
 * @param principal - the principal
 * @param requested - the AS-REQ's enctypes, if in hand
 * @returns the entries: `etype`, `salt` and `s2kparams`
 */
function etypeInfo2For(principal, requested) {
  log.debug("Entering etypeInfo2For().");
  const supported = supportedEtypes(principal);
  let ids = supported;
  if (Array.isArray(requested)) {
    ids = [];
    requested.forEach(function (id) {
      if (supported.indexOf(id) !== -1 && ids.indexOf(id) === -1) {
        ids.push(id);
      }
    });
  }
  log.debug("Leaving etypeInfo2For().");
  return ids.map(function (id) {
    // arcfour ignores the salt entirely, so its entry carries neither a salt
    // nor s2kparams whatever the mode.
    if (id === 23) return { etype: id, salt: null, s2kparams: null };
    // THE COUNT THIS PRINCIPAL'S KEY WAS MADE WITH (ASVS 5.0.0 11.4.2): a
    // person's record carries it (`krb5_person_keys.ts`, `krb5.s2kIterations`),
    // and anything else was made at the enctype's default. A count that is
    // not the default is SENT whatever `krb5.s2kparams` says, because a
    // client that applied the default would derive another key and be told
    // its right password is wrong; `omit` still omits the default.
    const raised = keyS2kparams(principal, id);
    if (raised) {
      return { etype: id, salt: principal.salt, s2kparams: raised };
    }
    if (s2kparamsMode() === 'omit') {
      return { etype: id, salt: principal.salt, s2kparams: null };
    }
    const profile = stsCrypto.krb5Etype(id);
    const iterations = profile.defaultIterations;
    return {
      etype: id,
      salt: principal.salt,
      s2kparams: new Uint8Array([
        (iterations >>> 24) & 255, (iterations >>> 16) & 255,
        (iterations >>> 8) & 255, iterations & 255])
    };
  });
}

// ---------------------------------------------------------------------------
// WHO MAY DELEGATE TO WHOM — the CONFIGURED half of /admin/delegation.
//
// The rest of that page is a log of acts that have happened. This is the
// policy behind them, and it is here rather than in common/delegation.js or in
// the console's view model (admin-core/admin_views.ts, which requires this and
// renders the answer) for the reason every store rule in this repository is
// where it is:
// what these two attributes MEAN is a statement about the principal database,
// and a second opinion about it in the renderer is the drift the console's own
// text keeps warning about. That store is here; so is this.
//
// It answers the question a person arrives at that page with BEFORE they have
// tried anything — *why would this be refused?* — and it can answer it because
// the whole of the KDC's authorization decision rests on two attributes on two
// opposite accounts:
//
//   * `msDS-AllowedToDelegateTo` on the FRONT END, listing the services it may
//     reach as anybody. CLASSIC constrained delegation, and only a domain admin
//     can set it.
//   * `msDS-AllowedToActOnBehalfOfOtherIdentity` on the BACK END, listing who
//     may act on its behalf. RESOURCE-BASED, and whoever controls that object
//     can set it themselves — which is the entire security story of RBCD.
//
// Two things this deliberately does NOT do. It does not merge the two lists:
// they are configured on opposite accounts and conflating them would hide the
// only thing about RBCD worth knowing, which is the same reason register()
// keeps them apart. And it does not report a pair as workable merely because an
// attribute names it — `warning` is where the three ways a correctly configured
// pair still fails are stated, and the most expensive of them (a front end with
// no TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION, whose S4U2Self ticket is simply
// not forwardable, so classic S4U2Proxy fails a step later complaining about
// the evidence) is invisible everywhere else.
//
// Returns { pairs, accounts }. A pair is one (front end, target, mechanism); an
// account is one principal carrying a flag that changes what delegation can do
// to it or with it, whether or not any pair names it.
// ---------------------------------------------------------------------------
/**
 * Returns the realm's delegation configuration: every front-end and target pair
 * and every account whose flags change what delegation can do, with the
 * warnings a correctly configured pair can still fail on.
 *
 * @returns `{ pairs, accounts }`
 */
function delegationPolicy() {
  log.debug('Entering delegationPolicy().');
  const ctx = current();
  const pairs = [];
  const accounts = [];
  // THE ENTRIES, since #186: a Kerberos service's delegation is the common
  // controls on its application entry (identifier `SPN@REALM`), read here
  // LAZILY — `common/applications.js` is no load-time dependency of the
  // principal table. In a process with no directory the registry answers
  // empty, and so does this.
  const applications = require('../common/applications');
  // A service's delegation is its concepts' (#1579): the Application's
  // who-for and who-to, the KerberosService's ok-as-delegate.
  const listOf = function (raw) {
    log.debug("Entering listOf().");
    log.debug("Leaving listOf().");
    return (Array.isArray(raw) ? raw : (raw === undefined || raw === null ||
      raw === '' ? [] : [raw])).map(String).filter(Boolean);
  };
  const flag = function (raw) {
    log.debug("Entering flag().");
    log.debug("Leaving flag().");
    return (listOf(raw)[0] || '').toUpperCase() === 'TRUE';
  };
  const suffix = '@' + ctx.REALM;
  // A SERVICE IS ITS APPLICATION (#2668): the entry named `SPN@REALM`, or an
  // application that lists an SPN of this realm on `krb5ServicePrincipalName`
  // and that the registry's one resolution says IS that service.
  const isService = function (row) {
    log.debug("Entering isService().");
    const id = String((row && row.identifier) || '');
    if (id.endsWith(suffix) && /\//.test(id)) {
      log.debug("Leaving isService(). Its own entry.");
      return true;
    }
    const kdc = DomainClasses.KerberosService.fromEntry(
      (row && row.fields) || {});
    const out = listOf(kdc.servicePrincipalName).some(function (spn) {
      return /\//.test(spn) && (spn.indexOf('@') < 0 ||
                                spn.endsWith(suffix)) &&
        applications.kerberosServiceOf(spn, ctx.REALM).identifier === id;
    });
    log.debug("Leaving isService(). " + out);
    return out;
  };
  const services = (applications.list() || []).filter(isService);
  // Whether a value names a service this KDC can issue a ticket for: a
  // principal it holds, or (#2668) an application that IS one of its
  // services — by its identifier or by any SPN it lists.
  const known = function (identifier) {
    log.debug("Entering known().");
    const value = String(identifier);
    if (find(value.replace(/@[^@]*$/, '').split('/'), ctx.REALM)) {
      log.debug("Leaving known(). A principal.");
      return true;
    }
    const row = /\//.test(value) ? null : applications.get(value);
    log.debug("Leaving known().");
    return !!row && isService(row);
  };
  // How a pair names a party: an application's identifier as it is, an SPN
  // with the realm it was given or this one.
  const named = function (value) {
    log.debug("Entering named().");
    log.debug("Leaving named().");
    return /@/.test(value) || !/\//.test(value) ? value : value + suffix;
  };
  services.forEach(function (row) {
    const id = String(row.identifier);
    const app = DomainClasses.Application.fromEntry(row.fields || {});
    const kdc = DomainClasses.KerberosService.fromEntry(row.fields || {});
    const semantics = listOf(app.delegationSemantics)
      .map(function (one) { return one.toLowerCase(); });
    const impersonates = semantics.indexOf('impersonation') >= 0;
    // CLASSIC — the permission is on THIS account and names what it may reach.
    listOf(app.allowedToDelegateTo).forEach(function (target) {
      const warnings = [];
      if (!impersonates) {
        warnings.push('This account does not allow IMPERSONATION ' +
          '(appDelegationSemantics, which replaced ' +
          'TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION), so the ticket it gets ' +
          'back from S4U2Self is not FORWARDABLE — and classic constrained ' +
          'delegation requires forwardable evidence. S4U2Self will succeed ' +
          'and S4U2Proxy will then fail complaining about the evidence ' +
          'ticket, which is two steps from the attribute that caused it. ' +
          'Resource-based delegation would not have needed it.');
      }
      if (!known(target)) {
        warnings.push('This KDC has no principal called ' + target + '. ' +
          'The attribute names a SERVICE by its identifier (SPN@REALM) and ' +
          'has to match exactly; a ticket request for a name this KDC does ' +
          'not know is refused before the policy is ever asked.');
      }
      pairs.push({
        mechanism: 'classic',
        type: 'krb5-s4u2proxy-classic',
        frontEnd: id,
        target: named(target),
        realm: ctx.REALM,
        attribute: 'appAllowedToDelegateTo',
        setOn: id,
        setOnRole: 'front end',
        requires: 'a FORWARDABLE evidence ticket, which S4U2Self only ' +
                  'returns to an account allowing impersonation ' +
                  '(appDelegationSemantics)',
        targetKnown: known(target),
        warning: warnings.join(' '),
        note: String(row.description || '')
      });
    });
    // RESOURCE-BASED — the permission is on THIS account and names who may
    // act on its behalf, so the pair is built the other way round.
    listOf(app.allowedToActOnBehalfOf).forEach(function (requester) {
      const warnings = [];
      if (!known(requester) && (/\//.test(requester) ||
                                 !!applications.get(requester))) {
        warnings.push('This KDC has no principal called ' + requester + '. ' +
          'Whoever the attribute meant to authorize cannot present a ticket ' +
          'here under that name.');
      }
      pairs.push({
        mechanism: 'rbcd',
        type: 'krb5-s4u2proxy-rbcd',
        frontEnd: named(requester),
        target: id,
        realm: ctx.REALM,
        attribute: 'appAllowedToActOnBehalfOf',
        setOn: id,
        setOnRole: 'back end',
        requires: 'PA-PAC-OPTIONS with the resource-based bit. It needs NO ' +
                  'forwardable evidence and no flag on the front end, which ' +
                  'is why it is the easier path',
        targetKnown: known(id),
        warning: warnings.join(' '),
        note: String(row.description || '')
      });
    });
    const notDelegated = flag(app.notDelegated);
    const okAsDelegate = flag(kdc.trustedForDelegation);
    if (notDelegated || impersonates || okAsDelegate) {
      accounts.push({
        principal: id,
        realm: ctx.REALM,
        notDelegated: notDelegated,
        trustedToAuthenticateForDelegation: impersonates,
        okAsDelegate: okAsDelegate,
        autoCreated: false,
        description: String(row.description || ''),
        effects: [
          notDelegated
            ? 'appNotDelegated — nobody may act for this account, in any ' +
              'protocol, and the KDC gives it no forwardable ticket.'
            : '',
          impersonates
            ? 'appDelegationSemantics allows impersonation — protocol ' +
              'transition. This account gets a FORWARDABLE ticket out of ' +
              'S4U2Self, which classic constrained delegation then needs as ' +
              'evidence. Without it S4U2Self still works and simply returns ' +
              'a ticket that is not forwardable.'
            : '',
          okAsDelegate
            ? 'krb5TrustedForDelegation — UNCONSTRAINED delegation. Its ' +
              'tickets carry ok-as-delegate, ADVICE to a client that it may ' +
              'forward its TGT here; a protected person\'s TGT is never ' +
              'forwardable, so it never comes.'
            : ''
        ].filter(Boolean)
      });
    }
  });

  // Stable order, so two readings of the page put the rows in the same places:
  // by target, then by front end.
  pairs.sort(function (a, b) {
    return a.target.localeCompare(b.target) ||
           a.frontEnd.localeCompare(b.frontEnd);
  });
  accounts.sort(function (a, b) {
    return a.principal.localeCompare(b.principal);
  });

  log.debug('Leaving delegationPolicy(). ' + pairs.length + ' pair(s), ' +
            accounts.length + ' account(s).');
  return { pairs: pairs, accounts: accounts };
}

// ---------------------------------------------------------------------------
// THE FIXTURES' DELEGATION, AS SEEDS FOR THE ENTRIES (#186).
//
// Until #186 the fixture accounts carried their own msDS-* rules and the KDC
// read them off this table. Delegation is the common controls on the
// directory's entries now (rcbj: "entries only"), so in DEVELOPMENT — the
// fixtures exist only there — each rule becomes a value a seed writes onto
// the service's application entry, in the common vocabulary:
//
//   okAsDelegate                          krb5TrustedForDelegation TRUE
//   trustedToAuthenticateForDelegation    appDelegationSemantics delegation,
//                                         impersonation
//   allowedToDelegateTo                   appAllowedToDelegateTo SPN@REALM
//   allowedToActOnBehalfOf                appAllowedToActOnBehalfOf SPN@REALM
//
// Every fixture SERVICE is seeded, with or without rules: the policy refuses
// a target no application registers. The person `sensitive` (NOT_DELEGATED)
// is the directory's own demo seed.
// `kerberos/krb5_delegation.ts` writes these when it is first asked in a
// realm, filling only what an entry does not already hold.
// ---------------------------------------------------------------------------
/**
 * Returns the development fixtures' delegation rules as seeds for the
 * services' application entries, in the ambient realm; none in product.
 *
 * @returns `[{ identifier, fields }]`
 */
function delegationSeeds() {
  log.debug('Entering delegationSeeds().');
  const ctx = current();
  if (!ctx.SEEDS_DEMO) {
    log.debug('Leaving delegationSeeds(). Product: none.');
    return [];
  }
  const defs = definitionsFor(ctx);
  const service = configuredServiceDefinition(ctx);
  const all = defs.fixtures.concat(service ? [service] : []);
  const out = [];
  const seen = {};
  all.forEach(function (def) {
    if (!def || def.type === 1 || !def.name || def.name[0] === 'krbtgt') {
      return;
    }
    const identifier = def.name.join('/') + '@' + (def.realm || ctx.REALM);
    const fields = {};
    if (def.okAsDelegate) {
      fields.krb5TrustedForDelegation = 'TRUE';
    }
    if (def.trustedToAuthenticateForDelegation) {
      fields.appDelegationSemantics = ['delegation', 'impersonation'];
    }
    if ((def.allowedToDelegateTo || []).length) {
      fields.appAllowedToDelegateTo = def.allowedToDelegateTo.map(
        function (one) { return one + '@' + ctx.REALM; });
    }
    if ((def.allowedToActOnBehalfOf || []).length) {
      fields.appAllowedToActOnBehalfOf = def.allowedToActOnBehalfOf.map(
        function (one) { return one + '@' + ctx.REALM; });
    }
    // EVERY fixture service, rules or not: the policy refuses a target no
    // application registers, so a back end with no rules of its own still
    // needs its entry before anybody delegates to it.
    if (!seen[identifier]) {
      seen[identifier] = true;
      out.push({ identifier: identifier, fields: fields,
                 description: def.description || '' });
    }
  });
  log.debug('Leaving delegationSeeds(). ' + out.length);
  return out;
}

/**
 * The Kerberos principal database: one per trust realm, its accounts, salts,
 * keys and key versions, enctype negotiation, sign-out instants and the key
 * source the directory fills.
 *
 * @namespace
 */
module.exports = {
  parseEtypes: parseEtypes,
  // The acceptor's account in the AMBIENT realm: its SPN, whether it exists,
  // and if not, why. A copy, so a caller cannot change what the next caller is
  // told.
  /**
   * Returns the acceptor's account in the ambient realm: its SPN, whether it is
   * available, whether a stored key keys it, and why not.
   *
   * @returns `{ spn, available, storedKey, reason }`
   */
  serviceAccount: function () {
    log.debug("Entering serviceAccount().");
    const ctx = current();
    // `storedKey` since 2026-09-12: whether an operator stored a RANDOM key
    // for this SPN at /admin/kerberos/principals, which the acceptor prefers
    // over the password-derived account. An account refused for its published
    // password is then keyed anyway, which is the way out that refusal names.
    let stored = !!ctx.serviceAccount.spn &&
      !!storedService(ctx.serviceAccount.spn.split('/'), ctx.REALM);
    // THE KEY SOURCE MAY KEY THE ACCEPTOR ITSELF (2026-10-12): where the
    // account was refused only for its password, a product key source makes
    // a random key for the SPN — at once where it is the store's only writer,
    // under a claim otherwise — so a trust realm that turned Kerberos on after
    // the start has an acceptor without a restart. The source asks the mode;
    // an older source without the member leaves this as it was.
    if (!stored && ctx.serviceAccount.passwordRefused && keySource &&
        typeof keySource.acceptorKeyMissing === 'function') {
      try {
        stored = !!keySource.acceptorKeyMissing(ctx.serviceAccount.spn) &&
          !!storedService(ctx.serviceAccount.spn.split('/'), ctx.REALM);
      } catch (e) {
        // Reported and treated as no key: the acceptor refuses and says why,
        // which is what it did before the source could make one.
        log.error(errorCodes.tag('STS-KRB-0210') + 'krb5: making a key for ' +
                  'the acceptor\'s SPN ' + ctx.serviceAccount.spn +
                  ' threw: ' + ((e && e.message) || e));
        stored = false;
      }
    }
    log.debug("Leaving serviceAccount().");
    return { spn: ctx.serviceAccount.spn,
             available: ctx.serviceAccount.available || stored,
             storedKey: stored,
             reason: stored ? '' : ctx.serviceAccount.reason };
  },
  // The acceptor's CONFIGURED account in the ambient realm, without asking
  // the key source (2026-10-12): whether `krb5.servicePassword` built it, and
  // whether it was refused only for its password. The key source reads it to
  // decide whether to key the SPN itself, and whether a key it made earlier
  // still answers — an operator's own password wins over it.
  /**
   * Returns the acceptor's configured account in the ambient realm, without
   * consulting the key source.
   *
   * @returns `{ spn, configured, passwordRefused }`
   */
  acceptorAccount: function () {
    log.debug("Entering acceptorAccount().");
    const ctx = current();
    log.debug("Leaving acceptorAccount().");
    return { spn: String(ctx.serviceAccount.spn || ''),
             configured: !!ctx.serviceAccount.available,
             passwordRefused: !!ctx.serviceAccount.passwordRefused };
  },
  // The SPN the acceptor holds in the AMBIENT realm, as components — what
  // `krb5_service.js` read once from `krb5.servicePrincipal` until that became
  // a setting a trust realm carries (2026-09-15).
  /**
   * Returns the SPN the acceptor holds in the ambient realm, as components.
   *
   * @returns the components
   */
  servicePrincipal: function () {
    log.debug("Entering servicePrincipal().");
    const ctx = current();
    log.debug("Leaving servicePrincipal().");
    return String(ctx.serviceAccount.spn ||
                  config.value('krb5.servicePrincipal') || '').split('/');
  },
  // PER TRUST REALM (2026-09-15) — see ONE PRINCIPAL DATABASE PER TRUST REALM
  // at the top of this file. `trustRealmFor()` is the KDC's router,
  // `servedIn()` what a realm's own /KdcProxy and acceptor check a name
  // against, and `kerberosRealmOf()` what a page says about the realm it is
  // read in.
  enabledIn: enabledIn,
  nameOf: nameOf,
  trustRealmFor: trustRealmFor,
  servedIn: servedIn,
  /**
   * Describes a trust realm's Kerberos: its Kerberos realm, whether it is
   * enabled and active, and the realms it serves.
   *
   * @param realmId - the trust realm id; the ambient realm when undefined
   * @returns `{ trustRealm, kerberosRealm, enabled, active, reason, served }`
   */
  kerberosRealmOf: function (realmId) {
    log.debug("Entering kerberosRealmOf().");
    const ctx = contextOf(realmId === undefined ? realms.currentId() :
                                                  realmId);
    log.debug("Leaving kerberosRealmOf().");
    return { trustRealm: ctx.id, kerberosRealm: ctx.REALM || null,
             enabled: enabledIn(ctx.id), active: ctx.active,
             reason: ctx.active ? '' : ctx.inactiveReason,
             served: servedBy(ctx) };
  },
  // The key source (see KEY SOURCE). `lookupUser()` is the AS exchange's
  // lookup, with the reason for a refusal beside a null principal.
  setKeySource: setKeySource,
  /**
   * Says whether a key source is installed.
   *
   * @returns whether it is
   */
  keySourceInstalled: function () {
    log.debug("Entering keySourceInstalled().");
    log.debug("Leaving keySourceInstalled().");
    return !!keySource;
  },
  lookupUser: lookupUser,
  personDisabled: personDisabled,
  accountRefusal: accountRefusal,
  // RFC 6806's NT-ENTERPRISE names (#2705).
  resolveEnterpriseName: resolveEnterpriseName,
  userNameRefusal: userNameRefusal,
  namesWrittenAlike: namesWrittenAlike,
  personSecondFactor: personSecondFactor,
  outdatedKeyRefusal: outdatedKeyRefusal,
  decideSignIn: decideSignIn,
  preauthProvider: preauthProvider,
  pkinitProvider: pkinitProvider,
  certificatePerson: certificatePerson,
  // Previous key versions (see PREVIOUS KEY VERSIONS).
  retainedKeyFor: retainedKeyFor,
  retainedKvnosOf: retainedKvnosOf,
  // Empty unless this realm has no usable krbtgt: its Kerberos is off or its
  // etypes are unusable (the context's reason), or — product, #169 — no
  // random krbtgt key is stored for it yet, or the one stored cannot be
  // opened.
  /**
   * Says why the ambient realm has no usable krbtgt: its Kerberos is off, its
   * enctypes are unusable, or in product no stored random key.
   *
   * @returns the reason, or the empty string
   */
  krbtgtUnavailableReason: function () {
    log.debug("Entering krbtgtUnavailableReason().");
    const ctx = current();
    if (ctx.krbtgtReason || !ctx.active || ctx.KRBTGT_FROM_PASSWORD ||
        storedService(['krbtgt', ctx.REALM], ctx.REALM)) {
      log.debug("Leaving krbtgtUnavailableReason().");
      return ctx.krbtgtReason;
    }
    log.debug("Leaving krbtgtUnavailableReason(). No stored krbtgt key.");
    return keySource && typeof keySource.krbtgtKeys === 'function'
      ? 'no usable random krbtgt key is stored for ' + ctx.REALM + ' yet ' +
        '(product mode keys krbtgt at random, on the directory entry ' +
        'krbtgt/' + ctx.REALM + '@' + ctx.REALM + '; it is made at the ' +
        'first start, and a record this service cannot open is replaced only ' +
        'by "rotate and invalidate" at /admin/kerberos/principals), so this ' +
        'KDC issues no ticket'
      : 'product mode keys krbtgt at random on the directory, and this ' +
        'process has no key source (the directory is not loaded), so this ' +
        'KDC issues no ticket';
  },
  publishedDefault: publishedDefault,
  find: find,
  delegationPolicy: delegationPolicy,
  delegationSeeds: delegationSeeds,
  findOrCreateUser: findOrCreateUser,
  findOrCreateService: findOrCreateService,
  reservedUnknown: reservedUnknown,
  /**
   * Returns every principal in the ambient realm's database.
   *
   * @returns the principals
   */
  all: function () {
    log.debug("Entering all().");
    // `current()` FIRST, so the realm's database is built before its partition
    // is read (2026-09-15). A realm's context is built on first use, and this
    // reader would otherwise answer with the empty partition of a realm nothing
    // had asked about yet — which is what `GET /realm/<id>/krb5/principals`
    // did on a freshly enabled realm: an empty table beside a `realm` field
    // naming a KDC that was about to work.
    current();
    log.debug("Leaving all().");
    return Array.from(principals.values());
  },
  /**
   * Every principal in the ambient realm's database, described by its PUBLIC
   * fields only: the name, the name type, the salt, the enctypes and kvno,
   * and the flags — what a client can learn from PA-ETYPE-INFO2 and the
   * replies anyway, and never a key or a password. What the demonstration
   * document `GET /krb5/principals` listed until #595; `GET
   * /admin-api/kerberos/principals` lists it now, as `database`, behind the
   * API's token. Sorted by name, so a page of it is stable.
   *
   * @returns the rows
   */
  describeAll: function () {
    log.debug("Entering describeAll().");
    // A retired record is kept for its RID and its sign-out, and is nobody.
    const rows = module.exports.all().filter(function (p) {
      return !p.retired;
    }).map(function (p) {
      return {
        principal: p.name.join('/') + '@' + p.realm,
        nameType: p.type,
        salt: p.salt,
        etypes: supportedEtypes(p).map(function (id) {
          return { etype: id, name: stsCrypto.krb5EtypeName(id) };
        }),
        requiresPreAuth: !!p.requiresPreAuth,
        revoked: !!p.revoked,
        passwordExpired: !!p.passwordExpired,
        okAsDelegate: !!p.okAsDelegate,
        kvno: p.kvno,
        // Created on first sight (development): somebody authenticated as a
        // name nobody configured.
        autoCreated: !!p.autoCreated,
        // A person keyed from their own password: says only where the keys
        // come from, which are never on the record.
        directoryKeys: !!p.directoryKeys,
        description: p.description || ''
      };
    });
    rows.sort(function (a, b) {
      return a.principal < b.principal ? -1 : a.principal > b.principal ? 1
        : 0;
    });
    log.debug("Leaving describeAll(). " + rows.length);
    return rows;
  },
  // The RID an account made at runtime under this name would be given, and
  // the range it is drawn from — see autoRidFor(). Exported so a test can ask
  // two processes the same question without creating anything.
  autoRidFor: autoRidFor,
  // A deleted person's record retired, so a namesake gets a SID of their own
  // (2026-11-16) — `ldap_server.js`'s forgetPersonHoldings() calls it.
  retirePerson: retirePerson,
  AUTO_RID_BASE: AUTO_RID_BASE,
  AUTO_RID_LIMIT: AUTO_RID_LIMIT,
  // Whether a principal was built from this process's settings and code, which
  // decides what a restored row may change on it — see reconcileRestored().
  /**
   * Says whether a principal was built from this process's settings and code.
   *
   * @param nameComponents - the principal's name components
   * @param realm - the Kerberos realm; the ambient KDC's own by default
   * @returns whether it was
   */
  isConfigured: function (nameComponents, realm) {
    log.debug("Entering isConfigured().");
    log.debug("Leaving isConfigured().");
    const ctx = current();
    return ctx.configuredKeys.has((nameComponents || []).join(
        '/') + '@' + (realm || ctx.REALM));
  },
  RUNTIME_FIELDS: RUNTIME_FIELDS.slice(),
  longTermKey: longTermKey,
  supportedEtypes: supportedEtypes,
  etypePermitted: etypePermitted,
  onlyWithheldEtypes: onlyWithheldEtypes,
  chooseEtype: chooseEtype,
  etypeInfo2For: etypeInfo2For,
  keyS2kparams: keyS2kparams,
  s2kparamsMode: s2kparamsMode,
  userSalt: userSalt,
  hostSalt: hostSalt,
  // The development partner realm's fixture (#430): what the retired
  // TRUSTED_REALM, TRUSTED_DOMAIN and TRUSTED_DOMAIN_SID named.
  DEV_PARTNER_REALM: DEV_PARTNER_REALM,
  DEV_PARTNER_DOMAIN: DEV_PARTNER_DOMAIN,
  DEV_PARTNER_DOMAIN_SID: DEV_PARTNER_DOMAIN_SID,
  // The inter-realm principals' source, and why one named is unavailable.
  trustRegister: trustRegister,
  trustUnavailableReason: trustUnavailableReason,
  realmsServed: realmsServed,
  domainSidFor: domainSidFor,
  realmForService: realmForService,
  UAC: UAC,
  RID: RID,
  // The sign-out instant. Four functions rather than an exported field, because
  // this is a database and the callers are in three directories: the KDC reads
  // it on every TGS-REQ, /logout writes it, the console (admin-core/) reports
  // it. See the block above them.
  signOut: signOut,
  clearSignOut: clearSignOut,
  signedOutAt: signedOutAt,
  signOutHorizon: signOutHorizon,
  signedOutSinceIssue: signedOutSinceIssue,
  ticketNameRefusal: ticketNameRefusal,
  clientsRealm: clientsRealm,
  namedPersonRefusal: namedPersonRefusal,
  acceptedClientRefusal: acceptedClientRefusal,
  setHomeAsker: setHomeAsker,
  refusalAtHome: refusalAtHome,
  answerAtHome: answerAtHome,
  isOtherSpelling: isOtherSpelling,
  mergeRecords: mergeRecords,
  signOutBoundary: signOutBoundary,
  mergeSignOut: mergeSignOut,
  signedOutPrincipals: signedOutPrincipals
};

// ---------------------------------------------------------------------------
// THE NAMES THAT WERE CONSTANTS, AS GETTERS FOR THE AMBIENT REALM (2026-09-15).
//
// Every one of these was a value read at require time and exported as such,
// and callers in six directories read them as properties. They keep the
// property shape — `principals.REALM` — and answer for the realm the caller is
// in, which outside any realm is the default one and therefore exactly what
// the constant was. Enumerable, so a caller that spreads or lists the module
// still sees them.
// ---------------------------------------------------------------------------
[
  ['REALM', 'REALM'], ['DOMAIN', 'DOMAIN'], ['KDC_ETYPES', 'KDC_ETYPES'],
  ['KVNO', 'KVNO'], ['USER_PASSWORD', 'USER_PASSWORD'],
  ['AUTO_SERVICE_PASSWORD', 'AUTO_SERVICE_PASSWORD'],
  ['SERVICE_DOMAINS', 'SERVICE_DOMAINS'], ['DOMAIN_SID', 'DOMAIN_SID'],
  // Whether the fixture accounts are in this realm's database — captured when
  // it was built, see SEEDS_DEMO.
  ['seedsDemoPrincipals', 'SEEDS_DEMO'],
  // Whether this realm's krbtgt is derived from krb5.krbtgtPassword
  // (development) or is the key source's random stored key (product) —
  // captured when it was built, #169.
  ['krbtgtFromPassword', 'KRBTGT_FROM_PASSWORD']
].forEach(function (pair) {
  Object.defineProperty(module.exports, pair[0], {
    enumerable: true,
    // `KDC_ETYPES` is the list OFFERED now (#182), so what a caller derives
    // or mints from it — a person's keys, a new service key — never carries
    // an etype the mode withholds.
    get: pair[0] === 'KDC_ETYPES'
      ? function () { return offeredEtypes(current()); }
      : function () { return current()[pair[1]]; }
  });
});

// THE HOSTS A CLIENT'S OWN SPN GUESS IS HONOURED FOR, as a page or a header
// may ADVERTISE them (2026-10-12). `SERVICE_DOMAINS` is the list the KDC
// registers an `HTTP/<host>` principal for on first sight — and it does that
// only where `mode.autoCreates()` (see the S_PRINCIPAL_UNKNOWN branch and
// `krb5_kdc.js`'s `serviceHosts`). In product mode the KDC knows exactly the
// one SPN `krb5.servicePrincipal` names, so advertising the list there sent a
// browser at `https://localhost` to ask for `HTTP/localhost`, which it was
// refused with nothing on the page saying why. A getter rather than a
// require of `common/mode` in `spnego.js` and `spnego_exchange.js`, which
// were in the parent project's COPY closure until #1280: this module already
// asks the mode.
// Named through a variable, as the properties above are, so the type checker
// reads it as the same kind of computed property rather than a second export.
const ADVERTISED_HOSTS_KEY = 'ADVERTISED_SERVICE_HOSTS';
Object.defineProperty(module.exports, ADVERTISED_HOSTS_KEY, {
  enumerable: true,
  get: function () {
    return mode.autoCreates() ? current().SERVICE_DOMAINS.slice() : [];
  }
});

