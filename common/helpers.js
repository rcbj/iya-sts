// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: helpers.js
//
// ---------------------------------------------------------------------------
// The things every other module of this mock needs, and nothing that belongs to
// one protocol.
//
// Three kinds of thing live here, and the reason each is shared rather than
// owned is worth knowing before moving anything out:
//
//   * the LOG and the artifact log. This mock exists to show what it did, so
//     every module writes to one logger at one level.
//   * the KEYS. One key set per trust realm — an RSA key pair and the curve
//     and post-quantum keys beside it — signs everything (SAML assertions,
//     every JWT, the RFC 8414 and OID4VCI metadata, the DID documents), and
//     one BBS key pair signs every ldp_vc credential. They are made once per
//     start in development mode (once, then kept, in product mode — see
//     `keystore.js`), so they cannot be per-module: two modules generating
//     their own would publish two keys under one issuer and the symptom is
//     "the signature does not verify".
//   * the small helpers that more than one protocol needs — base64url, the
//     request's own base URL, a body parser that copes with form or JSON, the
//     two error-response shapes, and the mock's one user.
//
// The last group is why this file exists at all rather than each protocol
// keeping its own: `userFor`, `parseBody`, `bodyValues`, `oauthError`,
// `signJwt` and `vciError` were used across the OAuth2, OID4VCI and OID4VP
// sections, and leaving them in any one of those made the modules require each
// other in a CYCLE (the offer pages need the mock user; the authorization
// server needs the offer state). A cycle in node does not fail loudly — it
// hands back a half-initialised module whose exports are undefined, and the
// failure surfaces later as a function that is not a function. Keeping the
// shared leaves here is what makes the dependency graph a tree.
// ---------------------------------------------------------------------------

// CONFIG_FILE is made ABSOLUTE before it is read. This module lives in a
// subdirectory now, and a relative `./env/local.js` resolves against THIS
// directory rather than the package root — see common/config_file.js, which is
// required first for that reason and requires nothing itself.
require('./config_file').resolveConfigFile();
// NOTE that this module no longer requires CONFIG_FILE itself. It did — for the
// log level, before config.js existed — and the binding was dead by the time
// this was written, which mattered once CONFIG_FILE became optional: an unset
// variable made `require(undefined)` throw a TypeError naming an "id" argument
// nobody typed, out of a module that had no use for what it was loading.
// resolveConfigFile() above is still called, because eleven OTHER modules read
// the variable directly and this is one of the three places that runs early
// enough to make it absolute for them.
//
// Every setting this service has, resolved from the runtime overrides, the
// environment, and the two appconfig files in that order.
// It is BELOW this module in the dependency graph and requires nothing from
// here, which is what keeps the graph a tree (rule 3).
const config = require('./config');
const bunyan = require("bunyan");
// ---------------------------------------------------------------------------
// THE ONE PLACE THIS SERVICE SIGNS, VERIFIES, ENCRYPTS AND DECRYPTS, since
// 2026-08-27. It is a LEAF — it requires npm packages, `xmldsig.js`
// and `config.js`, which requires nothing here — so this require is downward
// and cannot close a cycle. **IT MUST STAY THAT WAY**: `crypto.js` may never
// require this file back, which is why every function over there takes the key
// it is to use as a parameter rather than reaching for `STS`. The realm-aware
// half of that — one key per realm, and `STS` as a view onto the current one —
// is below and stays here.
// ---------------------------------------------------------------------------
const stsCrypto = require('./crypto');
const signaturePolicy = require('./signature_policy');
// THE KEYSTORE. A LEAF (rule 3) requiring `config`, `crypto`, `mode`,
// `realms`, `secrets` and a few other leaves — and NOT this module, which is
// what keeps it requirable from here. It answers null for every realm in
// development mode, so requiring it changes nothing about how a development
// service starts.
const keystore = require('./keystore');
// A leaf (bunyan only): the hybrid names the federation key list carries.
const algorithmRegistry = require('./crypto_impl/algorithm_registry');
const signerGroups = require('./signer_groups');
// TRUST REALMS. Two things in this file are per realm and both are here rather
// than in twenty modules for the same reason: this is where every one of them
// already looks. `baseUrlOf()` is how eighty call sites build a URL, and `STS`
// is how eight of them reach a signing key. realms.js requires config.js and
// nothing else here, so this cannot be a cycle.
const realms = require('./realms');
// WHICH HOSTED APPLICATION A PATH IS, AND WHERE EACH IS ADVERTISED (#472):
// every URL built here is built on the base of the application it is for.
// Two LEAVES (they require the settings, the realms and each other).
const hostedApplications = require('./hosted_applications');
const listenerMap = require('./listener_map');
// A LEAF over `config` alone (see its header), so this require can close no
// cycle. `userFor()` asks it whether to invent persona values.
const mode = require('./mode');
// The registry of failure codes, a LEAF that requires nothing. NOT audit.js,
// which requires this file: a failure logged here leads with
// `errorCodes.tag()` rather than writing a row.
const errorCodes = require('./error_codes');
// THE CREDENTIAL SIGNERS (#1880): the dedicated per-realm key that signs
// credentials and their status lists, and its certificate. A LEAF below this
// file (it requires none of it), wired by the functions near
// `credentialSignerForAsync()`.
const credentialSigner = require('./credential_signer');
const cacheRegistry = require('./cache_registry');
// WHICH `x5c` OR `x5u` A SIGNED TOKEN CARRIES, per use case and per realm
// (2026-09-13). It requires `config`, `realms` and `error_codes` and reaches
// back into this file only lazily, inside a function, so this require closes
// no cycle. `certificateHeaderFor()` below is the one caller.
const certificateHeader = require('./jose_certificate_header');
// WHICH `kid` A SIGNED TOKEN CARRIES — this service's own name for the key, or
// its RFC 9278 thumbprint URI — per realm (2026-09-13). It requires `config`,
// `crypto` and `error_codes` and nothing that requires it back.
// `publishedKidFor()` and `kidNamesKey()` below are the callers.
const joseKid = require('./jose_kid');
// WHICH HOPS MAY SAY WHERE A REQUEST CAME FROM (2026-09-14, #46). A LEAF that
// requires `net`, bunyan and `config` only. `forwardedFrom()` below asks it
// whether a request's forwarded headers are believed at all — the connection's
// peer must be one of `global.trustedProxies` when that is set.
const clientAddress = require('./client_address');
/**
 * The service's logger, registered so that `global.logLevel` changes take
 * effect at runtime.
 */
const log = bunyan.createLogger({ name: 'sts',
                                level: config.value('global.logLevel') });

/**
 * Returns the BBS suite, requiring it the first time (#348).
 *
 * @returns {typeof import('./crypto_impl/bbs2023.js')} the suite
 */
function bbs2023Suite() {
  log.debug("Entering bbs2023Suite().");
  log.debug("Leaving bbs2023Suite().");
  return stsCrypto.bbs;
}

// Registering it is what makes global.logLevel a setting rather than a claim:
// bunyan takes a level when the logger is created, so without this
// /admin/config could change the setting and every line after it would still be
// written at the level the process started with. This is the logger every
// protocol module destructures, so it is nearly all of them; see the note in
// config.js for the eight krb5_* codec modules, this service's own since
// #1280 and not re-synced, which still do not register a logger.
config.registerLogger(log);
log.info("Log initialized. logLevel=" + log.level());

// ---------------------------------------------------------------------------
// Logging helpers.
//
// This is a mock whose whole purpose is to show what it did, so everything it
// produces is written down at debug level: the artifact BEFORE it was signed or
// encrypted, the artifact AFTER, and — for every endpoint — the request that
// came in, the response that went back, the status code and how long it took.
// ---------------------------------------------------------------------------

// A security artifact, recorded before and after it was protected.
//
//   what   'SAML assertion' / 'JWT' / 'SD-JWT VC' ...
//   stage  'before signing' / 'after signing' / 'before encryption' / ...
//   value  the object or string itself, recorded in full
/**
 * Logs a security artifact before or after it was protected: in full in
 * development mode, and by size and digest only in product mode.
 *
 * @param what - what it is, such as `SAML assertion` or `JWT`
 * @param stage - such as `before signing` or `after encryption`
 * @param value - the artifact, an object or a string
 */
function logArtifact(what, stage, value) {
  log.debug("Entering logArtifact().");
  // Nothing to do below debug, and the artifact is not serialised for a line
  // nobody writes.
  if (!log.debug()) {
    log.debug("Leaving logArtifact(). Below the level.");
    return;
  }
  const text = (typeof value === 'string') ? value : JSON.stringify(value);
  // PRODUCT MODE NEVER WRITES THE ARTIFACT (ASVS 5.0.0 16.2.5): a signed
  // token or assertion in a log is a bearer credential anybody who reads the
  // log can replay, whatever the level. What it says instead is enough to
  // match the line to a request: the artifact's size and the start of its
  // SHA-256 digest. `mode.redactsRequestLog()` is the rule the request log
  // beside this already follows.
  if (require('./mode').redactsRequestLog()) {
    log.debug({ artifact: what, stage: stage,
                length: String(text || '').length,
                sha256: stsCrypto.digest('sha256', String(text || ''), 'hex')
                  .slice(0, 16) },
              what + ' ' + stage + ' (not written: product mode).');
    log.debug("Leaving logArtifact(). Redacted.");
    return;
  }
  log.debug({ artifact: what,
              stage: stage,
              value: text },
            what + ' ' + stage + '.');
  log.debug("Leaving logArtifact().");
}

// Headers whole in development, where the point of the log is to see exactly
// what was exchanged; in product without credentials (below).
/**
 * Copies a request's headers for the log; in product without credentials.
 *
 * @param source - the headers
 * @returns the copy
 */
function headersOf(source) {
  log.debug("Entering headersOf().");
  const out = {};
  // Raising the log level must not put a credential in the log (ASVS 5.0.0
  // 16.2.5), so product mode leaves these out at any level.
  const redact = require('./mode').redactsRequestLog();
  Object.keys(source || {}).forEach(function (k) {
    if (/^iya-(?:transaction|redemption)-id$/i.test(k)) {
      // A transaction id redeems one call, and the redemption id names
      // which attempt won (#2447). Both are left out in every mode,
      // including development: a debug log of the call that redeemed one
      // would otherwise keep the secret.
      return;
    }
    if (redact && /^(?:location|content-location|referer)$/i.test(k)) {
      // A redirect (or the page a request came from) carries a code, a
      // token or an assertion in its query or fragment (#2403): the URL is
      // kept, those values are not. Lazily: audit.js requires this module.
      out[k] = require('./audit').loggedPath(String(source[k] || ''));
    } else if (!redact ||
               !/^(?:authorization|cookie|set-cookie|dpop|x-api-key)$/i
                 .test(k)) {
      out[k] = source[k];
    }
  });
  log.debug("Leaving headersOf().");
  return out;
}

/**
 * Drops transactionId and statusHandle from a JSON object or a string that
 * parses as one. Other text is left as it is. The caller's object is not
 * changed.
 *
 * @param value - a body
 * @returns the body without those two fields
 */
function withoutTransactionSecrets(value) {
  log.debug("Entering withoutTransactionSecrets().");
  if (value === undefined || value === null || typeof value !== 'object' &&
      typeof value !== 'string') {
    log.debug("Leaving withoutTransactionSecrets().");
    return value;
  }
  if (typeof value === 'object') {
    if (Array.isArray(value)) {
      log.debug("Leaving withoutTransactionSecrets(). An array.");
      return value;
    }
    const copy = Object.assign({}, value);
    delete copy.transactionId;
    delete copy.statusHandle;
    log.debug("Leaving withoutTransactionSecrets().");
    return copy;
  }
  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch (err) {
    // Not JSON. A free-text body is not scanned for those names.
    log.debug("Caught in withoutTransactionSecrets(): " +
              ((err && err.message) || err));
    log.debug("Leaving withoutTransactionSecrets(). Not JSON.");
    return value;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    log.debug("Leaving withoutTransactionSecrets().");
    return value;
  }
  delete parsed.transactionId;
  delete parsed.statusHandle;
  log.debug("Leaving withoutTransactionSecrets().");
  return JSON.stringify(parsed);
}

// Bodies arrive (and leave) as strings or objects; either way they go in whole.
/**
 * Turns a body into a string for the log.
 *
 * @param value - a string or an object
 * @returns the body as a string; '' for none
 */
function bodyOf(value) {
  log.debug("Entering bodyOf().");
  // Before the product withhold, in every mode: a development log that
  // prints the body would otherwise keep the two secrets (#2447).
  const stripped = withoutTransactionSecrets(value);
  if (require('./mode').redactsRequestLog()) {
    log.debug("Leaving bodyOf(). Withheld.");
    return stripped === undefined || stripped === null ? '' : '[withheld]';
  }
  if (stripped === undefined || stripped === null) {
    log.debug("Leaving bodyOf().");
    return '';
  }
  log.debug("Leaving bodyOf().");
  return (typeof stripped === 'string') ? stripped : JSON.stringify(stripped);
}

// ---------------------------------------------------------------------------
// The one hook admin_stats.js needs, and the reason it is a hook rather than a
// require.
//
// The admin console has to know about every JWT this service issues, and
// signJwt() below is the single place all of them are minted — so counting them
// anywhere else would mean counting them at five call sites and forgetting the
// sixth. But `admin_stats.js` requires THIS file (it needs the log), so this
// file cannot require it back: a cycle in node hands back a half-initialised
// module whose exports are undefined, and the symptom arrives later as
// something that is not a function.
//
// So the direction is inverted. This file, the leaf, offers a slot;
// admin_stats.js installs itself in it at ITS require time. app.js requires
// admin_stats.js — which is not a trick to make the ordering work but a genuine
// dependency, since the call log in app.js is where the per-endpoint statistics
// are collected — and every protocol module requires app.js, so the recorder is
// installed before any route exists and therefore before any token can be
// minted.
//
// The recorder is called for its side effect only and its return value is
// ignored: statistics must never be able to stop a token being issued.
let jwtRecorder = null;

/**
 * Fills the slot `signJwt()` hands every token to for the statistics;
 * `admin_stats.js` fills it. The recorder's return value is ignored.
 *
 * @param fn - the recorder, called with the payload, the signed token and the
 * context
 */
function setJwtRecorder(fn) {
  log.debug("Entering setJwtRecorder().");
  jwtRecorder = fn;
  log.debug("A JWT recorder was installed; every token this service signs " +
            "will now be counted.");
  log.debug("Leaving setJwtRecorder().");
}

// ---------------------------------------------------------------------------
// THE SUBJECT RESOLVER: A PERSON'S `sub` COMES FROM THEIR DIRECTORY ENTRY
// (2026-09-14).
//
// `userFor()` below minted `urn:sts:user:<username>` from the name alone. A
// rename changed it, and a person deleted and re-created under the same name
// inherited it — the account-recycling hole a relying party linking accounts
// on `sub` falls straight into. It is `urn:uuid:<entryUUID>` now, in both
// modes, and the UUID is on the entry: `ldap/ldap_server.js` assigns it and
// fills this slot with the two lookups. `authn/CLAUDE.md`, *What an
// authenticated identity is here*, carries the design.
//
// A SLOT FOR `setJwtRecorder()`'s REASON: this file is the leaf, the directory
// requires it, and a require the other way would close a cycle and register
// every directory route at #3. Rule 3e's test answers yes both ways round.
//
// **A PROCESS WITH NO DIRECTORY HAS NO SUBJECTS.** Nothing fills this slot in
// a module test that never requires the directory, or in the remote PEP
// container's shim, and `userFor()` then answers `sub: ''` — not the old
// name-derived form, which would be a second spelling of a subject that no
// running service issues any more.
// ---------------------------------------------------------------------------
let subjectResolver = null;

// The one subject form this service issued before 2026-09-14. It is still READ
// — refresh tokens, stored consent and another instance's tokens carry it —
// and never written.
/**
 * The subject prefix issued before 2026-09-14, `urn:sts:user:`: still read,
 * never written.
 */
const LEGACY_SUBJECT_PREFIX = 'urn:sts:user:';

// Whether this process can issue a subject at all. A caller that REFUSES a
// person with no entry asks this first, because in a process with no directory
// everybody has no entry and refusing them all would refuse every module test.
/**
 * Tells whether this process can issue a subject at all.
 *
 * @returns true once the resolver is installed
 */
function hasSubjectResolver() {
  log.debug("Entering hasSubjectResolver().");
  log.debug("Leaving hasSubjectResolver().");
  return !!subjectResolver;
}

/**
 * Fills the slot a person's subject is resolved through; `ldap/ldap_server.js`
 * fills it.
 *
 * An object without both `subjectFor()` and `nameFor()` is ignored
 * (STS-CORE-0090). `namesFor(subs)`, many subjects at once, is optional,
 * and so are `subjectsForAsync(names)` (#881) and, since #3215,
 * `keyFor(name, opts)` and `signInFor(typed)`.
 *
 * @param resolver - `{ subjectFor(name), nameFor(sub), namesFor?(subs),
 *   subjectsForAsync?(names), keyFor?(name, opts), signInFor?(typed) }`
 */
function setSubjectResolver(resolver) {
  log.debug("Entering setSubjectResolver().");
  if (!resolver || typeof resolver.subjectFor !== 'function' ||
      typeof resolver.nameFor !== 'function') {
    log.error(errorCodes.tag('STS-CORE-0090') +
              'helpers: setSubjectResolver() was given an object without ' +
              'both subjectFor() and nameFor(), and it was ignored. No ' +
              'person in this process will be issued a subject.');
    log.debug("Leaving setSubjectResolver(). Refused.");
    return;
  }
  subjectResolver = resolver;
  log.debug("Leaving setSubjectResolver(). Installed.");
}

// A person's subject, or '' where the directory holds no entry for them (or
// there is no directory). Never throws: a lookup that fails is a person with
// no subject, which every caller already has to handle.
/**
 * Returns a person's subject, `urn:uuid:` and their entry's `entryUUID`. Never
 * throws.
 *
 * @param name - the person's username
 * @returns the subject, or '' where there is no entry or no directory
 */
function subjectForName(name) {
  log.debug("Entering subjectForName().");
  if (!subjectResolver || !name) {
    log.debug("Leaving subjectForName(). No resolver or no name.");
    return '';
  }
  try {
    const sub = String(subjectResolver.subjectFor(String(name)) || '');
    log.debug("Leaving subjectForName().");
    return sub;
  } catch (e) {
    if (budgetSpent(e)) {
      log.debug("Leaving subjectForName(). The request's directory budget " +
                "is spent.");
      return '';
    }
    log.error(errorCodes.tag('STS-CORE-0091') +
              'helpers: the subject resolver threw for "' + name + '" and ' +
              'the person was given no subject: ' + ((e && e.message) || e));
    log.debug("Leaving subjectForName(). The resolver threw.");
    return '';
  }
}

/**
 * `subjectForName()` for a caller that must tell nobody from a directory that
 * could not be read.
 *
 * @param name - the person's name
 * @returns the subject, or `''` where the name is nobody's; throws where the
 *   directory could not be read
 */
function subjectForNameOrThrow(name) {
  log.debug("Entering subjectForNameOrThrow().");
  const sub = subjectResolver && name
    ? String(subjectResolver.subjectFor(String(name)) || '') : '';
  log.debug("Leaving subjectForNameOrThrow().");
  return sub;
}

/**
 * Tells whether a name is a person's this service knows: one with an entry
 * that something besides an unverified token stands behind (#3711). Never
 * throws; where the directory cannot say, nobody is known.
 *
 * @param name - a username, or a subject
 * @returns false for nobody, and for an entry made only because an unverified
 *   token named it
 */
function personIsEstablished(name) {
  log.debug("Entering personIsEstablished().");
  let known = false;
  try {
    known = !!(subjectResolver && name && (
      typeof subjectResolver.establishedFor === 'function'
        ? subjectResolver.establishedFor(String(name))
        : subjectResolver.subjectFor(String(name))));
  } catch (e) {
    log.debug("Caught in personIsEstablished(): " + ((e && e.message) || e));
    known = false;
  }
  log.debug("Leaving personIsEstablished(). " + known);
  return known;
}

// ---------------------------------------------------------------------------
// WHICH PERSON A NAME IS (#3215). THREE QUESTIONS, THREE FUNCTIONS, and a
// caller picks the one it is asking:
//
//   personKeyOf(name)      A name this service already holds: a session's, a
//                          token's, a row's, an administrator's. The person
//                          whose entry answers to the WHOLE name. A name that
//                          fits nobody is that name, and never a shorter one.
//   principalNameOf(text)  A Kerberos principal a ticket or a request named,
//                          which always carries a realm. This realm's own
//                          realm comes off; another realm's stays on.
//   signInNameOf(typed)    What somebody typed to be signed in as it, asked
//                          ONCE at that door before anything is checked.
//
// `admin_stats.js`'s `identityOf()` is none of them: it splits a name for a
// page and for counting. `tests/person_name_resolution.js` holds that no
// module that decides asks it.
// ---------------------------------------------------------------------------
/**
 * Returns the name of a Kerberos principal of the ambient realm's own
 * Kerberos realm; any other text is returned as it is. Realm names are
 * compared exactly (RFC 4120 section 6.1). Asks no directory.
 *
 * @param principal - the principal, `name@REALM`
 * @returns the name without this realm's own Kerberos realm
 */
function principalNameOf(principal) {
  // A hot path (every row of a users page): no Entering/Leaving pair.
  const text = String(principal == null ? '' : principal).trim();
  const at = text.lastIndexOf('@');
  if (at <= 0 || config.value('krb5.enabled') === false ||
      text.slice(at + 1) !== String(config.value('krb5.realm') || '')) {
    return text;
  }
  return text.slice(0, at);
}

/**
 * Returns the key of the person a name is: the name their entry is filed
 * under where one answers to the whole name, and otherwise the name itself.
 * Never throws: a directory that cannot answer leaves the whole name.
 *
 * @param name - a username, or a subject this service issued
 * @param opts - `principal: true` where the caller also takes a Kerberos
 *   principal: this realm's own Kerberos realm then comes off first, as it
 *   does when that principal signs in
 * @returns the key, or '' for no name
 */
function personKeyOf(name, opts) {
  log.debug("Entering personKeyOf().");
  let text = String(name == null ? '' : name).trim();
  if (text.indexOf(LEGACY_SUBJECT_PREFIX) === 0) {
    text = text.slice(LEGACY_SUBJECT_PREFIX.length);
  }
  if (/^urn:uuid:/i.test(text)) {
    const named = nameForSubject(text);
    log.debug("Leaving personKeyOf(). A subject.");
    return named || text;
  }
  // A name with no '@' has one reading, and costs no lookup.
  if (text.indexOf('@') <= 0) {
    log.debug("Leaving personKeyOf(). As it is.");
    return text;
  }
  if (subjectResolver && typeof subjectResolver.keyFor === 'function') {
    try {
      const key = String(subjectResolver.keyFor(text, opts) || text);
      log.debug("Leaving personKeyOf(). Asked.");
      return key;
    } catch (e) {
      // The whole name is still nobody else's. What the caller asks of the
      // directory next meets the same failure and is refused there.
      log.debug("Caught in personKeyOf(): " + ((e && e.message) || e));
      return text;
    }
  }
  log.debug("Leaving personKeyOf(). No directory.");
  return opts && opts.principal ? principalNameOf(text) : text;
}

/**
 * Returns the username somebody typed to sign in means, for the doors where
 * a person types one: the sign-in screen, the password grant and a
 * UsernameToken. Asked once, before anything is checked; what it answers is
 * the name everything after it uses.
 *
 * @param typed - what was typed
 * @returns the username
 */
function signInNameOf(typed) {
  log.debug("Entering signInNameOf().");
  const text = String(typed == null ? '' : typed).trim();
  if (text.indexOf('@') <= 0 || !subjectResolver ||
      typeof subjectResolver.signInFor !== 'function') {
    log.debug("Leaving signInNameOf(). As typed.");
    return text;
  }
  try {
    const name = String(subjectResolver.signInFor(text) || text);
    log.debug("Leaving signInNameOf().");
    return name;
  } catch (e) {
    log.debug("Caught in signInNameOf(): " + ((e && e.message) || e));
    log.debug("Leaving signInNameOf(). As typed.");
    return text;
  }
}

// People a request is about to read by name, put in the directory's window
// first and off the event loop (#820): the resolver's optional `warmNames`.
// Never rejects; where nothing can warm, nothing is done.
function warmPeopleAsync(names) {
  log.debug("Entering warmPeopleAsync().");
  if (!subjectResolver || typeof subjectResolver.warmNames !== 'function') {
    log.debug("Leaving warmPeopleAsync(). Nothing warms.");
    return Promise.resolve(0);
  }
  log.debug("Leaving warmPeopleAsync().");
  return Promise.resolve(subjectResolver.warmNames(names)).catch(
    function (e) {
      log.debug("Caught in warmPeopleAsync(): " + ((e && e.message) || e));
      return 0;
    });
}

// Who a subject names, as the name this service files a person under, or ''.
// Both forms: `urn:uuid:` is looked up, `urn:sts:user:` is read, and anything
// else is not a subject this service issued.
/**
 * Returns the username a subject names: a `urn:uuid:` subject looked up, a
 * legacy `urn:sts:user:` one read.
 *
 * @param sub - the subject
 * @returns the username, or '' for a subject this service did not issue
 */
// Has this subject's entry gone (#1543, ASVS 5.0.0 10.3.3)? True only when the
// resolver answered and found nobody: a spent budget or a failure is not an
// answer, and a sub this service did not mint is not its business.
/**
 * Tells whether a subject this service minted no longer names anybody.
 *
 * @param sub - the subject
 * @returns true when its entry is gone
 */
function subjectIsGone(sub) {
  log.debug("Entering subjectIsGone().");
  const text = String(sub == null ? '' : sub).trim();
  if (!/^urn:uuid:/i.test(text) || !subjectResolver) {
    log.debug("Leaving subjectIsGone(). Not a question for here.");
    return false;
  }
  try {
    const gone = !subjectResolver.nameFor(text);
    log.debug("Leaving subjectIsGone(). " + gone);
    return gone;
  } catch (e) {
    log.debug("Caught in subjectIsGone(): " + ((e && e.message) || e));
    return false;
  }
}

function nameForSubject(sub) {
  log.debug("Entering nameForSubject().");
  const text = String(sub == null ? '' : sub).trim();
  if (text.indexOf(LEGACY_SUBJECT_PREFIX) === 0) {
    log.debug("Leaving nameForSubject(). The legacy form.");
    return text.slice(LEGACY_SUBJECT_PREFIX.length);
  }
  if (!/^urn:uuid:/i.test(text) || !subjectResolver) {
    log.debug("Leaving nameForSubject(). Not a subject this service issues.");
    return '';
  }
  try {
    const name = String(subjectResolver.nameFor(text) || '');
    log.debug("Leaving nameForSubject().");
    return name;
  } catch (e) {
    if (budgetSpent(e)) {
      log.debug("Leaving nameForSubject(). The request's directory budget " +
                "is spent.");
      return '';
    }
    log.error(errorCodes.tag('STS-CORE-0091') +
              'helpers: the subject resolver threw looking up a subject and ' +
              'it was treated as naming nobody: ' + ((e && e.message) || e));
    log.debug("Leaving nameForSubject(). The resolver threw.");
    return '';
  }
}

/**
 * `nameForSubject()` for a caller that must tell nobody from a directory that
 * could not be read.
 *
 * @param sub - the subject
 * @returns the person's name, or `''` where the subject is nobody's; throws
 *   where the directory could not be read
 */
function nameForSubjectOrThrow(sub) {
  log.debug("Entering nameForSubjectOrThrow().");
  const text = String(sub == null ? '' : sub).trim();
  const name = /^urn:uuid:/i.test(text) && subjectResolver
    ? String(subjectResolver.nameFor(text) || '') : nameForSubject(text);
  log.debug("Leaving nameForSubjectOrThrow().");
  return name;
}

// ---------------------------------------------------------------------------
// A REQUEST WHOSE DIRECTORY BUDGET IS SPENT IS NOT LOGGED ONCE PER SUBJECT
// (2026-10-21). `ldap.workerDirectoryBudgetMs` bounds how long one request
// may wait on synchronous directory reads; past it every read throws
// STS-LDAP-0175 at once, without asking the store, and the request itself
// answers with that code (`common/sync_query.ts`). A console page that
// resolves the subjects of a large register then met it once per subject
// and logged each at error: 360,000 lines in six minutes on 8081, and the
// page took minutes to draw. The request's own refusal is the record; the
// subjects it could not resolve name nobody, as before, said at debug.
// ---------------------------------------------------------------------------
// Hot path (once per refused subject): no Entering/Leaving pair, the
// exception the code style allows, stated as it requires.
function budgetSpent(e) {
  return errorCodes.codeOf(e) === 'STS-LDAP-0175';
}

// MANY SUBJECTS AT ONCE (2026-10-14): `nameForSubject()` for each, asked of
// the resolver together where it offers `namesFor()` — in a windowed process
// one statement per batch rather than a synchronous round trip per subject,
// which is what made a page naming the holder of every held token slow
// (`admin_stats.js`'s `withSubjectsResolved()`). The same answers, and never
// throws: a resolver that fails answers each subject alone.
/**
 * Returns the username each of a list of subjects names, as
 * `nameForSubject()` would, asking the directory once for them all.
 *
 * @param subjects - the subjects
 * @returns a Map from each subject, trimmed and lower-cased, to its username
 *   or ''
 */
function namesForSubjects(subjects) {
  log.debug("Entering namesForSubjects().");
  const out = new Map();
  const uuids = [];
  (subjects || []).forEach(function (one) {
    const text = String(one == null ? '' : one).trim();
    const key = text.toLowerCase();
    if (out.has(key)) {
      return;
    }
    if (text.indexOf(LEGACY_SUBJECT_PREFIX) === 0 ||
        !/^urn:uuid:/i.test(text) || !subjectResolver) {
      out.set(key, nameForSubject(text));
      return;
    }
    out.set(key, '');
    uuids.push(key);
  });
  if (uuids.length && typeof subjectResolver.namesFor === 'function') {
    try {
      const named = subjectResolver.namesFor(uuids);
      uuids.forEach(function (key) {
        out.set(key, String((named && named.get(key)) || ''));
      });
      log.debug("Leaving namesForSubjects(). " + uuids.length +
                " asked together.");
      return out;
    } catch (e) {
      if (budgetSpent(e)) {
        // Asking each alone would meet the same spent budget once per
        // subject: they name nobody, as nameForSubject() would answer.
        uuids.forEach(function (key) {
          out.set(key, '');
        });
        log.debug("Leaving namesForSubjects(). The request's directory " +
                  "budget is spent.");
        return out;
      }
      log.error(errorCodes.tag('STS-CORE-0091') +
                'helpers: the subject resolver threw looking up ' +
                uuids.length + ' subjects together, and each was asked ' +
                'alone: ' + ((e && e.message) || e));
    }
  }
  uuids.forEach(function (key) {
    out.set(key, nameForSubject(key));
  });
  log.debug("Leaving namesForSubjects(). " + uuids.length +
            " asked one at a time.");
  return out;
}

// `namesForSubjects()` with the directory asked asynchronously (#790), for a
// page that names the holders of a large register: where the resolver offers
// `namesForAsync()` the batches are awaited and hold no event loop; where it
// does not, or it fails for any reason, this is `namesForSubjects()`.
// ---------------------------------------------------------------------------
// A LIST'S WORK, A FEW AT A TIME (2026-10-21): `fn` over every item, at most
// `limit` running at once, for store questions that each wait on a round
// trip — overlapped, and still bounded so they do not take the whole pool
// from the requests beside them. Resolves once every item is done; rejects
// with the first failure, after the ones running have finished.
// ---------------------------------------------------------------------------
/**
 * Runs `fn` over `items` with at most `limit` running at once.
 *
 * @param items - the items
 * @param limit - the most at once (at least 1)
 * @param fn - an async function of one item
 * @returns a promise that resolves when every item is done
 */
async function inParallel(items, limit, fn) {
  log.debug("Entering inParallel(). " + (items || []).length + " item(s).");
  const list = Array.isArray(items) ? items : [];
  const width = Math.max(1, Math.min(Math.floor(Number(limit)) || 1,
                                     list.length || 1));
  let next = 0;
  let failure = null;
  const runner = async function () {
    while (next < list.length && !failure) {
      const item = list[next];
      next += 1;
      try {
        await fn(item);
      } catch (e) {
        log.debug("Caught in inParallel(): " + ((e && e.message) || e));
        failure = failure || e;
      }
    }
  };
  const runners = [];
  for (let i = 0; i < width; i++) {
    runners.push(runner());
  }
  await Promise.all(runners);
  log.debug("Leaving inParallel().");
  if (failure) {
    throw failure;
  }
}

// The answers `namesForSubjectsAsync()` gave from its synchronous fallback
// after the asynchronous door threw (#1952): right as far as they go, but
// given while the store was failing, so a caller that keeps answers
// (`admin_stats.js`'s memo, #790) must not keep these.
const FALLBACK_NAME_ANSWERS = new WeakSet();

/**
 * Whether a Map `namesForSubjectsAsync()` answered came from its fallback
 * after the asynchronous door threw.
 *
 * @param answer - the Map
 * @returns true when it is a fallback answer
 */
function namesFellBack(answer) {
  log.debug("Entering namesFellBack().");
  log.debug("Leaving namesFellBack().");
  return !!answer && typeof answer === 'object' &&
    FALLBACK_NAME_ANSWERS.has(answer);
}

/**
 * `namesForSubjects()`, asking the directory asynchronously where it can.
 *
 * @param subjects - the subjects
 * @returns a promise of the Map `namesForSubjects()` answers
 */
async function namesForSubjectsAsync(subjects) {
  log.debug("Entering namesForSubjectsAsync().");
  if (!subjectResolver || typeof subjectResolver.namesForAsync !==
      'function') {
    log.debug("Leaving namesForSubjectsAsync(). No asynchronous door.");
    return namesForSubjects(subjects);
  }
  const out = new Map();
  const uuids = [];
  (subjects || []).forEach(function (one) {
    const text = String(one == null ? '' : one).trim();
    const key = text.toLowerCase();
    if (out.has(key)) {
      return;
    }
    if (text.indexOf(LEGACY_SUBJECT_PREFIX) === 0 ||
        !/^urn:uuid:/i.test(text)) {
      out.set(key, nameForSubject(text));
      return;
    }
    out.set(key, '');
    uuids.push(key);
  });
  if (!uuids.length) {
    log.debug("Leaving namesForSubjectsAsync(). Nothing to ask.");
    return out;
  }
  try {
    const named = await subjectResolver.namesForAsync(uuids);
    uuids.forEach(function (key) {
      out.set(key, String((named && named.get(key)) || ''));
    });
    log.debug("Leaving namesForSubjectsAsync(). " + uuids.length +
              " asked together.");
    return out;
  } catch (e) {
    log.error(errorCodes.tag('STS-CORE-0091') +
              'helpers: the subject resolver threw looking up ' +
              uuids.length + ' subjects asynchronously, so they are asked ' +
              'synchronously: ' + ((e && e.message) || e));
    const fallback = namesForSubjects(subjects);
    FALLBACK_NAME_ANSWERS.add(fallback);
    log.debug("Leaving namesForSubjectsAsync(). Asked synchronously.");
    return fallback;
  }
}

// MANY NAMES AT ONCE (#881). `subjectForName()` per shown row of
// `/admin/users` was one synchronous directory read per row while the token
// register is on demand. The resolver's optional `subjectsForAsync` asks
// them together, off the event loop. Never rejects, and a failure is NOT
// asked again one name at a time: that fallback is the blocking read this
// exists to retire (`namesForSubjectsAsync` still falls back, because a
// name for a subject is a different question). No method at all is
// `subjectForName()` per name, which is what a process with no window
// already does inside the resolver.
/**
 * Returns each name's subject, as `subjectForName()` would, asking the
 * directory once for them all where it can. Never rejects.
 *
 * @param names - the names, in order
 * @returns a promise of one subject per name, or ''
 */
async function subjectsForNamesAsync(names) {
  log.debug("Entering subjectsForNamesAsync().");
  const list = (names || []).map(function (one) {
    return String(one == null ? '' : one);
  });
  if (!subjectResolver ||
      typeof subjectResolver.subjectsForAsync !== 'function') {
    log.debug("Leaving subjectsForNamesAsync(). No asynchronous door.");
    return list.map(subjectForName);
  }
  try {
    const answered = await subjectResolver.subjectsForAsync(list);
    const out = list.map(function (unused, i) {
      return String((answered && answered[i]) || '');
    });
    log.debug("Leaving subjectsForNamesAsync(). " + list.length +
              " name(s).");
    return out;
  } catch (e) {
    // A spent budget would be spent again once per name, and any other
    // throw retried that way would be the synchronous read this batch
    // exists so a page does not do. Each name has no subject.
    if (budgetSpent(e)) {
      log.debug("Leaving subjectsForNamesAsync(). The request's " +
                "directory budget is spent.");
      return list.map(function () {
        return '';
      });
    }
    log.error(errorCodes.tag('STS-CORE-0091') +
              'helpers: the subject resolver threw looking up ' +
              list.length + ' names asynchronously, and each was given ' +
              'no subject: ' + ((e && e.message) || e));
    log.debug("Leaving subjectsForNamesAsync(). The resolver threw.");
    return list.map(function () {
      return '';
    });
  }
}

// Read once, because the listener is bound with it before anything can ask
// for it again; config.js marks it restart-only for that reason and refuses
// to change it while this process runs.
/**
 * The port the main listener binds (`global.port`), read once at start.
 */
const PORT = config.value('global.port');

// The bind address, likewise fixed once. 0.0.0.0 is every interface, which is
// what a container needs.
/**
 * The address the main listener binds (`global.host`), read once at start.
 */
const HOST = config.value('global.host');

// ---------------------------------------------------------------------------
// ISSUER USED TO LIVE HERE, and it was ONE value doing three jobs: the SAML
// <Issuer>, the `iss` of the WS-Trust JWT, and the WS-Federation entityID.
// They shared a default and nothing else — an entityID names the identity
// provider, an Issuer names whoever signed an assertion — so a deployment
// that needed one of them to be its own real name had to change all three.
//
// They became `saml.issuer`, `wstrust.issuer` and `wsfed.entityId`, and
// since #523 (2026-10-08) they are ONE name again, with no setting: the
// realm's OAuth issuer, which follows the base URL
// (`common/issuer_names.ts`). Callers read it through that library, per use,
// rather than through a re-export here: it is the request's, so a constant
// captured at require time would be wrong for every realm but one.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// THE OPENID4VCI CREDENTIAL REQUEST-ENCRYPTION KEY IS A MEMBER OF THE REALM'S
// KEY SET (2026-09-12).
//
// OID4VCI section 10: the ISSUER publishes a key in
// `credential_request_encryption.jwks` and a wallet encrypts its Credential
// Request to it. That key lived in `oid4vc/vc_issuer.ts` until this date as a
// thing of its own — generated at module load, handed to request workers
// through `process.env.STS_VCI_REQUEST_ENC_KEY_PEM`, persisted in no mode — and
// every trust realm in a pooled process shared the one key the pool handed
// down, so a realm's issuer could decrypt a request encrypted to ANOTHER
// realm's published key. `common/mode.js` carried it as NOT_YET.
//
// **EVERY PROPERTY IT LACKED IS ONE THE KEY SET ALREADY HAS**, which is the
// whole argument for putting it here rather than building those properties a
// second time: one per realm (`stsKeysFor` is `realms.keyed()`), written down
// and sealed in product mode (`keystore.js`'s `sts_keys` row), decrypted only
// while it is used (`keys.plaintextRetention`), and agreed across the front
// process and every request worker by the first-generator-wins key channel. A
// second mechanism for one more private key would have been a second answer
// to *where does this service keep a private key* — `pki.js`'s placement
// argument, made for the same reason.
//
// **IT IS A PLAIN KEY AND DELIBERATELY NOT A LEAF OF THE PKI HIERARCHY.** The
// signing keys are certified because a certificate is how a relying party that
// never fetched this service's JWKS can decide to trust a signature — `x5c`,
// the SAML metadata, `/sts/cert`. Nothing of that shape exists for this key:
// section 10 publishes a bare JWK, a wallet trusts it because it read it out of
// metadata it fetched over TLS from the issuer itself, and no wallet looks for
// a certificate on it or would validate one. A leaf here would also be the
// wrong KIND of leaf — every certificate `pki.js` issues from a use case is a
// SIGNING certificate (`digitalSignature`), and this key only ever DECRYPTS —
// so certifying it would mean a key-encipherment profile nothing reads,
// published nowhere, and a certificate whose only effect is a second thing to
// rotate. The kid is derived from the key material instead, exactly as the
// curve keys' are.
//
// Its size is `oid4vci.requestEncryptionKeyBits`, read in the realm the key is
// being made for — the caller enters that realm — so a realm carrying the
// setting gets the size it asked for. A change reaches key sets made AFTER it
// and never a key that exists, which is what that setting's row says.
// ---------------------------------------------------------------------------
/**
 * The algorithm of the OpenID4VCI credential request-encryption key:
 * `RSA-OAEP-256`.
 */
const VCI_REQUEST_ENC_ALG = 'RSA-OAEP-256';

// The public JWK a request-encryption private key publishes, with the members
// section 10 requires: `alg` (the algorithm is a property of the key, and
// there is no alg_values_supported for requests), `kid` (a JWE encrypted to a
// key with a kid MUST repeat it), `use` and `key_ops`. The kid prefix is the
// one `vc_issuer.js` used, so a wallet sees the same shape it always did.
/**
 * Builds the public JWK a request-encryption private key publishes, with `alg`,
 * `kid`, `use` and `key_ops`.
 *
 * @param privateKey - the private key
 * @returns the JWK
 */
function requestEncryptionJwkOf(privateKey) {
  log.debug("Entering requestEncryptionJwkOf().");
  const publicJwk = stsCrypto.publicKeyOf(privateKey)
                             .export({ format: 'jwk' });
  const thumbprint = stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
  log.debug("Leaving requestEncryptionJwkOf().");
  return Object.assign({}, publicJwk, {
    kid: 'sts-req-enc-' + thumbprint,
    alg: VCI_REQUEST_ENC_ALG,
    use: 'enc',
    key_ops: ['encrypt']
  });
}

// `made` is an RSA pair generated OFF the event loop by `prepareKeySet()`
// (2026-09-14); absent, the pair is generated here, as it always was.
function makeRequestEncryptionKey(made) {
  log.debug("Entering makeRequestEncryptionKey().");
  const bits = rsaBitsFor('oid4vci.requestEncryptionKeyBits');
  const pair = made ||
               stsCrypto.generateKeyPairSync('rsa', { modulusLength: bits });
  const out = { privateKey: pair.privateKey,
                publicJwk: requestEncryptionJwkOf(pair.privateKey) };
  log.debug("Leaving makeRequestEncryptionKey(). " + bits + " bits, kid=" +
            out.publicJwk.kid);
  return out;
}

// ---------------------------------------------------------------------------
// THE REFRESH-TOKEN ENCRYPTION KEYS (2026-09-12).
//
// Every refresh token this service issues is a signed JWT ENCRYPTED to its own
// realm — `oauth-oidc/refresh_token_crypto.ts` does the sealing and argues it.
// These are the keys, and there are three because JWE key management comes in
// three kinds and the algorithm is a setting
// (`oauth2.refreshTokenEncryptionAlg`):
//
//   rsa     RSA-OAEP and RSA-OAEP-256
//   ec      ECDH-ES and its three key-wrapping variants
//   secret  A128KW..A256KW, A128GCMKW..A256GCMKW, dir, PBES2 — 64 random bytes,
//           from which the exact key size each needs is DERIVED, because those
//           algorithms have no key derivation of their own (RFC 7518 section 4.4)
//
// **ALL THREE ARE MADE, WHICHEVER ALGORITHM IS CONFIGURED.** A token already in
// a client's hands was sealed under the algorithm in force THEN; holding every
// kind means changing the setting never strands one, and the decrypt path
// simply picks the key the JWE header's `alg` names.
//
// **UNIQUE PER REALM** because the set is (`stsKeysFor` is `realms.keyed()`),
// and that is a property worth having rather than an accident: a refresh token
// minted in one realm does not open in another, so a realm is a cryptographic
// boundary for its refresh tokens and not merely a routing one.
//
// **A PLAIN KEY AND NOT A PKI LEAF**, for `makeRequestEncryptionKey()`'s reason
// below, more strongly: these keys are never published — a refresh token is
// opaque to its client (RFC 6749 section 1.5) and the only party that ever
// encrypts to or decrypts with them is this service. A certificate would be a
// statement to nobody. The kids are derived from the key material, so two
// realms or two instances cannot name different keys alike.
//
// The RSA size is `oauth2.refreshTokenEncryptionKeyBits` and the curve
// `oauth2.refreshTokenEncryptionCurve`, read in the realm the keys are made
// for; a change reaches key sets made after it and never keys that exist.
// ---------------------------------------------------------------------------
const CommonProperties = require('./properties');
const REFRESH_TOKEN_SECRET_BYTES = CommonProperties.REFRESH_TOKEN_SECRET_BYTES;
const KEY_GENERATION_RETRIES = CommonProperties.KEY_GENERATION_RETRIES;

const REFRESH_TOKEN_CURVES = { 'P-256': 'prime256v1', 'P-384': 'secp384r1',
                               'P-521': 'secp521r1' };

function refreshTokenJwkOf(privateKey, kind) {
  log.debug("Entering refreshTokenJwkOf().");
  const publicJwk = stsCrypto.publicKeyOf(privateKey)
                             .export({ format: 'jwk' });
  const thumbprint = stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
  log.debug("Leaving refreshTokenJwkOf().");
  return Object.assign({}, publicJwk, {
    kid: 'sts-rt-' + kind + '-' + thumbprint,
    use: 'enc'
  });
}

/**
 * Makes a set of refresh-token encryption keys: RSA, EC and a symmetric secret,
 * sized by the `oauth2.refreshTokenEncryption*` settings.
 *
 * @param madeRsa - an RSA key pair already made, to use in place of generating
 * one
 * @param madeEc - an EC key pair already made on the configured curve, the
 * same
 * @returns `{ rsa, ec, secret, secretKid }`
 */
function makeRefreshTokenEncryptionKeys(madeRsa, madeEc) {
  log.debug("Entering makeRefreshTokenEncryptionKeys().");
  const bits = rsaBitsFor('oauth2.refreshTokenEncryptionKeyBits');
  const curveName = String(config.value('oauth2.refreshTokenEncryptionCurve') ||
                           'P-384');
  const curve = REFRESH_TOKEN_CURVES[curveName] ||
                REFRESH_TOKEN_CURVES['P-384'];
  const rsa = madeRsa ||
              stsCrypto.generateKeyPairSync('rsa', { modulusLength: bits });
  const ec = madeEc ||
             stsCrypto.generateKeyPairSync('ec', { namedCurve: curve });
  const secret = stsCrypto.randomBytes(REFRESH_TOKEN_SECRET_BYTES);
  const out = {
    rsa: { privateKey: rsa.privateKey,
           publicJwk: refreshTokenJwkOf(rsa.privateKey, 'rsa') },
    ec: { privateKey: ec.privateKey,
          publicJwk: refreshTokenJwkOf(ec.privateKey, 'ec') },
    secret: secret,
    // A kid for the secret too, so a JWE sealed under a symmetric algorithm
    // names which realm's secret opened it. A hash of 64 random bytes reveals
    // nothing usable about them, and it is never published anyway.
    secretKid: 'sts-rt-secret-' +
      stsCrypto.digest('sha256', secret, 'base64url').slice(0, 16)
  };
  log.debug("Leaving makeRefreshTokenEncryptionKeys(). rsa " + bits +
            " bits, " +
            curveName + ", kid=" + out.rsa.publicJwk.kid);
  return out;
}

// THE SAME, WITH BOTH PAIRS MADE IN NODE'S THREAD POOL (#704), for a
// rotation: `signing.rotate` made them with `generateKeyPairSync()`, an RSA
// key of `oauth2.refreshTokenEncryptionKeyBits` on the event loop of the
// process running the job. The sizes are read in the realm before anything
// is awaited, and the set is assembled by the one maker above.
/**
 * Makes a realm's refresh-token encryption keys with the RSA and EC pairs
 * generated off the event loop.
 *
 * @param realmId - the realm whose settings size the keys
 * @returns a promise of what `makeRefreshTokenEncryptionKeys()` answers
 */
async function makeRefreshTokenEncryptionKeysAsync(realmId) {
  log.debug("Entering makeRefreshTokenEncryptionKeysAsync().");
  const realm = realms.get(String(realmId || '')) ||
                realms.get(realms.DEFAULT_ID);
  const sizes = realms.run(realm, function () {
    const curveName = String(
      config.value('oauth2.refreshTokenEncryptionCurve') || 'P-384');
    return { bits: rsaBitsFor('oauth2.refreshTokenEncryptionKeyBits'),
             curve: REFRESH_TOKEN_CURVES[curveName] ||
                    REFRESH_TOKEN_CURVES['P-384'] };
  });
  const pairs = await Promise.all([
    generateRsaPairAsync(sizes.bits),
    stsCrypto.generateKeyPairAsync('ec', { namedCurve: sizes.curve })
  ]);
  log.debug("Leaving makeRefreshTokenEncryptionKeysAsync().");
  return realms.run(realm, function () {
    return makeRefreshTokenEncryptionKeys(pairs[0], pairs[1]);
  });
}

// ---------------------------------------------------------------------------
// THE REQUEST OBJECT ENCRYPTION KEYS (2026-09-13).
//
// RFC 9101 section 6.1 lets a client ENCRYPT its request object to the
// authorization server, and the key it encrypts to is one this server
// PUBLISHES — so, unlike the refresh-token keys above, these two are in
// `/oauth2/jwks`, marked `use: "enc"`. `oauth-oidc/request_object.ts` decrypts
// with them. An RSA pair for RSA-OAEP and RSA-OAEP-256, an EC pair for ECDH-ES
// and its key-wrapping variants; the symmetric algorithms are keyed by the
// client's own secret and need no key here.
//
// **A MEMBER OF THE KEY SET, NOT A KEY OF ITS OWN**, for the reason the
// OpenID4VCI request-encryption key and the refresh-token keys are: the set is
// the unit the key channel agrees, the keystore seals and a realm owns, so a
// member made with it is per realm, persisted in product mode and the same in
// every process by construction. **AND A DIFFERENT KEY FROM EACH OF THOSE
// TWO**, deliberately: the OpenID4VCI key is published in another document for
// another protocol, and the refresh-token keys are never published at all — a
// key a client may encrypt to must not also open this service's own tokens.
//
// **PLAIN KEYS AND NOT PKI LEAVES**, `makeRequestEncryptionKey()`'s reason: a
// client trusts them because it read them out of this server's JWKS over TLS,
// and every certificate `pki.js` issues from a use case is a SIGNING one.
// ---------------------------------------------------------------------------
function requestObjectJwkOf(privateKey, kind) {
  log.debug("Entering requestObjectJwkOf().");
  const publicJwk = stsCrypto.publicKeyOf(privateKey)
                             .export({ format: 'jwk' });
  const thumbprint = stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
  log.debug("Leaving requestObjectJwkOf().");
  return Object.assign({}, publicJwk, {
    kid: 'sts-ro-' + kind + '-' + thumbprint,
    use: 'enc'
  });
}

function makeRequestObjectEncryptionKeys(madeRsa, madeEc) {
  log.debug("Entering makeRequestObjectEncryptionKeys().");
  const bits = rsaBitsFor('oauth2.requestObjectEncryptionKeyBits');
  const curveName = String(config.value(
    'oauth2.requestObjectEncryptionCurve') || 'P-384');
  const curve = REFRESH_TOKEN_CURVES[curveName] ||
                REFRESH_TOKEN_CURVES['P-384'];
  const rsa = madeRsa ||
              stsCrypto.generateKeyPairSync('rsa', { modulusLength: bits });
  const ec = madeEc ||
             stsCrypto.generateKeyPairSync('ec', { namedCurve: curve });
  const out = {
    rsa: { privateKey: rsa.privateKey,
           publicJwk: requestObjectJwkOf(rsa.privateKey, 'rsa') },
    ec: { privateKey: ec.privateKey,
          publicJwk: requestObjectJwkOf(ec.privateKey, 'ec') }
  };
  log.debug("Leaving makeRequestObjectEncryptionKeys(). rsa " + bits +
            " bits, " + curveName + ", kids=" + out.rsa.publicJwk.kid + ", " +
            out.ec.publicJwk.kid);
  return out;
}

// ---------------------------------------------------------------------------
// THE BROWSER DEVICE KEYS (2026-09-26, #265): a signing key pair (ES256) and
// an encryption key pair (ECDH-ES on P-256) used for ONE thing — the device
// token a remembered browser carries in a cookie (`common/browser_devices.ts`).
// Dedicated so that no other token can be minted with them and they sign no
// other token. Classical and small ON PURPOSE: a cookie holds about 4 KB, and
// an ML-DSA signature alone is 2.4 KB before base64 and the JWE around it.
// In the `hybrid-groups` signer model the `browser-devices` group's ES256 key
// signs instead (`browserDeviceSigner()`); the encryption key is this one in
// both models. Never published: this service is the only party that reads
// the token, so nobody else needs either public half.
// ---------------------------------------------------------------------------
function browserDeviceJwkOf(privateKey, use) {
  log.debug("Entering browserDeviceJwkOf().");
  const publicJwk = stsCrypto.publicKeyOf(privateKey)
                             .export({ format: 'jwk' });
  const thumbprint = stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
  log.debug("Leaving browserDeviceJwkOf().");
  return Object.assign({}, publicJwk, {
    kid: 'sts-bd-' + use + '-' + thumbprint,
    use: use,
    alg: use === 'sig' ? 'ES256' : 'ECDH-ES+A256KW'
  });
}

function makeBrowserDeviceKeys(made) {
  log.debug("Entering makeBrowserDeviceKeys().");
  const pairs = made || [];
  const sign = pairs[0] || stsCrypto.generateKeyPairSync('ec',
    { namedCurve: 'prime256v1' });
  const enc = pairs[1] || stsCrypto.generateKeyPairSync('ec',
    { namedCurve: 'prime256v1' });
  const out = {
    sign: { privateKey: sign.privateKey,
            publicJwk: browserDeviceJwkOf(sign.privateKey, 'sig') },
    enc: { privateKey: enc.privateKey,
           publicJwk: browserDeviceJwkOf(enc.privateKey, 'enc') }
  };
  log.debug("Leaving makeBrowserDeviceKeys(). kids=" + out.sign.publicJwk.kid +
            ", " + out.enc.publicJwk.kid);
  return out;
}

// ---------------------------------------------------------------------------
// THE VC-API KEYS (#598, 2026-10-12): an Ed25519, a P-256 and a P-384 key
// pair used for ONE thing — what `oid4vc/vc_api.ts` signs as the W3C VC API's
// issuer and holder, each named by the did:key of its public half.
//
// **DEDICATED, AND THAT IS THE WHOLE REASON THEY EXIST.** Until #598 the
// adapter signed with the realm's own curve keys (`extraKeys`), the keys
// `signJwt()` signs ES256, ES384 and EdDSA tokens with — and the VC API is an
// issuer that secures a document ITS CALLER WROTE. Its VC-JOSE-COSE issuers
// produce a compact JWS over that document, so a caller holding
// `vc-api:issue` could have had any claims it liked (an `iss`, a `sub`, an
// `aud`, an `exp`: the VCDM 2.0 context's `@vocab` defines them all) signed
// by a key `verifyOwnJws()` accepts as this realm's — a kid that names no key
// of ours is tried against every candidate of the alg. RFC 8725 section 3.12
// asks for exactly this separation ("use different keys for different kinds
// of JWTs"), and OpenID Federation's 3.1.1 asked it of `oidfed/`'s keys. A
// test control could get away without it; a product surface cannot.
//
// NEVER PUBLISHED in a JWKS and never a candidate of `ownCandidatesFor()`: a
// verifier finds them through their did:key, which is the key. Made with the
// set and carried over a rotation unchanged, as the browser device keys are,
// because a did:key IS its key — a rotated key would be a different issuer,
// and every credential the old one signed would name an issuer nobody holds.
// ---------------------------------------------------------------------------
const VC_API_KEY_SPECS = [
  { name: 'ed25519', curve: 'Ed25519', alg: 'EdDSA',
    gen: ['ed25519', undefined] },
  { name: 'p256', curve: 'P-256', alg: 'ES256',
    gen: ['ec', { namedCurve: 'prime256v1' }] },
  { name: 'p384', curve: 'P-384', alg: 'ES384',
    gen: ['ec', { namedCurve: 'secp384r1' }] }
];

function vcApiJwkOf(privateKey, spec) {
  log.debug("Entering vcApiJwkOf(). " + spec.name);
  const publicJwk = stsCrypto.publicKeyOf(privateKey)
                             .export({ format: 'jwk' });
  const thumbprint = stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
  log.debug("Leaving vcApiJwkOf().");
  return Object.assign({}, publicJwk, {
    kid: 'sts-vcapi-' + spec.name + '-' + thumbprint,
    use: 'sig',
    alg: spec.alg
  });
}

function makeVcApiKeys(made) {
  log.debug("Entering makeVcApiKeys().");
  const out = {};
  VC_API_KEY_SPECS.forEach(function (spec, i) {
    const pair = (made && made[i]) ||
                 stsCrypto.generateKeyPairSync(spec.gen[0], spec.gen[1]);
    out[spec.name] = { privateKey: pair.privateKey,
                       publicJwk: vcApiJwkOf(pair.privateKey, spec) };
  });
  log.debug("Leaving makeVcApiKeys(). kids=" + out.ed25519.publicJwk.kid +
            ", " + out.p256.publicJwk.kid + ", " + out.p384.publicJwk.kid);
  return out;
}

// The RSA size a member of the key set is made at, read in the realm the set
// is for. ONE reading for the synchronous maker and the asynchronous one, so a
// set prepared off the loop is the size a set made on it would have been.
function rsaBitsFor(key) {
  log.debug("Entering rsaBitsFor().");
  log.debug("Leaving rsaBitsFor().");
  return Number(config.value(key)) || 2048;
}

// The service signing key's size is not a setting (#1491): the mode decides.

// ---------------------------------------------------------------------------
// THE TWO RSA SIGNING KEYS' CERTIFICATES, AND WHY THERE ARE TWO (2026-09-22,
// #42 — the plan's D2). One RSA key signed every JWT AND every XML signature
// until then; rotation is per (realm, use case, algorithm), so `jose` and
// `xml` have a key each, made by this one builder — a rotation's `next` key is
// made by it too, so there is no second recipe for a signing key.
//
// The RSA keygen-and-self-sign skeleton is shared with `tls/tls_server.js`,
// which builds a very different certificate — a TLS server certificate lives
// or dies by its subjectAltName and this one carries no extensions at all.
// What they had in common was the twenty lines of forge boilerplate, and that
// is what moved; the differences stayed as arguments.
//
// The LEADING BYTE of a random serial, and not arbitrary: the TLS listener's
// certificate is '03', the JOSE key's '02' and the XML key's '04', so a person
// looking at this service's certificates in a packet capture can tell which
// is which. It was the WHOLE serial until 2026-09-01, and a constant serial
// over a key regenerated at every start is what Firefox reports as
// SEC_ERROR_REUSED_ISSUER_AND_SERIAL — see certificateSerial() in
// common/crypto.js.
// ---------------------------------------------------------------------------
const RSA_SIGNING_UNITS = {
  jose: { commonName: 'ws-trust-sts', serialPrefix: '02' },
  xml: { commonName: 'ws-trust-sts-xml', serialPrefix: '04' }
};

// ---------------------------------------------------------------------------
// A REALM'S SIGNING KEYS IN THE HSM (#1955 P8, rcbj's D6: "both"), where its
// `keys.signingKeyStore` is `pkcs11`: the RS256 key, the XML key and the
// curve keys the module can make are made IN THE TOKEN, non-extractable, by
// the same recipes as ever — the key set's shape does not change, its
// private keys are HSM key objects (`crypto.js` section 19) whose "PEM" is a
// reference, so the set is sealed, shared with the request workers, restored
// and rotated exactly as a software set is. What the module cannot make
// (Ed448 on most, anything on a module with no EC) and every post-quantum
// key are made in software, as before, and `hsmKeyReport()` says which.
//
// IT IS REFUSED, NEVER QUIETLY SOFTWARE, where it cannot hold: a keystore
// that does not persist (development mode — every start would leave a new
// set of objects in the token) or no token open in this process
// (keys.signingKeyToken), STS-KEYS-0206. An operator who asked for keys in
// the HSM did not ask for keys in this process.
// ---------------------------------------------------------------------------
/**
 * The signing keys' token where the AMBIENT realm keeps its signing keys in
 * the HSM, or null where it keeps them in software.
 *
 * @returns `{ token, uri }`, or null
 * @throws STS-KEYS-0206 where the realm asks for the HSM and it cannot be had
 */
function hsmSigning() {
  log.debug("Entering hsmSigning().");
  if (String(config.value('keys.signingKeyStore') || 'software') !==
      'pkcs11') {
    log.debug("Leaving hsmSigning(). Software.");
    return null;
  }
  if (!keystore.persists()) {
    throw errorCodes.mark(new Error('the "' + realms.currentId() + '" ' +
      'realm keeps its signing keys in the HSM (keys.signingKeyStore ' +
      'pkcs11) and the keystore does not persist, so every start would ' +
      'leave a new set of keys in the token. It needs product mode (or ' +
      'keys.source persisted).'), 'STS-KEYS-0206');
  }
  const held = require('./secrets').heldSigningToken();
  if (!held) {
    throw errorCodes.mark(new Error('the "' + realms.currentId() + '" ' +
      'realm keeps its signing keys in the HSM (keys.signingKeyStore ' +
      'pkcs11) and this process holds no signing token: set ' +
      'keys.signingKeyToken, and restart.'), 'STS-KEYS-0206');
  }
  log.debug("Leaving hsmSigning(). " + held.uri);
  return held;
}

// The same, for a realm named rather than ambient.
function hsmSigningFor(realmId) {
  log.debug("Entering hsmSigningFor(). " + realmId);
  log.debug("Leaving hsmSigningFor().");
  return realms.run(realmForKeys(realmId), hsmSigning);
}

// The CKA_LABEL a key is made under: the realm and what it is, so an operator
// listing the token (yubihsm-shell, pkcs11-tool) can tell the keys apart.
function hsmLabel(what) {
  log.debug("Entering hsmLabel().");
  log.debug("Leaving hsmLabel().");
  return ('sts-' + realms.currentId() + '-' + what).slice(0, 64);
}

// The engine's description of a curve recipe, or null for one no HSM key is
// made for.
function hsmCurveSpec(spec) {
  log.debug("Entering hsmCurveSpec().");
  const named = { prime256v1: 'P-256', secp384r1: 'P-384',
                  secp521r1: 'P-521', secp256k1: 'secp256k1' };
  let out = null;
  if (spec.gen[0] === 'ec' && named[spec.gen[1].namedCurve]) {
    out = { kty: 'EC', crv: named[spec.gen[1].namedCurve] };
  } else if (spec.gen[0] === 'ed25519') {
    out = { kty: 'OKP', crv: 'Ed25519' };
  } else if (spec.gen[0] === 'ed448') {
    out = { kty: 'OKP', crv: 'Ed448' };
  }
  log.debug("Leaving hsmCurveSpec().");
  return out;
}

// A curve key pair: in the HSM where the realm asks and the module can, in
// software otherwise. Synchronous (`makeStsKeys()`'s door).
// A CURVE THE MODULE OFFERS THE MECHANISM FOR AND STILL DOES NOT MAKE
// (Ed448 on SoftHSM2; a curve a YubiHSM's firmware lacks) is STS-KEYS-0207,
// and that one key is made in software — logged, and `hsmKeyReport()` lists
// it there. Anything else the HSM answers (it is away, the PIN is refused)
// is not a reason to make a key here, and is thrown.
function curveInSoftware(spec, e) {
  log.debug("Entering curveInSoftware(). " + spec.alg);
  if (errorCodes.codeOf(e) !== 'STS-KEYS-0207') {
    throw e;
  }
  log.warn(errorCodes.tag('STS-KEYS-0207') + 'helpers: the HSM does not ' +
           'make a ' + (spec.curve || spec.alg) + ' key (' +
           ((e && e.message) || e) + '); the "' + realms.currentId() +
           '" realm\'s ' + (spec.curve || spec.alg) + ' key is made in ' +
           'software.');
  log.debug("Leaving curveInSoftware().");
}

function curvePairFor(spec, hsm) {
  log.debug("Entering curvePairFor(). " + spec.alg);
  const hsmSpec = hsm ? hsmCurveSpec(spec) : null;
  if (hsmSpec && hsm.token.canGenerate(hsmSpec)) {
    try {
      const pair = stsCrypto.generatePkcs11KeyPair(hsm.token, hsm.uri,
        hsmSpec, hsmLabel((spec.curve || spec.alg).toLowerCase()));
      log.debug("Leaving curvePairFor(). In the HSM.");
      return pair;
    } catch (e) {
      log.debug("Caught in curvePairFor(): " + ((e && e.message) || e));
      curveInSoftware(spec, e);
    }
  }
  log.debug("Leaving curvePairFor(). Software.");
  return stsCrypto.generateKeyPairSync(spec.gen[0], spec.gen[1]);
}

// The same off the event loop: the HSM's async generation, or libuv's.
function curvePairForAsync(spec, hsm) {
  log.debug("Entering curvePairForAsync(). " + spec.alg);
  const hsmSpec = hsm ? hsmCurveSpec(spec) : null;
  if (hsmSpec && hsm.token.canGenerate(hsmSpec)) {
    const realm = realms.current();
    log.debug("Leaving curvePairForAsync(). In the HSM.");
    return stsCrypto.generatePkcs11KeyPairAsync(hsm.token, hsm.uri, hsmSpec,
      hsmLabel((spec.curve || spec.alg).toLowerCase()))
      .catch(function (e) {
        log.debug("Caught in curvePairForAsync(): " + ((e && e.message) ||
                                                      e));
        return realms.run(realm, function () {
          curveInSoftware(spec, e);
          return stsCrypto.generateKeyPairAsync(spec.gen[0], spec.gen[1]);
        });
      });
  }
  log.debug("Leaving curvePairForAsync(). Software.");
  return stsCrypto.generateKeyPairAsync(spec.gen[0], spec.gen[1]);
}

// An RSA signing key's reference, made in the HSM off the event loop.
async function hsmRsaKeyAsync(hsm, useCaseId) {
  log.debug("Entering hsmRsaKeyAsync(). " + useCaseId);
  const pair = await stsCrypto.generatePkcs11KeyPairAsync(hsm.token, hsm.uri,
    { kty: 'RSA', bits: require('./mode').defaultRsaBits() },
    hsmLabel('rsa-' + useCaseId));
  log.debug("Leaving hsmRsaKeyAsync().");
  return pair.privateKey.ref;
}

// ---------------------------------------------------------------------------
// DOES THE AMBIENT REALM SIGN OR DECRYPT WITH A KEY IN THE HSM? (#1955 P8
// follow-up.) For a door whose SYNCHRONOUS answer callers and tests read —
// `wstrust.handleRst()` is the one — the off-the-loop road is taken only
// where it is needed, so a realm with software keys answers exactly as it
// always did, not one microtask later. True where the realm keeps its keys
// in the HSM or any key of its set is there (one made before the setting
// changed is still used); a false yes only costs an await.
// ---------------------------------------------------------------------------
/**
 * Answers whether the ambient realm's signing keys are, or may be, in the
 * HSM.
 *
 * @returns true when a door should take its off-the-loop road
 */
function keysInHsm() {
  log.debug("Entering keysInHsm().");
  if (String(config.value('keys.signingKeyStore') || 'software') ===
      'pkcs11') {
    log.debug("Leaving keysInHsm(). The realm's store.");
    return true;
  }
  const keys = stsKeysFor();
  const any = stsCrypto.isHsmKey(keys.privateKeyPem) ||
    !!(keys.xmlKey && stsCrypto.isHsmKey(keys.xmlKey.privateKeyPem)) ||
    (keys.extraKeys || []).some(function (one) {
      return stsCrypto.isHsmKey(one.privateKey);
    });
  log.debug("Leaving keysInHsm(). " + any);
  return any;
}

/**
 * Says which of the ambient realm's signing keys are in the HSM and which in
 * software — for `/admin-api` and the console, which say so per realm.
 *
 * @returns `{ store, token, inHsm: [alg…], inSoftware: [alg…] }`
 */
function hsmKeyReport() {
  log.debug("Entering hsmKeyReport().");
  const keys = stsKeysFor();
  const inHsm = [];
  const inSoftware = [];
  const place = function (name, key) {
    (stsCrypto.isHsmKey(key) ? inHsm : inSoftware).push(name);
  };
  place('RS256', keys.privateKeyPem);
  place('XML', keys.xmlKey && keys.xmlKey.privateKeyPem);
  (keys.extraKeys || []).forEach(function (one) {
    place(one.publicJwk && one.publicJwk.crv && one.alg === 'EdDSA'
      ? 'EdDSA (' + one.publicJwk.crv + ')' : one.alg, one.privateKey);
  });
  // The published post-quantum set (#2220): each key where it was made —
  // the ML-DSA and SLH-DSA keys in the token where it offers CKM_ML_DSA or
  // CKM_SLH_DSA, the composites in software but for ML-DSA-87-ES384 and
  // ML-DSA-65-ES384 where keys.pkcs11CompositeKeys put them there (#2637).
  (keys.pqKeys || []).forEach(function (one) {
    place(one.alg, one.privateKey);
  });
  const held = require('./secrets').heldSigningToken();
  log.debug("Leaving hsmKeyReport().");
  return { store: String(config.value('keys.signingKeyStore') || 'software'),
           token: held ? held.uri : '', inHsm: inHsm,
           inSoftware: inSoftware };
}

function makeRsaSigningKey(useCaseId, privateKeyPem, premade) {
  log.debug("Entering makeRsaSigningKey(). use=" + useCaseId);
  // A CERTIFICATE ALREADY MADE OFF THE EVENT LOOP over this key
  // (`makeRsaSigningKeyAsync()`), for an HSM key: its signature was
  // C_SignAsync, and this door would otherwise make it with C_Sign.
  if (premade && premade.privateKeyPem === privateKeyPem) {
    log.debug("Leaving makeRsaSigningKey(). Made off the loop.");
    return premade;
  }
  const unit = RSA_SIGNING_UNITS[useCaseId] || RSA_SIGNING_UNITS.jose;
  // IN THE HSM where the realm asks and no key was handed in (#1955 P8): a
  // key handed in is one `prepareKeySet()` or a rotation already made — in
  // the HSM where it asked, as a reference.
  let keyPem = privateKeyPem;
  if (!keyPem) {
    const hsm = hsmSigning();
    if (hsm) {
      keyPem = stsCrypto.generatePkcs11KeyPair(hsm.token, hsm.uri,
        { kty: 'RSA', bits: require('./mode').defaultRsaBits() },
        hsmLabel('rsa-' + useCaseId)).privateKey.ref;
    }
  }
  const made = stsCrypto.selfSignedRsaCertificate({
    bits: require('./mode').defaultRsaBits(),
    rsaPrivateKeyPem: keyPem,
    commonName: unit.commonName,
    serialPrefix: unit.serialPrefix,
    years: 5
  });
  log.debug("Leaving makeRsaSigningKey().");
  return made;
}

// The same for a key already made (#1955 P8 follow-up): for an HSM key, the
// certificate's signature is C_SignAsync, off the event loop; a software
// key's certificate is `makeRsaSigningKey()`'s, made in place as before.
async function makeRsaSigningKeyAsync(useCaseId, privateKeyPem) {
  log.debug("Entering makeRsaSigningKeyAsync(). use=" + useCaseId);
  if (!stsCrypto.isHsmKey(privateKeyPem)) {
    log.debug("Leaving makeRsaSigningKeyAsync(). In place.");
    return makeRsaSigningKey(useCaseId, privateKeyPem);
  }
  const unit = RSA_SIGNING_UNITS[useCaseId] || RSA_SIGNING_UNITS.jose;
  const made = await stsCrypto.selfSignedRsaCertificateOffLoop({
    bits: require('./mode').defaultRsaBits(),
    rsaPrivateKeyPem: privateKeyPem,
    commonName: unit.commonName,
    serialPrefix: unit.serialPrefix,
    years: 5
  });
  log.debug("Leaving makeRsaSigningKeyAsync(). In the HSM.");
  return made;
}

// ---------------------------------------------------------------------------
// THE CURVE KEYS' TABLE, AND THE ONE WAY A CURVE KEY BECOMES AN ENTRY — out of
// `makeStsKeys()` (2026-09-22, #42) so that a rotation's `next` key of a curve
// unit is made by exactly the recipe the current one was.
//
// secp256k1 (RFC 8812): its curve is not one of the three NIST ones and node's
// OpenSSL has it anyway; what it costs is a signature FORMAT conversion at
// signing time, in stsCrypto.signJws(), because the library that signs
// everything else here has no ES256K at all.
//
// ED448, AND WHY IT NEEDS A SECOND ENTRY UNDER THE SAME `alg`: RFC 8037
// registers ONE algorithm value for both Edwards curves — the curve lives in
// the key's `crv` — so a client that registers
// `id_token_signed_response_alg: "EdDSA"` has not said which it wants and there
// is no member for it to say so with. Both keys are therefore published, with
// different `kid`s, and `oauth2.eddsaCurve` decides which one signs. A
// verifier follows the `kid` in the header and needs to know nothing about the
// setting. Publishing both rather than only the configured one is deliberate:
// a JWKS that changed shape when a setting changed would strand every client
// holding a cached copy.
// ---------------------------------------------------------------------------
const CURVE_KEY_SPECS = [
  { alg: 'ES256', kty: 'EC', gen: ['ec', { namedCurve: 'prime256v1' }] },
  { alg: 'ES384', kty: 'EC', gen: ['ec', { namedCurve: 'secp384r1' }] },
  { alg: 'ES512', kty: 'EC', gen: ['ec', { namedCurve: 'secp521r1' }] },
  { alg: 'ES256K', kty: 'EC', gen: ['ec', { namedCurve: 'secp256k1' }] },
  { alg: 'EdDSA', kty: 'OKP', gen: ['ed25519', undefined] },
  { alg: 'EdDSA', curve: 'Ed448', kty: 'OKP', gen: ['ed448', undefined] }
];

function curveKeyFrom(spec, pair) {
  log.debug("Entering curveKeyFrom(). alg=" + spec.alg);
  const publicJwk = pair.publicKey.export({ format: 'jwk' });
  // The kid is derived from the key's own public material, the way the RSA
  // one is derived from its certificate: two instances of this mock must not
  // publish one name over two different keys.
  const material = JSON.stringify([publicJwk.crv, publicJwk.x,
                                   publicJwk.y || '']);
  log.debug("Leaving curveKeyFrom().");
  return {
    alg: spec.alg,
    privateKey: pair.privateKey,
    // The kid names the CURVE as well as the algorithm, because the two EdDSA
    // entries share an `alg` and a kid that did not tell them apart would be
    // one name over two keys — the collision this whole scheme exists to
    // avoid.
    publicJwk: Object.assign({ use: 'sig', alg: spec.alg }, publicJwk,
      { kid: 'sts-' +
        (spec.curve || spec.alg).toLowerCase() + '-' +
        stsCrypto.sha256Hex(Buffer.from(material)).slice(0, 8) })
  };
}

// The same, for one post-quantum key: `pqKeysFor()`'s and `pqKeysForAsync()`'s
// entry, and a rotation's.
function pqKeyFrom(alg, pair) {
  log.debug("Entering pqKeyFrom(). alg=" + alg);
  const material = Buffer.from(pair.pub).toString('base64');
  log.debug("Leaving pqKeyFrom().");
  return {
    alg: alg,
    privateKey: pair.priv,
    publicJwk: stsCrypto.akpPublicJwk(alg, pair.pub,
      'sts-' + alg.toLowerCase() + '-' +
      stsCrypto.sha256Hex(Buffer.from(material)).slice(0, 8))
  };
}

// --- STS signing key/cert (generated once at startup) ----------------------
// `made` (2026-09-14) is the four RSA pairs `prepareKeySet()` generated in
// node's thread pool — `{ signingPem, vci, refresh, requestObject }` — and
// absent it everything is generated here, synchronously, exactly as before.
// The rest of the set (six curve keys, a 64-byte secret, a certificate
// signature) is a few tens of milliseconds and is built here either way, so
// there is ONE assembly of a key set and the two doors cannot disagree about
// its shape.
function makeStsKeys(made) {
  log.debug("Entering makeStsKeys().");
  const pre = made || {};
  const keys = makeRsaSigningKey('jose', pre.signingPem, pre.signingCert);
  // -------------------------------------------------------------------------
  // THE OTHER SIGNING KEYS, AND WHY THEY ARE GENERATED UNCONDITIONALLY.
  //
  // This service advertised RS* and PS* for a signed UserInfo response and NOT
  // ES* or EdDSA, and the reason was never that it could not perform them — it
  // was that the only key here was RSA, so there was nothing for a client to
  // verify an ES256 signature against. That is a capability withheld because a
  // key pair was not generated, which is the wrong reason for a debugging tool
  // to refuse anything: the algorithm a person came here to reproduce is
  // exactly the one their real identity provider uses.
  //
  // So every curve the JOSE registry names for a signature gets a key, at
  // startup, always. The cost is the argument for doing it rather than against:
  // the RSA key above is ~100ms and these six together (four when this was
  // written) are a few milliseconds, so they are free beside what this
  // function already spends.
  // They are NOT lazy for the same reason — a lazily-made key is one that might
  // not exist when the JWKS is published, and a JWKS that varies by what has
  // been asked for is a JWKS a client cannot cache.
  //
  // Each gets a `kid` of its own derived from its own public key, so the
  // reasoning about kid collisions above holds per key rather than per service.
  // -------------------------------------------------------------------------
  // In the HSM where the realm asks (#1955 P8): pairs `prepareKeySet()` made
  // there off the event loop, or made here.
  const hsm = hsmSigning();
  const extraKeys = CURVE_KEY_SPECS.map(function (spec, i) {
    const pair = (pre.curvePairs && pre.curvePairs[i]) ||
                 curvePairFor(spec, hsm);
    return curveKeyFrom(spec, pair);
  });

  log.debug("Leaving makeStsKeys(). " + (extraKeys.length + 1) + " key(s).");
  return {
    privateKeyPem: keys.privateKeyPem,
    certPem: keys.certPem,
    certB64: keys.certB64,
    // Keyed by JOSE `alg` so a signer can ask for what it needs by name. The
    // RSA key is deliberately NOT in here: it is `privateKey`/`kid` above,
    // where eight modules already read it, and moving it would have been a
    // change to every one of them for no gain.
    extraKeys: extraKeys,
    // THE OPENID4VCI REQUEST-ENCRYPTION KEY, made WITH the set rather than
    // lazily, for the reason the curve keys above are eager: the set is the
    // unit the key channel arbitrates, so a member made with it is agreed with
    // it, and a member made later has to win a second race. See
    // makeRequestEncryptionKey() for why it is a plain key and not a leaf.
    vciRequestEncKey: makeRequestEncryptionKey(pre.vci),
    // THE REFRESH-TOKEN ENCRYPTION KEYS, made with the set for the same reason
    // as the request-encryption key: the set is what the key channel agrees.
    refreshTokenEncKeys: makeRefreshTokenEncryptionKeys(pre.refresh,
                                                        pre.refreshEc),
    // THE REQUEST OBJECT ENCRYPTION KEYS (RFC 9101), made with the set for the
    // same reason — see makeRequestObjectEncryptionKeys().
    requestObjectEncKeys: makeRequestObjectEncryptionKeys(pre.requestObject,
                                                          pre.requestObjectEc),
    // THE BROWSER DEVICE KEYS (#265), made with the set for the same reason —
    // see makeBrowserDeviceKeys().
    browserDeviceKeys: makeBrowserDeviceKeys(pre.browserDevice),
    // THE VC-API KEYS (#598), made with the set for the same reason — see
    // makeVcApiKeys().
    vcApiKeys: makeVcApiKeys(pre.vcApi),
    // THE XML SIGNING KEY (2026-09-22, #42, D2), a member made with the set for
    // the reason the others are: the set is what the key channel agrees and
    // the keystore seals. See makeRsaSigningKey(). Its view — the certificate
    // `pki.js` issued over it, and its kid — is installed by xmlKeyView().
    xmlKey: makeRsaSigningKey('xml', pre.xmlPem, pre.xmlCert),
    // A `kid` names a KEY, so it is derived from the key material rather than
    // hard-coded. This key is regenerated on every start, and the kid was
    // previously a constant — so two instances of this mock (a stale container
    // beside a fresh one, or two ports during development) published the SAME
    // kid over DIFFERENT keys. A verifier matches the kid exactly, tries that
    // one key, fails, and reports "the signature does not verify", which reads
    // like a corrupt document instead of what it is: keys fetched from the
    // wrong instance. A per-key kid cannot collide, so the mismatch names
    // itself. **DERIVED FROM THE BASE64 TEXT AND NOT FROM THE DER**, which is
    // why this is not `stsCrypto.certificateThumbprint()`. That function hashes
    // the DER, as RFC 8705's `x5t#S256` and SPIRE's authority id both require,
    // and would produce a DIFFERENT value here. A kid is an opaque name and
    // either would do — but changing it would change every JWKS this service
    // has ever published, and a verifier matching a cached kid would report
    // "the signature does not verify" rather than "the key was renamed".
    kid: kidOf(keys.certB64)
  };
}

// ---------------------------------------------------------------------------
// THE `kid` DERIVATION, IN ONE PLACE. It was written out three times once
// `plainKeySet()` joined makeStsKeys() and lazyKeySet(), and the comment in
// makeStsKeys() explains exactly why a third copy is the wrong direction: the
// kid is DERIVED and never stored, so the only thing keeping the copies equal
// was that nobody had edited one of them yet. Changing it changes every JWKS
// this service has ever published, so it changes here or nowhere.
function kidOf(certB64) {
  log.debug("Entering kidOf().");
  log.debug("Leaving kidOf().");
  return 'sts-' +
    stsCrypto.sha256Hex(Buffer.from(certB64)).slice(0, 12);
}

// A key set this process can use directly, built from what a SIBLING PROCESS
// generated and sent over. It is `lazyKeySet()`'s twin and differs in exactly
// one way, which is the whole reason it exists: the private keys are HERE,
// already parsed, rather than fetched per use from the product-mode keystore.
// Shared material arrives in the clear over the fork's IPC channel and there is
// no key-encryption key in development mode to fetch it back through — routing
// it through the lazy view produced "the realm's signing key is held encrypted
// and could not be decrypted" on the first signature.
function plainKeySet(realmId, stored) {
  log.debug("Entering plainKeySet(). realm=" + realmId);
  const set = {
    realm: realmId,
    createdAt: stored.createdAt || 0,
    // Already KeyObjects — `keystore.deserialise()` parsed them on the way in.
    extraKeys: stored.extraKeys || []
  };
  // **THE SAME CERTIFICATE VIEW AS `lazyKeySet()`, AND IT HAS TO BE THE SAME
  // ONE.** This set is built from what a SIBLING PROCESS sent; the certificate
  // that should be published is the one this realm's Issuing CA minted, read
  // from the store every process shares. A set that kept the self-signed
  // certificate here would make `/oauth2/jwks` answer a different `x5c` — and
  // a different `kid` — depending on which worker took the request, which is
  // the defect `sharedFor()`'s header records in its worst form.
  certifiedView(set, realmId, stored);
  // The parsed RSA key, for makeStsKeys()'s measured reason: parsing the PEM
  // per signature was 21% of non-idle CPU. `deserialise()` parsed it already.
  // **AND NO PEM TEXT KEPT (#2361, ASVS 11.7.2)**: `privateKeyPem` is made
  // from the KeyObject at each read (`keystore.pemOnRead()`), for the XML
  // signer and `serialise()`, the readers that take only a PEM.
  const pem = stored.privateKeyPem;
  set.privateKey = stored.privateKey || stsCrypto.privateKeyFrom(pem);
  keystore.pemOnRead(set, pem);
  // The post-quantum half, where the sibling had already made it. Absent means
  // "not warmed yet"; this process will make and republish them.
  if (stored.pqKeys) {
    set.pqKeys = stored.pqKeys;
  }
  // AND THE OPENID4VCI REQUEST-ENCRYPTION KEY, already a KeyObject — the same
  // copy for the same reason, and the one `lazyKeySet()` below has to make as
  // well: a member that travels and is not put back on the set it arrived for
  // is the post-quantum defect `keystore.js` records, and a process holding a
  // set without it would generate one of its own and publish a different key.
  if (stored.vciRequestEncKey) {
    set.vciRequestEncKey = stored.vciRequestEncKey;
  }
  // AND THE REFRESH-TOKEN ENCRYPTION KEYS, for the same reason: dropped here,
  // this process would make its own and seal tokens no sibling can open.
  if (stored.refreshTokenEncKeys) {
    set.refreshTokenEncKeys = stored.refreshTokenEncKeys;
  }
  // AND THE REQUEST OBJECT ENCRYPTION KEYS, for the same reason: dropped here,
  // this process would publish keys of its own and fail to open a request
  // object a client encrypted to the JWKS a sibling served.
  if (stored.requestObjectEncKeys) {
    set.requestObjectEncKeys = stored.requestObjectEncKeys;
  }
  // AND THE BROWSER DEVICE KEYS (#265): dropped here, this process would seal
  // device tokens no sibling can open, and a remembered browser would be
  // forgotten by every other worker.
  if (stored.browserDeviceKeys) {
    set.browserDeviceKeys = stored.browserDeviceKeys;
  }
  // AND THE VC-API KEYS (#598): dropped here, this process would make keys of
  // its own, and a credential a sibling issued would name a did:key this
  // process does not sign as.
  if (stored.vcApiKeys) {
    set.vcApiKeys = stored.vcApiKeys;
  }
  // AND THE KEM DECRYPTION KEYS (#82): dropped here, this process would
  // publish keys of its own for an opted-in alg and fail to open what a
  // client encrypted to the JWKS a sibling served.
  if (stored.kemEncKeys) {
    set.kemEncKeys = stored.kemEncKeys;
  }
  // AND THE XML SIGNING KEY AND THE KEY GENERATIONS (2026-09-22, #42), for
  // the same reason: dropped here, this process would sign XML with a key of
  // its own, or publish a JWKS without the `next` key its siblings publish.
  if (stored.xmlKey) {
    set.xmlKey = xmlKeyView(realmId, stored.xmlKey, null);
  }
  // AND THE BBS KEY (2026-09-22, #49 P5), for the same reason: dropped here,
  // this process would sign ldp_vc proofs with a key its siblings' DID
  // documents do not publish.
  if (stored.bbsKey) {
    set.bbsKey = stored.bbsKey;
  }
  // AND THE SIGNER GROUPS (2026-09-26, #68), already parsed, for the same
  // reason: dropped here, this process would make groups of its own and
  // publish keys its siblings do not sign with.
  if ((stored.signerGroups || []).length) {
    set.signerGroups = stored.signerGroups;
  }
  // AND THE CREDENTIAL SIGNERS (#1880), already parsed, for the same reason:
  // dropped here, this process would make its own and sign credentials with
  // keys its siblings do not publish.
  if ((stored.credentialSigners || []).length) {
    set.credentialSigners = stored.credentialSigners;
  }
  set.generations = generationsView(realmId, stored.generations, null);
  log.debug("Leaving plainKeySet(). kid=" + set.kid);
  return set;
}

// ===========================================================================
// THE CERTIFICATE A KEY SET PUBLISHES (2026-09-11).
//
// `makeStsKeys()` above is UNCHANGED and still gives every key set a
// self-signed certificate at the moment it is generated. What changed is which
// certificate is PUBLISHED: once `common/pki.js` has certified the key under
// this realm's JOSE Issuing CA, that is the one — so `/sts/cert`, the SAML
// metadata, the `x5c` on a JWKS entry and everything else that shows a
// certificate show one that chains to the service Root.
//
// **THE SELF-SIGNED ONE IS KEPT AND IS NOT DEAD CODE.** It is what a key set
// carries in the window between being generated and being certified, what it
// carries for ever when `pki.autoBuild` is off, and what it falls back to if
// the hierarchy could not be built — and `pki.start()` deliberately does not
// stop the service when that happens.
//
// **AND THE `kid` DOES NOT FOLLOW IT. IT STAYS WHAT IT ALWAYS WAS.**
//
// That was the other way round for an hour and the reasoning is worth keeping,
// because the obvious answer is the wrong one. `kidOf()` hashes a certificate,
// so the tempting move is to recompute the kid whenever the published
// certificate changes — and that makes the kid MOVE at the moment a key is
// certified. Before the listener binds that is harmless; for a realm created
// at runtime, whose keys are made lazily on first use, it is a window in which
// a token can be minted under a name that afterwards belongs to nothing.
//
// A `kid` names the KEY. It is derived from the self-signed certificate this
// key set was born with, which is itself derived from the key and never
// changes for the life of that key — so the kid is stable from the instant the
// key exists, the window closes completely, and "keep the startup key
// generation the same by default" stays literally true: the `kid` a client
// sees is byte for byte the one it saw before any of this existed.
//
// Nothing can observe the difference. RFC 7517 section 4.5 makes `kid` a HINT
// with no structure, so a name whose derivation mentions a document that is no
// longer published is a name — and the alternative is a name that moves.
// ===========================================================================
// Schedule the certification of a key set that has just been generated. It is
// a function of its own so that the `require` stays lazy — see
// `certifiedView()` — and so that the fire-and-forget is written down once
// rather than at each of the three places a key set is built.
//
// **AND IT LEAVES A PROMISE BEHIND, WHICH A REQUEST WAITS ON (2026-11-17).**
// The factory that calls this is a property read and cannot wait, so the
// first signature under a new key went out before the certification landed
// and carried no `x5c` or `x5u` — and the NEXT one, a few milliseconds
// later, usually did. The same document, signed by the same key, fetched
// twice, with two different headers: `tests/authzen_model_wire.js` had
// recorded that race as the AuthZEN metadata's wire (the first fetch without
// `x5u`, the second with it) and failed on GitHub the one time the
// certification lost it (PR run 44173065871). A PEP refetching the document
// would have seen the same flip. So the certification in flight is kept here
// per realm, and `prepareKeySet()` — the request middleware every request
// passes before a handler reads a key — waits for it, bounded by
// `CERTIFICATE_WAIT_MS`. A read that cannot wait still signs at once, as
// before; it is the requests that no longer do.
const certifying = new Map();   // realm id -> promise of the certification
// One mint of a realm's next keys at a time (#1392). Two callers that both
// see "no next" would each append one, and the second write would keep both.
// The chain lives on the call every caller makes, so a test's own mint and
// the one `certifyLater()` starts cannot pass each other. A drop of a pinned
// unit's next key and a rotation of the request-decryption keys take the
// same chain: each replaces the generation, and the one that copied the set
// first would be refused as not newer. The body never calls back into the
// chain: `replaceGenerationAgreed()` certifies with `mintNext: false`,
// which is what keeps a mint from waiting on itself.
const nextMinting = new Map();  // realm id -> promise of the latest mint

// An empty id and `default` are the same realm (`realms.get`). Filing a
// mint under '' writes a second keystore row and waits on a queue the
// realm's own mint is not on (#1392).
function realmKeyId(realmId) {
  log.debug("Entering realmKeyId().");
  const raw = String(realmId || '');
  if (!raw || raw === realms.DEFAULT_ID) {
    log.debug("Leaving realmKeyId().");
    return realms.DEFAULT_ID;
  }
  log.debug("Leaving realmKeyId().");
  return raw;
}

// Runs `fn` after every mint, drop and encryption-key rotation already
// queued for this realm, and holds the queue until `fn` settles. A previous
// failure still runs `fn`: the chain is a queue, not a fuse. The map entry
// is removed when this run settles, and only while nothing newer has
// chained behind it.
function afterNextMint(realmId, fn) {
  log.debug("Entering afterNextMint().");
  const id = realmKeyId(realmId);
  const prev = nextMinting.get(id) || Promise.resolve();
  const run = prev.then(function () {
    return fn();
  }, function (e) {
    log.debug("Caught in afterNextMint(): " +
              ((e && e.message) || e));
    return fn();
  });
  nextMinting.set(id, run);
  // Released either way, and the rejection handled HERE: `run.finally()`
  // made a second promise that rejected with nobody to catch it, so a
  // rotation that threw (a key that could not be made, #2781) was an
  // unhandled rejection although its caller caught the throw.
  const release = function () {
    log.debug("Entering release().");
    if (nextMinting.get(id) === run) {
      nextMinting.delete(id);
    }
    log.debug("Leaving release().");
  };
  run.then(release, function (e) {
    log.debug("Caught in afterNextMint(): " + ((e && e.message) || e));
    release();
  });
  log.debug("Leaving afterNextMint().");
  return run;
}

function certifyLater(realmId, keys, options) {
  log.debug("Entering certifyLater().");
  const id = String(realmId || '');
  // A follow-up from `replaceGenerationAgreed()` certifies the keys just
  // stored, including a next key this call minted, and must not mint again.
  const mintNext = !options || options.mintNext !== false;
  /** @type {{ resolve: (() => void) | null }} */
  const deferred = { resolve: null };
  const done = new Promise(function (resolve) {
    deferred.resolve = function () {
      resolve(undefined);
    };
  });
  certifying.set(id, done);
  // Settled whichever way the certification ends; a later set's promise for
  // the same realm is left in place.
  const finish = function () {
    log.debug("Entering finish().");
    if (certifying.get(id) === done) {
      certifying.delete(id);
    }
    if (deferred.resolve) {
      deferred.resolve();
    }
    log.debug("Leaving finish().");
  };
  setImmediate(function () {
    let pki = null;
    try {
      pki = require('./pki');
    } catch (e) {
      log.debug("Caught in a callback in certifyLater(): " +
                ((e && e.message) || e));
      // No certificate authority in this process. The key set keeps the
      // self-signed certificate it was born with, which is what this service
      // did before the hierarchy existed. A next key is still minted below:
      // publication does not wait on a hierarchy (#1392).
      pki = null;
    }
    // **NOT `certifyKeySet()` DIRECTLY (2026-11-04).** A realm created at
    // runtime makes its keys on first use, and in a cluster that is often
    // before ITS BRANCH exists — another process builds it, a second or two
    // later — and `certifyKeySet()` answers "no branch" and nothing asked
    // again, so the realm's classical keys were never certified and every
    // `x5c` it promised was left off. `pki.certifyKeySetWhenBranched()` asks
    // for the branch first; its header argues the case.
    // Is `keys` still the set this realm signs with? A sibling's set may have
    // won meanwhile (`keystore.onAdopt()` drops ours), and its maker
    // certifies that one. `keySetIfMade()` restores and never generates.
    const current = function () {
      let now = null;
      try {
        now = keySetIfMade(realmId);
      } catch (e) {
        log.debug("Caught in a callback in certifyLater(): " +
                  ((e && e.message) || e));
        now = null;
      }
      return !now || now === keys || now.kid === keys.kid;
    };
    const certify = pki
      ? Promise.resolve(pki.certifyKeySetWhenBranched(realmId, keys,
                                                      current))
        .then(function (result) {
          if (result && !result.ok && (result.errors || []).length) {
            log.debug('The "' + realmId + '" realm\'s keys were not ' +
                      'certified: ' + result.errors.join(' '));
          }
        }).catch(function (e) {
          log.error(errorCodes.tag('STS-CORE-0024') +
                    'The "' + realmId + '" realm\'s signing keys could not ' +
                    'be certified under its Issuing CAs: ' + e.message +
                    '. They still SIGN — what they lack is a certificate ' +
                    'chaining to this service\'s Root.');
        })
      : Promise.resolve();
    // AFTER the certificates, whether or not they landed. `prepareKeySet()`
    // waits on this promise, so the first request sees a next key for every
    // unit the set already holds (#1392). The follow-up certification of
    // those next keys is `replaceGenerationAgreed()`'s, with minting off,
    // so this wait cannot include a second mint of the same realm.
    certify.then(function () {
      if (!mintNext) {
        return null;
      }
      return scheduleNextGenerations(id);
    }).then(finish, function (e) {
      log.debug("Caught in a callback in certifyLater(): " +
                ((e && e.message) || e));
      // The promise is what a request waits on. Leaving it pending would
      // hold that request until CERTIFICATE_WAIT_MS for a mint that has
      // already failed.
      finish();
    });
  });
  log.debug("Leaving certifyLater().");
  return done;
}

// The certification `certifyLater()` has in flight for a realm's key set, or
// null. A map lookup: `prepareKeySet()` asks it on every request made while
// any realm's certification is in flight.
function certificationInFlight(realmId) {
  log.debug("Entering certificationInFlight().");
  log.debug("Leaving certificationInFlight().");
  return certifying.get(String(realmId || '')) || null;
}

// ---------------------------------------------------------------------------
// THE SAME, FOR THE ELEVEN POST-QUANTUM KEYS (2026-09-13).
//
// `certifyLater()` runs when a key set is GENERATED, and the post-quantum half
// does not exist then — it is made on first use, seconds later, on the worker
// pool. So it is certified where it is made: `pqKeysFor()` and
// `pqKeysForAsync()` call this once they hold the set this realm keeps.
//
// **ONLY THE PUBLIC JWKS ARE HANDED OVER.** `pki.certifyPqKeys()` reads `alg`
// and `publicJwk` and nothing else, and passing a list without the private
// bytes makes that a property of the call rather than of the callee's manners —
// `common/crypto_impl/CLAUDE.md`'s rule about this service's post-quantum keys and
// the certificate encoder is about exactly that boundary.
// ---------------------------------------------------------------------------
function certifyPqLater(realmId, pqKeys) {
  log.debug("Entering certifyPqLater().");
  const publicHalves = (pqKeys || []).map(function (one) {
    return { alg: one.alg, publicJwk: one.publicJwk };
  });
  setImmediate(function () {
    let pki = null;
    try {
      pki = require('./pki');
    } catch (e) {
      log.debug("Caught in a callback in certifyPqLater(): " +
                ((e && e.message) || e));
      // No certificate authority in this process: the keys go on being
      // published as bare AKP JWKs, which is all they ever were before.
      return;
    }
    Promise.resolve(pki.certifyPqKeys(realmId, publicHalves))
      .then(function (done) {
        if (done && !done.ok && (done.errors || []).length) {
          log.debug('The "' + realmId + '" realm\'s post-quantum keys were ' +
                    'not certified: ' + done.errors.join(' '));
        }
      }).catch(function (e) {
        log.error(errorCodes.tag('STS-CORE-0024') +
                  'The "' + realmId + '" realm\'s post-quantum signing keys ' +
                  'could not be certified under its JOSE Issuing CA: ' +
                  e.message + '. They still SIGN — what they lack is a ' +
                  'certificate chaining to this service\'s Root.');
      });
  });
  log.debug("Leaving certifyPqLater().");
}

function certifiedView(set, realmId, stored) {
  log.debug("Entering certifiedView().");
  // The certificate this key set was BORN with, captured before the getters
  // below are installed — they fall back to it, and reading it off the object
  // they are being defined on would recurse.
  const selfSignedPem = stored.certPem;
  const selfSignedB64 = stored.certB64;
  // THE KEY THIS SET'S CERTIFICATE MUST BE OVER (2026-09-22, #42): asked by
  // kid, so a certificate the plain slot still holds for a key this realm no
  // longer leads with — the moment after a promotion — is never published for
  // the one it does.
  const setKid = kidOf(selfSignedB64);
  const published = function () {
    log.debug("Entering published().");
    // `pki.js` is required lazily HERE and not at the top of this file, and it
    // is the one require in helpers.js that is: that module requires
    // `keystore.js`, which this file also requires, and hoisting it would put
    // a certificate authority in the load path of every in-process caller of
    // helpers — the parent project's Kerberos jobs among them — for a
    // certificate most of them never look at.
    let held = null;
    try {
      held = require('./pki').publishedCertificateFor(realmId, 'jose', 'RS256',
                                                      setKid);
    } catch (e) {
      log.debug("Caught in published(): " + ((e && e.message) || e));
      // The hierarchy is not built, or could not be read. The self-signed
      // certificate below is the honest answer and the service goes on
      // exactly as it did before this existed.
      held = null;
    }
    log.debug("Leaving published().");
    return held;
  };
  Object.defineProperty(set, 'certPem', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = published();
      log.debug("Leaving get().");
      return held ? held.certificatePem : selfSignedPem;
    }
  });
  Object.defineProperty(set, 'certB64', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = published();
      log.debug("Leaving get().");
      return held ? stsCrypto.stripPem(held.certificatePem) : selfSignedB64;
    }
  });
  // The chain UNDER the published certificate — the Issuing CA and the
  // Intermediate, leaf-first and without the Root. Empty where the key is
  // self-signed, which is what makes "is this key certified" answerable
  // without asking the store a second time.
  Object.defineProperty(set, 'certChainPem', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = published();
      log.debug("Leaving get().");
      return held ? held.chainPem.slice() : [];
    }
  });
  // A PLAIN VALUE, computed once from the self-signed certificate — see the
  // header. It is assigned rather than left alone because two of the three
  // callers used to set it themselves and one of them (`makeStsKeys()`'s own
  // return) already has it; assigning it here makes all three agree by
  // construction.
  set.kid = setKid;
  // **THE SELF-SIGNED CERTIFICATE IS STILL REACHABLE**, and one caller needs
  // it: `/admin/keys` reports what a key was born with beside what it now
  // publishes, because "this key is certified" is a claim a reader should be
  // able to check rather than take.
  set.selfSignedCertPem = selfSignedPem;
  // **AND THE BASE64 OF IT, WHICH IS WHAT `keystore.serialise()` WRITES DOWN
  // (2026-09-11).** It is the same value the getter above answers before this
  // key is certified, and the whole point is that it goes on answering the
  // same thing afterwards: a SERIALISED key set is identified by its
  // certificate in two places — `publishShared()`'s enrichment test and the
  // `kid` a restored set derives — and both of those are about the KEY, which
  // does not change when a certificate is issued over it.
  //
  // Reading `certB64` there instead was a real defect and not a tidiness
  // point. Once `pki.js` certified a realm's keys the getter started answering
  // the CERTIFIED certificate, so a second publish of the same key set no
  // longer matched the blob already held — which made the post-quantum
  // enrichment look like a different key set every time. It was refused every
  // time, and every process in a dispatched service went on signing ML-DSA and
  // SLH-DSA with eleven keys of its own while publishing somebody else's JWKS.
  set.selfSignedCertB64 = selfSignedB64;
  log.debug("Leaving certifiedView().");
  return set;
}

// ---------------------------------------------------------------------------
// THE XML SIGNING KEY'S VIEW (2026-09-22, #42, D2) — `certifiedView()`'s
// arrangement for the `xml` use case: the certificate `pki.js` issued over it
// under this realm's XML Issuing CA where there is one, the self-signed one it
// was born with where there is not, and a `kid` derived from the latter and
// never moving. `privateOf`, where given, is the keystore's decrypt-on-demand
// door (the lazy set's), and then no private part is held here; without it the
// private key is the one `stored` carries (a generated or a sibling's set).
// `stored` is `{ privateKeyPem?, privateKey?, certPem, certB64 }`.
// ---------------------------------------------------------------------------
function xmlKeyView(realmId, stored, privateOf) {
  log.debug("Entering xmlKeyView(). realm=" + realmId);
  if (!stored || !stored.certB64) {
    log.debug("Leaving xmlKeyView(). No XML key.");
    return null;
  }
  const selfSignedPem = stored.certPem;
  const selfSignedB64 = stored.certB64;
  const kid = kidOf(selfSignedB64);
  const view = { kid: kid, selfSignedCertPem: selfSignedPem,
                 selfSignedCertB64: selfSignedB64 };
  const published = function () {
    log.debug("Entering published().");
    let held = null;
    try {
      held = require('./pki').publishedCertificateFor(realmId, 'xml', 'RS256',
                                                      kid);
    } catch (e) {
      log.debug("Caught in published(): " + ((e && e.message) || e));
      held = null;
    }
    log.debug("Leaving published().");
    return held;
  };
  Object.defineProperty(view, 'certPem', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = published();
      log.debug("Leaving get().");
      return held ? held.certificatePem : selfSignedPem;
    }
  });
  Object.defineProperty(view, 'certB64', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = published();
      log.debug("Leaving get().");
      return held ? stsCrypto.stripPem(held.certificatePem) : selfSignedB64;
    }
  });
  Object.defineProperty(view, 'certChainPem', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = published();
      log.debug("Leaving get().");
      return held ? held.chainPem.slice() : [];
    }
  });
  if (typeof privateOf === 'function') {
    ['privateKeyPem', 'privateKey'].forEach(function (name) {
      Object.defineProperty(view, name, {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          const held = privateOf();
          if (!held) {
            throw new Error('the "' + realmId + '" realm\'s XML signing key ' +
              'is held encrypted and could not be decrypted; see the ' +
              'keystore errors above.');
          }
          log.debug("Leaving get().");
          return held[name];
        }
      });
    });
  } else {
    // A generated or a sibling's key, held as a KeyObject with its PEM made
    // at each read and never kept (#2361, ASVS 11.7.2).
    const pem = stored.privateKeyPem;
    view.privateKey = stored.privateKey || stsCrypto.privateKeyFrom(pem);
    keystore.pemOnRead(view, pem);
  }
  log.debug("Leaving xmlKeyView(). kid=" + kid);
  return view;
}

// ---------------------------------------------------------------------------
// THE KEY GENERATIONS' VIEW (2026-09-22, #42): every standby key — the `next`
// of a unit and its retired keys — with its PUBLIC half resident (the kid, the
// public JWK, an RSA key's self-signed certificate) and its private half the
// keystore's decrypt-on-demand door where `privateOf` is given, for
// `lazyKeySet()`'s reason: publishing a JWKS must not decrypt anything. Only
// public members are copied out of `stored`, so no closure here captures a
// private key. See the KEY GENERATIONS block below for the model.
// ---------------------------------------------------------------------------
const STANDBY_PUBLIC = ['unit', 'role', 'alg', 'crv', 'kid', 'kind', 'useCase',
                        'slot', 'createdAt', 'retiredAt', 'retiredUntil',
                        'reason', 'publicJwk', 'certPem', 'certB64',
                        'publicKeyB64',
                        // A signer-group key's (#68): its group, the kind of
                        // key it is, and the slot of its hybrid partner.
                        'group', 'memberKind', 'pairedSlot'];

function generationsView(realmId, stored, privateOf) {
  log.debug("Entering generationsView(). realm=" + realmId);
  if (!stored) {
    log.debug("Leaving generationsView(). None.");
    return null;
  }
  const standby = (stored.standby || []).map(function (one) {
    const entry = {};
    STANDBY_PUBLIC.forEach(function (k) {
      if (one[k] !== undefined) {
        entry[k] = one[k];
      }
    });
    if (entry.kind === 'rsa' && !entry.publicJwk && entry.certPem) {
      entry.publicJwk = Object.assign(
        stsCrypto.publicKeyOf(entry.certPem).export({ format: 'jwk' }),
        { kid: entry.kid, use: 'sig', alg: 'RS256' });
    }
    const kid = entry.kid;
    if (typeof privateOf === 'function') {
      ['privateKey', 'privateKeyPem'].forEach(function (name) {
        Object.defineProperty(entry, name, {
          enumerable: true, configurable: true,
          get: function () {
            log.debug("Entering get().");
            const held = privateOf();
            const own = held && held.standby && held.standby.get(kid);
            if (!own) {
              throw new Error('the "' + realmId + '" realm\'s standby key ' +
                kid + ' is held encrypted and could not be decrypted; see ' +
                'the keystore errors above.');
            }
            log.debug("Leaving get().");
            return own[name];
          }
        });
      });
    } else {
      entry.privateKey = one.privateKey;
      // An RSA standby key's PEM made at each read, never kept (#2361).
      const pem = one.privateKeyPem;
      if (pem) {
        keystore.pemOnRead(entry, pem);
      }
    }
    return entry;
  });
  // The retired refresh-token key sets (D7): the same rule — the keys
  // themselves through the decrypt-on-demand door where there is one.
  const retiredRefresh = (stored.retiredRefresh || []).map(function (one) {
    const entry = /** @type {any} */ ({ kid: one.kid, retiredAt: one.retiredAt,
                                        retiredUntil: one.retiredUntil });
    const kid = one.kid;
    if (typeof privateOf === 'function') {
      Object.defineProperty(entry, 'keys', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          const held = privateOf();
          const own = held && held.retiredRefresh &&
                      held.retiredRefresh.get(kid);
          if (!own) {
            throw new Error('the "' + realmId + '" realm\'s retired ' +
              'refresh-token keys ' + kid + ' are held encrypted and could ' +
              'not be decrypted; see the keystore errors above.');
          }
          log.debug("Leaving get().");
          return own;
        }
      });
    } else {
      entry.keys = one.keys;
    }
    return entry;
  });
  // The retired request-decryption keys (#2220): the same rule again.
  const retiredEnc = (stored.retiredEnc || []).map(function (one) {
    const entry = /** @type {any} */ ({ kind: one.kind, kid: one.kid,
                                        retiredAt: one.retiredAt,
                                        retiredUntil: one.retiredUntil });
    const kid = one.kid;
    if (typeof privateOf === 'function') {
      Object.defineProperty(entry, 'keys', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          const held = privateOf();
          const own = held && held.retiredEnc && held.retiredEnc.get(kid);
          if (!own) {
            throw new Error('the "' + realmId + '" realm\'s retired ' +
              'request-decryption key ' + kid + ' is held encrypted and ' +
              'could not be decrypted; see the keystore errors above.');
          }
          log.debug("Leaving get().");
          return own;
        }
      });
    } else {
      entry.keys = one.keys;
    }
    return entry;
  });
  const parentCerts = (stored.parentCerts || []).filter(function (one) {
    return typeof one === 'string' && one.length > 0;
  });
  log.debug("Leaving generationsView(). " + standby.length + " standby.");
  return { generation: Number(stored.generation) || 0,
           rotated: Object.assign({}, stored.rotated || {}),
           parentCerts: parentCerts,
           standby: standby, retiredRefresh: retiredRefresh,
           retiredEnc: retiredEnc };
}

// ---------------------------------------------------------------------------
// A KEY SET WHOSE PUBLIC HALF IS RESIDENT AND WHOSE PRIVATE HALF IS A GETTER
// (2026-09-06).
//
// Where key material persists, `keystore.js` holds the CIPHERTEXT and decrypts
// on demand — and that buys nothing at all if this file then caches the
// decrypted PEM and the parsed `KeyObject` on an object it keeps for the life
// of the process, which is exactly what it used to do. So the set built here
// holds:
//
//   * everything PUBLIC as an ordinary property — the kid, the certificate,
//     each curve key's public JWK. None of it is a secret, all of it is
//     already published at `/oauth2/jwks`, and the JWKS endpoint walking
//     `extraKeys` must not cause a decrypt;
//   * everything PRIVATE as a GETTER that asks the keystore afresh. That is
//     what re-arms the idle timer on use, and it is why the getter takes the
//     realm ID rather than closing over the material it was built from.
//
// **NOTHING IN THIS FUNCTION MAY CLOSE OVER `stored`.** It is the plaintext
// blob, and a closure holding it would keep the private key reachable for as
// long as the key set exists — which is the life of the process, which is the
// thing being removed. Each getter therefore captures the realm ID and, for a
// curve key, its `kid`, and nothing else. Read `one.publicJwk.kid` out into a
// local before defining the getter; capturing `one` captures the PEM beside it.
//
// The GETTERS ARE ENUMERABLE, because the `STS` proxy forwards `ownKeys` and
// `getOwnPropertyDescriptor` and something that spread this set would otherwise
// come out with no private key at all — a failure that would look like a
// signing bug rather than a visibility one.
//
// The eight modules that do `STS.privateKey` are untouched: a property read of
// a getter is a property read. That is the whole reason the proxy was worth
// having, and this change is the second thing it has paid for.
// ---------------------------------------------------------------------------
function lazyKeySet(realmId, stored) {
  log.debug("Entering lazyKeySet(). realm=" + realmId);
  const set = {
    realm: realmId,
    createdAt: stored.createdAt || 0,
    // `certPem` and `certB64` are GETTERS, installed by `certifiedView()`
    // above: the certificate this key set publishes is the one `common/pki.js`
    // issued for it where there is one, and the self-signed one it was born
    // with where there is not. The `kid` is a plain value DERIVED from the
    // self-signed one — see certifiedView()'s header — so storing it would be
    // storing a derived value, which is how a store comes to disagree with
    // itself after a change to the derivation.
    extraKeys: (stored.extraKeys || []).map(function (one) {
      const kid = one.publicJwk && one.publicJwk.kid;
      const entry = { alg: one.alg, publicJwk: one.publicJwk };
      Object.defineProperty(entry, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          const held = keystore.privateMaterialFor(realmId);
          // A null here means the keystore could not open its own record, and
          // it has already said so loudly. Throwing names the key rather than
          // letting `undefined` reach node's signer, which reports something
          // about a "key" argument and names nothing.
          if (!held) {
            throw new Error('the "' + realmId + '" realm\'s ' + one.alg +
              ' signing key is held encrypted and could not be decrypted; ' +
              'see the keystore errors above.');
          }
          log.debug("Leaving get().");
          return held.extra.get(kid);
        }
      });
      return entry;
    })
  };
  Object.defineProperty(set, 'privateKeyPem', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = keystore.privateMaterialFor(realmId);
      if (!held) {
        throw new Error('the "' + realmId + '" realm\'s signing key is held ' +
          'encrypted and could not be decrypted; see the keystore errors ' +
          'above.');
      }
      log.debug("Leaving get().");
      return held.privateKeyPem;
    }
  });
  Object.defineProperty(set, 'privateKey', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      const held = keystore.privateMaterialFor(realmId);
      if (!held) {
        throw new Error('the "' + realmId + '" realm\'s signing key is held ' +
          'encrypted and could not be decrypted; see the keystore errors ' +
          'above.');
      }
      log.debug("Leaving get().");
      return held.privateKey;
    }
  });
  // ---------------------------------------------------------------------
  // **THE POST-QUANTUM HALF, LAZILY — AND ITS ABSENCE HERE WAS A REAL
  // DIVERGENCE (2026-09-12).**
  //
  // `plainKeySet()` — the SIBLING path — has copied `stored.pqKeys` since the
  // day they started travelling. This one, the STORED path, did not: the set
  // came back without them, `pqKeysForAsync()` saw none and generated eleven
  // more, `publishShared()` refused the offer because another process had got
  // there first, and this process went on signing with what it had made.
  // Three workers, three different ML-DSA kids, and a UserInfo response
  // verifiable only against the worker that signed it.
  //
  // It is a GETTER for the reason every other private key on this set is one:
  // the bytes come out of the keystore on demand and are dropped again on the
  // retention timer. **AND IT HAS A SETTER**, which is not symmetry — 
  // `pqKeysForAsync()` assigns `keys.pqKeys = made` when it really does have
  // to generate them (a realm whose store has none yet), and an accessor with
  // no setter makes that a TypeError in strict mode at the end of a two-second
  // key generation.
  // ---------------------------------------------------------------------
  let pqGenerated = null;
  Object.defineProperty(set, 'pqKeys', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      if (pqGenerated) {
        log.debug("Leaving get().");
        return pqGenerated;
      }
      const held = keystore.privateMaterialFor(realmId);
      log.debug("Leaving get().");
      return (held && held.pq && held.pq.length) ? held.pq : undefined;
    },
    set: function (made) {
      log.debug("Entering set().");
      pqGenerated = made;
      log.debug("Leaving set().");
    }
  });
  // WHETHER THIS SET HOLDS A POST-QUANTUM SET, ANSWERED WITHOUT THE GETTER
  // ABOVE (#74): `/admin/caches` must not decrypt to draw a row. Held means
  // generated in this process, or present in the stored blob — which the
  // getter would decrypt on first use. Non-enumerable, so the JWKS builder's
  // spread and the stored form never see it.
  const storedPq = (stored.pqKeys || []).length > 0;
  Object.defineProperty(set, 'pqHeld', {
    enumerable: false, configurable: true,
    value: function () {
      log.debug("Entering pqHeld().");
      log.debug("Leaving pqHeld().");
      return pqGenerated ? 'generated' : (storedPq ? 'stored' : '');
    }
  });
  // ---------------------------------------------------------------------
  // **THE OPENID4VCI REQUEST-ENCRYPTION KEY, PUBLIC HALF RESIDENT AND PRIVATE
  // HALF A GETTER (2026-09-12)** — the curve keys' arrangement exactly, and
  // for their reason: `credential_request_encryption.jwks` is published on
  // every issuer metadata fetch, and that must not cause a decrypt.
  //
  // `vciPublic` is the PUBLIC JWK and nothing else — read out into a local so
  // that no closure below captures `stored.vciRequestEncKey`, which carries
  // the PEM beside it. Absent on a blob written before the key joined the set;
  // `requestEncryptionKeyFor()` backfills that case and assigns through the
  // setter, which is `pqKeys`'s setter and for its reason.
  // ---------------------------------------------------------------------
  const vciPublic = (stored.vciRequestEncKey &&
                     stored.vciRequestEncKey.publicJwk) || null;
  let vciGenerated = null;
  Object.defineProperty(set, 'vciRequestEncKey', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      if (vciGenerated) {
        log.debug("Leaving get().");
        return vciGenerated;
      }
      if (!vciPublic) {
        log.debug("Leaving get().");
        return undefined;
      }
      const entry = { publicJwk: vciPublic };
      Object.defineProperty(entry, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          const held = keystore.privateMaterialFor(realmId);
          if (!held || !held.vci) {
            throw new Error('the "' + realmId + '" realm\'s OpenID4VCI ' +
              'request-encryption key is held encrypted and could not be ' +
              'decrypted; see the keystore errors above.');
          }
          log.debug("Leaving get().");
          return held.vci;
        }
      });
      log.debug("Leaving get().");
      return entry;
    },
    set: function (made) {
      log.debug("Entering set().");
      vciGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // ---------------------------------------------------------------------
  // **THE REFRESH-TOKEN ENCRYPTION KEYS, PUBLIC HALVES RESIDENT AND EVERY
  // PRIVATE PART A GETTER (2026-09-12)** — the request-encryption key's
  // arrangement, with the SECRET treated as private material too, because it
  // opens every refresh token sealed under a symmetric algorithm. Only the
  // public JWKs and the secret's kid are read into locals, so no closure here
  // captures a PEM or the secret bytes.
  // ---------------------------------------------------------------------
  const rtStored = stored.refreshTokenEncKeys || null;
  const rtPublic = rtStored && rtStored.rsa && rtStored.ec
    ? { rsa: rtStored.rsa.publicJwk, ec: rtStored.ec.publicJwk,
        secretKid: rtStored.secretKid }
    : null;
  let rtGenerated = null;
  const rtHeld = function (part) {
    log.debug("Entering rtHeld().");
    const held = keystore.privateMaterialFor(realmId);
    if (!held || !held.rt) {
      throw new Error('the "' + realmId +
        '" realm\'s refresh-token encryption ' +
        part + ' is held encrypted and could not be decrypted; see the ' +
        'keystore errors above.');
    }
    log.debug("Leaving rtHeld().");
    return held.rt;
  };
  Object.defineProperty(set, 'refreshTokenEncKeys', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      if (rtGenerated) {
        log.debug("Leaving get().");
        return rtGenerated;
      }
      if (!rtPublic) {
        log.debug("Leaving get().");
        return undefined;
      }
      const view = { rsa: { publicJwk: rtPublic.rsa },
                     ec: { publicJwk: rtPublic.ec },
                     secretKid: rtPublic.secretKid };
      Object.defineProperty(view.rsa, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          log.debug("Leaving get().");
          return rtHeld('RSA key').rsa.privateKey;
        }
      });
      Object.defineProperty(view.ec, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          log.debug("Leaving get().");
          return rtHeld('EC key').ec.privateKey;
        }
      });
      Object.defineProperty(view, 'secret', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          log.debug("Leaving get().");
          return rtHeld('secret').secret;
        }
      });
      log.debug("Leaving get().");
      return view;
    },
    set: function (made) {
      log.debug("Entering set().");
      rtGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // ---------------------------------------------------------------------
  // **THE REQUEST OBJECT ENCRYPTION KEYS, PUBLIC HALVES RESIDENT AND BOTH
  // PRIVATE KEYS GETTERS (2026-09-13)** — the refresh-token keys' arrangement,
  // and for the reason it matters more here: these public halves are in
  // `/oauth2/jwks`, which every client fetches, and publishing them must not
  // cause a decrypt. Only the two public JWKs are read into locals.
  // ---------------------------------------------------------------------
  const roStored = stored.requestObjectEncKeys || null;
  const roPublic = roStored && roStored.rsa && roStored.ec
    ? { rsa: roStored.rsa.publicJwk, ec: roStored.ec.publicJwk }
    : null;
  let roGenerated = null;
  const roHeld = function (part) {
    log.debug("Entering roHeld().");
    const held = keystore.privateMaterialFor(realmId);
    if (!held || !held.ro) {
      throw new Error('the "' + realmId +
        '" realm\'s request object encryption ' + part + ' is held ' +
        'encrypted and could not be decrypted; see the keystore errors ' +
        'above.');
    }
    log.debug("Leaving roHeld().");
    return held.ro;
  };
  Object.defineProperty(set, 'requestObjectEncKeys', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      if (roGenerated) {
        log.debug("Leaving get().");
        return roGenerated;
      }
      if (!roPublic) {
        log.debug("Leaving get().");
        return undefined;
      }
      const view = { rsa: { publicJwk: roPublic.rsa },
                     ec: { publicJwk: roPublic.ec } };
      Object.defineProperty(view.rsa, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          log.debug("Leaving get().");
          return roHeld('RSA key').rsa.privateKey;
        }
      });
      Object.defineProperty(view.ec, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          log.debug("Leaving get().");
          return roHeld('EC key').ec.privateKey;
        }
      });
      log.debug("Leaving get().");
      return view;
    },
    set: function (made) {
      log.debug("Entering set().");
      roGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // ---------------------------------------------------------------------
  // **THE KEM DECRYPTION KEYS (#82)**, the request object keys' arrangement
  // for a LIST: each public JWK resident, each private JWK a getter over the
  // keystore's timed decryption, found by kid. `/oauth2/jwks` reads the
  // public halves on every fetch, and publishing must not decrypt anything.
  // ---------------------------------------------------------------------
  const kemStored = Array.isArray(stored.kemEncKeys) ? stored.kemEncKeys
    : null;
  let kemGenerated = null;
  Object.defineProperty(set, 'kemEncKeys', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      if (kemGenerated) {
        log.debug("Leaving get().");
        return kemGenerated;
      }
      if (!kemStored || !kemStored.length) {
        log.debug("Leaving get().");
        return undefined;
      }
      const views = kemStored.map(function (one) {
        const view = { alg: one.alg, publicJwk: one.publicJwk };
        Object.defineProperty(view, 'privateJwk', {
          enumerable: true, configurable: true,
          get: function () {
            log.debug("Entering get().");
            const held = keystore.privateMaterialFor(realmId);
            const jwk = held && held.kem &&
                        held.kem.get(one.publicJwk && one.publicJwk.kid);
            if (!jwk) {
              throw new Error('the "' + realmId + '" realm\'s ' + one.alg +
                ' decryption key is held encrypted and could not be ' +
                'decrypted; see the keystore errors above.');
            }
            log.debug("Leaving get().");
            return jwk;
          }
        });
        return view;
      });
      log.debug("Leaving get().");
      return views;
    },
    set: function (made) {
      log.debug("Entering set().");
      kemGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // ---------------------------------------------------------------------
  // **THE BROWSER DEVICE KEYS (#265)**, the request object keys' arrangement:
  // the public halves resident, both private keys getters over the keystore.
  // ---------------------------------------------------------------------
  const bdStored = stored.browserDeviceKeys || null;
  const bdPublic = bdStored && bdStored.sign && bdStored.enc
    ? { sign: bdStored.sign.publicJwk, enc: bdStored.enc.publicJwk }
    : null;
  let bdGenerated = null;
  const bdHeld = function (part) {
    log.debug("Entering bdHeld().");
    const held = keystore.privateMaterialFor(realmId);
    if (!held || !held.bd) {
      throw new Error('the "' + realmId + '" realm\'s browser device ' +
        part + ' is held encrypted and could not be decrypted; see the ' +
        'keystore errors above.');
    }
    log.debug("Leaving bdHeld().");
    return held.bd;
  };
  Object.defineProperty(set, 'browserDeviceKeys', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      if (bdGenerated) {
        log.debug("Leaving get().");
        return bdGenerated;
      }
      if (!bdPublic) {
        log.debug("Leaving get().");
        return undefined;
      }
      const view = { sign: { publicJwk: bdPublic.sign },
                     enc: { publicJwk: bdPublic.enc } };
      Object.defineProperty(view.sign, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          log.debug("Leaving get().");
          return bdHeld('signing key').sign.privateKey;
        }
      });
      Object.defineProperty(view.enc, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering get().");
          log.debug("Leaving get().");
          return bdHeld('encryption key').enc.privateKey;
        }
      });
      log.debug("Leaving get().");
      return view;
    },
    set: function (made) {
      log.debug("Entering set().");
      bdGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // ---------------------------------------------------------------------
  // **THE VC-API KEYS (#598)**, the browser device keys' arrangement: the
  // public halves resident, the three private keys getters over the
  // keystore. A name is read out into the closure, never the stored entry.
  // ---------------------------------------------------------------------
  const vcStored = stored.vcApiKeys || null;
  const vcPublic = vcStored && VC_API_KEY_SPECS.every(function (spec) {
    return vcStored[spec.name] && vcStored[spec.name].publicJwk;
  }) ? VC_API_KEY_SPECS.reduce(function (out, spec) {
      out[spec.name] = vcStored[spec.name].publicJwk;
      return out;
    }, {}) : null;
  let vcGenerated = null;
  const vcHeld = function (name) {
    log.debug("Entering vcHeld().");
    const held = keystore.privateMaterialFor(realmId);
    if (!held || !held.vc || !held.vc[name]) {
      throw new Error('the "' + realmId + '" realm\'s VC-API ' + name +
        ' key is held encrypted and could not be decrypted; see the ' +
        'keystore errors above.');
    }
    log.debug("Leaving vcHeld().");
    return held.vc[name];
  };
  Object.defineProperty(set, 'vcApiKeys', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      if (vcGenerated) {
        log.debug("Leaving get().");
        return vcGenerated;
      }
      if (!vcPublic) {
        log.debug("Leaving get().");
        return undefined;
      }
      const view = {};
      VC_API_KEY_SPECS.forEach(function (spec) {
        const name = spec.name;
        view[name] = { publicJwk: vcPublic[name] };
        Object.defineProperty(view[name], 'privateKey', {
          enumerable: true, configurable: true,
          get: function () {
            log.debug("Entering get().");
            log.debug("Leaving get().");
            return vcHeld(name).privateKey;
          }
        });
      });
      log.debug("Leaving get().");
      return view;
    },
    set: function (made) {
      log.debug("Entering set().");
      vcGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // ---------------------------------------------------------------------
  // **THE XML SIGNING KEY AND THE KEY GENERATIONS (2026-09-22, #42)**, the
  // arrangement above: public halves resident, every private part a getter
  // over the keystore. Only the XML key's CERTIFICATE is passed on — never
  // `stored.xmlKey` itself, which carries the PEM beside it. The XML key has
  // a setter for `xmlKeyFor()`'s backfill, as the members above do.
  // ---------------------------------------------------------------------
  const xmlPublic = stored.xmlKey && stored.xmlKey.certB64
    ? { certPem: stored.xmlKey.certPem, certB64: stored.xmlKey.certB64 }
    : null;
  const xmlStoredView = xmlKeyView(realmId, xmlPublic, function () {
    log.debug("Entering the XML key's private door.");
    const held = keystore.privateMaterialFor(realmId);
    log.debug("Leaving the XML key's private door.");
    return held && held.xml;
  });
  let xmlGenerated = null;
  Object.defineProperty(set, 'xmlKey', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return xmlGenerated || xmlStoredView || undefined;
    },
    set: function (made) {
      log.debug("Entering set().");
      xmlGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // THE BBS KEY (2026-09-22, #49 P5): its public half resident, its secret
  // half the keystore's door, and a setter for bbsKeyPair()'s backfill.
  // **THE BLOB HOLDS BASE64, SO IT IS DECODED (2026-09-22, #161).** This read
  // was `Uint8Array.from(stored.bbsKey.publicKey)`, and `keystore.js`'s
  // serialiseBbsKey() writes the public half as a base64 STRING — and
  // `Uint8Array.from` over a string maps each CHARACTER through Number(),
  // which is NaN for every base64 character and lands as 0. So a realm whose
  // keys persist got a public half of ZEROS the length of the string, against
  // a secret half that `privateMaterialFor()` decodes correctly: a mismatched
  // pair, silently. Every ldp_vc credential then failed the issuer's own
  // self-check (`oid4vc/vc_issuer.ts`), which is why `vc_did` and the two
  // ldp_vc jobs failed in the single-node and cluster modes and passed in
  // memory mode, where the key is generated in the process and never read
  // back through this path. It also GREW on each round trip — 96 real bytes,
  // then 128 zeros, then 172 — because the zeros were re-encoded.
  //
  // `Buffer.from(x, 'base64')` IGNORES the encoding when `x` is a typed array
  // and copies it, so this is right for both shapes: the stored string, and a
  // blob that already carries bytes.
  const bbsPublic = stored.bbsKey && stored.bbsKey.publicKey
    ? Uint8Array.from(Buffer.from(stored.bbsKey.publicKey, 'base64')) : null;
  let bbsGenerated = null;
  const bbsStoredView = bbsPublic ? Object.defineProperty(
    { publicKey: bbsPublic }, 'secretKey', {
      enumerable: true, configurable: true,
      get: function () {
        log.debug("Entering the BBS key's private door.");
        const held = keystore.privateMaterialFor(realmId);
        if (!held || !held.bbs) {
          throw new Error('the "' + realmId + '" realm\'s BBS key is held ' +
                          'encrypted and could not be decrypted; see the ' +
                          'keystore errors above.');
        }
        log.debug("Leaving the BBS key's private door.");
        return held.bbs.secretKey;
      }
    }) : null;
  Object.defineProperty(set, 'bbsKey', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return bbsGenerated || bbsStoredView || undefined;
    },
    set: function (made) {
      log.debug("Entering set().");
      bbsGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  // THE SIGNER GROUPS (2026-09-26, #68): each member's public half resident,
  // its private half through the keystore's door by kid — the `extraKeys`
  // arrangement above — and a setter for signerGroupsForAsync()'s backfill,
  // the `bbsKey` arrangement.
  // The members built from public rows — the stored blob's at construction,
  // or, when it had none, the keystore's (store or sibling) the first time a
  // read finds them there. A request worker whose set was built BEFORE
  // another process made the groups must still see them: the single-node
  // run of tests/protocol/sts_signer_groups.js found the JWKS it served
  // without them for good when this was read once, at construction.
  const groupsFrom = function (rows) {
    log.debug("Entering groupsFrom().");
    log.debug("Leaving groupsFrom().");
    return rows.map(function (one) {
      const kid = one.publicJwk && one.publicJwk.kid;
      const entry = { group: one.group, slot: one.slot, alg: one.alg,
                      kind: one.kind, pairedSlot: one.pairedSlot || null,
                      publicJwk: one.publicJwk };
      Object.defineProperty(entry, 'privateKey', {
        enumerable: true, configurable: true,
        get: function () {
          log.debug("Entering a signer group key's private door.");
          const held = keystore.privateMaterialFor(realmId);
          if (!held || !held.groups || !held.groups.has(kid)) {
            throw new Error('the "' + realmId + '" realm\'s ' + one.slot +
              ' signing key is held encrypted and could not be ' +
              'decrypted; see the keystore errors above.');
          }
          log.debug("Leaving a signer group key's private door.");
          return held.groups.get(kid);
        }
      });
      return entry;
    });
  };
  let groupsStored = (stored.signerGroups || []).length
    ? groupsFrom(stored.signerGroups) : null;
  let groupsGenerated = null;
  Object.defineProperty(set, 'signerGroups', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      // Only a realm in the model asks the keystore: every other realm's
      // reads — the JWKS, every self-verification — stay free.
      if (!groupsGenerated && !groupsStored &&
          realms.run(realms.get(realmId), function () {
            return signerGroups.hybridGroupsOn();
          })) {
        const rows = keystore.signerGroupsHeldFor(realmId);
        groupsStored = rows ? groupsFrom(rows) : null;
      }
      log.debug("Leaving get().");
      return groupsGenerated || groupsStored || undefined;
    },
    set: function (made) {
      log.debug("Entering set().");
      groupsGenerated = made || null;
      log.debug("Leaving set().");
    }
  });
  set.generations = generationsView(realmId, stored.generations, function () {
    log.debug("Entering the standby keys' private door.");
    log.debug("Leaving the standby keys' private door.");
    return keystore.privateMaterialFor(realmId);
  });
  certifiedView(set, realmId, stored);
  log.debug("Leaving lazyKeySet(). " + set.extraKeys.length + " curve key(s).");
  return set;
}

// THE OTHER HALF OF keystore.adoptShared(): when another process's keys win,
// the set this one built has to be dropped so the next read rebuilds from the
// blob that won. Registered here because this file owns the cache.
keystore.onAdopt(function (realmId) {
  const held = stsKeysFor.existing();
  if (held && typeof held.delete === 'function') {
    held.delete(String(realmId || ''));
  }
});

// ---------------------------------------------------------------------------
// ONE SIGNING KEY PER TRUST REALM, AND `STS` IS A VIEW ONTO THE CURRENT ONE.
//
// A realm that shared the process's key would not be a trust realm. The whole
// claim a realm makes is that a token it issued is ITS token — so a verifier
// that fetched realm `acme`'s JWKS and is handed a token minted in the default
// realm must find that the signature does not verify. Two realms on one key
// would make every realm's tokens interchangeable, which is the one property
// somebody defining a second realm is trying not to have.
//
// LAZY, per realm: `makeStsKeys()` generates a 2048-bit RSA key, which is a
// tenth of a second, and a realm that has issued nothing has not paid for one.
// The default realm's is made on the first read, which is during module load
// here — so a service with no realms does exactly what it did before, at
// exactly the same moment.
//
// A PROXY rather than a function (`STS`, below), and the reason is the call
// sites again: eight modules destructure `const { STS } = require('./helpers')`
// and then read `STS.kid`, `STS.certPem`, `STS.privateKey`. A function would
// have been `stsKeys().kid` at every one of them; the proxy leaves all eight
// untouched and correct. What it forwards is a property READ — there is
// nothing here that writes to STS after this file has finished, and the one
// thing that used to (`STS.privateKey = …`) is now part of what the factory
// returns.
// ---------------------------------------------------------------------------
// Described to `/admin/caches` (#74, rule 3ap): a row is a realm and its
// RSA key's kid, never the key. A hit is a read that found the realm's set
// already built; a miss builds it (or reads it out of the key store).
const stsKeysCount = cacheRegistry.register({
  name: 'keys.signing-sets',
  title: 'Signing key sets',
  description: 'Each trust realm\'s signing keys (RSA, EC, and the ' +
    'post-quantum set once asked for), built or read from the key store on ' +
    'first use and held for every signature after it.',
  owner: 'common/helpers.js',
  scope: 'realm',
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one key set per realm, dropped with the realm or ' +
    'replaced when its keys are rotated or adopted.',
  lifetime: function () {
    return 'No expiry: dropped when the realm is removed, its keys are ' +
      'rotated, or another process\'s stored keys are adopted. One entry ' +
      'per realm that has signed.';
  },
  entries: function () {
    const out = [];
    stsKeysFor.existing().forEach(function (keys, id) {
      out.push({ realm: id || 'default',
                 // `kid` only: `pqKeys` and the private halves are GETTERS
                 // that decrypt in product mode, and a page must not.
                 key: String((keys && keys.kid) || '(no kid)'),
                 validUntil: null, basis: 'until rotated or adopted' });
    });
    return out;
  }
});

// The post-quantum half of each set, described separately because it is
// made separately — on the first use that needs it, not with the set (#74).
// Read through `pqHeld()` or a plain data property, never through the
// decrypting getter. A hit is a use that found the realm's set already made.
function pqStateOf(keys) {
  log.debug("Entering pqStateOf().");
  if (!keys) {
    log.debug("Leaving pqStateOf(). No set.");
    return '';
  }
  if (typeof keys.pqHeld === 'function') {
    log.debug("Leaving pqStateOf(). A stored set.");
    return keys.pqHeld();
  }
  const d = Object.getOwnPropertyDescriptor(keys, 'pqKeys');
  log.debug("Leaving pqStateOf().");
  return d && 'value' in d && d.value && d.value.length ? 'generated' : '';
}

const pqKeysCount = cacheRegistry.register({
  name: 'keys.post-quantum-sets',
  title: 'Post-quantum key sets',
  description: 'Each realm\'s ML-DSA and SLH-DSA keys, generated (or read ' +
    'from the stored set) the first time something needs them, and held ' +
    'with the realm\'s key set after that.',
  owner: 'common/helpers.js',
  scope: 'realm',
  maxEntries: function () {
    return 1;
  },
  bound: 'Structural: one post-quantum set per realm, held with the ' +
    'realm\'s key set.',
  lifetime: function () {
    return 'As for the realm\'s key set: no expiry, dropped when the realm ' +
      'is removed or its keys are replaced.';
  },
  entries: function () {
    const out = [];
    stsKeysFor.existing().forEach(function (keys, id) {
      const state = pqStateOf(keys);
      if (!state) {
        return;
      }
      out.push({ realm: id || 'default',
                 key: 'post-quantum set (' + state + ')',
                 validUntil: null, basis: 'until rotated or adopted' });
    });
    return out;
  }
});

/**
 * Returns a realm's signing key set, restored from the keystore where one is
 * stored and generated otherwise; the ambient realm's when called with no
 * realm. `stsKeysFor.of(id)` reads a named realm's.
 */
const stsKeysFor = realms.keyed(function (realm) {
  // ---------------------------------------------------------------------
  // THE STORED KEYS FIRST, WHERE THERE ARE ANY (2026-09-06).
  //
  // **DEVELOPMENT MODE NEVER GETS HERE WITH ANYTHING**: `keystore.persists()`
  // is false, `storedFor()` answers null, and this factory generates exactly as
  // it always did. That is not a fallback — it is the mode, and a key
  // regenerated per start is what makes two instances of this mock impossible
  // to confuse.
  //
  // In product mode the material was READ in `keystore.start()`, before the
  // listener bound, so this is a synchronous lookup — which it has to be,
  // because this factory is reached through a PROXY on a property read and
  // cannot await anything. See keystore.js's header for how the asynchronous
  // half is kept out of here.
  //
  // **READ, NOT HELD DECRYPTED.** Since 2026-09-06 what that call returns is
  // decrypted on demand and dropped again, so this line costs one decrypt and
  // the set built from it below keeps only the public half. `lazyKeySet()`
  // above is the whole of it.
  //
  // A realm with nothing stored — a realm created at runtime, or the first
  // start of a product deployment — falls through, generates, and is written
  // back by `remember()` below.
  // ---------------------------------------------------------------------
  // A set `prepareKeySet()` generated off the event loop for this realm, TAKEN
  // here whichever branch below answers — a set that is not used is private
  // key material nobody will ever sign with, and it is not kept.
  const prepared = takePrepared(realm.id);
  const stored = keystore.storedFor(realm.id);
  if (stored) {
    const restored = lazyKeySet(realm.id, stored);
    // A post-quantum set written down before its keys were issued from the
    // realm's JOSE Issuing CA (2026-09-13) has no certificates in the register
    // and nothing else would ever give it any — so a restore asks. It is a
    // no-op for a set that is already certified, which is every restore after
    // the first: `certifyPqKeys()` compares the key and the issuer and leaves
    // both alone. The public halves only, as always.
    if ((stored.pqKeys || []).length) {
      certifyPqLater(realm.id, stored.pqKeys);
    }
    log.info('A signing key was RESTORED for the "' + realm.id + '" realm: ' +
             'kid=' + restored.kid + '. It was generated on ' +
             new Date(restored.createdAt || 0).toISOString() + ' and read ' +
             'back from the persistence store, so every token issued under ' +
             'it still verifies. ' + keystore.retentionSentence() + '.');
    return restored;
  }
  // ---------------------------------------------------------------------
  // AND THEN WHAT A SIBLING PROCESS ALREADY GENERATED (2026-09-07).
  //
  // Nothing is stored — this is development mode, or a realm made at runtime —
  // but this process may not be the only one running the stack. When
  // `workers.requestCount` is set, the front process and every request worker
  // load this file, and each one generated a realm's keys on its own first
  // read of them (a realm watcher did it the moment a realm appeared, until
  // 2026-08-30 — see below warmPqKeys()): four processes, four independently
  // generated key sets,
  // four different `kid`s advertised from one port. A token minted by one
  // worker then failed to verify at another, which is most of what a dispatched
  // run measured as broken.
  //
  // `keystore.sharedFor()` is the answer to "has a sibling already done this".
  //
  // **IT IS ASKED IN PRODUCT MODE TOO SINCE 2026-09-09, AND THE ORDER OF THESE
  // THREE LOOKUPS IS NOW LOAD-BEARING.** It used to answer null whenever the
  // keystore persisted, on the argument that a store IS the channel — true on
  // every start except the one where the store is empty, which is the first
  // start of every product deployment. Four processes then generated four key
  // sets and each kept its own: `/oauth2/jwks` answered differently per worker
  // and tokens did not verify across them. `keystore.js`'s `sharedFor()`
  // carries the measurement.
  //
  // So: STORED first, then a SIBLING'S, then generate. The stored set still
  // wins wherever there is one, which is what keeps `remember()` reachable —
  // the regression that early return was written for was this map being
  // consulted BEFORE the store. Do not reorder them.
  // ---------------------------------------------------------------------
  const fromSibling = keystore.sharedFor(realm.id);
  if (fromSibling) {
    const adopted = plainKeySet(realm.id, fromSibling);
    log.info('The "' + realm.id + '" realm\'s signing keys came from another ' +
             'process in this service: kid=' + adopted.kid + '. Every ' +
             'process here presents one key set, exactly as they all present ' +
             'one TLS certificate.');
    // AND WRITTEN DOWN, WHERE THIS SERVICE PERSISTS. A no-op in development.
    // The process that GENERATED this set has already called `remember()`, so
    // this is usually a second write of identical bytes — and it is here for
    // the case where that write failed or had not landed: without it, a start
    // in which every worker adopted one worker's keys could end with nothing
    // in `sts_keys` at all, and the next restart would generate a new set and
    // invalidate everything issued under this one. A duplicate write is much
    // the cheaper side of that trade.
    keystore.remember(realm.id, adopted);
    return adopted;
  }
  // IN THE REALM THE SET IS FOR, which `.of(id)` from a watcher or a sweep is
  // not ambient in: `makeStsKeys()` reads `oid4vci.requestEncryptionKeyBits`,
  // and a realm carrying that setting must get the size it asked for rather
  // than whichever realm happened to be current when its keys were made.
  // **WITH THE RSA PAIRS `prepareKeySet()` MADE, WHERE IT MADE THEM**
  // (2026-09-14, #46): four RSA generations are ~400ms of this thread per
  // realm, and a list of realms this process held no keys for built them back
  // to back — past `cluster.nodeTtlMs`, so the node lost its membership and
  // exited. The ORDER above is untouched: a stored set and a sibling's still
  // win.
  const keys = realms.run(realm, function () {
    return makeStsKeys(prepared);
  });
  keys.createdAt = Date.now();
  // ---------------------------------------------------------------------
  // THE SAME PRIVATE KEY AS AN ALREADY-PARSED `KeyObject`, and it is here for
  // speed rather than for tidiness.
  //
  // `jwt.sign(payload, pem, ...)` hands node a PEM STRING, and node has to turn
  // that string into a key before it can sign with it — every single time. That
  // parse is not a rounding error: under load it measured 21% of this service's
  // non-idle CPU, against 48% for the RSA signature it was preparing for, so
  // roughly a third of the cost of issuing a token was re-reading a key that
  // had not changed since startup. Parsing it once here took one signature from
  // 1.08ms to 0.48ms and rather more than doubled the token endpoint's
  // throughput.
  //
  // It lives ON the key set rather than beside it because every module that
  // signs already destructures `STS` from this file, so the eight call sites
  // needed nothing new imported. `privateKeyPem` is still what the XML
  // signer reads (made at each read since #2361, below) — `crypto.js`'s
  // `signXml()` hands a PEM to `xmldsig.js` (it was three xml-crypto
  // signers when this was written) — so nothing that read it before
  // had to change.
  //
  // It is derived rather than stored: there is exactly one private key per
  // realm and this is the same one, so the two cannot drift apart.
  // ---------------------------------------------------------------------
  keys.privateKey = stsCrypto.privateKeyFrom(keys.privateKeyPem);
  // **AND THE TEXT IS NOT KEPT (#2361, ASVS 11.7.2)**: from here
  // `privateKeyPem` is made from that KeyObject at each read
  // (`keystore.pemOnRead()`), so the XML signer still gets its PEM.
  keystore.pemOnRead(keys, keys.privateKeyPem);
  keys.realm = realm.id;
  // **AND THE CERTIFICATE VIEW, WHICH THIS PATH NEEDS MOST.** The two branches
  // above build their sets through `lazyKeySet()` and `plainKeySet()` and get
  // it there; this one is the DEVELOPMENT-MODE path and therefore the default,
  // so a set returned raw here would be the one most deployments actually use
  // — publishing the self-signed certificate for ever while the hierarchy sat
  // beside it, certified and unread. The self-signed pair is SNAPSHOT first,
  // because the getters fall back to it and reading it off the object they are
  // being defined on would recurse.
  certifiedView(keys, realm.id,
                { certPem: keys.certPem, certB64: keys.certB64 });
  // The XML signing key's view, over the pair makeStsKeys() just made. The
  // next key of every unit this set already holds is minted by
  // `certifyLater()` once the certificates are asked for (#1392), in every
  // mode: a relying party must be able to fetch current and next before the
  // hourly job, which does not run in development.
  keys.xmlKey = xmlKeyView(realm.id, keys.xmlKey, null);
  keys.generations = null;
  // ---------------------------------------------------------------------
  // AND CERTIFY IT UNDER THIS REALM'S OWN ISSUING CAs — ASYNCHRONOUSLY, AND
  // DELIBERATELY NOT AWAITED (2026-09-11).
  //
  // This is a PROPERTY READ, so there is nothing here that can await eight
  // signatures. It is the same shape as the `keystore.remember()` call below
  // it and for the same reason: the work is scheduled, a failure is logged
  // loudly by the module that does it, and nothing is thrown out of whichever
  // request happened to be the first to touch this realm.
  //
  // **NOTHING WAITS ON IT, WHICH IS WHAT MAKES IT SAFE.** The `kid` is already
  // final — it names the key and not the certificate, see `certifiedView()` —
  // and until the certificates land this key set publishes the self-signed
  // certificate it was born with, which is what this service published for its
  // whole life until today. The default realm never takes this path at all:
  // `pki.start()` certifies it before the listener binds.
  // ---------------------------------------------------------------------
  certifyLater(realm.id, keys);
  log.info('A signing key was generated for the "' + realm.id +
           '" realm: kid=' +
           keys.kid + '.');
  // WRITE IT DOWN, where the keystore is in use. A no-op in development mode.
  // The write is asynchronous and deliberately not awaited — this is a property
  // read — so a failure is logged loudly by keystore.js rather than thrown out
  // of whichever request happened to be first.
  keystore.remember(realm.id, keys);
  // AND OFFERED TO EVERY OTHER PROCESS IN THIS SERVICE, which is the other half
  // of the sharedFor() lookup above. In a service with no request pool there is
  // no publisher and this records the set locally and returns. See the SHARED
  // KEY MATERIAL block above keystore.js's sharedFor().
  keystore.publishShared(realm.id, keys);
  // ---------------------------------------------------------------------
  // AND WHERE IT WAS WRITTEN DOWN, HAND BACK THE LAZY VIEW OF IT RATHER THAN
  // THE RESIDENT ONE (2026-09-06).
  //
  // Without this line the FIRST realm to generate its keys — a runtime realm,
  // or the first start of a product deployment — would keep them decrypted for
  // the life of the process while every realm restored on a later start held
  // ciphertext. One realm out of N behaving differently is the shape of bug
  // that survives a test suite, because the suite mostly exercises the restored
  // path and the difference is invisible from every endpoint.
  //
  // In DEVELOPMENT `remember()` is a no-op, `storedFor()` answers null, and the
  // generated set is returned exactly as it always was.
  // ---------------------------------------------------------------------
  const written = keystore.storedFor(realm.id);
  return written ? lazyKeySet(realm.id, written) : keys;
}, function (hit) {
  if (hit) {
    stsKeysCount.hit();
  } else {
    stsKeysCount.miss();
  }
});

// ---------------------------------------------------------------------------
// A REALM'S KEY SET, MADE OFF THE EVENT LOOP BEFORE ANYTHING READS IT
// (2026-09-14, #46 — the fail-stop under ordinary admin load).
//
// `stsKeysFor` is a factory behind a PROPERTY READ, so it cannot await, and a
// realm this process holds no keys for is generated inside whichever read
// touches it first: four 2048-bit RSA generations and a certificate, measured
// at ~470ms of a stopped process in development mode and ~1.2s on a loaded
// product node. One realm at a time that is a slow request. **A LIST of realms
// is not one at a time**: `GET /admin-api/realms` shows every realm's `kid`, a
// realm created on another node is one this node holds no keys for, and a
// burst of twenty creations followed by one list stopped a node's event loop
// for longer than `cluster.nodeTtlMs`. Its heartbeat could not run, its
// membership row expired by the database's clock, and its next write was
// fenced — `STS-CLUSTER-0011`, the node exited. Measured in process with
// thirteen realms: one 7.7s stall; `settleSigningKeys()` had the same loop at
// a cold start.
//
// **SO THE EXPENSIVE HALF IS GENERATED HERE, IN NODE'S THREAD POOL**
// (`crypto.generateKeyPair`, which runs in libuv's threads and never on this
// one), and handed to the factory through `prepared`, which assembles the set
// with the same `makeStsKeys()` a synchronous read uses. What is left on the
// thread — six curve keys, a certificate signature, four JWK exports — is tens
// of milliseconds, and `prepareKeySets()` yields between realms.
//
// **NODE'S OWN ASYNCHRONOUS DOOR**: an RSA or EC generation is node's
// OpenSSL, and `generateKeyPair()` runs it on libuv's thread pool with no IPC
// round trip and no forked child — the same door the post-quantum keys have
// used since #363 (`common/pq_native.js`).
//
// **THE FACTORY'S ORDER IS NOT CHANGED**: stored, then a sibling's, then
// generated — and `prepared` is only ever the third. A set prepared here while
// another process's set arrived is dropped unused, which is the arbitration
// every other door already follows. Where there is nothing to prepare — held
// already, stored, or offered by a sibling — this does nothing.
//
// Callers: the realm middleware in `app.js` (the realm a request is in), the
// realm list and drill-down on `/admin/realms` and `GET /admin-api/realms`, and
// `service_state.js`'s cold-start settle. A read that reaches the factory by
// another road — an LDAP bind, a KDC exchange, a background sweep — still
// generates synchronously, one realm, as it always did.
// ---------------------------------------------------------------------------
const preparedSets = new Map();
const preparing = new Map();

function takePrepared(realmId) {
  log.debug("Entering takePrepared().");
  const id = String(realmId || '');
  const made = preparedSets.get(id) || null;
  preparedSets.delete(id);
  log.debug("Leaving takePrepared(). " + (made ? "Prepared." : "None."));
  return made;
}

// The id a key set is cached under, and the realm the factory would make it
// for, the way `realms.keyed()`'s `.of()` resolves them.
function realmForKeys(realmId) {
  log.debug("Entering realmForKeys().");
  const realm = realms.get(realmId) || realms.DEFAULT_REALM;
  log.debug("Leaving realmForKeys().");
  return realm;
}

// Whether a read of this realm's keys would GENERATE — the question
// `prepareKeySet()` asks before spending a thread on it. Cheap: a map lookup,
// the keystore's in-memory material, the sibling channel's blob.
function keySetNeedsMaking(realmId) {
  log.debug("Entering keySetNeedsMaking().");
  const held = stsKeysFor.existing();
  if (held && held.has(realmId)) {
    log.debug("Leaving keySetNeedsMaking(). Held.");
    return false;
  }
  const realm = realmForKeys(realmId);
  if (keystore.sharedBlobFor(realm.id) || keystore.storedFor(realm.id)) {
    log.debug("Leaving keySetNeedsMaking(). Stored or shared.");
    return false;
  }
  log.debug("Leaving keySetNeedsMaking(). Would generate.");
  return true;
}

// ---------------------------------------------------------------------------
// A REALM'S HSM KEYS, FOUND OFF THE EVENT LOOP BEFORE A HANDLER READS ITS SET
// (#1955 P8 follow-up). The keystore's start resolves every realm it held
// then; a realm whose stored set this thread first meets later — created on
// another node, adopted since — has its references resolved here, through
// the token's control thread (`stsCrypto.resolveHsmKeysAsync()`), once per
// realm per thread. The request middleware is the road (`app.js`). A
// reference adopted after that — a rotation another node made — is resolved
// in place at its first use, once.
// ---------------------------------------------------------------------------
const hsmResolvedRealms = new Set();

// A promise that settles once the realm's stored HSM keys are held, or null
// when there is nothing to find (or it was done). Never rejects.
function hsmKeysAhead(realmId) {
  log.debug("Entering hsmKeysAhead().");
  if (hsmResolvedRealms.has(realmId) ||
      !String(config.value('keys.signingKeyToken') || '').trim()) {
    log.debug("Leaving hsmKeysAhead(). Nothing to do.");
    return null;
  }
  const realm = realmForKeys(realmId);
  const stored = keystore.storedFor(realm.id);
  if (!stored) {
    // Asked again next time: a set may be stored for it later.
    log.debug("Leaving hsmKeysAhead(). Nothing stored.");
    return null;
  }
  hsmResolvedRealms.add(realmId);
  const refs = stsCrypto.hsmRefsIn(stored);
  if (!refs.length) {
    log.debug("Leaving hsmKeysAhead(). No HSM key.");
    return null;
  }
  log.debug("Leaving hsmKeysAhead(). " + refs.length + " reference(s).");
  return stsCrypto.resolveHsmKeysAsync(refs).then(function () {
    return undefined;
  });
}

// On libuv's thread pool, through `crypto.js`'s generateKeyPairAsync() (#453).
function generateRsaPairAsync(bits, asPem) {
  log.debug("Entering generateRsaPairAsync(). bits=" + bits);
  const options = { modulusLength: bits };
  if (asPem) {
    options.privateKeyEncoding = { type: 'pkcs1', format: 'pem' };
    options.publicKeyEncoding = { type: 'pkcs1', format: 'pem' };
  }
  log.debug("Leaving generateRsaPairAsync().");
  return stsCrypto.generateKeyPairAsync('rsa', options);
}

// Resolves once the realm's key set is held by this process (or there was
// nothing to prepare). Never rejects: a failure is logged and the read that
// follows generates synchronously, which is what it did before this existed.
/**
 * Makes a realm's key set in the background where it does not exist yet, so the
 * read that follows does not generate synchronously. Never rejects.
 *
 * Where the set was made here, the promise also waits — bounded by
 * `CERTIFICATE_WAIT_MS` — for its certification, so the request that follows
 * signs with a certified key; `options.awaitCertificate` false skips that,
 * for a caller that reads the set and signs nothing.
 *
 * @param realmId - the realm
 * @param options - optionally `{ awaitCertificate }`, true unless false
 * @returns a promise resolving once the set is held (false when there was
 * nothing to prepare)
 */
function prepareKeySet(realmId, options) {
  log.debug("Entering prepareKeySet(). realm=" + realmId);
  const id = String(realmId || '');
  const ahead = hsmKeysAhead(id);
  if (ahead) {
    log.debug("Leaving prepareKeySet(). Its HSM keys are found first.");
    return ahead.then(function () {
      return prepareKeySet(realmId, options);
    });
  }
  const awaitCertificate = !(options && options.awaitCertificate === false);
  if (!keySetNeedsMaking(id)) {
    // HELD — BUT PERHAPS NOT YET CERTIFIED (2026-11-17): a set a read made
    // a moment ago, by whatever road, whose certification `certifyLater()`
    // has in flight. A request signing now would carry no `x5c` or `x5u`
    // where the next one does; see that function's header.
    if (awaitCertificate && certifying.size) {
      log.debug("Leaving prepareKeySet(). Held; any certification in " +
                "flight is awaited.");
      return thenCertified(id, Promise.resolve(false));
    }
    log.debug("Leaving prepareKeySet(). Nothing to make.");
    return Promise.resolve(false);
  }
  if (preparing.has(id)) {
    log.debug("Leaving prepareKeySet(). Already under way.");
    return awaitCertificate ? thenCertified(id, preparing.get(id))
                            : preparing.get(id);
  }
  const realm = realmForKeys(id);
  const started = Date.now();
  // The sizes are read IN THE REALM, synchronously, before anything is
  // awaited — `makeStsKeys()` reads the same three settings the same way.
  // THE HSM, where the realm keeps its signing keys there (#1955 P8): its
  // RS256 key, XML key and curve keys are made in the token, off the event
  // loop, instead of the two software RSA pairs. Asked in the realm; a
  // refusal is the same warning a failed generation gives, and the read
  // that follows refuses again with its code.
  let hsm = null;
  try {
    hsm = realms.run(realm, hsmSigning);
  } catch (e) {
    log.debug("Caught in prepareKeySet(): " + ((e && e.message) || e));
    log.warn(errorCodes.tag(errorCodes.codeOf(e) || 'STS-KEYS-0206') +
             'helpers: ' + ((e && e.message) || e));
    log.debug("Leaving prepareKeySet(). The HSM was refused.");
    return Promise.resolve(false);
  }
  const bits = realms.run(realm, function () {
    return {
      signing: require('./mode').defaultRsaBits(),
      vci: rsaBitsFor('oid4vci.requestEncryptionKeyBits'),
      refresh: rsaBitsFor('oauth2.refreshTokenEncryptionKeyBits'),
      requestObject: rsaBitsFor('oauth2.requestObjectEncryptionKeyBits'),
      refreshCurve: REFRESH_TOKEN_CURVES[String(config.value(
        'oauth2.refreshTokenEncryptionCurve'))] ||
        REFRESH_TOKEN_CURVES['P-384'],
      requestObjectCurve: REFRESH_TOKEN_CURVES[String(config.value(
        'oauth2.requestObjectEncryptionCurve'))] ||
        REFRESH_TOKEN_CURVES['P-384']
    };
  });
  const ecPair = function (curve) {
    return stsCrypto.generateKeyPairAsync('ec', { namedCurve: curve });
  };
  const inRealm = function (fn) {
    return realms.run(realm, fn);
  };
  const work = Promise.all([
    hsm ? inRealm(function () {
      return hsmRsaKeyAsync(hsm, 'jose');
    }).then(function (ref) {
      // Its certificate too, signed off the loop (#1955 P8 follow-up).
      return inRealm(function () {
        return makeRsaSigningKeyAsync('jose', ref);
      }).then(function (cert) {
        return { privateKey: ref, cert: cert };
      });
    }) : generateRsaPairAsync(bits.signing, true),
    generateRsaPairAsync(bits.vci),
    generateRsaPairAsync(bits.refresh),
    generateRsaPairAsync(bits.requestObject),
    // The XML signing key (#42, D2), a fifth pair.
    hsm ? inRealm(function () {
      return hsmRsaKeyAsync(hsm, 'xml');
    }).then(function (ref) {
      return inRealm(function () {
        return makeRsaSigningKeyAsync('xml', ref);
      }).then(function (cert) {
        return { privateKey: ref, cert: cert };
      });
    }) : generateRsaPairAsync(bits.signing, true),
    // And every curve pair (#3251): no key pair of a prepared set is made on
    // the event loop, in software or in the HSM.
    Promise.all(CURVE_KEY_SPECS.map(function (spec) {
      return inRealm(function () {
        return curvePairForAsync(spec, hsm);
      });
    })),
    ecPair(bits.refreshCurve),
    ecPair(bits.requestObjectCurve),
    Promise.all([ecPair('prime256v1'), ecPair('prime256v1')]),
    Promise.all(VC_API_KEY_SPECS.map(function (spec) {
      return stsCrypto.generateKeyPairAsync(spec.gen[0], spec.gen[1]);
    }))
  ]).then(function (pairs) {
    // Somebody may have made or adopted the set while the threads worked; the
    // factory's order decides, and a prepared set it does not use is dropped.
    // (A prepared HSM key that is dropped stays in the token, unreferenced:
    // listed by its sts-<realm>- label for an operator to delete.)
    if (keySetNeedsMaking(id)) {
      preparedSets.set(realm.id, { signingPem: pairs[0].privateKey,
                                   signingCert: pairs[0].cert,
                                   vci: pairs[1], refresh: pairs[2],
                                   requestObject: pairs[3],
                                   xmlPem: pairs[4].privateKey,
                                   xmlCert: pairs[4].cert,
                                   curvePairs: pairs[5],
                                   refreshEc: pairs[6],
                                   requestObjectEc: pairs[7],
                                   browserDevice: pairs[8],
                                   vcApi: pairs[9] });
      stsKeysFor.of(id);
      preparedSets.delete(realm.id);
    }
    log.debug('prepareKeySet(): the "' + realm.id + '" realm\'s key set was ' +
              'generated off the event loop in ' + (Date.now() - started) +
              'ms.');
    return true;
  }).catch(function (e) {
    log.debug("Caught in prepareKeySet(): " + ((e && e.message) || e));
    preparedSets.delete(realm.id);
    log.warn(errorCodes.tag('STS-CORE-0092') + 'helpers: the "' + realm.id +
             '" realm\'s key set could not be generated off the event loop (' +
             ((e && e.message) || e) + '); the first read of it generates ' +
             'it on the loop instead.');
    return false;
  }).then(function (made) {
    preparing.delete(id);
    return made;
  });
  preparing.set(id, work);
  log.debug("Leaving prepareKeySet(). Generating.");
  return awaitCertificate ? thenCertified(id, work) : work;
}

// THE FIRST SIGNER IN A NEW REALM NEED NOT BE A REQUEST TO IT (#3251). The
// create of a product realm gives its administrator a password, and the Shared
// Signals event of that is signed in the new realm by a request to another
// one, whose key set the middleware had prepared instead. So a signer that can
// wait asks here first. Null where the ambient realm's keys are held or have
// only to be read. A hot path, asked for each signature: a map lookup, and no
// Entering/Leaving pair, which would drown the log.
function keySetInTheMaking() {
  const id = realms.currentId();
  const held = stsKeysFor.existing();
  if ((held && held.has(id)) || !keySetNeedsMaking(id)) {
    return null;
  }
  return prepareKeySet(id).then(function (made) {
    // A set that could not be prepared is made by the read, as it was.
    if (made === false) {
      stsKeysFor.of(id);
    }
  });
}

// `answer` once the certification `certifyLater()` has in flight for the
// realm's set, if any, has landed or `CERTIFICATE_WAIT_MS` has passed — so
// the request `prepareKeySet()` lets through signs with a certified key
// (2026-11-17, `certifyLater()`'s header). Asked AFTER `answer` settles,
// because that is when a set made by it has scheduled its certification.
// Nothing is in flight where the factory took a stored or a sibling's set.
function thenCertified(realmId, answer) {
  log.debug("Entering thenCertified().");
  log.debug("Leaving thenCertified().");
  return answer.then(function (made) {
    const pending = certificationInFlight(realmForKeys(realmId).id);
    if (!pending) {
      return made;
    }
    return withinCertificateWait(pending).then(function () {
      return made;
    });
  });
}

// ---------------------------------------------------------------------------
// A HANDLER THAT ENTERS A REALM THE PATH NAMES AFTER THE PREFIX (2026-11-17).
//
// The RFC 8414 inserted forms — `/.well-known/<document>/realm/<id>` —
// arrive at the host root, so `app.js`'s key-set middleware prepared the
// DEFAULT realm's keys and the handler enters the named one itself. Its keys,
// on a realm's first request, were then generated inside the handler and the
// document signed before `certifyLater()` had certified them: no `x5u`, where
// the appended form a moment later carried one (`tests/authzen_model_wire.js`
// recorded exactly that). This runs `fn` in the realm once its key set is
// prepared and certified, as the middleware does for a realm in the prefix.
// ---------------------------------------------------------------------------
/**
 * Runs `fn` in `realm` once that realm's key set is held and any certification
 * of it in flight has landed (bounded), as `app.js`'s middleware does for the
 * realm a path's prefix names. Never rejects on the preparation.
 *
 * @param realm - the realm, as `realms.get()` answers it
 * @param fn - what to run in it
 * @returns a promise of what `fn` returns
 */
function runInPreparedRealm(realm, fn) {
  log.debug("Entering runInPreparedRealm().");
  log.debug("Leaving runInPreparedRealm().");
  return prepareKeySet(realm.id).then(function () {
    return realms.run(realm, fn);
  });
}

// Several realms ONE AFTER ANOTHER, yielding to the event loop between them —
// what a list of realms or a cold start calls. In sequence rather than all at
// once because the thread pool is four threads that DNS, the file system and
// scrypt also use; one realm's four generations fill it.
/**
 * Prepares several realms' key sets one after another, yielding to the event
 * loop between them.
 *
 * @param realmIds - the realms
 * @returns a promise of how many were prepared
 */
function prepareKeySets(realmIds) {
  log.debug("Entering prepareKeySets().");
  const ids = (realmIds || []).slice();
  let chain = Promise.resolve();
  ids.forEach(function (id) {
    // A list reads each set's `kid` and signs nothing, so it does not wait
    // for a certification in flight; a request in the realm still does.
    chain = chain.then(function () {
      return prepareKeySet(id, { awaitCertificate: false });
    }).then(function () {
      return new Promise(function (resolve) {
        setImmediate(resolve);
      });
    });
  });
  log.debug("Leaving prepareKeySets(). " + ids.length + " realm(s).");
  return chain.then(function () {
    return ids.length;
  });
}

// ---------------------------------------------------------------------------
// THE OPENID4VCI REQUEST-ENCRYPTION KEY OF A KEY SET, as `{ privateKey,
// publicJwk }` — the CURRENT realm's when no set is named. What
// `oid4vc/vc_issuer.ts` publishes and decrypts with.
//
// Every set made from 2026-09-12 carries one, so this is a property read. The
// rest of the function is the ONE case that does not: a set RESTORED from a
// `sts_keys` row, or adopted from a sibling's blob, written by a build from
// before the key joined the set. That set is backfilled here, once, and the
// order of the three steps is the whole of it:
//
//   1. ASK FIRST. Another process of this service may already have backfilled
//      this realm and this process adopted the result — into the store in
//      product mode, into the shared map in development — while the set it
//      built earlier still lacks the member. Generating here would make a
//      second key and publish neither. `keystore.requestEncryptionKeyHeldFor()`
//      is that question, and it READS; it never makes anything.
//   2. THEN MAKE ONE, in the set's own realm, for `makeStsKeys()`'s reason.
//   3. AND HAND IT ON EXACTLY AS A GENERATED SET IS: written down where this
//      service persists, and offered to every other process as an ENRICHMENT
//      of the set they already hold — `keystore.enriches()` is the rule both
//      ends of that channel apply. A process whose offer loses that race is
//      told to adopt the winner and drops this set, which is the post-quantum
//      half's arrangement word for word.
//
// **THE ONE COST, SAID:** a backfilled key on a RESTORED set is held on the set
// until the process exits, where a stored one is decrypted per use. It is one
// key, once, on the first start after an upgrade; the next start restores it
// from the row like every other private key here.
// ---------------------------------------------------------------------------
/**
 * Returns a key set's OpenID4VCI credential request-encryption key, reading or
 * making it where the set was written before it existed.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ privateKey, publicJwk }`
 */
function requestEncryptionKeyFor(keySet) {
  log.debug("Entering requestEncryptionKeyFor().");
  const keys = keySet || stsKeysFor();
  const present = keys.vciRequestEncKey;
  if (present && present.publicJwk) {
    log.debug("Leaving requestEncryptionKeyFor(). On the set.");
    return present;
  }
  const realmId = String(keys.realm || realms.currentId());
  const held = keystore.requestEncryptionKeyHeldFor(realmId);
  if (held) {
    keys.vciRequestEncKey = held;
    log.debug("Leaving requestEncryptionKeyFor(). Already made by this " +
              "service.");
    return held;
  }
  const realm = realms.get(realmId) || realms.DEFAULT_REALM;
  const made = realms.run(realm, makeRequestEncryptionKey);
  keys.vciRequestEncKey = made;
  log.info('An OpenID4VCI request-encryption key was added to the "' + realmId +
           '" realm\'s key set, which was written by a build from before the ' +
           'key joined it: kid=' + made.publicJwk.kid + '.');
  keystore.remember(realmId, keys);
  keystore.publishShared(realmId, keys);
  log.debug("Leaving requestEncryptionKeyFor(). Backfilled.");
  return keys.vciRequestEncKey || made;
}

// ---------------------------------------------------------------------------
// THE REFRESH-TOKEN ENCRYPTION KEYS FOR A KEY SET, BACKFILLED WHERE THE SET WAS
// WRITTEN BEFORE THEY EXISTED (2026-09-12). `requestEncryptionKeyFor()` above,
// step for step and for its reasons: ask whether some process already made
// them, make them in the set's own realm if not, and hand them on as an
// enrichment of the set every other process holds.
// ---------------------------------------------------------------------------
/**
 * Returns a key set's refresh-token encryption keys, reading or making them
 * where the set was written before they existed.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ rsa, ec, secret, secretKid }`
 */
function refreshTokenKeysFor(keySet) {
  log.debug("Entering refreshTokenKeysFor().");
  const keys = keySet || stsKeysFor();
  const present = keys.refreshTokenEncKeys;
  if (present && present.rsa && present.rsa.publicJwk) {
    log.debug("Leaving refreshTokenKeysFor(). On the set.");
    return present;
  }
  const realmId = String(keys.realm || realms.currentId());
  const held = keystore.refreshTokenKeysHeldFor(realmId);
  if (held) {
    keys.refreshTokenEncKeys = held;
    log.debug("Leaving refreshTokenKeysFor(). Already made by this service.");
    return held;
  }
  const realm = realms.get(realmId) || realms.DEFAULT_REALM;
  const made = realms.run(realm, makeRefreshTokenEncryptionKeys);
  keys.refreshTokenEncKeys = made;
  log.info('Refresh-token encryption keys were added to the "' + realmId +
           '" realm\'s key set, which was written by a build from before ' +
           'they joined ' +
           'it: ' + made.rsa.publicJwk.kid + ', ' + made.ec.publicJwk.kid +
           ', ' + made.secretKid + '.');
  keystore.remember(realmId, keys);
  keystore.publishShared(realmId, keys);
  log.debug("Leaving refreshTokenKeysFor(). Backfilled.");
  return keys.refreshTokenEncKeys || made;
}

// ---------------------------------------------------------------------------
// THE REALM'S KEM DECRYPTION KEYS (#82, 2026-09-27): one key pair for each
// ML-KEM or HPKE JWE alg the ambient realm's `keys.encryptionKemAlgs` names,
// in that order, as `[{ alg, publicJwk, privateJwk }]`. An EMPTY LIST BY
// DEFAULT, and that is rcbj's decision rather than an unfinished feature: a
// post-quantum or hybrid key in a realm's JWKS is a key type many clients'
// JOSE libraries do not parse yet, so publishing one is an administrator's
// choice, made per realm.
//
// Made the way `requestObjectKeysFor()` backfills: a key some process
// already made (stored, then shared) is adopted before one is generated, and
// a generated one is remembered and shared at once so every sibling
// publishes and opens with the SAME key. A key for an alg the setting no
// longer names is kept on the set but neither listed here nor published —
// naming the alg again brings the same key back.
// ---------------------------------------------------------------------------
/**
 * The ML-KEM and HPKE algs the ambient realm's `keys.encryptionKemAlgs`
 * names (#82), valid and de-duplicated.
 *
 * @returns the algs, empty by default
 */
function kemAlgsConfigured() {
  log.debug("Entering kemAlgsConfigured().");
  const raw = config.value('keys.encryptionKemAlgs');
  const listed = (Array.isArray(raw) ? raw : String(raw || '').split(','))
    .map(function (one) {
      return String(one).trim();
    })
    .filter(function (one, i, all) {
      return one && all.indexOf(one) === i &&
             stsCrypto.JWE_ASYMMETRIC_ALGS.indexOf(one) >= 0 &&
             !!stsCrypto.describeJweKemAlg(one);
    });
  log.debug("Leaving kemAlgsConfigured(). " + listed.join(','));
  return listed;
}

/**
 * The realm's KEM decryption keys, one per configured alg, adopting or
 * making any that are missing (#82).
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `[{ alg, publicJwk, privateJwk }]`
 */
function kemEncryptionKeysFor(keySet) {
  log.debug("Entering kemEncryptionKeysFor().");
  const wanted = kemAlgsConfigured();
  if (!wanted.length) {
    log.debug("Leaving kemEncryptionKeysFor(). None configured.");
    return [];
  }
  const keys = keySet || stsKeysFor();
  const realmId = String(keys.realm || realms.currentId());
  let have = keys.kemEncKeys || [];
  const missing = function () {
    log.debug("Entering missing().");
    const algs = have.map(function (one) {
      return one.alg;
    });
    log.debug("Leaving missing().");
    return wanted.filter(function (alg) {
      return algs.indexOf(alg) === -1;
    });
  };
  if (missing().length) {
    const held = keystore.kemEncKeysHeldFor(realmId) || [];
    const heldAlgs = held.map(function (one) {
      return one.alg;
    });
    const fromHeld = missing().filter(function (alg) {
      return heldAlgs.indexOf(alg) >= 0;
    });
    const made = [];
    missing().forEach(function (alg) {
      const found = held.filter(function (one) {
        return one.alg === alg;
      })[0];
      if (found) {
        made.push(found);
        return;
      }
      const pair = stsCrypto.generateJweKemKeyPair(alg);
      const kid = 'sts-kem-' + alg.toLowerCase().replace(/[^a-z0-9]+/g, '') +
                  '-' + stsCrypto.jwkThumbprint(
                    stsCrypto.publicJweKemJwk(pair.publicJwk),
                    { truncate: 16 });
      pair.publicJwk.kid = kid;
      pair.privateJwk.kid = kid;
      made.push({ alg: alg, publicJwk: pair.publicJwk,
                  privateJwk: pair.privateJwk });
    });
    have = have.concat(made);
    keys.kemEncKeys = have;
    if (made.length > fromHeld.length) {
      log.info('KEM decryption keys were added to the "' + realmId + '" ' +
               'realm\'s key set for ' + made.map(function (one) {
                 return one.alg;
               }).join(', ') + ' (keys.encryptionKemAlgs).');
    }
    keystore.remember(realmId, keys);
    keystore.publishShared(realmId, keys);
  }
  const out = wanted.map(function (alg) {
    return have.filter(function (one) {
      return one.alg === alg;
    })[0];
  }).filter(Boolean);
  log.debug("Leaving kemEncryptionKeysFor(). " + out.length + " key(s).");
  return out;
}

// The realm's KEM decryption key for one alg, or null when the realm has not
// opted in to it — what a decrypt site asks before it tries.
/**
 * The realm's KEM decryption key for one alg.
 *
 * @param alg - an ML-KEM or HPKE `alg`
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ alg, publicJwk, privateJwk }`, or null when not held
 */
function kemDecryptionKeyFor(alg, keySet) {
  log.debug("Entering kemDecryptionKeyFor(). " + alg);
  const found = kemEncryptionKeysFor(keySet).filter(function (one) {
    return one.alg === alg;
  })[0] || null;
  log.debug("Leaving kemDecryptionKeyFor(). " + (found ? 'held' : 'none'));
  return found;
}

// The JWE algs this realm can DECRYPT, for a discovery list that describes
// decryption: every classical alg in `base`, and of section 4a's only those
// the realm holds a key for. `base` defaults to `JWE_DECRYPT_ALGS`.
/**
 * The JWE algs this realm can decrypt: every classical one in `base`,
 * and of the ML-KEM and HPKE ones only those it holds a key for (#82).
 *
 * @param base - the list to narrow; `JWE_DECRYPT_ALGS` by default
 * @returns the narrowed list
 */
function decryptableJweAlgs(base) {
  log.debug("Entering decryptableJweAlgs().");
  const held = kemAlgsConfigured();
  const out = (base || stsCrypto.JWE_DECRYPT_ALGS).filter(function (alg) {
    return !stsCrypto.describeJweKemAlg(alg) || held.indexOf(alg) >= 0;
  });
  log.debug("Leaving decryptableJweAlgs(). " + out.length);
  return out;
}

// The JWE algs this realm OFFERS where it encrypts TO a key a client or a
// wallet holds (2026-09-28, rcbj): every classical alg in `base`, and the
// ML-KEM and HPKE ones only while `keys.offerKemEncryption` is on in the
// ambient realm. The twin of `decryptableJweAlgs()` above for the other
// direction; used for every outbound discovery list and every registration
// check, so what is advertised and what is accepted cannot disagree.
/**
 * The JWE algs this realm offers for encryption to a client's or a wallet's
 * key: the classical ones in `base`, and the ML-KEM and HPKE ones only while
 * `keys.offerKemEncryption` is on.
 *
 * @param base - the list to narrow; `JWE_ASYMMETRIC_ALGS` by default
 * @returns the narrowed list
 */
function offeredJweAlgs(base) {
  log.debug("Entering offeredJweAlgs().");
  const offered = config.value('keys.offerKemEncryption') === true;
  // Not advertised where it would be refused (#1469).
  const legacy = require('./mode').allowsLegacyHashes();
  const out = (base || stsCrypto.JWE_ASYMMETRIC_ALGS).filter(function (one) {
    return legacy || one !== 'RSA-OAEP';
  }).filter(function (alg) {
    return offered || !stsCrypto.describeJweKemAlg(alg);
  });
  log.debug("Leaving offeredJweAlgs(). " + out.length);
  return out;
}

// ---------------------------------------------------------------------------
// POST-QUANTUM JOSE SIGNING, SWITCHED OFF IN A REALM (2026-10-23, rcbj):
// `keys.postQuantumSigning`. `crypto.js` reads the setting
// (`postQuantumSigningOn()`) and refuses a post-quantum JWS at verification;
// these three apply the same answer to what this realm PUBLISHES, so that
// what it advertises, what it publishes and what it accepts cannot disagree:
//
//   offeredJwsAlgs(list)          a list of JWS algorithms, narrowed — for a
//                                 registration check and a list built in one
//                                 place;
//   withoutPqSigningAlgs(doc)     every `*alg_values_supported` and
//                                 `*_alg_values` member of a metadata
//                                 document, at any depth, narrowed — for the
//                                 documents as they leave (discovery, RFC
//                                 8414, the Entity Configuration, the
//                                 OpenID4VCI and OpenID4VP metadata), so a
//                                 member added later is covered without
//                                 being remembered;
//   withoutPqSigningKeys(jwks)    a JWK Set's keys without a post-quantum
//                                 signing key, for `/oauth2/jwks` — the
//                                 standby, pinned and signer-group keys too.
//
// Each answers its input untouched while the setting is on, which is the
// default, so a realm that never turns it off sees nothing new. None touches
// a JWE list: the ML-KEM algorithms are `keys.encryptionKemAlgs`' and
// `keys.offerKemEncryption`'s.
// ---------------------------------------------------------------------------
/**
 * The JWS algorithms of `base` this realm offers: all of them while
 * `keys.postQuantumSigning` is on, the classical ones while it is off.
 *
 * @param base - the list to narrow; `JWS_SIGNING_ALGS` by default
 * @returns the narrowed list, a new array
 */
function offeredJwsAlgs(base) {
  log.debug("Entering offeredJwsAlgs().");
  const list = base || stsCrypto.JWS_SIGNING_ALGS;
  const on = stsCrypto.postQuantumSigningOn();
  const out = list.filter(function (alg) {
    return on || !stsCrypto.isPqJwsAlg(alg);
  });
  log.debug("Leaving offeredJwsAlgs(). " + out.length);
  return out;
}

// A member whose value is a list of algorithms a document advertises: RFC
// 8414's and OpenID Connect Discovery's `*_alg_values_supported` (OpenID4VCI's
// `credential_signing_` and `proof_signing_alg_values_supported` among them),
// and OpenID4VP Appendix B's `alg_values`, `sd-jwt_alg_values` and
// `kb-jwt_alg_values`.
const ALG_LIST_MEMBER = /(?:^|_)alg_values(?:_supported)?$/;

// One value of a document, copied with every algorithm list in it narrowed.
// COPIED rather than edited in place: a nested object may be a module's own
// constant (a proof-types table, a configured metadata object), and narrowing
// it once would narrow it for every realm afterwards.
function narrowedAlgLists(name, value) {
  log.debug("Entering narrowedAlgLists(). " + name);
  if (Array.isArray(value)) {
    const out = ALG_LIST_MEMBER.test(name)
      ? value.filter(function (one) {
          return typeof one !== 'string' || !stsCrypto.isPqJwsAlg(one);
        })
      : value.map(function (one) {
          return narrowedAlgLists('', one);
        });
    log.debug("Leaving narrowedAlgLists(). A list.");
    return out;
  }
  if (!value || typeof value !== 'object' ||
      Object.getPrototypeOf(value) !== Object.prototype) {
    log.debug("Leaving narrowedAlgLists(). Not a document.");
    return value;
  }
  const out = {};
  Object.keys(value).forEach(function (key) {
    const narrowed = narrowedAlgLists(key, value[key]);
    // A list that had algorithms and has none left is LEFT OUT rather than
    // published empty: an empty `*_alg_values_supported` says "none", which
    // is a different claim from the member's absence. (Classical algorithms
    // remain in every list this service builds, so it is a guard.)
    if (Array.isArray(narrowed) && !narrowed.length &&
        Array.isArray(value[key]) && value[key].length &&
        ALG_LIST_MEMBER.test(key)) {
      return;
    }
    out[key] = narrowed;
  });
  log.debug("Leaving narrowedAlgLists(). A document.");
  return out;
}

/**
 * Narrows every algorithm list of a metadata document (`*alg_values_supported`
 * and `*_alg_values`, at any depth) to the classical algorithms while
 * `keys.postQuantumSigning` is off. The document's own members are replaced;
 * nothing nested is edited in place.
 *
 * @param doc - the document
 * @returns the same document
 */
function withoutPqSigningAlgs(doc) {
  log.debug("Entering withoutPqSigningAlgs().");
  if (!doc || typeof doc !== 'object' || stsCrypto.postQuantumSigningOn()) {
    log.debug("Leaving withoutPqSigningAlgs(). Unchanged.");
    return doc;
  }
  const narrowed = narrowedAlgLists('', doc);
  Object.keys(doc).forEach(function (key) {
    if (Object.prototype.hasOwnProperty.call(narrowed, key)) {
      doc[key] = narrowed[key];
    } else {
      delete doc[key];
    }
  });
  log.debug("Leaving withoutPqSigningAlgs(). Narrowed.");
  return doc;
}

/**
 * A JWK Set's keys without a post-quantum signing key while
 * `keys.postQuantumSigning` is off: a key whose `alg` is one, or an AKP key
 * that is not marked `use: "enc"` (the ML-KEM decryption keys are).
 *
 * @param keys - the public JWKs
 * @returns the keys to publish
 */
function withoutPqSigningKeys(keys) {
  log.debug("Entering withoutPqSigningKeys().");
  if (stsCrypto.postQuantumSigningOn()) {
    log.debug("Leaving withoutPqSigningKeys(). Unchanged.");
    return keys;
  }
  const out = (keys || []).filter(function (jwk) {
    return !(jwk && (stsCrypto.isPqJwsAlg(jwk.alg) ||
                     (jwk.kty === 'AKP' && jwk.use !== 'enc')));
  });
  log.debug("Leaving withoutPqSigningKeys(). " + out.length + " of " +
            (keys || []).length + ".");
  return out;
}

// The refusal of a post-quantum SIGNATURE in a realm that has them off, or
// null. Asked by `signingKeyFor()` and its asynchronous twin, which every
// signer of a JOSE object (and of an HTTP message signature, whose key is the
// JWKS's) goes through: the key would be one the realm no longer publishes,
// so whatever it signed could be verified by nobody. Said once per realm in
// the log, because the cause is configuration — a client registered for one
// while it was on, or a configured algorithm — and not the request.
const pqSignaturesRefusedSaid = new Set();
// What `signatureRefusal()` and `usableSigningAlg()` have said, per realm.
const signatureRefusalsSaid = new Set();

function pqSignatureRefusal(alg) {
  log.debug("Entering pqSignatureRefusal(). alg=" + alg);
  if (!stsCrypto.isPqJwsAlg(alg) || stsCrypto.postQuantumSigningOn()) {
    log.debug("Leaving pqSignatureRefusal(). Allowed.");
    return null;
  }
  const realmId = String(realms.currentId());
  if (!pqSignaturesRefusedSaid.has(realmId)) {
    pqSignaturesRefusedSaid.add(realmId);
    log.warn(errorCodes.tag('STS-KEYS-0158') + 'helpers: the "' + realmId +
             '" realm was asked for a ' + alg + ' signature while ' +
             'keys.postQuantumSigning is off there, and refused it; a client ' +
             'or setting still names a post-quantum algorithm.');
  }
  log.debug("Leaving pqSignatureRefusal(). Refused.");
  return errorCodes.mark(new Error('this realm does not sign with ' + alg +
    ': keys.postQuantumSigning is off, so it publishes no post-quantum key ' +
    'to verify the signature with.'), 'STS-KEYS-0158');
}

// ---------------------------------------------------------------------------
// EdDSA JOSE SIGNING, SWITCHED OFF IN A REALM (#1292, 2026-11-03):
// `keys.eddsaSigning`, OFF BY DEFAULT. The OpenID conformance suite's nimbus
// throws `unknown key type 'OKP'` on an Ed25519 or Ed448 key in a JWKS
// instead of skipping it (RFC 7517 section 5), and OpenID Connect
// certification runs that suite, so by default this realm publishes no OKP
// signing key and stops OFFERING EdDSA for what it signs.
//
// It mirrors the post-quantum switch above on the SIGNING side only, and
// that difference is the decision: nimbus reads this realm's JWKS, never a
// client's key, so an EdDSA client assertion, DPoP proof, request object or
// wallet proof is still verified and still advertised as accepted. What is
// narrowed is what THIS realm signs with for a client that chose the
// algorithm — the ID Token, UserInfo, introspection and JARM responses:
//
//   signableJwsAlgs(list)            a list of algorithms this realm signs a
//                                    client's response with, narrowed — for
//                                    the four registration checks and the
//                                    console's choices;
//   withoutEddsaSigningAlgs(doc)     the four `*_signing_alg_values_supported`
//                                    members that list what this realm
//                                    signs, narrowed as the document leaves;
//   withoutEddsaSigningKeys(jwks)    a JWK Set's keys without a kty OKP
//                                    signing key, for `/oauth2/jwks`;
//   signatureRefusal(alg)            `signJwt()`, `signJwtAs()` and their twins
//                                    refuse an EdDSA signature
//                                    (STS-KEYS-0165), which every response a
//                                    client chose the algorithm of goes
//                                    through.
//
// An algorithm an operator CONFIGURES (`signJwt()`'s `opts.algorithm`, the
// federation key, the credential algorithm) is not refused: it is the
// operator's choice, and the setting's row says not to make it EdDSA here.
// ---------------------------------------------------------------------------
/**
 * Tells whether the ambient realm signs with EdDSA and publishes its OKP
 * signing keys (`keys.eddsaSigning`, off by default).
 *
 * @returns true only when the setting is on
 */
function eddsaSigningOn() {
  log.debug("Entering eddsaSigningOn().");
  const on = signaturePolicy.eddsaOn();
  log.debug("Leaving eddsaSigningOn(). " + on);
  return on;
}

/**
 * Tells whether a JWS algorithm is an EdDSA one: RFC 8037's `EdDSA`, or the
 * fully-specified `Ed25519` and `Ed448`.
 *
 * @param alg - a JOSE algorithm name
 * @returns true for an EdDSA algorithm
 */
function isEddsaJwsAlg(alg) {
  log.debug("Entering isEddsaJwsAlg().");
  const name = String(alg);
  const spec = Object.prototype.hasOwnProperty.call(stsCrypto.JWS_ALGS, name)
    ? stsCrypto.JWS_ALGS[name] : null;
  log.debug("Leaving isEddsaJwsAlg().");
  return name === 'Ed25519' || name === 'Ed448' ||
         (!!spec && spec.family === 'okp');
}

/**
 * The JWS algorithms of `base` this realm signs a client's response with:
 * `offeredJwsAlgs()`, less EdDSA while `keys.eddsaSigning` is off, and only
 * what `keys.signingAlgorithms` lists when it lists anything.
 *
 * @param base - the list to narrow; `JWS_SIGNING_ALGS` by default
 * @returns the narrowed list, a new array
 */
function signableJwsAlgs(base) {
  log.debug("Entering signableJwsAlgs().");
  const on = eddsaSigningOn();
  const out = listedSigningAlgs(offeredJwsAlgs(base)).filter(function (alg) {
    return on || !isEddsaJwsAlg(alg);
  });
  log.debug("Leaving signableJwsAlgs(). " + out.length);
  return out;
}

// The members of a metadata document that list what THIS realm signs: the
// ID Token (OpenID Connect Discovery), UserInfo (the same), introspection
// (RFC 9701) and the authorization response (JARM). Every other
// `*_alg_values_supported` member lists what this realm ACCEPTS, which the
// switch does not touch.
const OWN_SIGNING_ALG_MEMBERS = ['id_token_signing_alg_values_supported',
  'userinfo_signing_alg_values_supported',
  'introspection_signing_alg_values_supported',
  'authorization_signing_alg_values_supported'];

/**
 * Narrows the members of a metadata document that list what this realm
 * signs (`OWN_SIGNING_ALG_MEMBERS`) to leave EdDSA out while
 * `keys.eddsaSigning` is off. Top-level members only, replaced rather than
 * edited, so a module's constant list is never changed.
 *
 * @param doc - the document
 * @returns the same document
 */
function withoutEddsaSigningAlgs(doc) {
  log.debug("Entering withoutEddsaSigningAlgs().");
  if (!doc || typeof doc !== 'object' || eddsaSigningOn()) {
    log.debug("Leaving withoutEddsaSigningAlgs(). Unchanged.");
    return doc;
  }
  OWN_SIGNING_ALG_MEMBERS.forEach(function (name) {
    if (Array.isArray(doc[name])) {
      doc[name] = doc[name].filter(function (one) {
        return typeof one !== 'string' || !isEddsaJwsAlg(one);
      });
    }
  });
  log.debug("Leaving withoutEddsaSigningAlgs(). Narrowed.");
  return doc;
}

/**
 * A JWK Set's keys without an EdDSA signing key while `keys.eddsaSigning`
 * is off: a kty OKP key that is not marked `use: "enc"`, or a key whose
 * `alg` is an EdDSA one.
 *
 * @param keys - the public JWKs
 * @returns the keys to publish
 */
function withoutEddsaSigningKeys(keys) {
  log.debug("Entering withoutEddsaSigningKeys().");
  if (eddsaSigningOn()) {
    log.debug("Leaving withoutEddsaSigningKeys(). Unchanged.");
    return keys;
  }
  const out = (keys || []).filter(function (jwk) {
    return !(jwk && ((jwk.kty === 'OKP' && jwk.use !== 'enc') ||
                     isEddsaJwsAlg(jwk.alg)));
  });
  log.debug("Leaving withoutEddsaSigningKeys(). " + out.length + " of " +
            (keys || []).length + ".");
  return out;
}

// Said once per realm, as `pqSignatureRefusal()` is, because the cause is a
// registration made while the setting was on, not the request.

/**
 * The refusal of an EdDSA signature a client chose, in a realm with
 * `keys.eddsaSigning` off, or null.
 *
 * @param alg - the JWS algorithm
 * @returns an Error marked STS-KEYS-0165, or null
 */

// ---------------------------------------------------------------------------
// ONE REALM'S SIGNING ALGORITHMS, NAMED ONE BY ONE (#1348, 2026-11-05, rcbj):
// `keys.signingAlgorithms`, EMPTY BY DEFAULT, which changes nothing. It is the
// EdDSA switch above applied to any algorithm, at the same places:
//
//   signingAlgAllowlist()            the list, or null when it is empty;
//   signingAlgListed(alg)            whether the list admits an algorithm;
//   listedSigningAlgs(list)          a list of algorithms, narrowed;
//   withoutUnlistedSigningAlgs(doc)  the `OWN_SIGNING_ALG_MEMBERS` of a
//                                    metadata document, narrowed as it leaves;
//   withoutUnlistedSigningKeys(jwks) a JWK Set's keys, narrowed, for
//                                    `/oauth2/jwks`;
//   signatureRefusal(alg)            `signJwt()`, `signJwtAs()` and their twins
//                                    refuse (STS-KEYS-0166).
//
// **`none` IS NOT A SIGNING ALGORITHM, SO THE LIST DOES NOT GOVERN IT.** It is
// on `userinfo_signing_alg_values_supported` because a UserInfo response may
// be plain JSON, which Core section 5.3.2 makes the default.
// ---------------------------------------------------------------------------
/**
 * The ambient realm's `keys.signingAlgorithms`. **RS256 is always in it**: the
 * write rule below refuses a list without it, and a value an appconfig file or
 * the environment delivers reaches no write rule.
 *
 * @returns the list, a new array, or null when the realm names none
 */
function signingAlgAllowlist() {
  log.debug("Entering signingAlgAllowlist().");
  const list = signaturePolicy.joseSignList();
  if (!list) {
    log.debug("Leaving signingAlgAllowlist(). None.");
    return null;
  }
  log.debug("Leaving signingAlgAllowlist(). " + list.length);
  return list;
}

/**
 * Tells whether `keys.signingAlgorithms` admits an algorithm.
 *
 * @param alg - a JOSE algorithm name
 * @returns true when the realm names no list, the list holds it, or it is
 * `none`, which signs nothing
 */
// THE ONE PREDICATE the three narrowing helpers below ask (#1577): the list
// when there is one, and with none, product's rule that secp256k1 is outside
// the approved curves (ASVS 5.0.0 11.6.1, #1533), which is
// `signaturePolicy.unapprovedCurve()` — the same answer `signatureRefusal()`
// gets from `signCause()`. Until #1577 only this function knew the product
// rule and nothing but tests called it, so product still offered, published
// and signed with ES256K.
function signingAlgListed(alg) {
  log.debug("Entering signingAlgListed(). alg=" + alg);
  const list = signingAlgAllowlist();
  const listed = list ? alg === 'none' || list.indexOf(String(alg)) >= 0
    : !signaturePolicy.unapprovedCurve(String(alg));
  log.debug("Leaving signingAlgListed(). " + listed);
  return listed;
}

/**
 * Whether anything narrows by `signingAlgListed()`: a list, or product's
 * unapproved-curve rule with none. While neither holds the helpers below
 * answer their input unchanged, the same object.
 *
 * @returns true when `signingAlgListed()` can say no to a signing algorithm
 */
function signingAlgsNarrowed() {
  log.debug("Entering signingAlgsNarrowed().");
  const narrowed = !!signingAlgAllowlist() ||
    signaturePolicy.omitsUnapprovedCurves();
  log.debug("Leaving signingAlgsNarrowed(). " + narrowed);
  return narrowed;
}

/**
 * A list of algorithms narrowed to what `keys.signingAlgorithms` admits, and
 * in product with no list, without ES256K.
 *
 * @param base - the list to narrow
 * @returns the narrowed list, a new array
 */
function listedSigningAlgs(base) {
  log.debug("Entering listedSigningAlgs().");
  const narrowed = signingAlgsNarrowed();
  const out = (base || []).filter(function (alg) {
    return !narrowed || signingAlgListed(alg);
  });
  log.debug("Leaving listedSigningAlgs(). " + out.length);
  return out;
}

/**
 * Narrows the members of a metadata document that list what this realm signs
 * (`OWN_SIGNING_ALG_MEMBERS`) to what `keys.signingAlgorithms` admits.
 * Top-level members only, replaced rather than edited, so a module's constant list is
 * never changed.
 *
 * @param doc - the document
 * @returns the same document
 */
function withoutUnlistedSigningAlgs(doc) {
  log.debug("Entering withoutUnlistedSigningAlgs().");
  if (!doc || typeof doc !== 'object' || !signingAlgsNarrowed()) {
    log.debug("Leaving withoutUnlistedSigningAlgs(). Unchanged.");
    return doc;
  }
  OWN_SIGNING_ALG_MEMBERS.forEach(function (name) {
    if (Array.isArray(doc[name])) {
      doc[name] = listedSigningAlgs(doc[name]);
    }
  });
  log.debug("Leaving withoutUnlistedSigningAlgs(). Narrowed.");
  return doc;
}

// The algorithm an EC or OKP signing key serves when it names none: its curve
// decides. RSA is not here, because one RSA key serves every RS and PS
// algorithm and the list always holds RS256.
const ALG_OF_CURVE = { 'P-256': ['ES256'], 'P-384': ['ES384'],
  'P-521': ['ES512'], secp256k1: ['ES256K'],
  Ed25519: ['EdDSA', 'Ed25519'], Ed448: ['EdDSA', 'Ed448'] };

/**
 * A JWK Set's keys without a signing key for an algorithm
 * `keys.signingAlgorithms` does not admit. A key marked `use: "enc"` stays.
 *
 * @param keys - the public JWKs
 * @returns the keys to publish
 */
// What a passkey ceremony offers, as a list of names.
function webauthnAlgorithmsOffered() {
  log.debug("Entering webauthnAlgorithmsOffered().");
  const raw = config.value('webauthn.algorithms');
  log.debug("Leaving webauthnAlgorithmsOffered().");
  return (Array.isArray(raw) ? raw : String(raw || '').split(','))
    .map(function (one) {
      return String(one).trim();
    }).filter(Boolean);
}

// EVERY LIST A DOCUMENT CARRIES, IN ONE CALL (#1368, phase 5): a publisher asks
// this and cannot miss one of the switches. With nothing configured the output
// is what each of them already answered.
function narrowSigningAlgs(doc) {
  log.debug("Entering narrowSigningAlgs().");
  withoutPqSigningAlgs(doc);
  withoutEddsaSigningAlgs(doc);
  withoutUnlistedSigningAlgs(doc);
  signaturePolicy.narrowOwnMembers(doc, OWN_SIGNING_ALG_MEMBERS);
  signaturePolicy.narrowAcceptedLists(doc, OWN_SIGNING_ALG_MEMBERS);
  log.debug("Leaving narrowSigningAlgs().");
  return doc;
}

// ONE MEMBER OF A DOCUMENT, AS A DOCUMENT WOULD PUBLISH IT. The crypto report
// (`admin-ui/crypto_metadata.ts`) lists what discovery lists, and narrowing
// its rows its own way drifted the first time a narrowing was added here
// (ES256K out of the accept lists in product, ASVS 5.0.0 11.6.1): so it asks
// this, which is `narrowSigningAlgs()` over a document holding that member
// alone. The member's NAME decides how it is narrowed — what this realm
// signs, or what it accepts — so it is passed as discovery spells it.
function publishedSigningAlgs(member, list) {
  log.debug("Entering publishedSigningAlgs().");
  const doc = {};
  doc[member] = (list || []).slice();
  narrowSigningAlgs(doc);
  log.debug("Leaving publishedSigningAlgs().");
  return doc[member];
}

function withoutUnlistedSigningKeys(keys) {
  log.debug("Entering withoutUnlistedSigningKeys().");
  if (!signingAlgsNarrowed()) {
    log.debug("Leaving withoutUnlistedSigningKeys(). Unchanged.");
    // keys.pqcOnly leaves no list to read, and still narrows what is published.
    return signaturePolicy.pqcOnly()
      ? (keys || []).filter(signaturePolicy.publishedUnderPqcOnly) : keys;
  }
  // A key naming no algorithm is judged by what its curve serves, so product's
  // secp256k1 key leaves with no list, as it does with a list that omits it.
  const out = (keys || []).filter(function (jwk) {
    if (!jwk || jwk.use === 'enc') {
      return true;
    }
    if (!signaturePolicy.publishedUnderPqcOnly(jwk)) {
      return false;
    }
    if (jwk.alg) {
      return signingAlgListed(jwk.alg);
    }
    const served = Object.prototype.hasOwnProperty.call(ALG_OF_CURVE, jwk.crv)
      ? ALG_OF_CURVE[jwk.crv] : null;
    return !served || served.some(signingAlgListed);
  });
  log.debug("Leaving withoutUnlistedSigningKeys(). " + out.length + " of " +
            (keys || []).length + ".");
  return out;
}

// Said once per realm, as `pqSignatureRefusal()` is, because the cause is a
// registration made before the list was set, not the request.

/**
 * The refusal of a signature with an algorithm `keys.signingAlgorithms` does
 * not admit, or null.
 *
 * @param alg - the JWS algorithm
 * @returns an Error marked STS-KEYS-0166, or null
 */
// `keyNamedElsewhere` is a signature whose verifying key travels in an `x5c` or
// a DID document rather than in `/oauth2/jwks`, so `keys.eddsaSigning`'s reason,
// a key nobody can fetch, does not apply to it. The list still does.
function signatureRefusal(alg, opts) {
  log.debug("Entering signatureRefusal(). alg=" + alg);
  const options = opts || {};
  const cause = signaturePolicy.signCause('jose', alg, {
    idToken: options.certificateHeader === 'id-token' });
  if (!cause || (options.keyNamedElsewhere && cause.code === 'STS-KEYS-0165')) {
    log.debug("Leaving signatureRefusal(). Allowed.");
    return null;
  }
  const said = cause.code + ':' + String(realms.currentId());
  if (!signatureRefusalsSaid.has(said)) {
    signatureRefusalsSaid.add(said);
    log.warn(errorCodes.tag(cause.code) + 'helpers: the "' +
             String(realms.currentId()) + '" realm refused a signature: ' +
             cause.message + ' A client or a setting still names it.');
  }
  log.debug("Leaving signatureRefusal(). Refused.");
  return errorCodes.mark(new Error(cause.message), cause.code);
}

/**
 * The algorithm a signature this realm chose for itself is made with: the one
 * asked for where the realm may use it, else its default. For a
 * setting, where nothing a client did asked for the algorithm. A client's own
 * choice is refused instead (`signatureRefusal()`).
 *
 * @param alg - the algorithm a setting names
 * @returns the algorithm to sign with
 */
function usableSigningAlg(alg) {
  log.debug("Entering usableSigningAlg(). alg=" + alg);
  const cause = signaturePolicy.signCause('jose', alg);
  if (!cause) {
    log.debug("Leaving usableSigningAlg(). As asked.");
    return alg;
  }
  const said = 'STS-KEYS-0178:' + alg + ':' + String(realms.currentId());
  if (!signatureRefusalsSaid.has(said)) {
    signatureRefusalsSaid.add(said);
    log.warn(errorCodes.tag('STS-KEYS-0178') + 'helpers: the "' +
             String(realms.currentId()) + '" realm signs with ' +
             signaturePolicy.defaultJoseAlg() + ' where a setting names ' +
             alg + ': ' + cause.message);
  }
  const instead = signaturePolicy.defaultJoseAlg();
  log.debug("Leaving usableSigningAlg(). " + instead + " instead.");
  return instead;
}

// THE ID TOKEN'S DEFAULT ALGORITHM (#3598): `oauth2.idTokenSigningAlg`, ES384
// unless an administrator puts back RS256, OpenID Connect's own default. It
// is the default of the ID Token and of what is signed as the client's ID
// Token is — the Back-Channel Logout Token, the Command Token, the groups
// endpoint's answer — so they cannot disagree about it. A caller asks the
// client's registration first and the FAPI profile's default second.
//
// Asked in the ID Token's context, so `keys.pqcOnly` leaves RS256 usable
// here as it does in `id_token_signing_alg_values_supported`. A value the
// realm may not sign with is RS256 rather than `usableSigningAlg()`'s realm
// default: RS256 is the one algorithm every ID Token verifier is owed, and
// `keys.signingAlgorithms` always lists it.
/**
 * The algorithm an ID Token is signed with when its client registered none:
 * `oauth2.idTokenSigningAlg` where the realm may sign with it, else RS256.
 *
 * @returns the JWS algorithm
 */
function idTokenDefaultAlg() {
  log.debug("Entering idTokenDefaultAlg().");
  const set = String(config.value('oauth2.idTokenSigningAlg'));
  const cause = signaturePolicy.signCause('jose', set, { idToken: true });
  if (!cause) {
    log.debug("Leaving idTokenDefaultAlg(). " + set + ".");
    return set;
  }
  const said = 'STS-KEYS-0302:' + set + ':' + String(realms.currentId());
  if (!signatureRefusalsSaid.has(said)) {
    signatureRefusalsSaid.add(said);
    log.warn(errorCodes.tag('STS-KEYS-0302') + 'helpers: the "' +
             String(realms.currentId()) + '" realm signs ID Tokens RS256 ' +
             'where oauth2.idTokenSigningAlg names ' + set + ': ' +
             cause.message);
  }
  log.debug("Leaving idTokenDefaultAlg(). RS256 instead.");
  return 'RS256';
}

/**
 * The write rule of `keys.signingAlgorithms`: a list must include RS256.
 *
 * @param key - the setting being written
 * @param parsed - its value, parsed
 * @returns `{ problem, code }`, or null
 */
function signingAlgorithmsWriteRule(key, parsed) {
  log.debug("Entering signingAlgorithmsWriteRule(). " + key);
  if (key !== 'keys.signingAlgorithms' || !Array.isArray(parsed) ||
      !parsed.length || parsed.indexOf('RS256') >= 0) {
    log.debug("Leaving signingAlgorithmsWriteRule().");
    return null;
  }
  log.debug("Leaving signingAlgorithmsWriteRule(). No RS256.");
  return { code: 'STS-KEYS-0167',
           problem: '"keys.signingAlgorithms" must include RS256, or be ' +
                    'empty: OpenID Connect Discovery requires RS256 in ' +
                    'id_token_signing_alg_values_supported, and it is the ' +
                    'default for ID Tokens and access tokens.' };
}
config.addWriteRule(signingAlgorithmsWriteRule);

// ---------------------------------------------------------------------------
// THE REQUEST OBJECT ENCRYPTION KEYS FOR A KEY SET, BACKFILLED WHERE THE SET WAS
// WRITTEN BEFORE THEY EXISTED (2026-09-13). `refreshTokenKeysFor()` above, step
// for step: ask whether some process already made them, make them in the set's
// own realm if not, and hand them on as an enrichment of the set every other
// process holds.
// ---------------------------------------------------------------------------
/**
 * Returns a key set's Request Object encryption keys, reading or making them
 * where the set was written before they existed.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns the keys
 */
function requestObjectKeysFor(keySet) {
  log.debug("Entering requestObjectKeysFor().");
  const keys = keySet || stsKeysFor();
  const present = keys.requestObjectEncKeys;
  if (present && present.rsa && present.rsa.publicJwk) {
    log.debug("Leaving requestObjectKeysFor(). On the set.");
    return present;
  }
  const realmId = String(keys.realm || realms.currentId());
  const held = keystore.requestObjectKeysHeldFor(realmId);
  if (held) {
    keys.requestObjectEncKeys = held;
    log.debug("Leaving requestObjectKeysFor(). Already made by this service.");
    return held;
  }
  const realm = realms.get(realmId) || realms.DEFAULT_REALM;
  const made = realms.run(realm, makeRequestObjectEncryptionKeys);
  keys.requestObjectEncKeys = made;
  log.info('Request object encryption keys were added to the "' + realmId +
           '" realm\'s key set, which was written by a build from before ' +
           'they joined it: ' + made.rsa.publicJwk.kid + ', ' +
           made.ec.publicJwk.kid + '.');
  keystore.remember(realmId, keys);
  keystore.publishShared(realmId, keys);
  log.debug("Leaving requestObjectKeysFor(). Backfilled.");
  return keys.requestObjectEncKeys || made;
}

// ---------------------------------------------------------------------------
// THE VC-API KEYS FOR A KEY SET, BACKFILLED WHERE THE SET WAS WRITTEN BEFORE
// THEY EXISTED (#598) — `browserDeviceKeysFor()` step for step, and
// `vcApiKeyFor()`, the one a curve names.
// ---------------------------------------------------------------------------
/**
 * Returns a key set's VC-API keys, reading or making them where the set was
 * written before they existed.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ ed25519, p256, p384 }`, each `{ privateKey, publicJwk }`
 */
function vcApiKeysFor(keySet) {
  log.debug("Entering vcApiKeysFor().");
  const keys = keySet || stsKeysFor();
  const present = keys.vcApiKeys;
  if (present && present.ed25519 && present.ed25519.publicJwk) {
    log.debug("Leaving vcApiKeysFor(). On the set.");
    return present;
  }
  const realmId = String(keys.realm || realms.currentId());
  const held = keystore.vcApiKeysHeldFor(realmId);
  if (held) {
    keys.vcApiKeys = held;
    log.debug("Leaving vcApiKeysFor(). Already made by this service.");
    return held;
  }
  const made = makeVcApiKeys();
  keys.vcApiKeys = made;
  log.info('VC-API keys were added to the "' + realmId + '" realm\'s key ' +
           'set, which was written by a build from before they joined it: ' +
           made.ed25519.publicJwk.kid + ', ' + made.p256.publicJwk.kid +
           ', ' + made.p384.publicJwk.kid + '.');
  keystore.remember(realmId, keys);
  keystore.publishShared(realmId, keys);
  log.debug("Leaving vcApiKeysFor(). Backfilled.");
  return keys.vcApiKeys || made;
}

/**
 * Returns the realm's VC-API key of a curve (#598): what `oid4vc/vc_api.ts`
 * signs with, and nothing else does.
 *
 * @param curve - `Ed25519`, `P-256` or `P-384`
 * @returns `{ alg, privateKey, publicJwk }`
 * @throws Error for any other curve
 */
function vcApiKeyFor(curve) {
  log.debug("Entering vcApiKeyFor(). " + curve);
  const spec = VC_API_KEY_SPECS.filter(function (one) {
    return one.curve === curve;
  })[0];
  if (!spec) {
    log.debug("Leaving vcApiKeyFor(). No such curve.");
    throw new Error('the VC-API has no ' + curve + ' key; it signs with ' +
      VC_API_KEY_SPECS.map(function (one) {
        return one.curve;
      }).join(', ') + '.');
  }
  const held = vcApiKeysFor()[spec.name];
  log.debug("Leaving vcApiKeyFor().");
  return { alg: spec.alg, privateKey: held.privateKey,
           publicJwk: held.publicJwk };
}

// ---------------------------------------------------------------------------
// THE VC-API'S HYBRID KEYS (#2635): an ML-DSA-87-ES384 and an ML-DSA-65-ES384
// key, what the VC API's two hybrid `vc+cose` issuers sign with, and only
// where an administrator lists the algorithm in `cose.algorithms`. SINCE
// #2686 A KEY FOR EVERY POST-QUANTUM `vc+cose` ISSUER: the three other
// composites with a COSE identifier, and RFC 9964's ML-DSA three, made the
// same way (`pq_jose.js`'s generateFromSeed() reads an ML-DSA key from the
// first 32 bytes, its seed). The info string names the algorithm, so the
// two keys made before #2686 are the bytes they were.
//
// **DERIVED, NOT MADE.** Each is the output of HKDF-SHA-384 over the VC API's
// own P-384 private key, with an `info` naming the algorithm and this
// purpose, turned into a key pair by `pq_jose.js`'s generateFromSeed(). So
// it has every property of the VC-API keys above for free, and nothing new
// to arbitrate: sealed and stored because its input is, the SAME in every
// worker and every node because its input is agreed there (a set made twice
// loses at `keystore.js`'s `decideKeys()`, and the adopt listener drops the
// loser's cache, which is keyed on the very KeyObject a derivation reads),
// never rotated because a did is its key (`makeVcApiKeys()`), and never in a
// JWKS: a verifier finds it in its did:jwk. A worker racing another to the
// first hybrid credential computes the same bytes and needs no lock, claim
// or compare-and-set; the per-process cache below is only a saving, and two
// requests filling it at once fill it with one value.
//
// **NOT THE P-384 KEY ITSELF.** draft-ietf-jose-pq-composite-sigs-07 asks
// that a composite's component keys not be reused outside it, and the ES384
// issuer signs with that key. HKDF's output is independent of its input for
// anyone who does not hold the input, so the composite's ECDSA half is
// another key.
// ---------------------------------------------------------------------------
// AND, SINCE #2685, A KEY FOR EVERY OTHER JOSE COMPOSITE AND EACH ML-DSA SET,
// derived the same way, for the VC API's post-quantum `vc+jwt` and
// `vc+sd-jwt` issuers — each named by its caller, none in the issuer list
// while `keys.postQuantumSigning` is off. The `info` of the two hybrids is
// unchanged, so their keys are the keys they were. SLH-DSA has none: its key
// cannot be derived (`pq_jose.generateFromSeed()`), and a key made and
// stored for it would be a member of the key set of its own, which this
// does not add.
/**
 * The post-quantum algorithms the VC API has a key of: every JOSE composite
 * (a superset of the five with a COSE identifier its `vc+cose` issuers use,
 * #2686) and each ML-DSA set.
 */
const VC_API_COMPOSITES = ['ML-DSA-87-ES384', 'ML-DSA-65-ES384']
  .concat(algorithmRegistry.compositeJoseNames().filter(function (alg) {
    return alg !== 'ML-DSA-87-ES384' && alg !== 'ML-DSA-65-ES384';
  }))
  .concat(['ML-DSA-87', 'ML-DSA-65', 'ML-DSA-44']);
// The P-384 private KeyObject a derivation read -> alg -> the derived key.
// Weak, so a set replaced by an adoption takes its derivations with it.
const vcApiCompositeCache = new WeakMap();

/**
 * Returns the realm's VC-API key for a post-quantum algorithm (#2635,
 * #2685, #2686), derived from its VC-API P-384 key.
 *
 * @param alg - one of `VC_API_COMPOSITES`: a JOSE composite or an ML-DSA set
 * @returns `{ alg, privateKey, publicJwk }`, the private key the raw bytes
 *   `pq_jose.js` signs with and the public key an AKP JWK
 * @throws Error for any other algorithm
 */
function vcApiCompositeKeyFor(alg) {
  log.debug("Entering vcApiCompositeKeyFor(). " + alg);
  if (VC_API_COMPOSITES.indexOf(String(alg)) < 0) {
    log.debug("Leaving vcApiCompositeKeyFor(). Not one.");
    // error-code: none — a programming error; vc_api.ts names one of these
    throw new Error('the VC-API has no ' + alg + ' key; its post-quantum ' +
                    'keys are ' + VC_API_COMPOSITES.join(', ') + '.');
  }
  const base = vcApiKeysFor().p384.privateKey;
  let byAlg = vcApiCompositeCache.get(base);
  if (!byAlg) {
    byAlg = new Map();
    vcApiCompositeCache.set(base, byAlg);
  }
  let out = byAlg.get(alg);
  if (!out) {
    const material = stsCrypto.hkdf('sha384',
      Buffer.from(base.export({ format: 'jwk' }).d, 'base64url'),
      Buffer.alloc(0), 'iya-sts vc-api composite key v1 ' + alg, 96);
    const pair = stsCrypto.generatePqJoseKeyFromSeed(alg, material);
    material.fill(0);
    const publicJwk = stsCrypto.akpPublicJwk(alg, pair.pub);
    publicJwk.kid = 'sts-vcapi-' + alg.toLowerCase() + '-' +
      stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
    out = { alg: alg, privateKey: pair.priv, publicJwk: publicJwk };
    byAlg.set(alg, out);
  }
  log.debug("Leaving vcApiCompositeKeyFor().");
  return out;
}

// ---------------------------------------------------------------------------
// THE BROWSER DEVICE KEYS FOR A KEY SET, BACKFILLED WHERE THE SET WAS WRITTEN
// BEFORE THEY EXISTED (#265) — `requestObjectKeysFor()` step for step.
// ---------------------------------------------------------------------------
/**
 * Returns a key set's browser device keys, reading or making them where the set
 * was written before they existed.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns the keys, with `sign` the signing key
 */
function browserDeviceKeysFor(keySet) {
  log.debug("Entering browserDeviceKeysFor().");
  const keys = keySet || stsKeysFor();
  const present = keys.browserDeviceKeys;
  if (present && present.sign && present.sign.publicJwk) {
    log.debug("Leaving browserDeviceKeysFor(). On the set.");
    return present;
  }
  const realmId = String(keys.realm || realms.currentId());
  const held = keystore.browserDeviceKeysHeldFor(realmId);
  if (held) {
    keys.browserDeviceKeys = held;
    log.debug("Leaving browserDeviceKeysFor(). Already made by this service.");
    return held;
  }
  const made = makeBrowserDeviceKeys();
  keys.browserDeviceKeys = made;
  log.info('Browser device keys were added to the "' + realmId + '" realm\'s ' +
           'key set, which was written by a build from before they joined ' +
           'it: ' + made.sign.publicJwk.kid + ', ' + made.enc.publicJwk.kid +
           '.');
  keystore.remember(realmId, keys);
  keystore.publishShared(realmId, keys);
  log.debug("Leaving browserDeviceKeysFor(). Backfilled.");
  return keys.browserDeviceKeys || made;
}

// ---------------------------------------------------------------------------
// WHICH KEY SIGNS A BROWSER DEVICE TOKEN (#265): the `browser-devices` signer
// group's ES256 key in a `hybrid-groups` realm, and the realm's dedicated
// browser device key otherwise — and while that group's keys are still being
// made. NEVER a key that signs anything else, which is why this does not go
// through `signingKeyFor()` and its per-algorithm fallback.
// ---------------------------------------------------------------------------
/**
 * Chooses the key that signs a browser device token: the `browser-devices`
 * group's ES256 key in a `hybrid-groups` realm, the dedicated key otherwise.
 * Never a key that signs anything else.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ key, kid, via }`, `via` being `group` or `dedicated`
 */
function browserDeviceSigner(keySet) {
  log.debug("Entering browserDeviceSigner().");
  const grouped = groupSignerFor('browser-device-token', 'ES256', false);
  if (grouped) {
    log.debug("Leaving browserDeviceSigner(). Group " + grouped.slot + ".");
    return { key: grouped.key, kid: grouped.kid, via: 'group' };
  }
  const own = browserDeviceKeysFor(keySet);
  log.debug("Leaving browserDeviceSigner(). Dedicated key.");
  return { key: own.sign.privateKey, kid: own.sign.publicJwk.kid,
           via: 'dedicated' };
}

// Every key that may have signed a browser device token this realm still
// accepts: the dedicated key, and the `browser-devices` group's ES256 keys
// whatever the model is NOW (a realm switched back keeps verifying what it
// issued). By kid.
/**
 * Lists every key that may have signed a browser device token this realm still
 * accepts.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns a Map of `kid` to public JWK
 */
function browserDeviceVerifiers(keySet) {
  log.debug("Entering browserDeviceVerifiers().");
  const out = new Map();
  const own = browserDeviceKeysFor(keySet);
  out.set(own.sign.publicJwk.kid, own.sign.publicJwk);
  groupMembersOf(keySet || stsKeysFor()).forEach(function (one) {
    if (one.group === 'browser-devices' && one.alg === 'ES256') {
      out.set(one.publicJwk.kid, one.publicJwk);
    }
  });
  log.debug("Leaving browserDeviceVerifiers(). " + out.size + " key(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THE XML SIGNING KEY OF A KEY SET (2026-09-22, #42, D2), BACKFILLED WHERE THE
// SET WAS WRITTEN BEFORE IT EXISTED — `requestObjectKeysFor()` step for step.
// What every XML signer and verifier here asks for, through `STS.xml`.
// ---------------------------------------------------------------------------
/**
 * Returns a key set's XML signing key, reading or generating it where the set
 * was written before it existed.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns the XML key
 */
function xmlKeyFor(keySet) {
  log.debug("Entering xmlKeyFor().");
  const keys = keySet || stsKeysFor();
  const present = keys.xmlKey;
  if (present && present.certB64) {
    log.debug("Leaving xmlKeyFor(). On the set.");
    return present;
  }
  const realmId = String(keys.realm || realms.currentId());
  const held = keystore.xmlKeyHeldFor(realmId);
  if (held) {
    keys.xmlKey = xmlKeyView(realmId, held, null);
    log.debug("Leaving xmlKeyFor(). Already made by this service.");
    return keys.xmlKey;
  }
  const made = makeRsaSigningKey('xml');
  keys.xmlKey = xmlKeyView(realmId, made, null);
  log.info('An XML signing key was added to the "' + realmId + '" realm\'s ' +
           'key set, which was written by a build from before XML signing ' +
           'had a key of its own: kid=' + keys.xmlKey.kid + '.');
  keystore.remember(realmId, keys);
  keystore.publishShared(realmId, keys);
  certifyLater(realmId, keys);
  log.debug("Leaving xmlKeyFor(). Backfilled.");
  return keys.xmlKey;
}

// ---------------------------------------------------------------------------
// THE XML GROUP'S RSA KEY, SHAPED LIKE `xmlKeyFor()`'s VIEW (2026-09-26, #68
// phase 4a). In a `hybrid-groups` realm `STS.xml` answers this instead of the
// per-algorithm XML key, so every XML signer here — SAML 2.0 and 1.1,
// WS-Federation, WS-Trust, federation, the signed metadata — signs with the
// XML group's RSA-3072 key and carries its HYBRID certificate in KeyInfo,
// without one of them being edited. Null until the key exists AND is
// certified: an XML signature travels with its certificate, and a
// self-signed one would be a key no relying party was ever given.
//
// It is a SIGNING view. The same key also DECRYPTS what a partner encrypted
// to the certificate the SAML metadata publishes, which is why
// `ownRsaDecryptionKeys()` and `ownRsaCertificates('xml')` hold it too —
// whatever the model is now, so switching back strands nothing.
// ---------------------------------------------------------------------------
function groupXmlMember(keys, slot) {
  log.debug("Entering groupXmlMember().");
  const wanted = slot || signerGroups.slotOf('xml', 'RS256');
  const found = groupMembersOf(keys).filter(function (one) {
    return one.slot === wanted;
  })[0] || null;
  log.debug("Leaving groupXmlMember(). " + (found ? 'Held.' : 'None.'));
  return found;
}

function groupXmlCertificate(keys, member) {
  log.debug("Entering groupXmlCertificate().");
  let held = null;
  try {
    held = require('./pki').publishedCertificateFor(keys.realm, 'xml',
                                                    member.slot,
                                                    member.publicJwk.kid);
  } catch (e) {
    log.debug("Caught in groupXmlCertificate(): " + ((e && e.message) || e));
    held = null;
  }
  log.debug("Leaving groupXmlCertificate().");
  return held;
}

function groupXmlKeyView(keys) {
  log.debug("Entering groupXmlKeyView().");
  if (!signerGroups.hybridGroupsOn()) {
    log.debug("Leaving groupXmlKeyView(). Per-algorithm realm.");
    return null;
  }
  const member = groupXmlMember(keys);
  if (!member) {
    // Made in the background like the JOSE groups; until then the
    // per-algorithm XML key signs (groupSignerFor() says so once).
    groupSignerFor('access-token', 'RS256', false);
    log.debug("Leaving groupXmlKeyView(). Not made yet.");
    return null;
  }
  const view = xmlViewOf(keys, member);
  log.debug("Leaving groupXmlKeyView(). " + (view ? view.kid : 'Not ' +
            'certified yet.'));
  return view;
}

// An XML group member as the view an XML signer reads — `xmlKeyView()`'s
// shape, plus `alg` and `kind` — or null until its certificate exists (an
// XML signature travels with its certificate). A post-quantum member has no
// PEM: `privateKey` is the raw bytes `pq_jose.js` signs with, and
// `crypto.signXml()` takes it (#68 phase 4b).
function xmlViewOf(keys, member) {
  log.debug("Entering xmlViewOf().");
  const held = groupXmlCertificate(keys, member);
  if (!held) {
    log.debug("Leaving xmlViewOf(). Not certified yet.");
    return null;
  }
  const view = {
    kid: member.publicJwk.kid, group: 'xml', alg: member.alg,
    kind: member.kind,
    certPem: held.certificatePem,
    certB64: stsCrypto.stripPem(held.certificatePem),
    certChainPem: held.chainPem.slice(),
    selfSignedCertPem: held.certificatePem,
    selfSignedCertB64: stsCrypto.stripPem(held.certificatePem)
  };
  Object.defineProperty(view, 'privateKey', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return member.privateKey;
    }
  });
  Object.defineProperty(view, 'privateKeyPem', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return member.kind === 'pq' ? undefined
        : member.privateKey.export({ type: 'pkcs8', format: 'pem' });
    }
  });
  log.debug("Leaving xmlViewOf(). kid=" + view.kid);
  return view;
}

// ---------------------------------------------------------------------------
// WHICH ALGORITHM AND WHICH KEY SIGN XML — ONE DECISION (#68 phase 4b).
//
// `saml/document_settings.ts` turns the answer's `name` into a
// SignatureMethod URI, and `STS.xmlSigner` hands every XML signer the
// answer's key: both read THIS, so the URI and the key can never disagree.
// The RSA family signs as it always has (the XML group's RSA-3072 key in a
// hybrid-groups realm, the per-algorithm XML key otherwise). ECDSA, ML-DSA and
// SLH-DSA sign with the XML group's own key — and fall back to rsa-sha256,
// said once, in a realm without that key or before it is certified: a
// signature under the wrong key is refused by every verifier, a signature
// under the default algorithm by none.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// A REALM'S COMPOSITE XML SIGNING KEYS (#2696): ML-DSA-65-ES384 and
// ML-DSA-87-ES384, what an XML surface signs with where its
// `<surface>.signatureAlgorithm` names one and its `xmlComposites` lists it.
//
// **DERIVED, NOT MADE**, as the VC API's hybrid keys are (#2635,
// `vcApiCompositeKeyFor()`, whose argument holds here word for word): HKDF-
// SHA-384 over the realm's XML signing key, with an `info` naming the
// algorithm and this purpose, made a key pair by `pq_jose.js`'s
// generateFromSeed(). So it is sealed, stored and agreed where its input is,
// the SAME in every worker and every node without a lock, claim or
// compare-and-set, and replaced when that key rotates (the cache below is
// keyed on the very view a rotation replaces, and the kid changes, so the
// certificate is asked for again). A key held in an HSM cannot be read to
// derive from, and such a realm has no composite XML key: its surfaces sign
// with `saml.signatureAlgorithm` and say so once.
//
// **ITS CERTIFICATE IS MADE WHEN FIRST ASKED**, by `pki.js`'s
// `certifyXmlComposite()`, and until it exists the surface signs with the
// realm-wide algorithm: a signature whose KeyInfo carried no certificate
// could be checked by nobody. Each process certifies a key at most once at a
// time; two processes certifying at once make two certificates over one key,
// both valid, the later one held.
// ---------------------------------------------------------------------------
// The XML key view a derivation read -> alg -> the derived key.
const xmlCompositeCache = new WeakMap();
// `realm|alg|kid` -> the certification in flight, so that one process asks
// once at a time.
const xmlCompositeCertifying = new Map();
// What a surface said it could not sign with, once per process.
const xmlCompositeSaid = new Set();

/**
 * Returns a key set's derived composite XML signing key (#2696).
 *
 * @param keys - the realm's key set
 * @param alg - `ML-DSA-65-ES384` or `ML-DSA-87-ES384`
 * @returns `{ alg, privateKey, publicJwk }`, or null where the realm's XML
 *   key cannot be read to derive from (an HSM key)
 */
function xmlCompositeKeyFor(keys, alg) {
  log.debug("Entering xmlCompositeKeyFor(). " + alg);
  const base = xmlKeyFor(keys);
  let byAlg = xmlCompositeCache.get(base);
  if (!byAlg) {
    byAlg = new Map();
    xmlCompositeCache.set(base, byAlg);
  }
  let out = byAlg.get(alg) || null;
  if (!out) {
    let secret;
    try {
      secret = Buffer.from(String(base.privateKey.export({ format: 'jwk' }).d),
                           'base64url');
    } catch (e) {
      log.debug("Caught in xmlCompositeKeyFor(): " + ((e && e.message) || e));
      log.debug("Leaving xmlCompositeKeyFor(). The XML key is not readable.");
      return null;
    }
    const material = stsCrypto.hkdf('sha384', secret, Buffer.alloc(0),
      'iya-sts xml composite key v1 ' + alg, 96);
    secret.fill(0);
    const pair = stsCrypto.generatePqJoseKeyFromSeed(alg, material);
    material.fill(0);
    const publicJwk = stsCrypto.akpPublicJwk(alg, pair.pub);
    publicJwk.kid = 'sts-xml-' + alg.toLowerCase() + '-' +
      stsCrypto.jwkThumbprint(publicJwk, { truncate: 16 });
    out = { alg: alg, privateKey: pair.priv, publicJwk: publicJwk };
    byAlg.set(alg, out);
  }
  log.debug("Leaving xmlCompositeKeyFor().");
  return out;
}

/**
 * Certifies a key set's composite XML signing key, once at a time per
 * process (#2696).
 *
 * @param keys - the realm's key set; the ambient realm's when absent
 * @param alg - `ML-DSA-65-ES384` or `ML-DSA-87-ES384`
 * @returns a promise of `pki.js`'s answer, or a refusal where no key can be
 *   derived
 */
function certifyXmlCompositeKey(keys, alg) {
  log.debug("Entering certifyXmlCompositeKey(). " + alg);
  const keySet = keys || stsKeysFor();
  const derived = xmlCompositeKeyFor(keySet, alg);
  if (!derived) {
    log.debug("Leaving certifyXmlCompositeKey(). No key.");
    return Promise.resolve(errorCodes.mark({ ok: false,
      errors: ['The realm\'s XML signing key cannot be read to derive a ' +
               alg + ' key from.'] }, 'STS-PKI-0330'));
  }
  const handle = keySet.realm + '|' + alg + '|' + derived.publicJwk.kid;
  let pending = xmlCompositeCertifying.get(handle);
  if (!pending) {
    pending = require('./pki').certifyXmlComposite(keySet.realm, alg,
                                                    derived.publicJwk)
      .then(function (done) {
        xmlCompositeCertifying.delete(handle);
        return done;
      }, function (e) {
        log.debug("Caught in certifyXmlCompositeKey(): " +
                  ((e && e.message) || e));
        xmlCompositeCertifying.delete(handle);
        log.error(errorCodes.tag('STS-PKI-0330') + 'helpers: the ' + alg +
                  ' XML signing key could not be certified: ' +
                  ((e && e.message) || e));
        return { ok: false, errors: [String((e && e.message) || e)] };
      });
    xmlCompositeCertifying.set(handle, pending);
  }
  log.debug("Leaving certifyXmlCompositeKey().");
  return pending;
}

/**
 * The signer view of a composite XML key, or null — and the reason said once
 * — where the surface may not sign with it, it cannot be derived, or it is
 * not certified yet (when it asks for the certificate).
 *
 * @param keys - the realm's key set
 * @param surface - the ambient XML surface
 * @param alg - the composite's JOSE name
 * @param reading - true for a report: nothing is said, no XML key is made
 *   and no certificate is asked for
 * @returns the view, or null
 */
function xmlCompositeView(keys, surface, alg, reading) {
  log.debug("Entering xmlCompositeView(). " + surface + " " + alg);
  const say = function (reason) {
    if (reading) {
      return;
    }
    const said = keys.realm + '|' + surface + '|' + alg + '|' + reason;
    if (!xmlCompositeSaid.has(said)) {
      xmlCompositeSaid.add(said);
      log.warn(errorCodes.tag('STS-CORE-0190') + 'helpers: ' + surface +
               '.signatureAlgorithm is ' + alg + ' in the "' + keys.realm +
               '" realm, and ' + reason + '; ' + surface + ' signs with ' +
               'saml.signatureAlgorithm instead.');
    }
  };
  const refused = signaturePolicy.xmlCompositeCause(alg);
  if (refused) {
    say(surface + '.xmlComposites does not list it');
    log.debug("Leaving xmlCompositeView(). Not enabled here.");
    return null;
  }
  // `xmlKeyFor()` MAKES the XML key of a set written before it existed, and
  // certifies it; a report does neither.
  const derived = reading && !keys.xmlKey ? null
    : xmlCompositeKeyFor(keys, alg);
  if (!derived) {
    say('its XML signing key cannot be read to derive one from');
    log.debug("Leaving xmlCompositeView(). No key.");
    return null;
  }
  let held = null;
  try {
    held = require('./pki').publishedCertificateFor(keys.realm, 'xml',
      'xml/' + alg, derived.publicJwk.kid);
  } catch (e) {
    log.debug("Caught in xmlCompositeView(): " + ((e && e.message) || e));
    held = null;
  }
  if (!held) {
    if (!reading) {
      certifyXmlCompositeKey(keys, alg);
    }
    say('its certificate is being made');
    log.debug("Leaving xmlCompositeView(). Not certified yet.");
    return null;
  }
  const view = {
    kid: derived.publicJwk.kid, group: 'xml', alg: alg, kind: 'pq',
    composite: true,
    certPem: held.certificatePem,
    certB64: stsCrypto.stripPem(held.certificatePem),
    certChainPem: held.chainPem.slice(),
    selfSignedCertPem: held.certificatePem,
    selfSignedCertB64: stsCrypto.stripPem(held.certificatePem)
  };
  Object.defineProperty(view, 'privateKey', {
    enumerable: false, configurable: true,
    get: function () {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return derived.privateKey;
    }
  });
  log.debug("Leaving xmlCompositeView(). kid=" + view.kid);
  return view;
}

const xmlFallbackSaid = new Set();

/**
 * Decides which algorithm and which key sign XML in the ambient realm, from
 * `saml.signatureAlgorithm`.
 *
 * An algorithm the realm holds no certified XML group key for falls back to
 * rsa-sha256, said once.
 *
 * `options.read` asks the same question for a REPORT (#2767): the same
 * decision, with nothing made, certified or said by it. Its answer carries no
 * key, and `wanted` names the algorithm the surface is set to sign with and
 * holds no certified key for, or ''.
 *
 * @param [options] - `read`, true for a report
 * @returns `{ name, view }`, with `fellBack: true` on a fallback; for a
 *   report `{ name, view: null, wanted }`
 */
// The chosen XML algorithm, or the first listed one where a list leaves it out
// and it reached the store anyway. A hot path: no Entering/Leaving pair.
function xmlAlgorithmWithinList(asked) {
  const row = signaturePolicy.xmlRowNamed(asked);
  if (!row || !signaturePolicy.signCause('xml', row.xml)) {
    return asked;
  }
  const first = signaturePolicy.effective('xml', 'sign')[0];
  return first ? String(first).split('#')[1] : asked;
}

function xmlSignatureChoice(options) {
  log.debug("Entering xmlSignatureChoice().");
  const reading = !!(options && options.read);
  let wanted = '';
  const keys = stsKeysFor();
  // THE SURFACE'S OWN ALGORITHM FIRST (#2696): `<surface>.signatureAlgorithm`
  // on the ambient XML surface, empty meaning `saml.signatureAlgorithm`. A
  // composite is signed with only where the surface lists it and its key is
  // certified; otherwise the realm-wide algorithm signs, said once.
  const surface = signaturePolicy.xmlSurface();
  const own = surface
    ? String(mode.valueInForce(surface + '.signatureAlgorithm') || '') : '';
  const ownRow = own ? signaturePolicy.xmlRowNamed(own) : null;
  if (ownRow && ownRow.pqc === 'composite') {
    const compositeView = xmlCompositeView(keys, surface, ownRow.id,
                                           reading);
    if (compositeView) {
      log.debug("Leaving xmlSignatureChoice(). " + own + " on " + surface +
                ".");
      return { name: own, view: reading ? null : compositeView, wanted: '' };
    }
    // Enabled here, and no certified key for it: not a choice the surface
    // was refused.
    wanted = signaturePolicy.xmlCompositeCause(ownRow.id) ? '' : own;
  }
  const asked = xmlAlgorithmWithinList(String(
    (own && !(ownRow && ownRow.pqc === 'composite') ? own : '') ||
    mode.valueInForce('saml.signatureAlgorithm') || 'rsa-sha256'));
  const rsaView = function () {
    log.debug("Entering rsaView().");
    log.debug("Leaving rsaView().");
    // A pinned XML key first, where the realm signs with one (#263).
    return pinnedXmlView(keys) || groupXmlKeyView(keys) || xmlKeyFor(keys);
  };
  if (signerGroups.isRsaXmlAlgorithm(asked)) {
    log.debug("Leaving xmlSignatureChoice(). " + asked + ".");
    // `rsaView()` may make a hybrid-groups realm's keys, so a report does
    // not ask for it.
    return { name: asked, view: reading ? null : rsaView(),
             wanted: wanted };
  }
  const member = signerGroups.hybridGroupsOn()
    ? groupXmlMember(keys, signerGroups.xmlSlotFor(asked)) : null;
  const view = member ? xmlViewOf(keys, member) : null;
  if (!view && reading) {
    log.debug("Leaving xmlSignatureChoice(). Would fall back.");
    return { name: 'rsa-sha256', view: null, fellBack: true,
             wanted: wanted ||
               (signerGroups.hybridGroupsOn() ? asked : '') };
  }
  if (!view) {
    const said = keys.realm + '|' + asked;
    if (!xmlFallbackSaid.has(said)) {
      xmlFallbackSaid.add(said);
      log.warn(errorCodes.tag('STS-CORE-0028') + 'helpers: ' +
               'saml.signatureAlgorithm is "' + asked + '" in the "' +
               keys.realm + '" realm, which ' +
               (signerGroups.hybridGroupsOn()
                 ? 'has no certified XML group key for it yet'
                 : 'is not in the hybrid-groups signer model, so has no ' +
                   'key for it') + '; XML is signed with rsa-sha256 instead.');
    }
    log.debug("Leaving xmlSignatureChoice(). Fell back to rsa-sha256.");
    return { name: 'rsa-sha256', view: rsaView(), fellBack: true };
  }
  log.debug("Leaving xmlSignatureChoice(). " + asked + ".");
  return { name: asked, view: reading ? null : view, wanted: wanted };
}

// FORGET THE BUILT KEY SETS so the factory runs again, which is as close to a
// restart as one process can get. `realms.keyed()` exposes its map as
// `existing()`, which is the seam that makes this a clear rather than a
// reimplementation.
//
// Exported for `tests/keystore.js` and for nothing else — see the same note on
// `keystore.reset()`. Nothing in the service calls it, and nothing should: a
// running service that forgot its signing key would publish a new JWKS and
// invalidate every token it had issued, which is precisely what the keystore
// exists to prevent.
/**
 * Forgets every built key set so the factory runs again. For
 * `tests/keystore.js` only; nothing in the service calls it.
 */
function resetStsKeys() {
  log.debug("Entering resetStsKeys().");
  hsmResolvedRealms.clear();
  const held = stsKeysFor.existing();
  if (held && typeof held.clear === 'function') {
    held.clear();
  }
  log.debug("Leaving resetStsKeys().");
}

/**
 * The ambient realm's signing key set, read through a proxy so every property
 * is the current realm's.
 *
 * `STS.xml` is the XML signing key and `STS.xmlSigner` the key for the
 * configured XML signature algorithm; everything else is the JOSE key set.
 */
const STS = /** @type {any} */ (new Proxy({}, {
  get: function (target, prop) {
    log.debug("Entering get().");
    log.debug("Leaving get().");
    // `STS.xml` (2026-09-22, #42, D2): the XML signing key's view, backfilled
    // on a set written before it existed. Every XML signer and verifier here
    // reads it; everything else on `STS` is the JOSE key, as it always was.
    if (prop === 'xml') {
      // The XML group's key in a hybrid-groups realm (#68), else the
      // per-algorithm XML key.
      const current = stsKeysFor();
      return groupXmlKeyView(current) || xmlKeyFor(current);
    }
    // `STS.xmlSigner` (#68 phase 4b): the key for the CONFIGURED XML
    // signature algorithm — xmlSignatureChoice()'s. `STS.xml` stays the RSA
    // key, because the SAML metadata publishes its certificate for
    // ENCRYPTION too, and an ECDSA or ML-DSA key cannot receive an encrypted
    // assertion.
    if (prop === 'xmlSigner') {
      return xmlSignatureChoice().view;
    }
    return stsKeysFor()[prop];
  },
  has: function (target, prop) {
    log.debug("Entering has().");
    log.debug("Leaving has().");
    return prop in stsKeysFor();
  },
  ownKeys: function () {
    log.debug("Entering ownKeys().");
    log.debug("Leaving ownKeys().");
    return Reflect.ownKeys(stsKeysFor());
  },
  getOwnPropertyDescriptor: function (target, prop) {
    log.debug("Entering getOwnPropertyDescriptor().");
    const d = Object.getOwnPropertyDescriptor(stsKeysFor(), prop);
    log.debug("Leaving getOwnPropertyDescriptor().");
    // A proxy may not report a property as non-configurable when its target has
    // no such property, and this target is permanently empty. Marking every
    // descriptor configurable is what keeps Object.keys() and a spread legal
    // over this — the JWKS builder spreads it.
    return d ? Object.assign({}, d, { configurable: true }) : undefined;
  }
}));


// ===========================================================================
// KEY GENERATIONS (2026-09-22, #42 and #48; the plan on #49, Part 3).
//
// A realm's signing keys ROTATE: each is replaced every
// `signing.rotationIntervalDays` (product mode only —
// `mode.rotatesSigningKeys()` — because a development process makes new keys
// at every start anyway), and on demand. What rotates is a UNIT — (realm, use case, algorithm), rcbj's D2
// — which is exactly one of `pki.js`'s certificate slots: `jose:RS256`,
// `xml:RS256`, `jose:ES256:P-256`, `jose:EdDSA:Ed448`, `jose:ML-DSA-65`, …
//
// **EACH UNIT HAS ONE CURRENT KEY, AT MOST ONE `next` AND ANY NUMBER OF
// `retired`.** The CURRENT key of every unit is where it always was on the set
// — `privateKeyPem`/`kid` for `jose:RS256`, `xmlKey` for `xml:RS256`, an
// `extraKeys` or `pqKeys` entry for the others — so every one of the ~80
// readers of `STS` reads the current generation and changed nothing. The
// others are `keys.generations.standby`:
//
//   * `next` is minted AHEAD of its promotion and PUBLISHED at once — in the
//     JWKS, the SAML and WS-Federation metadata and the crypto metadata
//     document — so by the time it signs, every relying party that refreshed
//     its copy since the last rotation already holds it. It signs nothing.
//   * `retired` was current until a promotion. It signs nothing, still
//     VERIFIES (every "is this one of ours" check here asks the lookup below)
//     and, for RSA, still DECRYPTS — something encrypted to a certificate a
//     partner fetched before the rotation still opens — until its
//     `retiredUntil`, when `signing.retire` drops it and supersedes its
//     certificate.
//
// **NOTHING HERE MAKES A KEY A NEW WAY OR SIGNS A NEW WAY** (rcbj's rule of
// 2026-09-21): a `next` key is made by the builders the current one was —
// makeRsaSigningKey(), curveKeyFrom() over CURVE_KEY_SPECS, pqKeyFrom() — and
// every signature and verification is still `common/crypto.js`'s. What is here
// is the bookkeeping: which key is which, and a new blob handed to
// `keystore.replaceKeySet()`, which is the one door by which a realm's keys
// change while in use and which bumps nothing itself — the GENERATION counter
// on the blob is what every copy is judged by (`keystore.js`,
// serialiseGenerations()). A higher counter replaces the set in use only when
// `keystore.supersedes()` says it is a rotation of that set.
// ===========================================================================

// Every unit a key set holds a current key for, with where that key sits.
/**
 * Lists every signing unit a key set holds a current key for, with where that
 * key sits.
 *
 * @param keys - the realm's key set
 * @returns one row per unit: `unit`, `useCase`, `slot`, `alg`, `kind`, `kid`,
 * and the key's index where it has one
 */
function signingUnitsOf(keys) {
  log.debug("Entering signingUnitsOf().");
  const out = [{ unit: 'jose:RS256', useCase: 'jose', slot: 'RS256',
                 alg: 'RS256', kind: 'rsa', kid: keys.kid }];
  const xml = keys.xmlKey;
  if (xml && xml.kid) {
    out.push({ unit: 'xml:RS256', useCase: 'xml', slot: 'RS256', alg: 'RS256',
               kind: 'rsa', kid: xml.kid });
  }
  (keys.extraKeys || []).forEach(function (one, i) {
    const slot = certificateSlotOf(one);
    out.push({ unit: 'jose:' + slot, useCase: 'jose', slot: slot,
               alg: one.alg, crv: (one.publicJwk && one.publicJwk.crv) || '',
               kind: 'curve', kid: one.publicJwk.kid, index: i });
  });
  const pqState = pqStateOf(keys);
  if (pqState) {
    (keys.pqKeys || []).forEach(function (one, i) {
      out.push({ unit: 'jose:' + one.alg, useCase: 'jose', slot: one.alg,
                 alg: one.alg, kind: 'pq', kid: one.publicJwk.kid, index: i });
    });
  }
  // THE BBS KEY (2026-09-22, #49 P5): a unit of its own, once the realm has
  // made one (bbsKeyPair()). It has no certificate — bbs-2023 keys are not
  // X.509 subjects — so the PKI passes it by.
  if (keys.bbsKey && keys.bbsKey.publicKey) {
    out.push({ unit: BBS_UNIT, useCase: 'bbs', slot: 'BBS', alg: 'BBS',
               kind: 'bbs', kid: bbsKidOf(keys.bbsKey.publicKey) });
  }
  // THE SIGNER GROUPS (2026-09-26, #68): one unit per CERTIFICATE — a
  // classical key with its ML-DSA partner, or SLH-DSA alone — because a new
  // key in either half of a hybrid certificate is a new certificate, so the
  // two halves can only rotate together. The row names the certificate's
  // primary key; `pairedSlot` names the partner rotated with it.
  groupMembersOf(keys).filter(function (one) {
    return !(one.kind === 'pq' && one.pairedSlot);
  }).forEach(function (one) {
    const grp = signerGroups.group(one.group);
    const ca = grp ? grp.pkiUseCase : 'jose';
    out.push({ unit: ca + ':' + one.slot, useCase: ca, slot: one.slot,
               alg: one.alg, kind: 'group', memberKind: one.kind,
               group: one.group, pairedSlot: one.pairedSlot || null,
               kid: one.publicJwk.kid });
  });
  log.debug("Leaving signingUnitsOf(). " + out.length + " unit(s).");
  return out;
}

// The standby entries of a set (`next` and `retired`), optionally of one unit.
/**
 * Lists a key set's standby entries, the `next` and `retired` keys.
 *
 * @param keys - the realm's key set
 * @param unit - a unit to narrow to; every unit when absent
 * @returns the standby entries
 */
function standbyOf(keys, unit) {
  log.debug("Entering standbyOf().");
  const all = (keys && keys.generations && keys.generations.standby) || [];
  log.debug("Leaving standbyOf().");
  return unit ? all.filter(function (one) {
    return one.unit === unit;
  }) : all.slice();
}

// Is a retired entry still within its grace? A `next` entry always is.
function standbyLive(one, nowMs) {
  log.debug("Entering standbyLive().");
  log.debug("Leaving standbyLive().");
  return one.role !== 'retired' ||
         !(Number(one.retiredUntil) > 0) ||
         Number(one.retiredUntil) > (nowMs || Date.now());
}

// ---------------------------------------------------------------------------
// "IS THIS ONE OF OURS?" — THE ONE LOOKUP (2026-09-22, #42). Every place this
// service verifies its OWN signature — an access token presented back to it,
// a refresh token, a token to introspect or revoke or exchange, an assertion
// it issued — checked it against `STS.certPem`, the one current key. With
// generations that is wrong the moment after a promotion: everything signed
// before it would stop verifying. So each of them asks this.
//
// The candidates of a use case's RSA unit, CURRENT FIRST, then `next`, then
// every retired key still in its grace, each with the certificate it
// publishes (its own generation slot's, or the self-signed one it was born
// with). Selection only: the verification is still `crypto.js`'s.
// ---------------------------------------------------------------------------
/**
 * Lists the certificates a signature this realm made with a use case's RSA unit
 * may verify against: current first, then `next`, then each retired key still
 * in its grace.
 *
 * The one lookup every "is this ours" check asks, so a signature made before a
 * rotation still verifies. Selection only; the verification is `crypto.js`'s.
 *
 * @param useCaseId - `jose` or `xml`
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ kid, certPem, role, chainPem }` rows
 */
function ownRsaCertificates(useCaseId, keySet) {
  log.debug("Entering ownRsaCertificates(). use=" + useCaseId);
  const keys = keySet || stsKeysFor();
  const out = [];
  if (useCaseId === 'xml') {
    // The XML group's key FIRST where the realm signs with it (#68), and in
    // the list whenever it exists, so the SAML metadata publishes both and a
    // realm switched back still verifies what it signed.
    const member = groupXmlMember(keys);
    const groupCert = member ? groupXmlCertificate(keys, member) : null;
    const groupRow = groupCert
      ? { kid: member.publicJwk.kid, certPem: groupCert.certificatePem,
          role: 'current', chainPem: groupCert.chainPem.slice() }
      : null;
    if (groupRow && signerGroups.hybridGroupsOn()) {
      out.push(groupRow);
    }
    const xml = xmlKeyFor(keys);
    // Its stored chain beside it (#1064), for the metadata's X509Data.
    out.push({ kid: xml.kid, certPem: xml.certPem, role: 'current',
               chainPem: (xml.certChainPem || []).slice() });
    if (groupRow && !signerGroups.hybridGroupsOn()) {
      out.push(groupRow);
    }
  } else {
    out.push({ kid: keys.kid, certPem: keys.certPem, role: 'current',
               chainPem: (keys.certChainPem || []).slice() });
  }
  const now = Date.now();
  let pki = null;
  try {
    pki = require('./pki');
  } catch (e) {
    log.debug("Caught in ownRsaCertificates(): " + ((e && e.message) || e));
    pki = null;
  }
  standbyOf(keys, useCaseId + ':RS256').filter(function (one) {
    return standbyLive(one, now);
  }).sort(function (a, b) {
    return (a.role === 'next' ? 0 : 1) - (b.role === 'next' ? 0 : 1) ||
           (Number(b.retiredAt) || 0) - (Number(a.retiredAt) || 0);
  }).forEach(function (one) {
    const held = pki ? pki.publishedCertificateFor(keys.realm, useCaseId,
                                                   'RS256', one.kid) : null;
    out.push({ kid: one.kid, certPem: held ? held.certificatePem : one.certPem,
               role: one.role, chainPem: held ? held.chainPem.slice() : [] });
  });
  // THE PINNED RSA KEY OF THIS USE CASE (#263), published from the moment
  // it is pinned until its grace after an unpin ends. Its role is `pinned`,
  // never `current` — the JWKS takes every non-current row as an extra key,
  // and `current` is the generated key's. An XML signer's is put FIRST while
  // it signs, which is what the SAML metadata's signing KeyDescriptors lead
  // with.
  pinnedSignersOf(keys, useCaseId).filter(function (one) {
    return one.kind === 'rsa';
  }).forEach(function (one) {
    const row = { kid: one.kid, certPem: one.certificatePem,
                  role: 'pinned', pinnedRole: one.role,
                  chainPem: one.chainPem.slice() };
    if (useCaseId === 'xml' && one.role === 'active' &&
        pkiForPins().pinnedSignersOn(keys.realm)) {
      out.unshift(row);
    } else {
      out.push(row);
    }
  });
  log.debug("Leaving ownRsaCertificates(). " + out.length + " candidate(s).");
  return out;
}

// ---------------------------------------------------------------------------
// EVERY CERTIFICATE AN XML SIGNATURE OF THIS REALM MAY BE MADE UNDER (#68
// phase 4b): the RSA ones `ownRsaCertificates('xml')` lists, and the XML
// signer group's ECDSA and post-quantum certificates (ML-DSA's own, D7) —
// current and every live generation — with the CONFIGURED signer's first. For
// verifying this realm's own XML and for the metadata's `use="signing"`
// KeyDescriptors ONLY: `ownRsaCertificates()` stays RSA because the same
// metadata publishes an ENCRYPTION key, which an ECDSA or ML-DSA key is not.
// ---------------------------------------------------------------------------
/**
 * Lists every certificate an XML signature of this realm may be made under: the
 * RSA ones and the XML signer group's, the configured signer's first. For
 * verification and signing metadata only.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ kid, certPem, role, chainPem }` rows
 */
function ownXmlSigningCertificates(keySet) {
  log.debug("Entering ownXmlSigningCertificates().");
  const keys = keySet || stsKeysFor();
  const out = ownRsaCertificates('xml', keys);
  const seen = new Set(out.map(function (one) {
    return String(one.kid);
  }));
  let pki = null;
  try {
    pki = require('./pki');
  } catch (e) {
    log.debug("Caught in ownXmlSigningCertificates(): " +
              ((e && e.message) || e));
    pki = null;
  }
  if (!pki) {
    log.debug("Leaving ownXmlSigningCertificates(). RSA only.");
    return out;
  }
  const now = Date.now();
  const candidates = groupMembersOf(keys).filter(function (one) {
    return one.group === 'xml';
  }).map(function (one) {
    return { kid: one.publicJwk.kid, slot: one.slot, role: 'current' };
  }).concat(standbyOf(keys).filter(function (one) {
    return one.kind === 'group' && one.group === 'xml' &&
           standbyLive(one, now);
  }).map(function (one) {
    return { kid: one.kid, slot: one.slot, role: one.role };
  }));
  const extra = [];
  candidates.forEach(function (one) {
    if (seen.has(one.kid)) {
      return;
    }
    const held = pki.publishedCertificateFor(keys.realm, 'xml', one.slot,
                                             one.kid);
    if (held) {
      seen.add(one.kid);
      extra.push({ kid: one.kid, certPem: held.certificatePem,
                   role: one.role, chainPem: held.chainPem.slice() });
    }
  });
  // THE COMPOSITE XML KEYS (#2696) the ambient XML surface enables and the
  // realm has certified: what this service signed with them is its own too.
  signaturePolicy.xmlComposites().filter(function (name) {
    return /^ML-DSA-/.test(name);
  }).forEach(function (alg) {
    const derived = xmlCompositeKeyFor(keys, alg);
    const held = derived ? pki.publishedCertificateFor(keys.realm, 'xml',
      'xml/' + alg, derived.publicJwk.kid) : null;
    if (held && !seen.has(derived.publicJwk.kid)) {
      seen.add(derived.publicJwk.kid);
      extra.push({ kid: derived.publicJwk.kid, certPem: held.certificatePem,
                   role: 'composite', chainPem: held.chainPem.slice() });
    }
  });
  const choice = xmlSignatureChoice();
  const first = extra.filter(function (one) {
    return choice.view && one.kid === choice.view.kid;
  });
  const rest = extra.filter(function (one) {
    return !(choice.view && one.kid === choice.view.kid);
  });
  log.debug("Leaving ownXmlSigningCertificates(). " +
            (out.length + extra.length) + ".");
  return first.concat(out, rest);
}

/**
 * Reads a compact JWS's header without verifying anything.
 *
 * @param token - the token
 * @returns the header, or `{}` when it does not parse
 */
function peekJoseHeader(token) {
  log.debug("Entering peekJoseHeader().");
  try {
    const header = JSON.parse(Buffer.from(String(token || '').split('.')[0],
                                          'base64url').toString('utf8'));
    log.debug("Leaving peekJoseHeader().");
    return header && typeof header === 'object' ? header : {};
  } catch (e) {
    log.debug("Caught in peekJoseHeader(): " + ((e && e.message) || e));
    log.debug("Leaving peekJoseHeader(). Unreadable.");
    return {};
  }
}

// The candidates a token's own `kid` picks among: the ONE it names, when it
// names one of them (under either spelling, `keys.kidFormat`), and otherwise
// all of them in order — which is also what a token with no `kid` gets.
function candidatesForKid(candidates, headerKid) {
  log.debug("Entering candidatesForKid().");
  if (headerKid) {
    const named = candidates.filter(function (one) {
      return kidNamesKey(headerKid, one.kid);
    });
    if (named.length) {
      log.debug("Leaving candidatesForKid(). Named.");
      return named;
    }
  }
  log.debug("Leaving candidatesForKid(). Every candidate.");
  return candidates;
}

// ---------------------------------------------------------------------------
// WHICH SIGNER-GROUP KEY SIGNS THIS (2026-09-26, #68 phase 3).
//
// In a realm whose `keys.signerModel` is `hybrid-groups`, a signature made
// for a JOSE use case (`common/jose_certificate_header.js`'s ids — the name
// every signing call already passes as `certificateHeader`) signs with its
// GROUP's key for the algorithm: the RSA-3072 key for every RS* and PS*, the
// P-256 key for ES256, the P-384 key for ES384, and the group's own ML-DSA or
// SLH-DSA key for those. Anything else answers null, and the caller signs
// with the per-algorithm key exactly as before — rcbj's D6, the fallback for
// an algorithm outside the set (ES512, ES256K, EdDSA, the composites).
//
// **A GROUP WHOSE KEYS DO NOT EXIST YET** (a realm switched to the model since
// the service started) starts making them and answers null for now, said once
// per realm: signing never waits on key generation, and the per-algorithm key
// it falls back to is the one every verifier already holds.
//
// `allowPq` is false for the synchronous `signJwt()`, which has never signed
// a post-quantum algorithm (`ownSignerFor()` refuses them).
// ---------------------------------------------------------------------------
const groupsPendingSaid = new Set();

// Whether a signer group's keys are this realm's GENERAL JOSE keys — the ones
// published in the JWKS and accepted as a verifier of this realm's own JWTs.
// Two groups are not: the XML group signs XML, and the browser-devices group
// (#265) signs only the remembered-browser token, which `browser_devices.ts`
// reads with keys of its own choosing; publishing it, or accepting it for an
// access token, would let one kind of token stand in for another.
function isGeneralJoseGroup(group) {
  log.debug("Entering isGeneralJoseGroup().");
  log.debug("Leaving isGeneralJoseGroup().");
  return group !== 'xml' && group !== 'browser-devices';
}

function groupMembersOf(keys) {
  log.debug("Entering groupMembersOf().");
  log.debug("Leaving groupMembersOf().");
  return (keys && keys.signerGroups) || [];
}

/**
 * Finds the signer-group key that signs an algorithm for a use case in a
 * `hybrid-groups` realm.
 *
 * Answers null outside that model, for an algorithm outside the group, and
 * while the group's keys are still being made; the caller then signs with the
 * per-algorithm key.
 *
 * @param useCaseId - the certificate-header use case
 * @param alg - the JWS algorithm
 * @param allowPq - false to refuse a post-quantum algorithm
 * @returns `{ key, kid, slot, group }`, or null
 */
function groupSignerFor(useCaseId, alg, allowPq) {
  log.debug("Entering groupSignerFor(). use=" + useCaseId + ", alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  const grp = useCaseId ? signerGroups.groupForUseCase(useCaseId) : null;
  if (!spec || spec.family === 'hmac' || !grp ||
      !signerGroups.hybridGroupsOn() ||
      (spec.family === 'pq' &&
       (!allowPq || !stsCrypto.postQuantumSigningOn()))) {
    log.debug("Leaving groupSignerFor(). Not a group signature.");
    return null;
  }
  const keys = stsKeysFor();
  const members = groupMembersOf(keys);
  if (!members.length) {
    if (!groupsPendingSaid.has(keys.realm)) {
      groupsPendingSaid.add(keys.realm);
      log.warn(errorCodes.tag('STS-CORE-0028') + 'helpers: the "' +
               keys.realm + '" realm is in the hybrid-groups signer model ' +
               'and its group keys are still being made, so its group ' +
               'signatures use the per-algorithm keys until they exist.');
    }
    signerGroupsForAsync(keys).catch(function (err) {
      log.warn(errorCodes.tag('STS-CORE-0028') + 'helpers: the "' +
               keys.realm + '" realm\'s signer-group keys could not be ' +
               'made: ' + err.message);
    });
    log.debug("Leaving groupSignerFor(). Not made yet.");
    return null;
  }
  const wantedSlot = spec.family === 'rsa'
    ? signerGroups.slotOf(grp.id, 'RS256')
    : (spec.family === 'pq' ? null : signerGroups.slotOf(grp.id, alg));
  const found = members.filter(function (one) {
    return one.group === grp.id &&
           (wantedSlot ? one.slot === wantedSlot : one.alg === alg);
  })[0];
  if (!found) {
    log.debug("Leaving groupSignerFor(). Outside the set: " + alg + ".");
    return null;
  }
  log.debug("Leaving groupSignerFor(). " + found.slot + ".");
  return { key: found.privateKey, kid: found.publicJwk.kid,
           slot: found.slot, group: grp.id };
}

// The group members that can VERIFY a token of `alg`, whatever the model is
// NOW: keys a realm made stay verifiable after it is switched back, so a
// token issued under the groups does not stop verifying. The XML group is
// not a JOSE signer and is not here.
function groupVerifiersFor(alg) {
  log.debug("Entering groupVerifiersFor(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (!spec || spec.family === 'hmac') {
    log.debug("Leaving groupVerifiersFor(). None.");
    return [];
  }
  const keys = stsKeysFor();
  const now = Date.now();
  const matches = function (group, memberKind, memberAlg) {
    log.debug("Entering matches().");
    log.debug("Leaving matches().");
    if (!isGeneralJoseGroup(group)) {
      return false;
    }
    return spec.family === 'rsa' ? memberKind === 'rsa' : memberAlg === alg;
  };
  const out = groupMembersOf(keys).filter(function (one) {
    return matches(one.group, one.kind, one.alg);
  }).concat(
    // AND EVERY LIVE GENERATION OF A GROUP KEY — `next`, and retired within
    // its grace (phase 2b) — so a token signed before a rotation still
    // verifies, as a per-algorithm key's does through ownCandidatesFor().
    standbyOf(keys).filter(function (one) {
      return one.kind === 'group' && standbyLive(one, now) &&
             matches(one.group, one.memberKind, one.alg);
    }));
  log.debug("Leaving groupVerifiersFor(). " + out.length + ".");
  return out;
}

// ===========================================================================
// PINNED SIGNERS (2026-09-27, #263) — a key pair an operator pinned into a
// `jose` or `xml` slot on /admin/pki, SIGNING in place of the generated key
// where the realm's `pki.pinnedSigners` is on. The record, its lifecycle and
// every check on it are `pki.js`'s (`pinSigner()`); what is here is the one
// thing only this file answers — which key signs — at the points that answer
// it: `signingKeyFor()` and its asynchronous twin, `ownSignerFor()` and
// `signJwt()` for JWS, `xmlSignatureChoice()` for XML.
//
// **THE GENERATED KEY IS NOT REPLACED IN THE SET, AND THAT IS DELIBERATE.** It
// stays the unit's current key, published and verifying, so everything it
// signed before the pin goes on verifying and an unpin makes it the signer
// again with nothing new to publish. The pinned key is ADDED to what is
// published and verified — `ownRsaCertificates()`, `ownCandidatesFor()`,
// `allVerificationKeys()`, `publicJwkOfKid()`, `pinnedPublishedJwks()` — from
// the moment it is pinned (ahead of its use) until its grace after an unpin
// ends. `STS.xml`, which the SAML metadata also publishes for ENCRYPTION,
// stays the generated key: a pinned key signs.
// ===========================================================================
function pkiForPins() {
  log.debug("Entering pkiForPins().");
  try {
    log.debug("Leaving pkiForPins().");
    return require('./pki');
  } catch (e) {
    log.debug("Caught in pkiForPins(): " + ((e && e.message) || e));
    log.debug("Leaving pkiForPins(). No certificate authority here.");
    return null;
  }
}

// Every pinned signer this realm publishes (pending, active, retired within
// its grace), optionally of one use case.
/**
 * Lists every pinned signer a realm publishes: pending, active, and retired
 * within its grace.
 *
 * @param keys - the realm's key set
 * @param useCaseId - a use case to narrow to; every use case when absent
 * @returns the pinned signers
 */
function pinnedSignersOf(keys, useCaseId) {
  log.debug("Entering pinnedSignersOf().");
  const pki = pkiForPins();
  const all = pki && keys ? pki.pinnedSignersFor(keys.realm) : [];
  log.debug("Leaving pinnedSignersOf(). " + all.length + ".");
  return all.filter(function (one) {
    return !useCaseId || one.useCase === useCaseId;
  });
}

// The `jose` slot an algorithm signs from: `certificateSlotOf()`'s naming.
/**
 * Names the `jose` certificate slot an algorithm signs from, in
 * `certificateSlotOf()`'s naming.
 *
 * @param alg - the JWS algorithm
 * @returns the slot, such as `RS256`, `ES256:P-256` or `ML-DSA-44`; '' for an
 * unknown algorithm
 */
function joseSlotForAlg(alg) {
  log.debug("Entering joseSlotForAlg(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (!spec) {
    log.debug("Leaving joseSlotForAlg(). Unknown.");
    return '';
  }
  if (spec.family === 'rsa') {
    log.debug("Leaving joseSlotForAlg(). RSA.");
    return 'RS256';
  }
  if (spec.family === 'pq') {
    log.debug("Leaving joseSlotForAlg(). Post-quantum.");
    return alg;
  }
  const curves = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521',
                   ES256K: 'secp256k1' };
  if (curves[alg]) {
    log.debug("Leaving joseSlotForAlg(). A curve.");
    return alg + ':' + curves[alg];
  }
  if (alg === 'EdDSA') {
    log.debug("Leaving joseSlotForAlg(). EdDSA.");
    return 'EdDSA:' + String(config.value('oauth2.eddsaCurve') || 'Ed448');
  }
  log.debug("Leaving joseSlotForAlg(). None.");
  return '';
}

// The pinned key that signs `alg` in the ambient realm now, as a signer
// (`{ key, kid, slot, pinned }`), or null. `allowPq` is false for the
// synchronous `signJwt()`, which has never signed a post-quantum algorithm.
// A pinned key that cannot be read answers null — STS-PKI-0214 is logged by
// `pki.pinnedSigningKey()` — and the generated key signs, which every
// verifier holds.
/**
 * Returns the pinned key that signs an algorithm in the ambient realm now, as a
 * signer.
 *
 * A pinned key that cannot be read answers null, and the generated key signs
 * instead.
 *
 * @param alg - the JWS algorithm
 * @param allowPq - false to refuse a post-quantum algorithm, as the synchronous
 * `signJwt()` does
 * @returns `{ key, kid, slot, pinned }`, or null
 */
function pinnedJoseSigner(alg, allowPq) {
  log.debug("Entering pinnedJoseSigner(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (!spec || spec.family === 'hmac' ||
      (spec.family === 'pq' && !allowPq)) {
    log.debug("Leaving pinnedJoseSigner(). Not a pinnable algorithm.");
    return null;
  }
  const pki = pkiForPins();
  const slot = joseSlotForAlg(alg);
  if (!pki || !slot) {
    log.debug("Leaving pinnedJoseSigner(). No slot.");
    return null;
  }
  const keys = stsKeysFor();
  const view = pki.activePinnedSigner(keys.realm, 'jose', slot);
  if (!view) {
    log.debug("Leaving pinnedJoseSigner(). Nothing pinned.");
    return null;
  }
  const key = pki.pinnedSigningKey(keys.realm, 'jose', slot, view.kid);
  if (!key) {
    log.debug("Leaving pinnedJoseSigner(). Unreadable; the generated key.");
    return null;
  }
  log.debug("Leaving pinnedJoseSigner(). " + view.kid + ".");
  return { key: key, kid: view.kid, slot: slot, pinned: true };
}

// The pinned XML signing key as the view an XML signer reads —
// `xmlKeyView()`'s shape — or null.
function pinnedXmlView(keys) {
  log.debug("Entering pinnedXmlView().");
  const pki = pkiForPins();
  const view = pki ? pki.activePinnedSigner(keys.realm, 'xml', 'RS256')
                   : null;
  if (!view) {
    log.debug("Leaving pinnedXmlView(). None.");
    return null;
  }
  const realmId = keys.realm;
  const kid = view.kid;
  const out = {
    kid: kid, alg: 'RS256', kind: 'rsa', pinned: true,
    certPem: view.certificatePem,
    certB64: stsCrypto.stripPem(view.certificatePem),
    certChainPem: view.chainPem.slice(),
    selfSignedCertPem: view.certificatePem,
    selfSignedCertB64: stsCrypto.stripPem(view.certificatePem)
  };
  // Read from the row per use, like `lazyKeySet()`'s getters: nothing here
  // holds the private key.
  const privateOf = function () {
    log.debug("Entering privateOf().");
    const key = pki.pinnedSigningKey(realmId, 'xml', 'RS256', kid);
    if (!key) {
      throw new Error('the "' + realmId + '" realm\'s pinned XML signing ' +
        'key ' + kid + ' could not be read; see STS-PKI-0214 above.');
    }
    log.debug("Leaving privateOf().");
    return key;
  };
  Object.defineProperty(out, 'privateKey', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      return privateOf();
    }
  });
  Object.defineProperty(out, 'privateKeyPem', {
    enumerable: true, configurable: true,
    get: function () {
      log.debug("Entering get().");
      log.debug("Leaving get().");
      // An xml slot is RS256 only (`pki.js`'s pinnedSlotSpec()), so the key
      // is a KeyObject; `any` for the union the signature declares.
      return /** @type {any} */ (privateOf())
        .export({ type: 'pkcs8', format: 'pem' });
    }
  });
  log.debug("Leaving pinnedXmlView(). " + kid + ".");
  return out;
}

// ---------------------------------------------------------------------------
// A PUBLISHED JWK'S `x5c`: THE CHAIN THROUGH THE ROOT, AS BASE64 DER (#1064).
//
// RFC 7517 section 4.7: the certificate holding the key first, each one after
// it certifying the one before, base64 DER and NOT base64url. The chain is
// `common/pki.js`'s `chainThroughRoot()` — the one place a reported chain is
// completed, and the reason the service Root now ends it — and this is the
// one place it is written as `x5c`, for every JWK this service publishes:
// the realm JWKS (`oauth-oidc/oauth2.ts`), the pinned and grouped signers
// below, and `/crypto/metadata`. A process with no PKI reports what it holds.
// ---------------------------------------------------------------------------
/**
 * Writes a certificate and its stored chain as a JWK `x5c`, completed through
 * the Root that signs it.
 *
 * @param certificatePem - the certificate holding the key
 * @param chainPem - its stored chain, leaf-first, without the Root
 * @returns the base64 DER certificates, leaf first
 */
function x5cOf(certificatePem, chainPem) {
  log.debug("Entering x5cOf().");
  let pems = [certificatePem].concat(chainPem || []);
  try {
    // Lazily, as every reach into it from this file is.
    pems = require('./pki').chainThroughRoot(certificatePem, chainPem || []);
  } catch (e) {
    log.debug("Caught in x5cOf(): " + ((e && e.message) || e));
  }
  log.debug("Leaving x5cOf(). " + pems.length + ".");
  return pems.map(function (pem) {
    return stsCrypto.stripPem(pem);
  });
}

// ---------------------------------------------------------------------------
// AN XML `ds:X509Data`: THE CHAIN THROUGH THE ROOT, ONE CERTIFICATE EACH
// (#1064), AND THE SIGNER'S CERTIFICATE AGAIN AFTER IT.
//
// The XML half of `x5cOf()` above, and the one writer of it: every XML
// signature's KeyInfo (`common/crypto.js` `signXml()`, handed this as
// `keyInfoXml` by each signer) and every metadata KeyDescriptor this service
// publishes — SAML 2.0 and SAML 1.1, WS-Federation, a federation
// relationship's own metadata, signing and encryption alike.
//
// **THE SIGNER'S OWN CERTIFICATE FIRST.** XML Signature 1.1 section 4.5.4
// lets an X509Data carry several certificates that relate to the key by a
// certification path, in no particular order; SAML 2.0 Core section 5.4.5
// imposes nothing on KeyInfo. But this service's own verifier, and many a
// relying party's, take the FIRST X509Certificate as the signer's, so the
// leaf stays first and the Root comes last.
//
// **AND THE SAME CERTIFICATE LAST, WHEN A CHAIN FOLLOWS IT.** pysaml2 7.5.5
// declares `X509Data.x509_certificate` with cardinality max 1, and
// `SamlBase._convert_element_tree_to_member` assigns that member with
// setattr, so each later X509Certificate replaces the one before it. The
// certificate it verifies with is the LAST. A chain that ends at the Root
// makes that the Root, which did not sign, and every later Response fails
// (`sts_saml_interop_pysaml2`, both realms, from the first sign-on). Before
// certification the X509Data holds the self-signed leaf alone, which is why
// the same job used to pass. Repeating the leaf after the Root leaves a
// first-certificate reader on the leaf and hands that last-certificate
// reader the leaf as well. A chain of one certificate is already the leaf
// and is not repeated. JOSE `x5c` is untouched: nothing there keeps only
// the last member.
// ---------------------------------------------------------------------------
/**
 * Writes a certificate and its stored chain as a `ds:X509Data`, completed
 * through the Root, with the signer's certificate repeated after that Root
 * when the chain is longer than the certificate itself.
 *
 * @param certificatePem - the signing or encryption certificate
 * @param chainPem - its stored chain, leaf-first, without the Root
 * @returns `<ds:X509Data>…</ds:X509Data>`, the `ds` prefix the caller's
 */
function x509DataXml(certificatePem, chainPem) {
  log.debug("Entering x509DataXml().");
  const members = x5cOf(certificatePem, chainPem);
  // The last certificate is what a max-1 reader keeps. See above.
  if (members.length > 1 && members[members.length - 1] !== members[0]) {
    members.push(members[0]);
  }
  const out = '<ds:X509Data>' + members.map(function (b64) {
    return '<ds:X509Certificate>' + b64 + '</ds:X509Certificate>';
  }).join('') + '</ds:X509Data>';
  log.debug("Leaving x509DataXml().");
  return out;
}

/**
 * The KeyInfo content an XML signer's view signs with: its certificate and
 * chain through the Root, as `x509DataXml()` writes them.
 *
 * @param view - an XML signer's view (`STS.xmlSigner`, `STS.xml`), with
 *   `certPem` and `certChainPem`
 * @returns the `ds:X509Data`, or an empty string for a view with no
 *   certificate
 */
function xmlSignerKeyInfo(view) {
  log.debug("Entering xmlSignerKeyInfo().");
  if (!view || !view.certPem) {
    log.debug("Leaving xmlSignerKeyInfo(). No certificate.");
    return '';
  }
  log.debug("Leaving xmlSignerKeyInfo().");
  return x509DataXml(view.certPem, view.certChainPem || []);
}

// The pinned `jose` keys as published JWKs, every one but the RSA key — which
// the JWKS already takes from `ownRsaCertificates('jose')` — with its
// certificate and chain in `x5c` (the operator's chain, where they supplied
// the certificate).
/**
 * Returns the pinned `jose` keys other than the RSA one as published JWKs, each
 * with its certificate and chain in `x5c`.
 *
 * @param keys - the realm's key set
 * @returns the JWKs
 */
function pinnedPublishedJwks(keys) {
  log.debug("Entering pinnedPublishedJwks().");
  const out = pinnedSignersOf(keys, 'jose').filter(function (one) {
    return one.kind !== 'rsa' && one.publicJwk;
  }).map(function (one) {
    return Object.assign({}, one.publicJwk, {
      x5c: x5cOf(one.certificatePem, one.chainPem)
    });
  });
  log.debug("Leaving pinnedPublishedJwks(). " + out.length + ".");
  return out;
}

// The pinned view whose kid this is, in the ambient realm, or null.
function pinnedSignerByKid(kid) {
  log.debug("Entering pinnedSignerByKid().");
  if (!kid || String(kid).indexOf('sts-pinned-') !== 0) {
    log.debug("Leaving pinnedSignerByKid(). Not a pinned kid.");
    return null;
  }
  const found = pinnedSignersOf(stsKeysFor()).filter(function (one) {
    return one.kid === kid;
  })[0] || null;
  log.debug("Leaving pinnedSignerByKid(). " + (found ? 'Found.' : 'None.'));
  return found;
}

// ---------------------------------------------------------------------------
// THIS REALM'S OWN CLASSICAL KEYS, BY ALGORITHM (#139).
//
// `ownSignerFor()` is the key `signJwt()` signs with: the RSA key for every
// RS* and PS* algorithm, and the curve key of `extraKeys` for the rest. The
// post-quantum and HMAC families are refused: the first is generated in the
// pool and cannot be waited for here, and the second is a client's secret.
// `ownCandidatesFor()` is the other half — the certificates a token this
// realm signed with `alg` may be verified against, the current key and any
// live standby (#42), so that a rotation does not strand tokens in flight.
// ---------------------------------------------------------------------------
function ownSignerFor(alg) {
  log.debug("Entering ownSignerFor(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (!spec || spec.family === 'hmac' || spec.family === 'pq') {
    log.debug("Leaving ownSignerFor(). Not a classical asymmetric alg.");
    throw new Error('this service does not sign its own tokens with "' + alg +
      '"; it signs them with an RSA or elliptic-curve key of its own.');
  }
  // A pinned key where the realm signs with one (#263).
  const pinned = pinnedJoseSigner(alg, false);
  if (pinned) {
    log.debug("Leaving ownSignerFor(). The pinned key.");
    return pinned;
  }
  if (spec.family === 'rsa') {
    log.debug("Leaving ownSignerFor(). The RSA key.");
    return { key: STS.privateKey, kid: STS.kid };
  }
  const found = classicalKeysFor(alg)[0];
  if (!found) {
    log.debug("Leaving ownSignerFor(). No key.");
    throw new Error('this realm holds no key for "' + alg + '".');
  }
  log.debug("Leaving ownSignerFor(). " + alg + ".");
  return { key: found.privateKey, kid: found.publicJwk.kid };
}

// THE PUBLIC HALF of the key `signJwt()` signs `alg` with, and its internal
// kid (#230): what the OpenID4VP Verifier's certificate is issued over, so
// the certificate in a Request Object's `x5c` holds exactly the key the
// Request Object is signed with. The same `ownSignerFor()`, so the two
// cannot name different keys; throws where that does.
/**
 * Returns the public half of the key `signJwt()` signs an algorithm with, and
 * its internal `kid`.
 *
 * @param alg - the JWS algorithm
 * @returns `{ kid, publicKeyPem }`
 * @throws Error when this realm holds no key for the algorithm
 */
function ownPublicKeyFor(alg) {
  log.debug("Entering ownPublicKeyFor(). alg=" + alg);
  const signer = ownSignerFor(alg);
  const publicKeyPem = String(stsCrypto.publicKeyOf(signer.key)
    .export({ type: 'spki', format: 'pem' }));
  log.debug("Leaving ownPublicKeyFor().");
  return { kid: signer.kid, publicKeyPem: publicKeyPem };
}

// THE PUBLIC JWK OF THE KEY A REQUEST OBJECT IS SIGNED WITH, POST-QUANTUM
// INCLUDED (#657): what the OpenID4VP Verifier certifies (x509 prefixes), and
// what it names in a Verifier Attestation's `cnf`, its Entity
// Configuration's `jwks` and its DID document. The signer is the one
// `signJwt()` (classical) or `signJwtAsync()` (post-quantum) signs `alg`
// with, so the published key and the signature cannot name different keys.
//
// The synchronous door never MAKES a post-quantum key — eleven key
// generations on this thread are keyListFor()'s reason — and refuses where
// the realm has not made them yet; `ownPublicJwkForAsync()` makes them on
// libuv's thread pool, and the Verifier awaits it before its synchronous
// build (`VcVerifier.prepareSignedClientId()`).
/**
 * Returns the public JWK, and the internal `kid`, of the key this realm signs
 * an algorithm with, without making a post-quantum key.
 *
 * @param alg - the JWS algorithm
 * @param useCaseId - the certificate-header use case the signature is made
 * under, which decides the signer group, as `signJwt()`'s `certificateHeader`
 * @returns `{ kid, publicJwk }`
 * @throws Error when this realm holds no key for the algorithm, or has not
 * made its post-quantum keys yet
 */
function ownPublicJwkFor(alg, useCaseId) {
  log.debug("Entering ownPublicJwkFor(). alg=" + alg);
  if (!stsCrypto.isPqJwsAlg(alg)) {
    // signJwt()'s choice, in its order.
    const signer = pinnedJoseSigner(alg, false) ||
                   groupSignerFor(useCaseId, alg, false) ||
                   ownSignerFor(alg);
    const jwk = /** @type {any} */ (stsCrypto.publicKeyOf(signer.key)
      .export({ format: 'jwk' }));
    jwk.kid = signer.kid;
    jwk.use = 'sig';
    jwk.alg = alg;
    log.debug("Leaving ownPublicJwkFor(). Classical.");
    return { kid: signer.kid, publicJwk: jwk };
  }
  const refused = pqSignatureRefusal(alg);
  if (refused) {
    log.debug("Leaving ownPublicJwkFor(). Post-quantum signing is off.");
    throw refused;
  }
  // signingKeyFor()'s choice, in its order, without making the list.
  const keys = stsKeysFor();
  const signer = pinnedJoseSigner(alg, true) ||
                 groupSignerFor(useCaseId, alg, true) ||
                 (keys.pqKeys ? signingKeyFromList(alg, keys.pqKeys) : null);
  if (!signer) {
    log.debug("Leaving ownPublicJwkFor(). Not made yet.");
    throw new Error('this realm has not made its ' + alg + ' key yet.');
  }
  const found = allVerificationKeys().filter(function (one) {
    return one.publicJwk && one.publicJwk.kid === signer.kid;
  })[0];
  if (!found) {
    log.debug("Leaving ownPublicJwkFor(). No public key.");
    throw new Error('this realm holds no public key for its ' + alg +
                    ' signing key.');
  }
  log.debug("Leaving ownPublicJwkFor(). Post-quantum.");
  return { kid: signer.kid, publicJwk: found.publicJwk };
}

/**
 * The same answer as `ownPublicJwkFor()`, with the realm's post-quantum keys
 * made on libuv's thread pool where they are not made yet.
 *
 * @param alg - the JWS algorithm
 * @param useCaseId - as for `ownPublicJwkFor()`
 * @returns a promise of `{ kid, publicJwk }`
 */
function ownPublicJwkForAsync(alg, useCaseId) {
  log.debug("Entering ownPublicJwkForAsync(). alg=" + alg);
  if (!stsCrypto.isPqJwsAlg(alg)) {
    try {
      const out = ownPublicJwkFor(alg, useCaseId);
      log.debug("Leaving ownPublicJwkForAsync(). Classical.");
      return Promise.resolve(out);
    } catch (e) {
      log.debug("Leaving ownPublicJwkForAsync(). Refused.");
      return Promise.reject(e);
    }
  }
  log.debug("Leaving ownPublicJwkForAsync(). Waiting on the key list.");
  return allSigningKeysAsync().then(function () {
    return ownPublicJwkFor(alg, useCaseId);
  });
}

// The curve keys of the current key set that sign `alg` — the EdDSA pair
// narrowed by `oauth2.eddsaCurve`, as `signingKeyFromList()` narrows it.
function classicalKeysFor(alg) {
  log.debug("Entering classicalKeysFor(). alg=" + alg);
  const keys = stsKeysFor();
  const wanted = String(config.value('oauth2.eddsaCurve') || 'Ed448');
  const out = (keys.extraKeys || []).filter(function (one) {
    return one.alg === alg && (alg !== 'EdDSA' ||
      (one.publicJwk.crv || 'Ed448') === wanted);
  });
  log.debug("Leaving classicalKeysFor(). " + out.length + ".");
  return out;
}

function ownCandidatesFor(alg) {
  log.debug("Entering ownCandidatesFor(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (!spec || spec.family === 'hmac') {
    log.debug("Leaving ownCandidatesFor(). None for this family.");
    return [];
  }
  // A POST-QUANTUM TOKEN THIS REALM SIGNED (#1368) verifies against the public
  // half of its own key, which is what `pqPublicBytes()` reads; it answered
  // nothing until then, so an ID Token a client asked for in ML-DSA could not
  // come back as an `id_token_hint`. Only keys already made: a token cannot be
  // signed by a key that does not exist yet, so this never generates one.
  if (spec.family === 'pq') {
    const pqSet = stsKeysFor();
    const made = (pqSet.pqKeys || []).filter(function (one) {
      return one.alg === alg;
    }).map(function (one) {
      return { kid: one.publicJwk.kid, certPem: one.publicJwk,
               role: 'current' };
    });
    // AND ITS `next` AND RETIRED KEYS STILL IN THEIR GRACE (#3025's gap, the
    // post-quantum half). `stagePromotion()` keeps a retired AKP key's
    // `publicJwk` under the unit `jose:<alg>`, and this branch offered only
    // the current key, so a rotation of a post-quantum unit refused every
    // token signed before it while the JWKS still published the key. The
    // JWK is the candidate, as the current key's is above: `crypto.js`
    // verifies an AKP key from its JWK.
    const pqNow = Date.now();
    standbyOf(pqSet, 'jose:' + alg).filter(function (sb) {
      return standbyLive(sb, pqNow) && sb.publicJwk;
    }).forEach(function (sb) {
      made.push({ kid: sb.kid, certPem: sb.publicJwk, role: sb.role });
    });
    log.debug("Leaving ownCandidatesFor(). " + made.length + " post-quantum.");
    return made;
  }
  // THE SIGNER GROUPS' KEYS OF THIS FAMILY (#68), after the per-algorithm
  // ones, so a token a group key signed verifies here — found by its kid.
  const groupCandidates = groupVerifiersFor(alg).map(function (one) {
    return { kid: one.publicJwk.kid, role: 'current',
             certPem: stsCrypto.publicKeyFromJwk(one.publicJwk)
               .export({ type: 'spki', format: 'pem' }) };
  });
  if (spec.family === 'rsa') {
    log.debug("Leaving ownCandidatesFor(). The RSA certificates.");
    return ownRsaCertificates('jose').concat(groupCandidates);
  }
  const keys = stsKeysFor();
  const now = Date.now();
  const out = [];
  classicalKeysFor(alg).forEach(function (one) {
    const pem = stsCrypto.publicKeyFromJwk(one.publicJwk)
      .export({ type: 'spki', format: 'pem' });
    out.push({ kid: one.publicJwk.kid, certPem: pem, role: 'current' });
    // A RETIRED CURVE KEY HAS NO `certPem` (#3025): `stagePromotion()`
    // keeps its `publicJwk`, and only an RSA unit carries a self-signed
    // certificate. Requiring one here dropped every retired curve key, so
    // a rotation of `jose:ES384:P-384` — the access token's unit by
    // default (#2529), and the unit a revoked live certificate rotates
    // (#1392) — refused every token signed before it while the JWKS still
    // published the key. The public key comes from the JWK, as the
    // current key's does above.
    standbyOf(keys, 'jose:' + certificateSlotOf(one)).filter(function (sb) {
      return standbyLive(sb, now) && (sb.certPem || sb.publicJwk);
    }).forEach(function (sb) {
      out.push({ kid: sb.kid, role: sb.role,
                 certPem: sb.certPem || stsCrypto.publicKeyFromJwk(
                   sb.publicJwk).export({ type: 'spki', format: 'pem' }) });
    });
  });
  groupCandidates.forEach(function (one) {
    out.push(one);
  });
  // AND EVERY PINNED KEY OF THIS ALGORITHM still published (#263).
  pinnedSignersOf(keys, 'jose').filter(function (one) {
    return one.alg === alg && one.kind === 'curve';
  }).forEach(function (one) {
    out.push({ kid: one.kid, certPem: one.publicKeyPem,
               role: 'pinned-' + one.role });
  });
  log.debug("Leaving ownCandidatesFor(). " + out.length + ".");
  return out;
}

// The options a verification of this realm's own token uses: the caller's,
// and — where the caller named no algorithms — the token's own, which is safe
// here and only here because every candidate is a key of the family that
// algorithm belongs to (RFC 8725 section 3.1's confusion needs a key of
// another family, an RSA key read as an HMAC secret).
function ownVerifyOptions(header, opts) {
  log.debug("Entering ownVerifyOptions().");
  const out = Object.assign({}, opts || {});
  // THE LIST COMES FROM THE KEYS THIS REALM HOLDS, never from the token
  // (RFC 8725 section 3.1): the header's `alg` is named only when this realm
  // holds a key of that algorithm, which is what decides the candidates. A
  // token naming any other is tried against the realm's RSA certificates,
  // under RS256 — the list `verifyJws()` used to supply itself when given
  // none, and which it now refuses to supply (STS-KEYS-0258).
  if (out.algorithms === undefined) {
    out.algorithms = header && header.alg &&
        ownCandidatesFor(String(header.alg)).length
      ? [String(header.alg)]
      : ['RS256'];
  }
  log.debug("Leaving ownVerifyOptions().");
  return out;
}

// ---------------------------------------------------------------------------
// A TRANSACTION TOKEN IS NO OTHER TOKEN (#3028, section 22;
// draft-ietf-oauth-transaction-tokens-11 sections 13.12 and 13.13).
//
// This realm signs one with the key it signs access tokens with, so its
// signature is good at every door that reads a token of this realm's.
// `verifyOwnJws()` and `verifyOwnCompactJws()` therefore refuse one, and the
// doors with them. The caller that is there to read one says so
// (`transactionToken: true`), and is given nothing else.
// ---------------------------------------------------------------------------
const TRANSACTION_TOKEN_TYPE = 'txntoken+jwt';

/**
 * Whether a token's header says it is a Transaction Token.
 *
 * @param token - the presented token
 * @returns true when its `typ` is `txntoken+jwt`, in any case, with or
 *   without the media type's `application/`
 */
function isTransactionToken(token) {
  log.debug("Entering isTransactionToken().");
  const typ = String(peekJoseHeader(token).typ || '').toLowerCase();
  log.debug("Leaving isTransactionToken().");
  return typ.replace(/^application\//, '') === TRANSACTION_TOKEN_TYPE;
}

// Throws unless the token is the kind the caller reads.
function holdToTokenKind(token, opts) {
  log.debug("Entering holdToTokenKind().");
  const wanted = !!(opts && opts.transactionToken);
  if (isTransactionToken(token) !== wanted) {
    log.debug("Leaving holdToTokenKind(). Another kind.");
    throw new Error(wanted ? 'the token is not a Transaction Token'
      : 'a Transaction Token is not accepted here');
  }
  log.debug("Leaving holdToTokenKind().");
}

// ---------------------------------------------------------------------------
// VERIFY A JWS THIS REALM SIGNED — `stsCrypto.verifyJws()` against each
// candidate above. The first that verifies answers; if none does, the error
// from the CURRENT key is thrown, which is the error every caller already
// knows how to read. A token naming one of our keys by `kid` is tried against
// that key and no other, so an expired token's `exp` error is its own and not
// "invalid signature" from the wrong key. `opts` is `verifyJws()`'s.
// ---------------------------------------------------------------------------
/**
 * Verifies a JWS this realm signed, against each of its candidate keys.
 *
 * A token naming one of its keys by `kid` is tried against that key only. When
 * none verifies, the current key's error is thrown.
 *
 * @param token - the compact JWS
 * @param opts - `stsCrypto.verifyJws()`'s options, and `transactionToken`
 *   from the one caller that reads a Transaction Token
 * @returns the verified claims
 * @throws Error when no candidate key verifies it
 */
function verifyOwnJws(token, opts) {
  log.debug("Entering verifyOwnJws().");
  holdToTokenKind(token, opts);
  const header = peekJoseHeader(token);
  const byAlg = ownCandidatesFor(String((header && header.alg) || ''));
  const candidates = candidatesForKid(byAlg.length ? byAlg
                                        : ownRsaCertificates('jose'),
                                      header.kid);
  // Every candidate is this realm's own key, so an RSA one is held to
  // 2048 rather than keys.peerRsaMinBits (#2479, `crypto.js` by
  // `peerRsaFloorBits()`). RS256 goes through jsonwebtoken, whose own
  // floor is 2048; the flag reaches the shared verifier for the rest.
  const options = Object.assign(ownVerifyOptions(header, opts),
                                { rfcRsaFloor: true });
  delete options.transactionToken;
  let first = null;
  for (let i = 0; i < candidates.length; i++) {
    try {
      const claims = stsCrypto.verifyJws(token, candidates[i].certPem,
                                         options);
      log.debug("Leaving verifyOwnJws(). The " + candidates[i].role +
                " key verified it.");
      return claims;
    } catch (e) {
      log.debug("Caught in verifyOwnJws(): " + ((e && e.message) || e));
      if (!first) {
        first = e;
      }
    }
  }
  log.debug("Leaving verifyOwnJws(). None of " + candidates.length +
            " verified it.");
  throw first || new Error('no key of this realm could verify the token');
}

// `verifyCompactJws()`'s spelling of the same — the verifiers that check the
// signature first and the claims themselves.
/**
 * Verifies a compact JWS this realm signed, against each candidate key, with
 * `stsCrypto.verifyCompactJws()`: the signature only, the claims left to the
 * caller.
 *
 * @param token - the compact JWS
 * @param opts - `stsCrypto.verifyCompactJws()`'s options
 * @returns what `verifyCompactJws()` answers for the key that verified it
 * @throws Error when no candidate key verifies it
 */
function verifyOwnCompactJws(token, opts) {
  log.debug("Entering verifyOwnCompactJws().");
  holdToTokenKind(token, opts);
  const header = peekJoseHeader(token);
  const byAlg = ownCandidatesFor(String((header && header.alg) || ''));
  const candidates = candidatesForKid(byAlg.length ? byAlg
                                        : ownRsaCertificates('jose'),
                                      header.kid);
  let first = null;
  for (let i = 0; i < candidates.length; i++) {
    try {
      // This realm's own key: 2048, not the peer floor (#2479).
      const out = stsCrypto.verifyCompactJws(token, candidates[i].certPem,
        Object.assign({}, opts, { rfcRsaFloor: true }));
      log.debug("Leaving verifyOwnCompactJws().");
      return out;
    } catch (e) {
      log.debug("Caught in verifyOwnCompactJws(): " + ((e && e.message) || e));
      if (!first) {
        first = e;
      }
    }
  }
  log.debug("Leaving verifyOwnCompactJws(). None verified it.");
  throw first || new Error('no key of this realm could verify the token');
}

// ---------------------------------------------------------------------------
// VERIFY AN XML SIGNATURE THIS REALM MADE — `stsCrypto.verifyXmlSignature()`
// against each candidate of the `xml` unit. Answers the first `{ ok: true }`,
// or the CURRENT key's answer when none verifies — the shape every caller
// already reads. `opts` is that function's, less `certPem`.
// ---------------------------------------------------------------------------
/**
 * Verifies an XML signature this realm made, against every XML signing
 * certificate it holds.
 *
 * @param xml - the signed document
 * @param opts - `stsCrypto.verifyXmlSignature()`'s options, less `certPem`
 * @returns the first `{ ok: true }` answer, or the current key's answer when
 * none verifies
 */
function verifyOwnXml(xml, opts) {
  log.debug("Entering verifyOwnXml().");
  // Every XML signing certificate, the signer groups' ECDSA and
  // post-quantum ones included (#68).
  const candidates = ownXmlSigningCertificates();
  let first = null;
  for (let i = 0; i < candidates.length; i++) {
    // This realm's own key: 2048, not the XML floor (#2479).
    const answer = stsCrypto.verifyXmlSignature(xml, Object.assign({}, opts,
      { certPem: candidates[i].certPem, rfcRsaFloor: true }));
    if (answer && answer.ok) {
      log.debug("Leaving verifyOwnXml(). The " + candidates[i].role +
                " key verified it.");
      return answer;
    }
    if (!first) {
      first = answer;
    }
  }
  log.debug("Leaving verifyOwnXml(). None verified it.");
  return first;
}

// ---------------------------------------------------------------------------
// IS THIS PUBLIC KEY ONE OF THIS PROCESS'S OWN SIGNING KEYS, IN ANY REALM?
// (#2479). keys.peerRsaMinBits is for a key a PARTNER chose; a key this
// process holds is held to 2048 instead (`rfcRsaFloor`, `crypto.js`). Two
// callers ask it, each only after the peer floor already refused a key: the
// trust door for a certificate (`certificate_trust.ts`), and federation's
// `verifyForeignJwt()` for a JWK fetched from a partner that is this same
// process's own OpenID Provider in another realm (a development realm minted
// its key at 2048 and a product realm verifies it). Reads only the key sets
// already made — `stsKeysFor()` would make one — and compares SPKI digests,
// so it is synchronous and reads no shared store: it needs no lock.
// ---------------------------------------------------------------------------
/**
 * Answers whether a public key is a signing key this process already holds,
 * in any realm.
 *
 * @param publicKey - a public KeyObject, a PEM key or a PEM certificate
 * @returns true when one of the held signing certificates carries that key
 */
function holdsSigningKey(publicKey) {
  log.debug("Entering holdsSigningKey().");
  let fingerprint = '';
  try {
    fingerprint = stsCrypto.publicKeySpkiThumbprint(
      stsCrypto.publicKeyOf(publicKey));
  } catch (e) {
    log.debug("Caught in holdsSigningKey(): " + ((e && e.message) || e));
  }
  const held = fingerprint ? stsKeysFor.existing() : null;
  if (!held) {
    log.debug("Leaving holdsSigningKey(). None.");
    return false;
  }
  let match = false;
  held.forEach(function (keys) {
    if (match || !keys) {
      return;
    }
    const xml = keys.xmlKey || {};
    [keys.certPem, keys.selfSignedCertPem, xml.certPem,
     xml.selfSignedCertPem].forEach(function (pem) {
      if (match || typeof pem !== 'string' || !pem) {
        return;
      }
      try {
        match = stsCrypto.publicKeySpkiThumbprint(
          stsCrypto.publicKeyOf(pem)) === fingerprint;
      } catch (e) {
        log.debug("Caught in holdsSigningKey(): " + ((e && e.message) || e));
      }
    });
  });
  log.debug("Leaving holdsSigningKey(). " + match);
  return match;
}

// ---------------------------------------------------------------------------
// THE RSA KEYS THAT MAY OPEN SOMETHING ENCRYPTED TO THIS REALM, most likely
// first: the `xml` unit's current key, then the `jose` unit's (a JWE, and a
// SAML document from a partner that took the JWKS key), then each unit's
// `next` and retired keys still in their grace — so a document encrypted to a
// certificate fetched before a rotation still opens. `{ kid, privateKeyPem,
// privateKey }`, each read through the set's own getters.
// ---------------------------------------------------------------------------
/**
 * Lists the RSA keys that may open something encrypted to this realm, most
 * likely first: the current keys, then each unit's `next` and retired keys
 * still in their grace.
 *
 * @param firstUseCase - `jose` to put the `jose` unit's current key first; the
 * `xml` unit's otherwise
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ kid, privateKeyPem, privateKey }` rows
 */
function ownRsaDecryptionKeys(firstUseCase, keySet) {
  log.debug("Entering ownRsaDecryptionKeys().");
  const keys = keySet || stsKeysFor();
  const xml = xmlKeyFor(keys);
  const currents = [
    { useCase: 'xml', kid: xml.kid, get: function () {
      return { privateKeyPem: xml.privateKeyPem, privateKey: xml.privateKey };
    } },
    { useCase: 'jose', kid: keys.kid, get: function () {
      return { privateKeyPem: keys.privateKeyPem,
               privateKey: keys.privateKey };
    } }
  ];
  if (firstUseCase === 'jose') {
    currents.reverse();
  }
  // THE XML GROUP'S RSA KEY (#68): the SAML metadata of a hybrid-groups realm
  // publishes its certificate for encryption, so it opens what a partner
  // encrypted to it — first where the realm signs with it.
  const groupMember = groupXmlMember(keys);
  if (groupMember) {
    const groupRow = { useCase: 'xml', kid: groupMember.publicJwk.kid,
                       get: function () {
                         return { privateKey: groupMember.privateKey,
                                  privateKeyPem: groupMember.privateKey
                                    .export({ type: 'pkcs8',
                                              format: 'pem' }) };
                       } };
    if (signerGroups.hybridGroupsOn() && firstUseCase !== 'jose') {
      currents.unshift(groupRow);
    } else {
      currents.push(groupRow);
    }
  }
  const now = Date.now();
  const standby = standbyOf(keys).filter(function (one) {
    return one.kind === 'rsa' && standbyLive(one, now);
  }).map(function (one) {
    return { useCase: one.useCase, kid: one.kid, get: function () {
      return { privateKeyPem: one.privateKeyPem, privateKey: one.privateKey };
    } };
  });
  // A PINNED XML KEY DECRYPTS TOO (#263): first while it is published — in its
  // lead as well as once it signs — and, unpinned, until its grace ends. The
  // xml keys it displaced stop decrypting once `supersedesUntil` has passed
  // (its activation plus the unit's grace), so something encrypted to the
  // old certificate in flight still opens and nothing after that does.
  const pinned = pinnedDecryptionRows(keys, now);
  const kept = pinned.displaced
    ? currents.filter(function (one) {
      return one.useCase !== 'xml';
    }) : currents;
  const all = (firstUseCase === 'jose' ? kept.concat(pinned.rows)
                                       : pinned.rows.concat(kept))
    .concat(standby);
  log.debug("Leaving ownRsaDecryptionKeys(). " + all.length + " key(s).");
  return all.map(function (one) {
    // `any`: the two accessors are defined below, which the checker cannot see.
    return /** @type {any} */ (Object.defineProperties({
      kid: one.kid, useCase: one.useCase }, {
      privateKeyPem: { enumerable: true, get: function () {
        return one.get().privateKeyPem;
      } },
      privateKey: { enumerable: true, get: function () {
        return one.get().privateKey;
      } }
    }));
  });
}

// The pinned xml keys that decrypt now, as `ownRsaDecryptionKeys()` rows, and
// whether an active pin has displaced the generated xml keys for good. A
// pending or active pin counts only where the realm has the setting on; an
// unpinned one within its grace counts regardless, so turning the setting off
// afterwards strands nothing encrypted to it.
function pinnedDecryptionRows(keys, now) {
  log.debug("Entering pinnedDecryptionRows().");
  const pki = pkiForPins();
  if (!pki) {
    log.debug("Leaving pinnedDecryptionRows(). No certificate authority.");
    return { rows: [], displaced: false };
  }
  const on = pki.pinnedSignersOn(keys.realm);
  let displaced = false;
  const rows = pinnedSignersOf(keys, 'xml').filter(function (one) {
    if (one.role === 'active' && on &&
        new Date(one.supersedesUntil).getTime() <= now) {
      displaced = true;
    }
    return one.role === 'retired' || on;
  }).map(function (one) {
    const kid = one.kid;
    const realmId = keys.realm;
    return { useCase: 'xml', kid: kid, get: function () {
      const key = /** @type {any} */ (pki.pinnedSigningKey(realmId, 'xml',
                                                           'RS256', kid));
      return { privateKey: key,
               privateKeyPem: key ? key.export({ type: 'pkcs8',
                                                 format: 'pem' }) : '' };
    } };
  });
  log.debug("Leaving pinnedDecryptionRows(). " + rows.length + ".");
  return { rows: rows, displaced: displaced };
}

// ---------------------------------------------------------------------------
// THE CERTIFICATES THIS REALM'S SAML METADATA OFFERS FOR ENCRYPTION (#263):
// `STS.xml`'s, as always — unless an xml key is pinned where the realm has
// the setting on. In the pin's lead the pinned certificate is published
// BESIDE it, ahead of use; once the pin signs it is the only one, and the
// generated key goes on decrypting through `supersedesUntil`
// (`ownRsaDecryptionKeys()`). `[{ kid, certPem }]`.
// ---------------------------------------------------------------------------
/**
 * Lists the certificates the realm's SAML metadata offers for encryption: the
 * XML key's, or a pinned key's beside or in place of it.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns `{ kid, certPem }` rows
 */
function ownXmlEncryptionCertificates(keySet) {
  log.debug("Entering ownXmlEncryptionCertificates().");
  const keys = keySet || stsKeysFor();
  // Each with its stored chain (#1064), for the metadata's X509Data.
  const generated = { kid: STS.xml.kid, certPem: STS.xml.certPem,
                      chainPem: (STS.xml.certChainPem || []).slice() };
  const pki = pkiForPins();
  const pinned = pki && pki.pinnedSignersOn(keys.realm)
    ? pinnedSignersOf(keys, 'xml').filter(function (one) {
      return one.role !== 'retired';
    }) : [];
  const active = pinned.filter(function (one) {
    return one.role === 'active';
  })[0];
  const out = active ? [{ kid: active.kid, certPem: active.certificatePem,
                          chainPem: (active.chainPem || []).slice() }]
    : [generated].concat(pinned.map(function (one) {
      return { kid: one.kid, certPem: one.certificatePem,
               chainPem: (one.chainPem || []).slice() };
    }));
  log.debug("Leaving ownXmlEncryptionCertificates(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// OPEN AN XML ELEMENT ENCRYPTED TO THIS REALM — `stsCrypto.decryptElement()`
// with each key above, XML key first, until one opens it (#42). Answers the
// first `{ ok: true }`, or the first key's answer, whose `why` every caller
// already words its refusal around.
// ---------------------------------------------------------------------------
/**
 * Opens an XML element encrypted to this realm, trying each key of
 * `ownRsaDecryptionKeys('xml')` in turn.
 *
 * @param xml - the document holding the encrypted element
 * @param opts - `stsCrypto.decryptElement()`'s options
 * @returns the first `{ ok: true }` answer, or the first key's answer when none
 * opens it
 */
function decryptOwnElement(xml, opts) {
  log.debug("Entering decryptOwnElement().");
  const keys = ownRsaDecryptionKeys('xml');
  let first = null;
  for (let i = 0; i < keys.length; i++) {
    const opened = stsCrypto.decryptElement(String(xml), keys[i].privateKeyPem,
                                            opts);
    if (opened && opened.ok) {
      log.debug("Leaving decryptOwnElement(). Opened by " + keys[i].kid + ".");
      return opened;
    }
    if (!first) {
      first = opened;
    }
  }
  log.debug("Leaving decryptOwnElement(). None of " + keys.length +
            " opened it.");
  return first;
}

/**
 * `decryptOwnElement()`, with a key in the HSM decrypting off the event loop
 * (`stsCrypto.decryptElementOffLoop()`, #1955 P8 follow-up): the same keys,
 * in the same order, and the same answer. A software key's answer is
 * `decryptElement()`'s, as it was.
 *
 * @param xml - the document holding the encrypted element
 * @param opts - `stsCrypto.decryptElement()`'s options
 * @returns a promise of `decryptOwnElement()`'s answer
 */
async function decryptOwnElementOffLoop(xml, opts) {
  log.debug("Entering decryptOwnElementOffLoop().");
  const keys = ownRsaDecryptionKeys('xml');
  let first = null;
  for (let i = 0; i < keys.length; i++) {
    const opened = await stsCrypto.decryptElementOffLoop(String(xml),
      keys[i].privateKeyPem, opts);
    if (opened && opened.ok) {
      log.debug("Leaving decryptOwnElementOffLoop(). Opened by " +
                keys[i].kid + ".");
      return opened;
    }
    if (!first) {
      first = opened;
    }
  }
  log.debug("Leaving decryptOwnElementOffLoop(). None of " + keys.length +
            " opened it.");
  return first;
}

// Every PUBLIC signing key of this realm a verifier may find by `kid`: the
// current curve and post-quantum keys and every live standby one of any unit.
// For the verifiers that look their own keys up in a list —
// `oid4vc/vc_verifier.ts`, `ssf/ssf_events.js`.
/**
 * Lists every public signing key of this realm a verifier may find by `kid`:
 * the current curve and post-quantum keys, every live standby, group and pinned
 * key.
 *
 * @returns `{ alg, publicJwk, role }` rows
 */
function allVerificationKeys() {
  log.debug("Entering allVerificationKeys().");
  const keys = stsKeysFor();
  const now = Date.now();
  // THE POST-QUANTUM KEYS THAT EXIST, NOT ONES MADE HERE (2026-09-28): a key
  // never made has signed nothing, and making the eleven synchronously to look
  // a `kid` up stopped the whole service for ten seconds on a CI runner the
  // first time this realm's own receivers verified a Security Event Token —
  // keyListFor()'s reason. Keys another process made arrive by adoption.
  const out = (keys.extraKeys || []).concat(keys.pqKeys || [])
    .concat(standbyOf(keys).filter(function (one) {
    // The JWK-shaped generations only: a BBS key (#49 P5) has no JWK and is
    // looked up through bbsGenerations().
    return (one.kind === 'curve' || one.kind === 'pq' ||
            (one.kind === 'group' && isGeneralJoseGroup(one.group))) &&
           standbyLive(one, now);
  }).map(function (one) {
    return { alg: one.alg, publicJwk: one.publicJwk, role: one.role };
  })).concat(groupJwkEntries(keys)).concat(pinnedJwkEntries(keys));
  log.debug("Leaving allVerificationKeys(). " + out.length + " key(s).");
  return out;
}

/**
 * The same list as `allVerificationKeys()`, with the post-quantum keys
 * generated on libuv's thread pool.
 *
 * @returns a promise of the rows
 */
function allVerificationKeysAsync() {
  log.debug("Entering allVerificationKeysAsync().");
  const keys = stsKeysFor();
  log.debug("Leaving allVerificationKeysAsync().");
  return allSigningKeysAsync().then(function (current) {
    const now = Date.now();
    return current.concat(standbyOf(keys).filter(function (one) {
      return (one.kind === 'curve' || one.kind === 'pq' ||
              (one.kind === 'group' && isGeneralJoseGroup(one.group))) &&
             standbyLive(one, now);
    }).map(function (one) {
      return { alg: one.alg, publicJwk: one.publicJwk, role: one.role };
    })).concat(groupJwkEntries(keys)).concat(pinnedJwkEntries(keys));
  });
}

// The pinned `jose` keys as `{ alg, publicJwk, role }` rows (#263) — every
// one but RSA, which the verifiers here find through `ownRsaCertificates()`.
function pinnedJwkEntries(keys) {
  log.debug("Entering pinnedJwkEntries().");
  const out = pinnedSignersOf(keys, 'jose').filter(function (one) {
    return one.kind !== 'rsa' && one.publicJwk;
  }).map(function (one) {
    return { alg: one.alg, publicJwk: one.publicJwk,
             role: 'pinned-' + one.role };
  });
  log.debug("Leaving pinnedJwkEntries(). " + out.length + ".");
  return out;
}

// THE JOSE SIGNER GROUPS' KEYS AS PUBLISHED JWKS (#68, rcbj's D5). A
// classical key carries its hybrid certificate and chain in `x5c` — the key
// in that certificate's subjectPublicKeyInfo IS this key, so RFC 7517
// section 4.7 holds. An ML-DSA key certified as its partner's alternative key
// is published BARE: the first certificate would hold a different key. The
// SLH-DSA key has a certificate of its own and carries it. A key not yet
// certified is published bare, as every key here was before it had one.
/**
 * Returns the JOSE signer groups' keys as published JWKs, each with its
 * certificate chain in `x5c` where its certificate holds that key; bare
 * otherwise.
 *
 * @param keys - the realm's key set
 * @returns the JWKs
 */
function groupPublishedJwks(keys) {
  log.debug("Entering groupPublishedJwks().");
  let pki = null;
  try {
    pki = require('./pki');
  } catch (e) {
    log.debug("Caught in groupPublishedJwks(): " + ((e && e.message) || e));
    pki = null;
  }
  const out = groupMembersOf(keys).filter(function (one) {
    return isGeneralJoseGroup(one.group);
  }).map(function (one) {
    const jwk = Object.assign({}, one.publicJwk);
    if (!pki || (one.kind === 'pq' && one.pairedSlot)) {
      return jwk;
    }
    const grp = signerGroups.group(one.group);
    const held = pki.publishedCertificateFor(keys.realm,
      grp ? grp.pkiUseCase : 'jose', one.slot, one.publicJwk.kid);
    if (held && held.certificatePem) {
      jwk.x5c = x5cOf(held.certificatePem, held.chainPem || []);
    }
    return jwk;
  });
  log.debug("Leaving groupPublishedJwks(). " + out.length + ".");
  return out;
}

// The JOSE signer groups' keys as `{ alg, publicJwk, role }` rows (#68) —
// every group but XML, in whatever model the realm is in now, for the reason
// groupVerifiersFor() gives.
/**
 * Lists the JOSE signer groups' keys as `{ alg, publicJwk, role }` rows, every
 * group but XML and browser devices, in whatever model the realm is in now.
 *
 * @param keys - the realm's key set
 * @returns the rows
 */
function groupJwkEntries(keys) {
  log.debug("Entering groupJwkEntries().");
  const out = groupMembersOf(keys).filter(function (one) {
    return isGeneralJoseGroup(one.group);
  }).map(function (one) {
    return { alg: one.alg, publicJwk: one.publicJwk, role: 'current' };
  });
  log.debug("Leaving groupJwkEntries(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// THE CREDENTIAL SIGNERS (#1880) — `common/credential_signer.js` argues them.
//
// `credentialSignerForAsync()` is what `oid4vc/vc_status.ts`'s `signerAsync()`
// asks, which is the one answer to "which key signs a credential and its
// status list". The keys are PUBLISHED in `/oauth2/jwks` (which JWT VC Issuer
// Metadata's `jwks_uri` names) and in the DID document, each with its own
// chain in `x5c`; they are found by kid for `publishedKidFor()` and the
// certificate header. They are NOT among `allVerificationKeys()`: a realm's
// own access tokens, ID Tokens and Security Event Tokens are never accepted
// on a credential key, and only the OpenID4VP Verifier's issuer check
// (`credentialVerificationKeys()`) takes them.
// ---------------------------------------------------------------------------
/**
 * The key the ambient realm signs a credential of `alg` with: its dedicated
 * credential signer, made and certified where it needs to be (#1880).
 *
 * @param alg - the JWS algorithm
 * @param opts - optionally `issuer`, the credential's `iss`, which is checked
 *   against what the certificate names
 * @returns a promise of `{ alg, key, kid, slot, pkiSlot, uris, named }`
 */
function credentialSignerForAsync(alg, opts) {
  log.debug("Entering credentialSignerForAsync(). alg=" + alg);
  const refused = pqSignatureRefusal(alg);
  if (refused) {
    log.debug("Leaving credentialSignerForAsync(). Post-quantum is off.");
    return Promise.reject(refused);
  }
  log.debug("Leaving credentialSignerForAsync().");
  return credentialSigner.signerForAsync(stsKeysFor(), alg, {
    curveSpecs: CURVE_KEY_SPECS, issuer: (opts && opts.issuer) || '' });
}

/**
 * The ambient realm's credential signers as published JWKs, each with its own
 * certificate chain in `x5c` where it has one (#1880).
 *
 * @param keys - the realm's key set
 * @returns the JWKs
 */
function credentialPublishedJwks(keys) {
  log.debug("Entering credentialPublishedJwks().");
  const set = keys || stsKeysFor();
  // Not a key a revocation distrusts (credential_signer.js, trustOf()).
  const out = credentialSigner.trustedMembersOf(set)
    .map(function (one) {
      const jwk = Object.assign({}, one.publicJwk);
      // Never a REVOKED certificate (#1880's follow-up, run #478): see
      // credential_signer.js's publishableCertificate().
      const held = credentialSigner.publishableCertificate(
        String(set.realm || ''), one);
      if (held) {
        jwk.x5c = x5cOf(held.certificatePem, held.chainPem || []);
      }
      return jwk;
    });
  log.debug("Leaving credentialPublishedJwks(). " + out.length + ".");
  return out;
}

/**
 * The ambient realm's credential signers as `{ alg, publicJwk, role }` rows,
 * for the OpenID4VP Verifier's issuer check and nothing else (#1880).
 *
 * @returns the rows
 */
function credentialVerificationKeys() {
  log.debug("Entering credentialVerificationKeys().");
  const out = credentialSigner.verificationRows(stsKeysFor());
  log.debug("Leaving credentialVerificationKeys(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// MINTING ONE UNIT'S NEXT KEY — off the event loop where there is an async
// door (RSA, the curves and the post-quantum keys all on libuv's thread
// pool), with the builders the current keys were made by.
// ---------------------------------------------------------------------------
function curveSpecFor(unitRow) {
  log.debug("Entering curveSpecFor().");
  log.debug("Leaving curveSpecFor().");
  return CURVE_KEY_SPECS.filter(function (spec) {
    if (spec.alg !== unitRow.alg) {
      return false;
    }
    if (spec.alg !== 'EdDSA') {
      return true;
    }
    // The row that omits `curve` is the Ed25519 key. `oauth2.eddsaCurve`
    // (Ed448 by default, #3753) chooses which of the two signs; it does
    // not rename this recipe. Treating the omission as Ed448 matches no
    // row for jose:EdDSA:Ed25519, and the next-key mint then mints none.
    return (spec.curve || 'Ed25519') === (unitRow.crv || 'Ed25519');
  })[0] || null;
}

function generateCurvePairAsync(spec) {
  log.debug("Entering generateCurvePairAsync(). alg=" + spec.alg);
  log.debug("Leaving generateCurvePairAsync().");
  // On libuv's thread pool, through `crypto.js` (#453). An absent options
  // object is `{}` there, which is what node made of the two-argument call.
  return stsCrypto.generateKeyPairAsync(spec.gen[0], spec.gen[1]);
}

async function mintStandbyKey(unitRow, role, realmId) {
  log.debug("Entering mintStandbyKey(). unit=" + unitRow.unit);
  // A ROTATION IN THE HSM (#1955 P8): the next key of a realm that keeps its
  // keys there is made there, by the recipes the current one was.
  const hsm = hsmSigningFor(realmId === undefined ? realms.currentId()
                                                  : realmId);
  const inRealm = function (fn) {
    return realms.run(realmForKeys(realmId === undefined ?
      realms.currentId() : realmId), fn);
  };
  const base = { unit: unitRow.unit, role: role || 'next', alg: unitRow.alg,
                 crv: unitRow.crv || '', kind: unitRow.kind,
                 useCase: unitRow.useCase, slot: unitRow.slot,
                 createdAt: Date.now(), retiredAt: 0, retiredUntil: 0,
                 reason: '' };
  if (unitRow.kind === 'rsa') {
    const pair = hsm
      ? { privateKey: await inRealm(function () {
          return hsmRsaKeyAsync(hsm, unitRow.useCase);
        }) }
      : await generateRsaPairAsync(require('./mode').defaultRsaBits(), true);
    // Its certificate's signature off the loop for an HSM key (#1955 P8
    // follow-up); made in place for a software key, as before.
    const made = hsm
      ? await inRealm(function () {
        return makeRsaSigningKeyAsync(unitRow.useCase, pair.privateKey);
      })
      : makeRsaSigningKey(unitRow.useCase, pair.privateKey);
    if (hsm) {
      // The reference is a string until it is resolved. Doing that here,
      // off the event loop, fills the cache `privateKeyFrom` reads.
      // Resolving on this thread would be C_FindObjects and
      // C_GetAttributeValue on the event loop (#1955 P8).
      await stsCrypto.resolveHsmKeysAsync([made.privateKeyPem]);
    }
    const kid = kidOf(made.certB64);
    log.debug("Leaving mintStandbyKey(). RSA " + kid);
    return Object.assign(base, {
      kid: kid, privateKeyPem: made.privateKeyPem,
      privateKey: stsCrypto.privateKeyFrom(made.privateKeyPem),
      certPem: made.certPem, certB64: made.certB64,
      publicJwk: Object.assign(
        stsCrypto.publicKeyOf(made.certPem).export({ format: 'jwk' }),
        { kid: kid, use: 'sig', alg: 'RS256' })
    });
  }
  if (unitRow.kind === 'curve') {
    const spec = curveSpecFor(unitRow);
    if (!spec) {
      log.debug("Leaving mintStandbyKey(). No curve spec.");
      throw new Error('no curve key recipe for ' + unitRow.unit);
    }
    const entry = curveKeyFrom(spec, hsm
      ? await inRealm(function () {
          return curvePairForAsync(spec, hsm);
        })
      : await generateCurvePairAsync(spec));
    log.debug("Leaving mintStandbyKey(). Curve " + entry.publicJwk.kid);
    return Object.assign(base, { kid: entry.publicJwk.kid,
                                 privateKey: entry.privateKey,
                                 publicJwk: entry.publicJwk });
  }
  if (unitRow.kind === 'group') {
    // A SIGNER-GROUP UNIT (#68): its primary key and, for a hybrid pair, the
    // ML-DSA partner — minted by the recipes the group was made with, and
    // returned as ONE entry carrying the other as `partner`, which
    // standbyEntriesOf() spreads into two standby rows sharing the unit.
    const pairSpec = signerGroups.PAIRS.filter(function (one) {
      return signerGroups.slotOf(unitRow.group, one.slot) === unitRow.slot;
    })[0];
    if (!pairSpec) {
      log.debug("Leaving mintStandbyKey(). No pair for " + unitRow.slot);
      throw new Error('no signer-group recipe for ' + unitRow.unit);
    }
    let primary;
    if (pairSpec.kind === 'rsa') {
      primary = classicalGroupMember(unitRow.group, pairSpec,
        await generateRsaPairAsync(3072, false));
    } else if (pairSpec.kind === 'curve') {
      primary = classicalGroupMember(unitRow.group, pairSpec,
        await generateCurvePairAsync(CURVE_KEY_SPECS.filter(function (spec) {
          return spec.alg === pairSpec.slot && !spec.curve;
        })[0]));
    } else {
      primary = pqGroupMember(unitRow.group, pairSpec.slot, pairSpec.slot,
        null, await stsCrypto.generatePqJoseKeyAsync(pairSpec.slot));
    }
    const asEntry = function (member) {
      return Object.assign({}, base, {
        alg: member.alg, slot: member.slot, kind: 'group',
        memberKind: member.kind, group: member.group,
        pairedSlot: member.pairedSlot || null, kid: member.publicJwk.kid,
        privateKey: member.privateKey, publicJwk: member.publicJwk });
    };
    const entry = asEntry(primary);
    if (pairSpec.pq) {
      entry.partner = asEntry(pqGroupMember(unitRow.group, pairSpec.pq.slot,
        pairSpec.pq.alg, unitRow.slot,
        await stsCrypto.generatePqJoseKeyAsync(pairSpec.pq.alg)));
    }
    log.debug("Leaving mintStandbyKey(). Group " + entry.kid);
    return entry;
  }
  if (unitRow.kind === 'bbs') {
    const pair = await bbs2023Suite().generateKeyPair();
    const kid = bbsKidOf(pair.publicKey);
    log.debug("Leaving mintStandbyKey(). BBS " + kid);
    return Object.assign(base, {
      kid: kid, privateKey: Buffer.from(pair.secretKey),
      publicKeyB64: Buffer.from(pair.publicKey).toString('base64') });
  }
  // In the token where it offers the algorithm, as the current key was
  // (#2220); a composite, and a token without the mechanism, in software.
  const pq = pqKeyFrom(unitRow.alg, await pqPairForAsync(unitRow.alg, hsm,
    realmId === undefined ? realms.currentId() : realmId));
  log.debug("Leaving mintStandbyKey(). Post-quantum " + pq.publicJwk.kid);
  return Object.assign(base, { kid: pq.publicJwk.kid,
                               privateKey: pq.privateKey,
                               publicJwk: pq.publicJwk });
}

// ---------------------------------------------------------------------------
// A FEDERATION ENTITY KEY (OpenID Federation 1.1 section 3.1.1, #132,
// 2026-09-23) — made by the recipes a signing unit's `next` key is
// (`curveKeyFrom()` over CURVE_KEY_SPECS, `pqKeyFrom()`), so there is still
// one way a key is made here (rcbj's rule of 2026-09-21). What differs is
// only its NAME and its OWNER: the `kid` is the key's RFC 7638 thumbprint, as
// 3.1.1 recommends, and the key belongs to no signing unit — it is held,
// sealed, published and rotated by `oidfed/federation_keys.ts`, and appears
// in the realm's Entity Configuration and nowhere else ("These Federation
// Entity Keys SHOULD NOT be used in other protocols"). RSA is not offered:
// a Federation Entity Key is new, so there is no installed base to be
// compatible with, and the curve and post-quantum keys are the stronger
// choices at their sizes. The hybrids ML-DSA-87-ES384 and ML-DSA-65-ES384 were
// offered since #2634, and every JOSE composite since #2685
// (`compositeJoseNames()`): `pq_jose.js` makes and signs them as it does
// ML-DSA, and a Federation Entity Key published as an AKP JWK names its one
// alg, so a member that verifies only ML-DSA refuses the statement rather
// than misreading it. A statement is SENT with one only when an
// administrator chooses it in `oidfed.signingAlg`, whose default is ES384.
// ---------------------------------------------------------------------------
/**
 * The algorithms an OpenID Federation Entity Key is made for: the curve,
 * ML-DSA and hybrid ones, never RSA.
 */
const FEDERATION_KEY_ALGS = Object.freeze(['ES256', 'ES384', 'ES512', 'EdDSA',
                                           'ML-DSA-44', 'ML-DSA-65',
                                           'ML-DSA-87']
  .concat(algorithmRegistry.compositeJoseNames()));

/**
 * Makes an OpenID Federation Entity Key, whose `kid` is its RFC 7638
 * thumbprint.
 *
 * @param alg - one of `FEDERATION_KEY_ALGS`
 * @returns `{ alg, privateKey, publicJwk }`
 * @throws Error for an algorithm not offered
 */
async function makeFederationKey(alg) {
  log.debug("Entering makeFederationKey(). alg=" + alg);
  if (FEDERATION_KEY_ALGS.indexOf(alg) < 0) {
    log.debug("Leaving makeFederationKey(). Not offered.");
    throw new Error('"' + alg + '" is not an algorithm a Federation Entity ' +
                    'Key is made for; the offered ones are ' +
                    FEDERATION_KEY_ALGS.join(', ') + '.');
  }
  let entry;
  if (/^ML-DSA-/.test(alg)) {
    entry = pqKeyFrom(alg, await stsCrypto.generatePqJoseKeyAsync(alg));
  } else {
    const spec = curveSpecFor({ alg: alg, crv: alg === 'EdDSA' ? 'Ed25519'
                                                                : '' });
    entry = curveKeyFrom(spec, await generateCurvePairAsync(spec));
  }
  const publicJwk = Object.assign({}, entry.publicJwk, { use: 'sig',
                                                         alg: alg });
  publicJwk.kid = stsCrypto.jwkThumbprint(publicJwk);
  log.debug("Leaving makeFederationKey(). kid=" + publicJwk.kid);
  return { alg: alg, privateKey: entry.privateKey, publicJwk: publicJwk };
}

// A plain copy of a set's CURRENT members — everything `keystore.serialise()`
// reads — with `overrides` applied. Reading it decrypts, which is why only a
// rotation (on the scheduler's leader) builds one.
function plainCopyOf(keys, overrides) {
  log.debug("Entering plainCopyOf().");
  const out = {
    realm: keys.realm, createdAt: keys.createdAt || Date.now(),
    privateKeyPem: keys.privateKeyPem,
    selfSignedCertPem: keys.selfSignedCertPem || keys.certPem,
    selfSignedCertB64: keys.selfSignedCertB64 || keys.certB64,
    extraKeys: (keys.extraKeys || []).map(function (one) {
      return { alg: one.alg, privateKey: one.privateKey,
               publicJwk: one.publicJwk };
    }),
    pqKeys: pqStateOf(keys) ? (keys.pqKeys || []).map(function (one) {
      return { alg: one.alg, privateKey: one.privateKey,
               publicJwk: one.publicJwk };
    }) : [],
    vciRequestEncKey: keys.vciRequestEncKey,
    refreshTokenEncKeys: keys.refreshTokenEncKeys,
    requestObjectEncKeys: keys.requestObjectEncKeys,
    browserDeviceKeys: keys.browserDeviceKeys,
    // The VC-API keys (#598) carry over a rotation unchanged: a did:key is
    // its key, and a rotated one would be another issuer (makeVcApiKeys()).
    vcApiKeys: keys.vcApiKeys,
    // The KEM decryption keys (#82) carry over a rotation unchanged: they are
    // not signing keys, and a client holding the published key must still
    // be able to encrypt to it after the realm's signer moves on.
    kemEncKeys: keys.kemEncKeys,
    xmlKey: keys.xmlKey ? {
      privateKeyPem: keys.xmlKey.privateKeyPem,
      selfSignedCertPem: keys.xmlKey.selfSignedCertPem,
      selfSignedCertB64: keys.xmlKey.selfSignedCertB64
    } : null,
    bbsKey: keys.bbsKey ? { secretKey: keys.bbsKey.secretKey,
                            publicKey: keys.bbsKey.publicKey } : null,
    // The signer groups (#68), each member copied with its private half read
    // once, as `extraKeys` above is.
    signerGroups: (keys.signerGroups || []).map(function (one) {
      return { group: one.group, slot: one.slot, alg: one.alg,
               kind: one.kind, pairedSlot: one.pairedSlot || null,
               privateKey: one.privateKey, publicJwk: one.publicJwk };
    }),
    // The credential signers (#1880) carry over a rotation unchanged, as the
    // VC-API keys do: a credential outlives the realm's token keys, and the
    // key that signed it is the one its certificate names.
    credentialSigners: credentialSigner.membersOf(keys).map(function (one) {
      const copy = { group: one.group, slot: one.slot, alg: one.alg,
                     kind: one.kind, pairedSlot: null,
                     privateKey: one.privateKey, publicJwk: one.publicJwk };
      // An mdoc row's certificate (#1862). A next-key replace that
      // dropped it minted a second IACA, and a status list signed
      // under the first no longer chained (#1392).
      if (one.certPem) {
        copy.certPem = one.certPem;
      }
      return copy;
    }),
    generations: {
      generation: Number(keys.generations && keys.generations.generation) || 0,
      parentCerts: ((keys.generations && keys.generations.parentCerts) ||
                    []).slice(),
      rotated: Object.assign({}, (keys.generations &&
                                  keys.generations.rotated) || {}),
      standby: standbyOf(keys).map(function (one) {
        const copy = {};
        STANDBY_PUBLIC.forEach(function (k) {
          if (one[k] !== undefined) {
            copy[k] = one[k];
          }
        });
        copy.privateKey = one.privateKey;
        if (one.kind === 'rsa') {
          copy.privateKeyPem = one.privateKeyPem;
        }
        return copy;
      }),
      retiredRefresh: ((keys.generations && keys.generations.retiredRefresh) ||
                       []).slice(),
      // The retired request-decryption keys (#2220), each read once.
      retiredEnc: ((keys.generations && keys.generations.retiredEnc) || [])
        .map(function (one) {
          return { kind: one.kind, kid: one.kid, retiredAt: one.retiredAt,
                   retiredUntil: one.retiredUntil, keys: one.keys };
        })
    }
  };
  log.debug("Leaving plainCopyOf().");
  return Object.assign(out, overrides || {});
}

// A generation offered and not taken because another process's was first
// (#1392's review): `lost`, where the store or the front process chose the
// other one and this process adopted it, and `not-newer`, where this process
// had already adopted a later one before it offered. Either way the caller
// builds its change again on the set now held and offers that; anything else
// (`store`, `serialise`) is a refusal to report.
function lostTheOffer(answer) {
  log.debug("Entering lostTheOffer().");
  const lost = !!answer && !answer.ok &&
               (answer.reason === 'lost' || answer.reason === 'not-newer');
  log.debug("Leaving lostTheOffer(). " + lost);
  return lost;
}

// HAND A NEW GENERATION TO EVERY COPY, then certify its new keys — agreed
// with the store BEFORE this process uses it (#1392): the
// next-key mint runs wherever a set or a lazy unit is made, so two nodes can
// mint one realm's next keys at once. `keystore.proposeKeySet()` lets the
// store choose; the keys are certified only when this generation is the one
// it took. A loser has adopted the winner's set and certifies nothing: its
// keys were never published, so no certificate is left over a dropped key.
async function replaceGenerationAgreed(realmId, next, why) {
  log.debug("Entering replaceGenerationAgreed(). realm=" + realmId);
  const current = stsKeysFor.of(realmId);
  const birth = (current &&
                 (current.selfSignedCertB64 || current.certB64)) || '';
  const prior = (next.generations && next.generations.parentCerts) || [];
  const parents = prior.slice();
  if (birth && parents.indexOf(birth) < 0) {
    parents.push(birth);
  }
  next.generations.parentCerts = parents;
  next.generations.generation =
    (Number(next.generations.generation) || 0) + 1;
  const answer = await keystore.proposeKeySet(realmId, next, why);
  if (answer.ok) {
    answer.certification = certifyLater(realmId, stsKeysFor.of(realmId),
                                        { mintNext: false });
  }
  log.debug("Leaving replaceGenerationAgreed(). " + JSON.stringify(answer));
  return answer;
}

// The units of a realm, filtered by `units` (unit names, or a use case
// alone — `jose` means every JOSE unit) when given.
// A minted entry as the standby rows it becomes: itself, and a signer-group
// pair's partner beside it (#68), each without the `partner` link.
function standbyEntriesOf(entry) {
  log.debug("Entering standbyEntriesOf().");
  const partner = entry && entry.partner;
  const own = Object.assign({}, entry);
  delete own.partner;
  log.debug("Leaving standbyEntriesOf().");
  return partner ? [own, partner] : [own];
}

function unitsWanted(keys, units) {
  log.debug("Entering unitsWanted().");
  const all = signingUnitsOf(keys);
  if (!units || units === 'all' || !units.length) {
    log.debug("Leaving unitsWanted(). All " + all.length + ".");
    return all;
  }
  const wanted = [].concat(units).map(String);
  log.debug("Leaving unitsWanted().");
  return all.filter(function (row) {
    return wanted.indexOf(row.unit) >= 0 || wanted.indexOf(row.useCase) >= 0;
  });
}

// ---------------------------------------------------------------------------
// ENSURE EVERY WANTED UNIT HAS A `next` KEY — minting the ones that do not,
// and handing the set on ONCE for all of them. Idempotent: a unit that has a
// `next` is left alone. Resolves `{ ok, minted: [unit…], generation }`.
// ---------------------------------------------------------------------------
/**
 * Makes sure every wanted signing unit of a realm has a `next` key, minting the
 * ones that lack one and storing the set once. Idempotent.
 *
 * Calls for one realm run one at a time. Two that both saw no `next` key
 * would each append one (#1392).
 *
 * @param realmId - the realm
 * @param options - `units`, the units to consider; every unit when absent
 * @returns `{ ok, minted, generation }`
 */
async function ensureNextGenerations(realmId, options) {
  log.debug("Entering ensureNextGenerations(). realm=" + realmId);
  const id = realmKeyId(realmId);
  try {
    const answer = await afterNextMint(id, function () {
      return ensureNextGenerationsNow(id, options);
    });
    log.debug("Leaving ensureNextGenerations().");
    return answer;
  } catch (e) {
    log.debug("Caught in ensureNextGenerations(): " +
              ((e && e.message) || e));
    log.debug("Leaving ensureNextGenerations(). Failed.");
    throw e;
  }
}

// The mint itself. Never calls `ensureNextGenerations()`: that call would
// queue behind this one and wait for it.
// Units whose signer is a pin that is still pending or active. A generated
// next key of one of these is not published: the pin is the signer, and a
// promotion under it would announce a rotation of a key the realm is not
// signing with (#263, #1392). Empty when the setting is off, and empty when
// the certificate authority cannot be read — the mint then proceeds, and
// `signing.rotate` drops the next key once the pins can be read.
function pinnedSigningUnits(realmId) {
  log.debug("Entering pinnedSigningUnits().");
  const pki = pkiForPins();
  if (!pki || !pki.pinnedSignersOn(realmId)) {
    log.debug("Leaving pinnedSigningUnits(). Off.");
    return [];
  }
  let rows = [];
  try {
    rows = pki.pinnedSignersFor(realmId) || [];
  } catch (e) {
    log.debug("Caught in pinnedSigningUnits(): " +
              ((e && e.message) || e));
    log.debug("Leaving pinnedSigningUnits(). Unreadable.");
    return [];
  }
  const out = rows.filter(function (one) {
    return one && one.role !== 'retired' && one.unit;
  }).map(function (one) {
    return one.unit;
  });
  log.debug("Leaving pinnedSigningUnits(). " + out.length + ".");
  return out;
}

async function ensureNextGenerationsNow(realmId, options) {
  log.debug("Entering ensureNextGenerationsNow(). realm=" + realmId);
  const o = options || {};
  const id = realmKeyId(realmId);
  const keys = stsKeysFor.of(id);
  const pinned = pinnedSigningUnits(id);
  // THE NEXT KEYS THIS GENERATION REPLACES (#1392's review), by kid: they
  // leave in the SAME generation that adds their replacements, so no
  // process ever holds the set with the unit's next key gone and none in
  // its place. A kid already gone (another node replaced it first) is
  // nothing to drop.
  const replacing = (o.replace || []).map(String);
  const isReplaced = function (one) {
    return one.role === 'next' && replacing.indexOf(String(one.kid)) >= 0;
  };
  const lacking = unitsWanted(keys, o.units).filter(function (row) {
    // A pinned unit keeps no generated next key (#1392). One minted
    // before the pin is dropped by the pin and again by signing.rotate.
    if (pinned.indexOf(row.unit) >= 0) {
      return false;
    }
    return !standbyOf(keys, row.unit).some(function (one) {
      return one.role === 'next' && !isReplaced(one);
    });
  });
  const dropping = (keys.generations && keys.generations.standby || [])
    .filter(isReplaced);
  if (!lacking.length && !dropping.length) {
    log.debug("Leaving ensureNextGenerationsNow(). Nothing to mint.");
    return { ok: true, minted: [],
             generation: Number(keys.generations &&
                                keys.generations.generation) || 0 };
  }
  const made = [];
  for (let i = 0; i < lacking.length; i++) {
    made.push(await mintStandbyKey(lacking[i], 'next', id));
  }
  const current = stsKeysFor.of(id);
  const copy = plainCopyOf(current);
  copy.generations.standby = copy.generations.standby.filter(function (one) {
    return !isReplaced(one);
  });
  made.forEach(function (one) {
    copy.generations.standby = copy.generations.standby
      .concat(standbyEntriesOf(one));
  });
  const answer = await replaceGenerationAgreed(id, copy,
    (dropping.length ? 'the next key replaced after its certificate was ' +
                       'revoked: ' : 'a next key minted for ') +
    (made.length ? made : dropping).map(function (one) {
      return one.unit;
    }).join(', '));
  // Not for a caller that only publishes (`scheduleNextGenerations()`): the
  // certification is in flight in `certifying`, where a signer waits for it.
  if (answer.certification && o.awaitCertificate !== false) {
    await answer.certification;
  }
  // ANOTHER NODE'S MINT WAS FIRST (#1392). This process has adopted its set,
  // and the keys made here were never used. Asked again of the adopted set:
  // a unit the winner did not mint still lacks a next key. Twice at most, as
  // the store is asked once per try.
  if (!answer.ok && answer.reason === 'lost' &&
      (Number(o.attempt) || 0) < KEY_GENERATION_RETRIES) {
    log.debug("Leaving ensureNextGenerationsNow(). Lost; asking again.");
    return ensureNextGenerationsNow(id, Object.assign({}, o, {
      attempt: (Number(o.attempt) || 0) + 1 }));
  }
  log.debug("Leaving ensureNextGenerationsNow(). " + made.length +
            " minted.");
  return { ok: answer.ok, minted: made.map(function (one) {
    return one.unit;
  }), generation: answer.generation, why: answer.reason };
}

// Mint, and record the failure without throwing it at a caller that has
// already published the current keys. `certifyLater()` awaits this so a
// request waits for the next keys; a lazy unit fires it and goes on.
//
// **FOR THE KEYS, NOT FOR THEIR CERTIFICATES (#3251).** Current and next are
// published together, so a reader waits for the mint. Issuing a certificate
// for each of twelve post-quantum keys takes seconds more, and the first
// reader of a realm's JWKS waited for all of them, with no limit.
function scheduleNextGenerations(realmId, options) {
  log.debug("Entering scheduleNextGenerations().");
  const pending = ensureNextGenerations(realmId,
    Object.assign({ awaitCertificate: false }, options))
    .catch(function (e) {
      // The current keys still sign. The next mint — the hourly job in
      // product, or the next act that asks — tries again.
      const units = options && options.units
        ? [].concat(options.units).join(', ') : 'every unit';
      log.error(errorCodes.tag('STS-KEYS-0298') + 'The "' + realmId +
                '" realm\'s next signing key could not be minted (' +
                units + '): ' + ((e && e.message) || e) + '. The current ' +
                'keys still sign.');
    });
  log.debug("Leaving scheduleNextGenerations().");
  return pending;
}

// ---------------------------------------------------------------------------
// REPLACE A REVOKED `next` KEY (#1392). It has signed nothing, so it leaves
// publication at once — retiring it would keep a revoked key in every
// document until a grace that nothing it signed needs. A new `next` is
// minted. The current key is not touched: promoting here would install the
// key whose certificate was just revoked.
// ---------------------------------------------------------------------------
/**
 * Drops the named units' `next` keys and mints a replacement for each.
 * The current key is left as it is.
 *
 * @param realmId - the realm
 * @param options - `units`, the units to replace; every unit when absent
 * @returns `{ ok, replaced, minted, generation }`
 */
async function replaceNextGenerations(realmId, options) {
  log.debug("Entering replaceNextGenerations(). realm=" + realmId);
  const id = realmKeyId(realmId);
  // On the mint's queue (#1392): it reads the set, writes a generation and
  // mints, and a mint or a promotion of the same realm in between would
  // write a generation from the same copy.
  try {
    const answer = await afterNextMint(id, function () {
      return replaceNextGenerationsNow(id, options);
    });
    log.debug("Leaving replaceNextGenerations().");
    return answer;
  } catch (e) {
    log.debug("Caught in replaceNextGenerations(): " +
              ((e && e.message) || e));
    log.debug("Leaving replaceNextGenerations(). Failed.");
    throw e;
  }
}

async function replaceNextGenerationsNow(realmId, options) {
  log.debug("Entering replaceNextGenerationsNow(). realm=" + realmId);
  const o = options || {};
  const id = realmKeyId(realmId);
  const keys = stsKeysFor.of(id);
  const rows = unitsWanted(keys, o.units);
  const wanted = {};
  rows.forEach(function (row) {
    wanted[row.unit] = true;
  });
  // ONLY THE KEYS NAMED, when the caller names them (#1392, rcbj's
  // decision on #2750): a replacement asked for because one next key was
  // revoked replaces THAT key. A second caller that saw the same revoked
  // key — a concurrent revoke of the same compromise — finds it already
  // gone and replaces nothing, rather than discarding the fresh next key
  // the first one published.
  const only = Array.isArray(o.onlyKids) ? o.onlyKids.map(String) : null;
  const replaced = [];
  ((keys.generations && keys.generations.standby) || [])
    .forEach(function (one) {
      if (one.role === 'next' && wanted[one.unit] &&
          (!only || only.indexOf(one.kid) >= 0)) {
        replaced.push({ unit: one.unit, kid: one.kid, role: 'next' });
      }
    });
  const generation = Number(keys.generations &&
                            keys.generations.generation) || 0;
  if (only && !replaced.length) {
    log.debug("Leaving replaceNextGenerationsNow(). The keys named are " +
              "already gone.");
    return { ok: true, replaced: [], minted: [], generation: generation };
  }
  // THE DROP AND THE MINT ARE ONE GENERATION (#1392's review): the revoked
  // next key leaves in the generation that adds its replacement, agreed
  // with the store (or the front process) first, so there is no moment
  // with no next key and no generation a second writer could take apart.
  // The mint itself, not `ensureNextGenerations()`: this runs inside the
  // queue that call would wait on.
  const again = await ensureNextGenerationsNow(id, {
    units: rows.map(function (row) {
      return row.unit;
    }),
    replace: replaced.map(function (one) {
      return one.kid;
    })
  });
  if (!again.ok) {
    log.debug("Leaving replaceNextGenerationsNow(). Refused.");
    return { ok: false, why: again.why, replaced: [], minted: [] };
  }
  log.debug("Leaving replaceNextGenerationsNow(). " + replaced.length +
            " replaced.");
  return { ok: !!again.ok, replaced: replaced,
           minted: again.minted || [],
           generation: again.generation || generation, why: again.why };
}

// ---------------------------------------------------------------------------
// DROP A PINNED UNIT'S GENERATED `next` KEY (#1392). The pin is the signer.
// The generated next key was minted with the set, before anybody pinned, and
// publishing it would offer a key the rotation will not promote. It leaves
// at once — it has signed nothing. No new next is minted while the pin
// stands. On the same queue as the mint, so a mint that had already passed
// the pin check still writes first, and this drop removes what it wrote.
// ---------------------------------------------------------------------------
/**
 * Drops the named units' `next` keys and does not mint a replacement.
 *
 * @param realmId - the realm
 * @param options - `units`, the units to drop; every unit when absent
 * @returns `{ ok, dropped, generation }`
 */
async function dropNextGenerations(realmId, options) {
  log.debug("Entering dropNextGenerations(). realm=" + realmId);
  const id = realmKeyId(realmId);
  try {
    const answer = await afterNextMint(id, function () {
      return dropNextGenerationsNow(id, options);
    });
    log.debug("Leaving dropNextGenerations().");
    return answer;
  } catch (e) {
    log.debug("Caught in dropNextGenerations(): " +
              ((e && e.message) || e));
    log.debug("Leaving dropNextGenerations(). Failed.");
    throw e;
  }
}

async function dropNextGenerationsNow(realmId, options) {
  log.debug("Entering dropNextGenerationsNow(). realm=" + realmId);
  const o = options || {};
  const id = realmKeyId(realmId);
  const keys = stsKeysFor.of(id);
  const wanted = {};
  unitsWanted(keys, o.units).forEach(function (row) {
    wanted[row.unit] = true;
  });
  const copy = plainCopyOf(keys);
  const dropped = [];
  copy.generations.standby = copy.generations.standby.filter(function (one) {
    if (one.role === 'next' && wanted[one.unit]) {
      if (dropped.indexOf(one.unit) < 0) {
        dropped.push(one.unit);
      }
      return false;
    }
    return true;
  });
  if (!dropped.length) {
    log.debug("Leaving dropNextGenerationsNow(). Nothing to drop.");
    return { ok: true, dropped: [],
             generation: Number(keys.generations &&
                                keys.generations.generation) || 0 };
  }
  // AGREED, NOT INSTALLED AND PUBLISHED (#1392's review): in a request
  // worker another worker's mint may already be the generation the front
  // process holds, and a set published over it is refused there.
  const answer = await replaceGenerationAgreed(id, copy,
    'a pinned unit\'s next key dropped: ' + dropped.join(', '));
  if (answer.certification) {
    await answer.certification;
  }
  if (lostTheOffer(answer) &&
      (Number(o.attempt) || 0) < KEY_GENERATION_RETRIES) {
    log.debug("Leaving dropNextGenerationsNow(). Lost; asking again.");
    return dropNextGenerationsNow(id, Object.assign({}, o, {
      attempt: (Number(o.attempt) || 0) + 1 }));
  }
  log.debug("Leaving dropNextGenerationsNow(). " + dropped.length +
            " dropped.");
  return { ok: answer.ok, dropped: answer.ok ? dropped : [],
           generation: answer.generation, why: answer.reason };
}

// ---------------------------------------------------------------------------
// PROMOTE — the rotation itself (#42), and #48's emergency form of it.
//
// For each wanted unit that has a `next` key: `next` becomes CURRENT, and the
// key that was current becomes RETIRED with `retiredUntil` = now + `graceMs`
// (a scheduled rotation) — or, with `emergency`, is DROPPED at once and its
// `next` discarded with it, because both were stored beside a key that is
// presumed compromised; the caller revokes their certificates. A fresh `next`
// is then minted for every unit rotated, so the published keys are one
// rotation ahead again. One generation for the whole act.
//
// Resolves `{ ok, rotated: [{ unit, from, to }], dropped: [{ unit, kid, role,
// certificate }], generation }`. Units with no `next` (never prepared) are
// minted one first — a rotation of a key nobody has seen published is still a
// rotation, and an emergency one has to be.
// ---------------------------------------------------------------------------
/**
 * Rotates a realm's signing keys: each wanted unit's `next` becomes current,
 * and the current one is retired for `graceMs`, then a fresh `next` is minted.
 *
 * With `emergency`, the current key and its `next` are dropped at once instead
 * of retired, and the caller revokes their certificates.
 *
 * @param realmId - the realm
 * @param options - `units`, `graceMs`, `emergency` and `retireReason`
 * @returns `{ ok, rotated, dropped, generation }`
 */
async function promoteGenerations(realmId, options) {
  log.debug("Entering promoteGenerations(). realm=" + realmId);
  // On the mint's queue (#1392). A promotion copies the set after minting
  // and writes a generation; a next-key mint of the same realm finishing in
  // between wrote one from the same copy, and the store keeps only one.
  try {
    const answer = await afterNextMint(realmKeyId(realmId), function () {
      return promoteGenerationsNow(realmId, options);
    });
    log.debug("Leaving promoteGenerations().");
    return answer;
  } catch (e) {
    log.debug("Caught in promoteGenerations(): " + ((e && e.message) || e));
    log.debug("Leaving promoteGenerations(). Failed.");
    throw e;
  }
}

async function promoteGenerationsNow(realmId, options) {
  log.debug("Entering promoteGenerationsNow(). realm=" + realmId);
  const o = options || {};
  // ONE GENERATION, BUILT WHOLE (#2781): `rotateKeySetNow()` with the units
  // as one group and no refresh-token keys.
  const done = await rotateKeySetNow(realmKeyId(realmId), {
    groups: [{ units: o.units, graceMs: o.graceMs,
               retireReason: o.retireReason }],
    emergency: !!o.emergency, fromKids: o.fromKids }, null);
  log.debug("Leaving promoteGenerationsNow(). " +
            (done.ok ? done.rotated.length + " rotated." : "Refused."));
  return { ok: done.ok, why: done.why, rotated: done.rotated,
           dropped: done.dropped, generation: done.generation };
}

// ---------------------------------------------------------------------------
// ONE ROTATION IS ONE GENERATION (#2781, found in the review of #2766).
//
// A signing rotation used to move a realm's keys in several steps — the
// refresh-token encryption keys, then one promotion per distinct grace, then
// a revoked next key's replacement before either — and each step was a
// generation of its own, offered through `replaceGenerationAgreed()` and put
// in use, published and queued for the store at once. A step refused after
// another had been taken left the earlier keys moved: the rotation answered
// refused, and some keys had rotated. Nothing was lost, but nothing was all
// or nothing either.
//
// **NOW EVERY STEP IS MADE ON ONE COPY, AND THE COPY IS OFFERED ONCE.** The
// keys are made first (the fresh next keys, the refresh-token set), off the
// loop; then the set is read once, and each step is applied to the same
// `plainCopyOf()` — the refresh-token keys retired and replaced, each grace
// group's units promoted (`stagePromotion()`), a revoked next key dropped and
// a fresh one promoted in its place. The copy is one generation, agreed with
// the store or the front process before anything uses it. A refusal at ANY
// step — a key that could not be made, a store that did not answer — leaves
// the realm with the set it had, on this node and on every other, because
// nothing was offered.
//
// **ANOTHER PROCESS MAY REPLACE THE SET WHILE THE COPY IS MADE.** The offer
// is then `lost` (or `not-newer`): this process has adopted the winner's
// set, and the rotation is built again on it — but only for what has not
// moved: the keys it moves on FROM are fixed at the first attempt
// (`fromKids`, `refreshFrom`), so a unit or a refresh-token set the winner
// already rotated is not rotated twice. Each piece rotates once, and the set
// this rotation installs is still whole.
//
// **WHAT COMES AFTER IS NOT THE ROTATION.** Once the generation is taken a
// fresh `next` is minted for every unit rotated, a generation of its own: it
// keeps the published keys one rotation ahead. Its failure is logged
// (STS-KEYS-0298) and does not make the rotation refused — the keys have
// moved — and the next scheduled run mints what is missing.
//
// `plan`: `refresh` (`{ graceMs, madeKeys }`, or absent), `groups` (`[{
// units, graceMs, retireReason }]`, one per distinct grace), `emergency`,
// `fromKids` (unit -> the kid it moves on from), `refreshFrom` (the
// refresh-token set's kid it moves on from), `replaceNext` (kids of next
// keys to drop rather than promote, a fresh key promoted instead) and `why`.
// Resolves `{ ok, why, rotated, dropped, replaced, refresh, generation }`;
// `refresh` is `{ from, to }`, `{ from, to, skipped: true }` when the set
// that won had already rotated it, or null.
// ---------------------------------------------------------------------------
/**
 * Rotates a realm's refresh-token keys and any number of signing units in
 * ONE generation: every step is made on one copy of the set, which is
 * offered once, so a refusal at any step leaves the set as it was.
 *
 * @param realmId - the realm
 * @param plan - `{ refresh, groups, emergency, fromKids, refreshFrom,
 *   replaceNext, why }`
 * @returns a promise of `{ ok, why, rotated, dropped, replaced, refresh,
 *   generation }`
 */
async function rotateKeySet(realmId, plan) {
  log.debug("Entering rotateKeySet(). realm=" + realmId);
  // On the mint's queue, as every act that writes a generation is (#1392).
  try {
    const answer = await afterNextMint(realmKeyId(realmId), function () {
      return rotateKeySetNow(realmId, plan, null);
    });
    log.debug("Leaving rotateKeySet().");
    return answer;
  } catch (e) {
    log.debug("Caught in rotateKeySet(): " + ((e && e.message) || e));
    log.debug("Leaving rotateKeySet(). Failed.");
    throw e;
  }
}

// The unit rows of a rotation, read off `keys`: those its groups name, and
// of them only the ones still on the key the rotation moves on from.
function rotationRows(keys, groups, fromKids) {
  log.debug("Entering rotationRows().");
  const out = [];
  groups.forEach(function (group, at) {
    unitsWanted(keys, group.units).forEach(function (row) {
      const taken = out.some(function (one) {
        return one.row.unit === row.unit;
      });
      if (!taken && fromKids[row.unit] === row.kid) {
        out.push({ row: row, group: at });
      }
    });
  });
  log.debug("Leaving rotationRows(). " + out.length + ".");
  return out;
}

// `retry` is this function's own: the attempt, and the keys fixed at the
// first one (`fromKids`, `refreshFrom`, the refresh-token set made then).
async function rotateKeySetNow(realmId, plan, retry) {
  log.debug("Entering rotateKeySetNow(). realm=" + realmId);
  const p = plan || {};
  const id = realmKeyId(realmId);
  const attempt = (retry && Number(retry.attempt)) || 0;
  const groups = (p.groups || []).map(function (one) {
    return { units: one.units, retireReason: one.retireReason || '',
             graceMs: Math.max(0, Number(one.graceMs) || 0) };
  });
  const replaceNext = (p.replaceNext || []).map(String);
  let keys = stsKeysFor.of(id);
  // THE KEYS THIS ROTATION MOVES ON FROM, fixed at the first attempt: the
  // caller's, or the current ones of every unit its groups name.
  const fromKids = retry ? retry.fromKids
    : Object.assign({}, p.fromKids || {});
  if (!retry && !p.fromKids) {
    groups.forEach(function (group) {
      unitsWanted(keys, group.units).forEach(function (row) {
        if (fromKids[row.unit] === undefined) {
          fromKids[row.unit] = row.kid;
        }
      });
    });
  }
  let refreshFrom = retry ? retry.refreshFrom : String(p.refreshFrom || '');
  if (p.refresh && !refreshFrom) {
    refreshFrom = refreshTokenKeysFor(keys).secretKid;
  }
  // EVERY KEY IS MADE BEFORE THE SET IS COPIED: a unit with no `next`, an
  // emergency (whose `next` was stored beside the key presumed
  // compromised), and a unit whose `next` is named in `replaceNext` gets a
  // fresh one; the refresh-token set is made once and kept across a retry.
  // A key that cannot be made throws here, before anything is offered.
  const fresh = {};
  const replaced = [];
  const wanted = rotationRows(keys, groups, fromKids);
  for (let i = 0; i < wanted.length; i++) {
    const row = wanted[i].row;
    const nexts = standbyOf(keys, row.unit).filter(function (one) {
      return one.role === 'next';
    });
    const revoked = nexts.filter(function (one) {
      return replaceNext.indexOf(String(one.kid)) >= 0;
    });
    if (p.emergency || !nexts.length || revoked.length) {
      fresh[row.unit] = await mintStandbyKey(row, 'next', id);
    }
    if (!p.emergency) {
      revoked.forEach(function (one) {
        replaced.push({ unit: row.unit, kid: one.kid, role: 'next' });
      });
    }
  }
  let made = null;
  if (p.refresh) {
    const realm = realms.get(id) || realms.get(realms.DEFAULT_ID);
    made = (retry && retry.madeRefresh) || p.refresh.madeKeys ||
           realms.run(realm, function () {
             return makeRefreshTokenEncryptionKeys();
           });
  }
  // THE ONE READ the copy is built from. Another process may have moved the
  // set while the keys above were made; what it moved is not moved again.
  keys = stsKeysFor.of(id);
  const now = Date.now();
  const old = p.refresh ? refreshTokenKeysFor(keys) : null;
  const refreshing = !!(old && old.secretKid === refreshFrom);
  const copy = plainCopyOf(keys, refreshing ? { refreshTokenEncKeys: made }
                                            : undefined);
  if (refreshing) {
    copy.generations.retiredRefresh = copy.generations.retiredRefresh.concat([
      { kid: old.secretKid, retiredAt: now,
        retiredUntil: now + Math.max(0, Number(p.refresh.graceMs) || 0),
        keys: old }]);
    copy.generations.rotated['refresh:enc'] = now;
  }
  const rows = rotationRows(keys, groups, fromKids);
  let rotated = [];
  let dropped = [];
  groups.forEach(function (group, at) {
    const mine = rows.filter(function (one) {
      return one.group === at;
    }).map(function (one) {
      return one.row;
    });
    if (!mine.length) {
      return;
    }
    const staged = stagePromotion(copy, mine, fresh, {
      emergency: !!p.emergency, retireReason: group.retireReason,
      graceMs: group.graceMs, now: now });
    rotated = rotated.concat(staged.rotated);
    dropped = dropped.concat(staged.dropped);
  });
  const stillReplaced = replaced.filter(function (one) {
    return rotated.some(function (r) {
      return r.unit === one.unit;
    });
  });
  const held = Number(keys.generations && keys.generations.generation) || 0;
  if (!rotated.length && !refreshing) {
    log.debug("Leaving rotateKeySetNow(). Nothing to rotate.");
    return { ok: true, why: '', rotated: [], dropped: [], replaced: [],
             refresh: p.refresh && old ? { from: refreshFrom,
                                           to: old.secretKid,
                                           skipped: true } : null,
             generation: held };
  }
  const answer = await replaceGenerationAgreed(id, copy, p.why ||
    ((p.emergency ? 'an EMERGENCY rotation' : 'a rotation') + ' of ' +
     (refreshing ? ['the refresh-token keys'] : []).concat(
       rotated.map(function (one) {
         return one.unit;
       })).join(', ')));
  if (lostTheOffer(answer) && attempt < KEY_GENERATION_RETRIES) {
    log.debug("Leaving rotateKeySetNow(). Lost; asking again.");
    // The refresh-token set made for the lost offer was never installed,
    // so the same one is offered again.
    return rotateKeySetNow(id, p, { attempt: attempt + 1,
                                    fromKids: fromKids,
                                    refreshFrom: refreshFrom,
                                    madeRefresh: made });
  }
  if (!answer.ok) {
    log.debug("Leaving rotateKeySetNow(). Refused: " + answer.reason);
    return { ok: false, why: answer.reason, rotated: [], dropped: [],
             replaced: [], refresh: null, generation: held };
  }
  // AND ONE ROTATION AHEAD AGAIN: a `next` for every unit just rotated, a
  // generation of its own. The mint itself: this runs inside the queue
  // `ensureNextGenerations()` would wait on.
  let generation = answer.generation;
  if (rotated.length) {
    try {
      const again = await ensureNextGenerationsNow(id, {
        units: rotated.map(function (one) {
          return one.unit;
        }) });
      generation = again.generation || generation;
    } catch (e) {
      log.error(errorCodes.tag('STS-KEYS-0298') + 'The "' + id + '" ' +
                'realm\'s next signing key could not be minted after a ' +
                'rotation (' + rotated.map(function (one) {
                  return one.unit;
                }).join(', ') + '): ' + ((e && e.message) || e) + '. The ' +
                'rotation stands; the next scheduled run mints it.');
    }
  }
  log.debug("Leaving rotateKeySetNow(). " + rotated.length + " rotated" +
            (refreshing ? ", and the refresh-token keys." : "."));
  return { ok: true, why: '', rotated: rotated, dropped: dropped,
           replaced: stillReplaced,
           refresh: refreshing ? { from: old.secretKid, to: made.secretKid }
                               : (p.refresh && old
                                 ? { from: refreshFrom, to: old.secretKid,
                                     skipped: true } : null),
           generation: generation };
}

// One grace group's promotions, applied to `copy` (#2781): for each row,
// its `next` (or the fresh key minted for it) becomes current, and the key
// that was current is retired for `graceMs` — or, with `emergency`,
// dropped, and every other key of the unit with it (#48). Answers `{
// rotated, dropped }`; the caller offers the copy.
function stagePromotion(copy, rows, fresh, opts) {
  log.debug("Entering stagePromotion(). " + rows.length + " unit(s).");
  const o = opts || {};
  const now = Number(o.now) || Date.now();
  const graceMs = Math.max(0, Number(o.graceMs) || 0);
  const rotated = [];
  const dropped = [];
  let standby = copy.generations.standby;
  rows.forEach(function (row) {
    const minted = fresh[row.unit] ? standbyEntriesOf(fresh[row.unit]) : [];
    const nextEntry = minted[0] || standby.filter(function (one) {
      return one.unit === row.unit && one.role === 'next' &&
             (row.kind !== 'group' || one.slot === row.slot);
    })[0];
    if (!nextEntry) {
      return;
    }
    // A signer-group pair's partner rotates WITH it (#68).
    const partnerNext = row.kind === 'group' && row.pairedSlot
      ? (minted[1] || standby.filter(function (one) {
          return one.unit === row.unit && one.role === 'next' &&
                 one.slot === row.pairedSlot;
        })[0])
      : null;
    if (row.kind === 'group' && row.pairedSlot && !partnerNext) {
      return;
    }
    if (o.emergency) {
      // Every other key of the unit goes with it: the next key and the
      // retired ones were all stored in the same set as the key presumed
      // compromised (#48).
      standby.filter(function (one) {
        return one.unit === row.unit && one !== nextEntry &&
               (one.role === 'next' || one.role === 'retired');
      }).forEach(function (one) {
        dropped.push({ unit: row.unit, kid: one.kid, role: one.role,
                       useCase: row.useCase, slot: row.slot });
      });
      standby = standby.filter(function (one) {
        return !(one.unit === row.unit && one.role === 'retired');
      });
    }
    standby = standby.filter(function (one) {
      return !(one.unit === row.unit && one.role === 'next');
    });
    const retiredFrom = { unit: row.unit, role: 'retired', alg: row.alg,
                          crv: row.crv || '', kind: row.kind,
                          useCase: row.useCase, slot: row.slot,
                          kid: row.kid, createdAt: 0, retiredAt: now,
                          retiredUntil: now + graceMs,
                          reason: o.emergency ? 'emergency'
                            : (o.retireReason || 'rotated') };
    if (row.unit === 'jose:RS256') {
      Object.assign(retiredFrom, {
        privateKeyPem: copy.privateKeyPem,
        privateKey: stsCrypto.privateKeyFrom(copy.privateKeyPem),
        certPem: copy.selfSignedCertPem, certB64: copy.selfSignedCertB64,
        createdAt: copy.createdAt });
      copy.privateKeyPem = nextEntry.privateKeyPem;
      copy.selfSignedCertPem = nextEntry.certPem;
      copy.selfSignedCertB64 = nextEntry.certB64;
    } else if (row.unit === 'xml:RS256') {
      Object.assign(retiredFrom, {
        privateKeyPem: copy.xmlKey.privateKeyPem,
        privateKey: stsCrypto.privateKeyFrom(copy.xmlKey.privateKeyPem),
        certPem: copy.xmlKey.selfSignedCertPem,
        certB64: copy.xmlKey.selfSignedCertB64 });
      copy.xmlKey = { privateKeyPem: nextEntry.privateKeyPem,
                      selfSignedCertPem: nextEntry.certPem,
                      selfSignedCertB64: nextEntry.certB64 };
    } else if (row.kind === 'group') {
      // THE SIGNER GROUPS (#68): both halves of the certificate swapped at
      // once, by slot, and the old ones retired together.
      const members = copy.signerGroups;
      const swap = function (slot, next, retiring) {
        log.debug("Entering swap(). slot=" + slot);
        const at = members.findIndex(function (one) {
          return one.slot === slot;
        });
        const old = members[at];
        Object.assign(retiring, { privateKey: old.privateKey,
                                  publicJwk: old.publicJwk,
                                  memberKind: old.kind, group: old.group,
                                  pairedSlot: old.pairedSlot || null,
                                  alg: old.alg, slot: old.slot,
                                  kid: old.publicJwk.kid });
        members[at] = { group: next.group, slot: next.slot, alg: next.alg,
                        kind: next.memberKind,
                        pairedSlot: next.pairedSlot || null,
                        privateKey: next.privateKey,
                        publicJwk: next.publicJwk };
        log.debug("Leaving swap().");
      };
      swap(row.slot, nextEntry, retiredFrom);
      if (partnerNext) {
        const retiredPartner = Object.assign({}, retiredFrom);
        swap(row.pairedSlot, partnerNext, retiredPartner);
        if (o.emergency) {
          dropped.push({ unit: row.unit, kid: retiredPartner.kid,
                         role: 'current', useCase: row.useCase,
                         slot: row.pairedSlot });
        } else {
          standby.push(retiredPartner);
        }
      }
    } else if (row.kind === 'bbs') {
      Object.assign(retiredFrom, {
        privateKey: Buffer.from(copy.bbsKey.secretKey),
        publicKeyB64: Buffer.from(copy.bbsKey.publicKey).toString('base64') });
      copy.bbsKey = {
        secretKey: Uint8Array.from(Buffer.from(nextEntry.privateKey)),
        publicKey: Uint8Array.from(Buffer.from(nextEntry.publicKeyB64,
                                               'base64')) };
    } else {
      const list = row.kind === 'pq' ? copy.pqKeys : copy.extraKeys;
      const old = list[row.index];
      Object.assign(retiredFrom, { privateKey: old.privateKey,
                                   publicJwk: old.publicJwk });
      list[row.index] = { alg: row.alg, privateKey: nextEntry.privateKey,
                          publicJwk: nextEntry.publicJwk };
    }
    if (retiredFrom.kind === 'rsa' && retiredFrom.certPem) {
      retiredFrom.publicJwk = Object.assign(
        stsCrypto.publicKeyOf(retiredFrom.certPem).export({ format: 'jwk' }),
        { kid: retiredFrom.kid, use: 'sig', alg: 'RS256' });
    }
    if (o.emergency) {
      dropped.push({ unit: row.unit, kid: row.kid, role: 'current',
                     useCase: row.useCase, slot: row.slot });
    } else {
      standby.push(retiredFrom);
    }
    copy.generations.rotated[row.unit] = now;
    rotated.push({ unit: row.unit, from: row.kid, to: nextEntry.kid });
  });
  copy.generations.standby = standby;
  log.debug("Leaving stagePromotion(). " + rotated.length + " rotated.");
  return { rotated: rotated, dropped: dropped };
}

// ---------------------------------------------------------------------------
// RETIRE — drop every retired key whose grace has passed (`signing.retire`,
// #42). Resolves `{ ok, dropped: [{ unit, kid, useCase, slot }], generation }`;
// the caller supersedes their certificates.
// ---------------------------------------------------------------------------
/**
 * Drops every retired key whose grace has passed, and retired refresh-token
 * encryption keys past theirs; the caller supersedes their certificates.
 *
 * @param realmId - the realm
 * @param nowMs - the time now; `Date.now()` when absent
 * @returns `{ ok, dropped, generation }`
 */
// A REALM'S KEY SET IF IT HAS ONE, NEVER A NEW ONE (2026-09-29). The
// scheduled rotation jobs (`signing.rotate`, `signing.retire`) run in every
// realm every minute, and asked `stsKeysFor.of()`, which GENERATES a set for a
// realm that has none — four RSA pairs and a self-signed certificate on this
// thread, hundreds of milliseconds each. A realm makes its keys on first use,
// so every realm created since the last run had its keys made by the job:
// measured with 400 realms, the event loop stalled 16 to 36 seconds every
// minute, and in the suite's memory mode up to 20 seconds, which is what
// failed `sts_attribute_sources`' 2-second connection and every "fetch failed"
// whose socket the server's late keep-alive timer closed. There is nothing to
// rotate or retire in a set that does not exist. A set that DOES exist — held
// here, sealed in the store, or held by a sibling process — is restored as
// `.of()` restores it; only generation is refused. `.existing()` is the
// held-check that reads the cache, the certificate authority's realm
// watcher's lesson (`common/CLAUDE.md`, *THE REALM WATCHER ASKS AND DOES NOT
// TAKE*).
/**
 * Returns a realm's signing key set when one exists anywhere — held by this
 * process, in the store, or shared by a sibling — and null otherwise; never
 * generates one.
 *
 * @param {string} realmId - the realm, '' for the default realm
 * @returns {any} the key set, or null when none is made or kept
 */
function keySetIfMade(realmId) {
  log.debug("Entering keySetIfMade(). realm=" + realmId);
  const id = String(realmId || '');
  const canonical = id || realms.DEFAULT_ID;
  const held = stsKeysFor.existing();
  if (held.has(id) || held.has(canonical)) {
    log.debug("Leaving keySetIfMade(). Held.");
    return held.has(id) ? held.get(id) : held.get(canonical);
  }
  let elsewhere = false;
  try {
    elsewhere = !!(keystore.storedFor(canonical) ||
                   keystore.sharedFor(canonical));
  } catch (e) {
    log.debug("Caught in keySetIfMade(): " + ((e && e.message) || e));
    elsewhere = false;
  }
  if (!elsewhere) {
    log.debug("Leaving keySetIfMade(). None made yet.");
    return null;
  }
  log.debug("Leaving keySetIfMade(). Restored.");
  return stsKeysFor.of(id);
}

async function retireExpiredGenerations(realmId, nowMs) {
  log.debug("Entering retireExpiredGenerations(). realm=" + realmId);
  // On the mint's queue, as a promotion is: a retirement copies the set and
  // writes a generation, and a mint finishing in between wrote one from the
  // same copy (#1392's review).
  try {
    const answer = await afterNextMint(realmKeyId(realmId), function () {
      return retireExpiredGenerationsNow(realmId, nowMs, 0);
    });
    log.debug("Leaving retireExpiredGenerations().");
    return answer;
  } catch (e) {
    log.debug("Caught in retireExpiredGenerations(): " +
              ((e && e.message) || e));
    log.debug("Leaving retireExpiredGenerations(). Failed.");
    throw e;
  }
}

// AGREED, NOT INSTALLED AND PUBLISHED (#1392's review): in a request worker
// another worker's mint may already be the generation the front process
// holds, and a set published over it is refused there while this run had
// already reported its keys dropped and superseded their certificates. A
// retirement that lost is worked out again on the set the winner made (what
// is past its grace there), and `dropped` names only what was taken.
async function retireExpiredGenerationsNow(realmId, nowMs, attempt) {
  log.debug("Entering retireExpiredGenerationsNow(). realm=" + realmId);
  const id = realmKeyId(realmId);
  const now = nowMs || Date.now();
  const keys = stsKeysFor.of(id);
  const expired = standbyOf(keys).filter(function (one) {
    return one.role === 'retired' && !standbyLive(one, now);
  });
  // And the retired refresh-token encryption keys past theirs (D7).
  const refreshGone = ((keys.generations &&
                        keys.generations.retiredRefresh) || [])
    .filter(function (one) {
      return Number(one.retiredUntil) > 0 && Number(one.retiredUntil) <= now;
    });
  // And the retired request-decryption keys past theirs (#2220).
  const encGone = ((keys.generations && keys.generations.retiredEnc) || [])
    .filter(function (one) {
      return Number(one.retiredUntil) > 0 && Number(one.retiredUntil) <= now;
    });
  if (!expired.length && !refreshGone.length && !encGone.length) {
    log.debug("Leaving retireExpiredGenerationsNow(). Nothing due.");
    return { ok: true, dropped: [],
             generation: Number(keys.generations &&
                                keys.generations.generation) || 0 };
  }
  const copy = plainCopyOf(keys);
  const gone = expired.map(function (one) {
    return one.kid;
  });
  const refreshKids = refreshGone.map(function (one) {
    return one.kid;
  });
  copy.generations.standby = copy.generations.standby.filter(function (one) {
    return gone.indexOf(one.kid) < 0;
  });
  copy.generations.retiredRefresh = copy.generations.retiredRefresh
    .filter(function (one) {
      return refreshKids.indexOf(one.kid) < 0;
    });
  const encKids = encGone.map(function (one) {
    return one.kid;
  });
  copy.generations.retiredEnc = copy.generations.retiredEnc
    .filter(function (one) {
      return encKids.indexOf(one.kid) < 0;
    });
  const answer = await replaceGenerationAgreed(id, copy, (gone.length +
    refreshKids.length + encKids.length) +
    ' retired key(s) past their grace dropped');
  if (lostTheOffer(answer) &&
      (Number(attempt) || 0) < KEY_GENERATION_RETRIES) {
    log.debug("Leaving retireExpiredGenerationsNow(). Lost; asking again.");
    return retireExpiredGenerationsNow(id, nowMs, (Number(attempt) || 0) + 1);
  }
  log.debug("Leaving retireExpiredGenerationsNow(). " + gone.length +
            " signing and " + refreshKids.length + " refresh set(s) dropped.");
  return { ok: answer.ok, generation: answer.generation, why: answer.reason,
           dropped: answer.ok ? expired.map(function (one) {
             // `reason` says why it was retired: `revoked` and `compromised`
             // are a revoked signer, whose tokens' sessions are ended when
             // it is dropped (#1392, rcbj's D4).
             return { unit: one.unit, kid: one.kid, useCase: one.useCase,
                      slot: one.slot, role: 'retired',
                      reason: String(one.reason || '') };
           }).concat(refreshGone.map(function (one) {
             return { unit: 'refresh:enc', kid: one.kid, useCase: 'refresh',
                      slot: '', role: 'retired' };
           })).concat(encGone.map(function (one) {
             return { unit: 'request:enc', kid: one.kid, useCase: one.kind,
                      slot: '', role: 'retired' };
           })) : [] };
}

// ---------------------------------------------------------------------------
// END A RETIRED KEY'S GRACE NOW (#1392, rcbj's D4). An administrator revoked
// the certificate of a key already retired, for keyCompromise: it goes on
// verifying nothing from this moment. `retiredUntil` becomes now, so every
// reader that asks `standbyLive()` — the JWKS, the metadata, every verifier
// here — drops it at once, and `signing.retire` drops the key itself.
// Agreed like every generation a run writes, on the mint's queue.
// ---------------------------------------------------------------------------
/**
 * Ends a retired signing key's grace now, recording why.
 *
 * @param realmId - the realm
 * @param kid - the retired key's id
 * @param reason - why, recorded on the retired entry (`compromised`)
 * @returns a promise of `{ ok, ended, generation, why }`; `ended` is false
 *   when no retired key of that id is held
 */
async function endRetiredGrace(realmId, kid, reason) {
  log.debug("Entering endRetiredGrace(). realm=" + realmId + " " + kid);
  try {
    const answer = await afterNextMint(realmKeyId(realmId), function () {
      return endRetiredGraceNow(realmId, kid, reason, 0);
    });
    log.debug("Leaving endRetiredGrace().");
    return answer;
  } catch (e) {
    log.debug("Caught in endRetiredGrace(): " + ((e && e.message) || e));
    log.debug("Leaving endRetiredGrace(). Failed.");
    throw e;
  }
}

async function endRetiredGraceNow(realmId, kid, reason, attempt) {
  log.debug("Entering endRetiredGraceNow(). realm=" + realmId);
  const id = realmKeyId(realmId);
  const now = Date.now();
  const keys = stsKeysFor.of(id);
  const wanted = String(kid || '');
  const held = standbyOf(keys).filter(function (one) {
    return one.role === 'retired' && one.kid === wanted &&
           standbyLive(one, now);
  });
  if (!held.length) {
    log.debug("Leaving endRetiredGraceNow(). Not a retired key in grace.");
    return { ok: true, ended: false,
             generation: Number(keys.generations &&
                                keys.generations.generation) || 0 };
  }
  const copy = plainCopyOf(keys);
  copy.generations.standby.forEach(function (one) {
    if (one.role === 'retired' && one.kid === wanted) {
      one.retiredUntil = now;
      one.reason = String(reason || 'compromised');
    }
  });
  const answer = await replaceGenerationAgreed(id, copy, 'the grace of ' +
    'retired key ' + wanted + ' ended (' + String(reason || 'compromised') +
    ')');
  if (lostTheOffer(answer) &&
      (Number(attempt) || 0) < KEY_GENERATION_RETRIES) {
    log.debug("Leaving endRetiredGraceNow(). Lost; asking again.");
    return endRetiredGraceNow(id, kid, reason, (Number(attempt) || 0) + 1);
  }
  log.debug("Leaving endRetiredGraceNow(). " + (answer.ok ? 'Ended.'
                                                         : 'Refused.'));
  return { ok: answer.ok, ended: !!answer.ok, generation: answer.generation,
           why: answer.reason };
}

// ---------------------------------------------------------------------------
// ROTATE THE REFRESH-TOKEN ENCRYPTION KEYS (#42, rcbj's D7). A new set of
// every kind `oauth-oidc/refresh_token_crypto.ts` seals under, made by the one
// maker; the set it replaces is RETIRED, kept only to open the refresh tokens
// already in clients' hands until `graceMs` has passed, and never sealed
// under again. `generations.rotated['refresh:enc']` records when.
// ---------------------------------------------------------------------------
/**
 * Rotates a realm's refresh-token encryption keys; the set replaced is retired,
 * kept only to open refresh tokens already issued until `graceMs` has passed.
 *
 * @param realmId - the realm
 * @param graceMs - how long the retired set still opens tokens
 * @param why - the reason, for the log
 * @param madeKeys - a set already made off the event loop, to install in
 *   place of making one here
 * @returns a promise of what storing the new generation answered, with
 *   `skipped` when a set another process offered first had already rotated
 *   them
 */
async function rotateRefreshTokenKeys(realmId, graceMs, why, madeKeys) {
  log.debug("Entering rotateRefreshTokenKeys(). realm=" + realmId);
  // On the mint's queue, as a promotion is (#1392's review).
  try {
    const answer = await afterNextMint(realmKeyId(realmId), function () {
      return rotateRefreshTokenKeysNow(realmId, graceMs, why, madeKeys);
    });
    log.debug("Leaving rotateRefreshTokenKeys().");
    return answer;
  } catch (e) {
    log.debug("Caught in rotateRefreshTokenKeys(): " +
              ((e && e.message) || e));
    log.debug("Leaving rotateRefreshTokenKeys(). Failed.");
    throw e;
  }
}

// One generation (#2781): `rotateKeySetNow()` with the refresh-token keys
// and no unit. Agreed before it is used, as a promotion is (#1392's review);
// a rotation that lost is built again on the set the winner made, unless
// that set has already moved on from the kid this one started from — then
// nothing is rotated here (`skipped`), and the caller says nothing rotated.
async function rotateRefreshTokenKeysNow(realmId, graceMs, why, madeKeys) {
  log.debug("Entering rotateRefreshTokenKeysNow(). realm=" + realmId);
  const done = await rotateKeySetNow(realmKeyId(realmId), {
    refresh: { graceMs: graceMs, madeKeys: madeKeys }, groups: [],
    why: why || 'a rotation of the refresh-token keys' }, null);
  /** @type {{ from?: string, to?: string, skipped?: boolean }} */
  const r = done.refresh || {};
  if (r.skipped) {
    log.debug("Leaving rotateRefreshTokenKeysNow(). Already rotated by " +
              "the set that won.");
    return { ok: true, skipped: true, generation: done.generation,
             from: r.from, to: r.to };
  }
  log.debug("Leaving rotateRefreshTokenKeysNow(). " +
            (done.ok ? "Rotated." : "Refused: " + done.why));
  return { ok: done.ok, why: done.why, generation: done.generation,
           from: r.from, to: r.to };
}

// The retired refresh-token key sets still within their grace, newest first.
/**
 * Lists the retired refresh-token key sets still within their grace, newest
 * first.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns the key sets
 */
function retiredRefreshTokenKeysFor(keySet) {
  log.debug("Entering retiredRefreshTokenKeysFor().");
  const keys = keySet || stsKeysFor();
  const now = Date.now();
  const out = ((keys.generations && keys.generations.retiredRefresh) || [])
    .filter(function (one) {
      return one.keys && !(Number(one.retiredUntil) > 0 &&
                           Number(one.retiredUntil) <= now);
    }).sort(function (a, b) {
      return (Number(b.retiredAt) || 0) - (Number(a.retiredAt) || 0);
    }).map(function (one) {
      return one.keys;
    });
  log.debug("Leaving retiredRefreshTokenKeysFor(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// THE REQUEST-DECRYPTION KEYS, REPLACED ON A SCHEDULE (#2220, ASVS 5.0.0 L3;
// key-management.md's Known gaps).
//
// The request object encryption keys (RFC 9101), the OpenID4VCI
// request-encryption key and the KEM decryption keys (#82) were carried over
// every signing rotation (`plainCopyOf()`) and never replaced, so one of them
// leaked opened every request a client ever encrypted to it. They are now
// replaced by `rotateEncryptionKeys()` — what the `keys.encryption-key-rotate`
// job in `common/key_renewal.ts` calls — and the key replaced is RETIRED, as
// a refresh-token set is (D7): kept in `generations.retiredEnc` only to
// DECRYPT what a client encrypted to it before it read the new one, until
// `retiredUntil`, and published nowhere. `signing.retire`'s
// `retireExpiredGenerations()` drops it then.
//
// **THE NEW KEY IS PUBLISHED FIRST.** It is in `/oauth2/jwks` and the
// credential issuer metadata from the moment of the rotation, before the key
// it replaces stops opening anything: a client that refreshes its copy within
// the overlap (`keys.encryptionKeyOverlapDays`) never encrypts to a key this
// service cannot open. Only the kinds a set already holds are replaced; a
// member a set lacks is still made lazily, as before.
// ---------------------------------------------------------------------------
/** The kinds of request-decryption key `rotateEncryptionKeys()` replaces. */
const ENCRYPTION_KEY_KINDS = Object.freeze(['ro', 'vci', 'kem']);

// One KEM decryption key pair for `alg`, as `kemEncryptionKeysFor()` makes
// one: the kid from the public key's thumbprint.
function makeKemKey(alg) {
  log.debug("Entering makeKemKey(). " + alg);
  const pair = stsCrypto.generateJweKemKeyPair(alg);
  const kid = 'sts-kem-' + alg.toLowerCase().replace(/[^a-z0-9]+/g, '') +
              '-' + stsCrypto.jwkThumbprint(
                stsCrypto.publicJweKemJwk(pair.publicJwk), { truncate: 16 });
  pair.publicJwk.kid = kid;
  pair.privateJwk.kid = kid;
  log.debug("Leaving makeKemKey(). " + kid);
  return { alg: alg, publicJwk: pair.publicJwk, privateJwk: pair.privateJwk };
}

/**
 * The current request-decryption keys of a set, one row per key, as the
 * rotation and its clock read them: `{ kind, kid, keys }`.
 *
 * @param keySet - the key set; the ambient realm's when absent
 * @returns the rows
 */
function encryptionKeysHeld(keySet) {
  log.debug("Entering encryptionKeysHeld().");
  const keys = keySet || stsKeysFor();
  const out = [];
  const ro = keys.requestObjectEncKeys;
  if (ro && ro.rsa && ro.rsa.publicJwk) {
    out.push({ kind: 'ro', kid: ro.rsa.publicJwk.kid, keys: ro });
  }
  const vci = keys.vciRequestEncKey;
  if (vci && vci.publicJwk) {
    out.push({ kind: 'vci', kid: vci.publicJwk.kid, keys: vci });
  }
  (keys.kemEncKeys || []).forEach(function (one) {
    if (one && one.publicJwk) {
      out.push({ kind: 'kem', kid: one.publicJwk.kid, keys: one });
    }
  });
  log.debug("Leaving encryptionKeysHeld(). " + out.length + ".");
  return out;
}

/**
 * Replaces a realm's request-decryption keys of the kinds named, the new
 * ones made off the event loop; each key replaced is retired, kept only to
 * decrypt until `overlapMs` has passed.
 *
 * @param realmId - the realm
 * @param kinds - a subset of `ENCRYPTION_KEY_KINDS`
 * @param overlapMs - how long a replaced key still decrypts
 * @param why - the reason, for the log
 * @returns a promise of `{ ok, why, generation, rotated: [{ kind, from,
 *   to }] }`
 */
async function rotateEncryptionKeys(realmId, kinds, overlapMs, why) {
  log.debug("Entering rotateEncryptionKeys(). realm=" + realmId + " " +
            (kinds || []).join(','));
  const id = realmKeyId(realmId);
  // THE KEYS IT MOVES ON FROM, read when it is asked (#2781): two rotations
  // asked of the same keys at once replace them once — the second, behind
  // the first on the queue, finds them already replaced and replaces
  // nothing.
  const fromKids = encryptionKidsOf(stsKeysFor.of(id));
  // On the mint's queue, and the set is read inside it. A next-key mint
  // and this rotation both replace the generation; the one that copied
  // the set first is refused as not newer (#1392).
  let answer;
  try {
    answer = await afterNextMint(id, async function () {
      return rotateEncryptionKeysNow(id, kinds, overlapMs, why,
                                     { attempt: 0, fromKids: fromKids });
    });
  } catch (e) {
    log.debug("Caught in rotateEncryptionKeys(): " +
              ((e && e.message) || e));
    log.debug("Leaving rotateEncryptionKeys(). Failed.");
    throw e;
  }
  log.debug("Leaving rotateEncryptionKeys(). " + JSON.stringify(answer));
  return answer;
}

// The request-decryption keys of a set by kind: kind -> every kid it holds.
function encryptionKidsOf(keys) {
  log.debug("Entering encryptionKidsOf().");
  const out = {};
  encryptionKeysHeld(keys).forEach(function (one) {
    (out[one.kind] = out[one.kind] || []).push(String(one.kid));
  });
  log.debug("Leaving encryptionKidsOf().");
  return out;
}

// `retry` is this function's own, when a rotation that lost is built again
// on the set another process offered first (#1392's review): the attempt,
// and the key each kind was moving on from at the first one. A kind whose
// key that set has already replaced is not rotated a second time.
async function rotateEncryptionKeysNow(realmId, kinds, overlapMs, why,
                                       retry) {
  log.debug("Entering rotateEncryptionKeysNow(). realm=" + realmId);
  const id = realmKeyId(realmId);
  const realm = realms.get(id) || realms.get(realms.DEFAULT_ID);
  const wanted = (kinds || []).filter(function (one) {
    return ENCRYPTION_KEY_KINDS.indexOf(one) >= 0;
  });
  const keys = stsKeysFor.of(id);
  // BY KIND, EVERY KID: the KEM keys are one per algorithm, and a map of
  // one kid per kind matched only one of them, so the others were replaced
  // without being retired (#2781).
  const fromKids = (retry && retry.fromKids) || encryptionKidsOf(keys);
  const held = encryptionKeysHeld(keys).filter(function (one) {
    return wanted.indexOf(one.kind) >= 0 &&
           (fromKids[one.kind] || []).indexOf(one.kid) >= 0;
  });
  if (!held.length) {
    log.debug("Leaving rotateEncryptionKeysNow(). Nothing held to replace.");
    return { ok: true, rotated: [], generation: 0, why: 'none held' };
  }
  const bits = realms.run(realm, function () {
    return { ro: rsaBitsFor('oauth2.requestObjectEncryptionKeyBits'),
             vci: rsaBitsFor('oid4vci.requestEncryptionKeyBits') };
  });
  const overrides = {};
  const rotated = [];
  const has = function (kind) {
    log.debug("Entering has().");
    log.debug("Leaving has().");
    return held.some(function (one) {
      return one.kind === kind;
    });
  };
  if (has('ro')) {
    const pair = await generateRsaPairAsync(bits.ro);
    overrides.requestObjectEncKeys = realms.run(realm, function () {
      return makeRequestObjectEncryptionKeys(pair);
    });
  }
  if (has('vci')) {
    const pair = await generateRsaPairAsync(bits.vci);
    overrides.vciRequestEncKey = realms.run(realm, function () {
      return makeRequestEncryptionKey(pair);
    });
  }
  if (has('kem')) {
    overrides.kemEncKeys = (keys.kemEncKeys || []).map(function (one) {
      return makeKemKey(one.alg);
    });
  }
  const now = Date.now();
  const until = now + Math.max(0, Number(overlapMs) || 0);
  const retired = held.map(function (one) {
    let to = '';
    if (one.kind === 'ro') {
      to = overrides.requestObjectEncKeys.rsa.publicJwk.kid;
    } else if (one.kind === 'vci') {
      to = overrides.vciRequestEncKey.publicJwk.kid;
    } else {
      to = (overrides.kemEncKeys.filter(function (fresh) {
        return fresh.alg === one.keys.alg;
      })[0] || { publicJwk: {} }).publicJwk.kid || '';
    }
    rotated.push({ kind: one.kind, from: one.kid, to: to });
    // Read ONCE, here, on the leader: the copy below is written sealed.
    const material = one.kind === 'ro'
      ? { rsa: { privateKey: one.keys.rsa.privateKey,
                 publicJwk: one.keys.rsa.publicJwk },
          ec: { privateKey: one.keys.ec.privateKey,
                publicJwk: one.keys.ec.publicJwk } }
      : one.kind === 'vci'
        ? { privateKey: one.keys.privateKey, publicJwk: one.keys.publicJwk }
        : { alg: one.keys.alg, publicJwk: one.keys.publicJwk,
            privateJwk: one.keys.privateJwk };
    return { kind: one.kind, kid: one.kid, retiredAt: now,
             retiredUntil: until, keys: material };
  });
  const copy = plainCopyOf(keys, overrides);
  copy.generations.retiredEnc = (copy.generations.retiredEnc || [])
    .concat(retired);
  wanted.forEach(function (kind) {
    copy.generations.rotated['enc:' + kind] = now;
  });
  // Agreed before it is used, as a promotion is (#1392's review).
  const answer = await replaceGenerationAgreed(id, copy, why ||
    'a rotation of the request-decryption keys');
  const attempt = (retry && Number(retry.attempt)) || 0;
  if (lostTheOffer(answer) && attempt < KEY_GENERATION_RETRIES) {
    log.debug("Leaving rotateEncryptionKeysNow(). Lost; asking again.");
    return rotateEncryptionKeysNow(id, kinds, overlapMs, why, {
      attempt: attempt + 1, fromKids: fromKids });
  }
  log.debug("Leaving rotateEncryptionKeysNow(). " + JSON.stringify(answer));
  return { ok: answer.ok, why: answer.reason, generation: answer.generation,
           rotated: answer.ok ? rotated : [] };
}

/**
 * The retired request-decryption keys of one kind still inside their
 * overlap, newest first — what a decrypt site tries after the current key.
 *
 * @param kind - 'ro', 'vci' or 'kem'
 * @param keySet - the key set; the ambient realm's when absent
 * @returns the keys, each in its kind's own shape
 */
function retiredEncryptionKeysFor(kind, keySet) {
  log.debug("Entering retiredEncryptionKeysFor(). " + kind);
  const keys = keySet || stsKeysFor();
  const now = Date.now();
  const out = ((keys.generations && keys.generations.retiredEnc) || [])
    .filter(function (one) {
      return one.kind === kind &&
             !(Number(one.retiredUntil) > 0 &&
               Number(one.retiredUntil) <= now);
    }).sort(function (a, b) {
      return (Number(b.retiredAt) || 0) - (Number(a.retiredAt) || 0);
    }).map(function (one) {
      return one.keys;
    }).filter(Boolean);
  log.debug("Leaving retiredEncryptionKeysFor(). " + out.length + ".");
  return out;
}

// Every document that carries or describes this key is served `Cache-Control:
// no-store` (the RFC 8414 metadata, the OID4VCI credential issuer metadata, the
// jwt-vc-issuer document and the JWKS). The key is regenerated on every start
// in development mode (and on a rotation in product mode), so a cached copy
// of any of them outlives the key it describes — and the resulting failure is
// a signature that does not verify, which looks like a broken document rather
// than a stale one. Nothing about a mock is worth
// caching.

// --- helpers ---------------------------------------------------------------
/**
 * Escapes text for XML content and attribute values.
 *
 * @param s - the value; null and undefined escape to ''
 * @returns the escaped text
 */
function xmlEscape(s) {
  log.debug("Entering xmlEscape().");
  log.debug("Leaving xmlEscape().");
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

// An XML ID: `_` and 128 random bits in hex — the NCName an `ID` attribute
// needs cannot start with a digit. Node's generator since #65; it was
// forge.random, a second DRBG (common/crypto.js, section 13).
/**
 * Makes an XML ID: `_` and 128 random bits in hex.
 *
 * @returns the ID
 */
function genId() {
  log.debug("Entering genId().");
  log.debug("Leaving genId().");
  return '_' + stsCrypto.randomBytes(16).toString('hex');
}

// --- reading XML somebody else wrote ---------------------------------------
// An element, or its text, found by LOCAL NAME with the namespace ignored.
//
// Shared rather than owned because three readers need exactly this: WS-Trust
// parses an RST, WS-Federation parses the `wreq` RST that may ride on a sign-in
// request, and the mock relying party parses the `wresult` it is POSTed. All
// three are given XML written by somebody else, so the prefix is not knowable
// in advance and neither is the namespace: the trust namespace alone has four
// versions in use (2004/04, 2005/02, ws-sx 200512 and whatever a client
// invents), and WS-Federation's own responses are usually written with `t:`
// where this service writes `wst:`. Matching the local name is what lets one
// parser answer WS-Trust 1.0 through 1.4 instead of four, and it is the reason
// these are here and not in wstrust.js where they were written.
//
// getElementsByTagNameNS('*', name) searches DESCENDANTS ONLY, which is what
// every caller wants (find the UsernameToken anywhere in the SOAP envelope) but
// is worth stating: firstByLocal(el, 'Assertion') will not return `el` itself
// even when `el` IS the Assertion.
/**
 * Finds the first descendant element with a local name, in any namespace and
 * under any prefix.
 *
 * Descendants only: the root itself is never returned.
 *
 * @param root - the element or document to search under
 * @param name - the local name
 * @returns the element, or null
 */
function firstByLocal(root, name) {
  log.debug("Entering firstByLocal().");
  const els = root.getElementsByTagNameNS('*', name);
  log.debug("Leaving firstByLocal().");
  return els && els.length ? els[0] : null;
}

/**
 * Returns the trimmed text of the first descendant element with a local name.
 *
 * @param root - the element or document to search under
 * @param name - the local name
 * @returns the text, or '' when there is no such element
 */
function textByLocal(root, name) {
  log.debug("Entering textByLocal().");
  const e = firstByLocal(root, name);
  log.debug("Leaving textByLocal().");
  return e ? (e.textContent || '').trim() : '';
}

/**
 * Returns an ISO 8601 timestamp some minutes from now.
 *
 * @param offsetMin - minutes to add; 0 when absent
 * @returns the timestamp
 */
function iso(offsetMin) {
  log.debug("Entering iso().");
  log.debug("Leaving iso().");
  return new Date(Date.now() + (offsetMin || 0) * 60000).toISOString();
}

// base64url, from common/crypto.js and not written again here. This file had
// its own — a base64 encode plus three replaces, which is what you write before
// node had `'base64url'` — and authn/webauthn.js had a third. They agreed, so
// nothing was ever wrong; what a third copy costs is that the next person to
// need one writes a fourth, and one of the four eventually forgets the padding
// strip. The name is kept because a dozen call sites in this file use it.
const b64u = stsCrypto.b64u;

function b64uDecode(s) {
  log.debug("Entering b64uDecode().");
  log.debug("Leaving b64uDecode().");
  return Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function jsonFromB64u(s) {
  log.debug("Entering jsonFromB64u().");
  log.debug("Leaving jsonFromB64u().");
  return JSON.parse(b64uDecode(s).toString('utf8'));
}

// Small and called constantly: no entering/leaving logs, they would drown the
// log.
/**
 * Returns the time now in whole seconds since the epoch.
 *
 * @returns the time
 */
function nowSec() { return Math.floor(Date.now() / 1000); }

/**
 * Makes a random identifier, base64url-encoded.
 *
 * @param bytes - how many random bytes; 24 when absent
 * @returns the identifier
 */
function randomId(bytes) {
  log.debug("Entering randomId().");
  log.debug("Leaving randomId().");
  return b64u(stsCrypto.randomBytes(bytes || 24));
}

// ---------------------------------------------------------------------------
// THE REALM'S BBS KEY (2026-09-22, #49 P5, rcbj's answer to D6). The key a
// bbs-2023 Data Integrity proof is signed with, and the one the realm's DID
// document and `/bbs/keys/<kid>` publish. It was ONE pair for the whole
// service — made in the front process, handed down the fork in
// `STS_BBS_KEYPAIR`, shared across nodes as the cluster secret `bbs-keypair`
// — which is what made it impossible to rotate while the service ran. It is
// a member of the REALM's key set now, so it travels exactly as the set does
// (the sibling channel, the store, the enrichment rule), and it is the unit
// `bbs:BBS` with generations like every signing key.
//
// **MADE ON FIRST USE, THE POST-QUANTUM KEYS' WAY** (`pqKeysForAsync()`): key
// generation is asynchronous and the set is built synchronously, so the pair
// is made when a realm first issues, verifies or publishes an ldp_vc — one
// generation in flight per realm, first writer wins, offered to every other
// process, and written down only by the process whose set is the realm's. A
// pair some other process already made for this realm is adopted first.
// ---------------------------------------------------------------------------
/**
 * The signing unit of a realm's BBS key: `bbs:BBS`.
 */
const BBS_UNIT = 'bbs:BBS';

/**
 * Derives the `kid` of a BBS public key from its SHA-256 hash.
 *
 * @param publicKey - the public key's bytes
 * @returns the `kid`, `bbs-` and 22 base64url characters
 */
function bbsKidOf(publicKey) {
  log.debug("Entering bbsKidOf().");
  log.debug("Leaving bbsKidOf().");
  return 'bbs-' + stsCrypto.digest('sha256', Buffer.from(publicKey),
                                   'base64url').slice(0, 22);
}

function bbsKeyFor(keys) {
  log.debug("Entering bbsKeyFor().");
  const realmId = String(keys.realm || realms.currentId());
  const held = keystore.bbsKeyHeldFor(realmId);
  if (keys.bbsKey && keys.bbsKey.publicKey) {
    // THE HELD KEY WINS OVER ONE THIS PROCESS MADE (2026-09-22), for the
    // reason the generator below adopts: the key a process generated is its
    // own until the keystore says otherwise, and without this a process that
    // made one before another process's key arrived went on signing with it
    // for the life of the process. Asking here costs a base64 decode of a
    // blob this process already holds.
    if (held && held.publicKey &&
        !Buffer.from(held.publicKey).equals(
          Buffer.from(keys.bbsKey.publicKey))) {
      log.info('The "' + realmId + '" realm\'s BBS key is now ' +
               bbsKidOf(held.publicKey) + ', which another process ' +
               'published; the one this process made (' +
               bbsKidOf(keys.bbsKey.publicKey) + ') is dropped.');
      held.source = 'the keystore, replacing this process\'s own';
      keys.bbsKey = held;
    }
    // WHERE THE PAIR CAME FROM, for the issuer's self-check diagnostic
    // (2026-09-22). A mismatched public and secret half is the one failure
    // that names no cause by itself, and which of these four branches
    // produced the object is the first thing a reader needs.
    if (!keys.bbsKey.source) {
      keys.bbsKey.source = 'the realm\'s key set';
    }
    log.debug("Leaving bbsKeyFor(). On the set.");
    return Promise.resolve(keys.bbsKey);
  }
  if (held) {
    held.source = 'the keystore (another process made it)';
    keys.bbsKey = held;
    // This set had no BBS key. A next key is owed in every mode (#1392).
    log.debug("Leaving bbsKeyFor(). Already made by this service.");
    return scheduleNextGenerations(realmId).then(function () {
      return keys.bbsKey;
    });
  }
  if (keys.bbsKeyPromise) {
    log.debug("Leaving bbsKeyFor(). One is already in flight.");
    return keys.bbsKeyPromise;
  }
  keys.bbsKeyPromise = bbs2023Suite().generateKeyPair().then(function (made) {
    let mintedHere = false;
    if (!keys.bbsKey) {
      mintedHere = true;
      keys.bbsKey = { secretKey: Uint8Array.from(made.secretKey),
                      publicKey: Uint8Array.from(made.publicKey),
                      source: 'generated by this process' };
      const took = keystore.publishShared(realmId, keys);
      if (took !== false) {
        keystore.remember(realmId, keys);
      }
      // ---------------------------------------------------------------
      // AND THE WINNER IS ADOPTED (2026-09-22). Every other key in the set
      // is arbitrated — first writer wins, the losers adopt — and this one
      // generated, published and then went on using its OWN pair whatever
      // the answer was. Two processes reaching this at once therefore kept
      // two BBS keys for one realm: measured in `single-node`, where the
      // front process and a request worker each made one, so a credential
      // signed under one was verified against the other (`ldp_vc_refresh`,
      // `vc_did`) and `/bbs/keys/<kid>` answered "this realm holds no BBS
      // key" for a kid this service had just signed with
      // (`ldp_vc_issuance`, in `cluster`, across nodes). Asking the
      // keystore again is what makes the race decidable: whatever is held
      // now is what every process must sign with, and a pair this process
      // made and lost with is dropped.
      const winner = keystore.bbsKeyHeldFor(realmId);
      if (winner && winner.publicKey &&
          !Buffer.from(winner.publicKey).equals(
            Buffer.from(keys.bbsKey.publicKey))) {
        log.info('The BBS key this process made for the "' + realmId +
                 '" realm (' + bbsKidOf(keys.bbsKey.publicKey) + ') lost to ' +
                 'one another process had already published (' +
                 bbsKidOf(winner.publicKey) + '); that one is adopted and ' +
                 'this one is dropped.');
        winner.source = 'the keystore (this process lost the race)';
        keys.bbsKey = winner;
      } else {
        log.info('A BBS key was made for the "' + realmId + '" realm: ' +
                 bbsKidOf(keys.bbsKey.publicKey) + '.');
      }
    }
    keys.bbsKeyPromise = null;
    if (!mintedHere) {
      return keys.bbsKey;
    }
    // The caller's promise waits for the next key (#1392).
    return scheduleNextGenerations(realmId).then(function () {
      return keys.bbsKey;
    });
  }, function (e) {
    keys.bbsKeyPromise = null;
    throw e;
  });
  log.debug("Leaving bbsKeyFor(). Generating.");
  return keys.bbsKeyPromise;
}

// The ambient realm's current BBS pair, `{ secretKey, publicKey }`.
/**
 * Returns the ambient realm's current BBS key pair, made on first use.
 *
 * @returns `{ secretKey, publicKey }`
 */
async function bbsKeyPair() {
  log.debug("Entering bbsKeyPair().");
  const pair = await bbsKeyFor(stsKeysFor());
  log.debug("Leaving bbsKeyPair().");
  return pair;
}

// EVERY GENERATION OF THE REALM'S BBS KEY THAT STILL VERIFIES, current first,
// then the next key and the retired ones within their grace, each
// `{ kid, publicKey, role }` — for the Verifier, the DID document and
// `/bbs/keys/<kid>`. Public halves only.
/**
 * Lists every generation of the ambient realm's BBS key that still verifies,
 * current first. Public halves only.
 *
 * @returns `{ kid, publicKey, role }` rows
 */
async function bbsGenerations() {
  log.debug("Entering bbsGenerations().");
  const keys = stsKeysFor();
  const current = await bbsKeyFor(keys);
  const now = Date.now();
  const out = [{ kid: bbsKidOf(current.publicKey), publicKey: current.publicKey,
                 role: 'current' }];
  standbyOf(keys, BBS_UNIT).forEach(function (one) {
    if (!one.publicKeyB64 || !standbyLive(one, now)) {
      return;
    }
    out.push({ kid: one.kid, role: one.role,
               publicKey: Uint8Array.from(Buffer.from(one.publicKeyB64,
                                                      'base64')) });
  });
  log.debug("Leaving bbsGenerations(). " + out.length + ".");
  return out;
}

// ---------------------------------------------------------------------------
// DOES THIS SCOPE STRING CARRY THAT SCOPE.
//
// Here rather than in oauth2.js, where it was written, for the reason
// everything else in this file is here: more than one protocol needs it now.
// `scim_auth.js` reads it to decide whether an access token may write to the
// directory, and a second copy over there would be a second answer to "is
// `scim:write ` with a trailing space the write scope" — which is the kind of
// disagreement that shows up as one endpoint accepting a token another refuses.
//
// RFC 6749 section 3.3: a scope is a space-delimited, case-SENSITIVE list.
// Split on any run of whitespace rather than a single space, because a client
// that joined its scopes with a tab or sent one across a folded header is
// asking for exactly what it looks like it is asking for.
// ---------------------------------------------------------------------------
/**
 * Tells whether a scope string carries a scope, as RFC 6749 section 3.3 reads
 * it: whitespace-delimited and case-sensitive.
 *
 * @param scope - the scope string
 * @param name - the scope
 * @returns true when present
 */
function hasScope(scope, name) {
  log.debug("Entering hasScope().");
  log.debug("Leaving hasScope().");
  return String(scope || '').split(/\s+/).indexOf(name) >= 0;
}

// Request bodies arrive as raw text (the SOAP parser takes every content type),
// so form-encoded and JSON are both decoded here.
/**
 * Decodes a request body, which arrives as raw text: JSON, multipart form data
 * (every part as text) or form-encoded.
 *
 * A repeated form parameter keeps its last value; `bodyValues()` reads every
 * one.
 *
 * @param req - the request
 * @returns the parameters; `{}` for a JSON body that does not parse
 * (STS-CORE-0026)
 */
function parseBody(req) {
  log.debug("Entering parseBody(). content-type=" +
            (req.headers['content-type'] || '(none)'));
  const raw = typeof req.body === 'string' ? req.body : '';
  const type = String(req.headers['content-type'] || '');
  if (/json/i.test(type)) {
    try {
      const parsed = JSON.parse(raw || '{}');
      // A JSON body of the literal `null`, or a primitive, is valid JSON but
      // not the plain object every caller of parseBody() reads — body.x and
      // body[name]. `null.protocol` is a TypeError the fault boundary turns
      // into a 500 (a fuzzer sends `null`); a primitive reads as undefined but
      // is still not a body. Treat either as an empty body, which the handlers'
      // own validation refuses with a 4xx and a recorded error code, exactly as
      // they do {}. An ARRAY is left as it was, the one non-object a caller may
      // legitimately send.
      if (parsed === null || typeof parsed !== 'object') {
        log.debug("Leaving parseBody(). A null or primitive JSON body; empty.");
        return {};
      }
      log.debug("Leaving parseBody(). Parsed a JSON body.");
      return parsed;
    } catch (e) {
      // A CALLER'S MISTAKE, NOT THE OPERATOR'S (2026-11-05): the endpoint
      // answers it as an empty body, usually a correct 400, so it is logged at
      // info. At error, a fuzz run logged it 4807 times as if the service had
      // failed.
      log.info(errorCodes.tag('STS-CORE-0026') + 'the request body is not ' +
                                                 'JSON: ' + e.message);
      log.debug("Leaving parseBody(). Nothing could be parsed.");
      return {};
    }
  }
  // A FILE UPLOAD (2026-09-13). The one form in this service that sends one is
  // the RFC 9728 import on /admin/applications/new, and a browser with no script
  // can only send a file as multipart/form-data. Every part comes back under
  // its field name as text — a file part as its content decoded as UTF-8 — so
  // the console's CSRF check finds its token in an upload exactly as it does in
  // a form, and a caller that needs the filename asks multipartParts().
  if (/^multipart\/form-data/i.test(type)) {
    const fields = {};
    multipartParts(req).forEach(function (part) {
      fields[part.name] = part.data.toString('utf8');
    });
    log.debug("Leaving parseBody(). Parsed a multipart body with " +
              Object.keys(fields).length + " part(s).");
    return fields;
  }
  const out = {};
  new URLSearchParams(raw).forEach(function (v, k) { out[k] = v; });
  log.debug("Leaving parseBody(). Parsed a form-encoded body with " +
            Object.keys(out).length + " parameter(s).");
  return out;
}

// ---------------------------------------------------------------------------
// THE PARTS OF A multipart/form-data BODY (RFC 7578), as
// `[{ name, filename, contentType, data }]` with `data` a Buffer.
//
// Read off `req.rawBody` — the bytes app.js's text parser keeps beside the
// string — because a file's bytes are not the string: a decode is not
// reversible, and a boundary search over decoded text finds a boundary that
// was never on the wire. It is deliberately small: the parts of one body, a
// cap on how many, and no streaming, because the whole body has already been
// read under the body parser's own size limit. A body with no boundary, or a
// part with no name, yields nothing for that part rather than a guess.
// ---------------------------------------------------------------------------
const MULTIPART_MAX_PARTS = CommonProperties.MULTIPART_MAX_PARTS;

/**
 * Splits a multipart/form-data body (RFC 7578) into its parts, read off the raw
 * bytes.
 *
 * @param req - the request
 * @returns `{ name, filename, contentType, data }` rows, `data` a Buffer; `[]`
 * when there is no boundary
 */
function multipartParts(req) {
  log.debug("Entering multipartParts().");
  const type = String((req && req.headers && req.headers['content-type']) ||
                      '');
  const found = /;\s*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(type);
  if (!found) {
    log.debug("Leaving multipartParts(). No boundary.");
    return [];
  }
  const body = Buffer.isBuffer(req.rawBody)
    ? req.rawBody
    : Buffer.from(typeof req.body === 'string' ? req.body : '', 'utf8');
  const delimiter = Buffer.from('--' + (found[1] || found[2]), 'utf8');
  // RFC 2046 section 5.1.1: a delimiter STARTS A LINE and is followed by
  // `--`, or by optional whitespace and a CRLF. A line of the content that
  // merely begins with the boundary string is content, and a search that took
  // the first byte match would cut a file in two there.
  const delimiterAt = function (from) {
    log.debug("Entering delimiterAt().");
    let at = body.indexOf(delimiter, from);
    while (at >= 0) {
      const lineStart = at === 0 ||
                        (body[at - 2] === 0x0d && body[at - 1] === 0x0a);
      let after = at + delimiter.length;
      while (body[after] === 0x20 || body[after] === 0x09) {
        after += 1;
      }
      const lineEnd = (body[after] === 0x2d && body[after + 1] === 0x2d) ||
                      (body[after] === 0x0d && body[after + 1] === 0x0a) ||
                      after >= body.length;
      if (lineStart && lineEnd) {
        log.debug("Leaving delimiterAt().");
        return at;
      }
      at = body.indexOf(delimiter, at + 1);
    }
    log.debug("Leaving delimiterAt().");
    return -1;
  };
  const parts = [];
  let at = delimiterAt(0);
  while (at >= 0 && parts.length < MULTIPART_MAX_PARTS) {
    let start = at + delimiter.length;
    // The closing delimiter is the boundary followed by `--`.
    if (body[start] === 0x2d && body[start + 1] === 0x2d) {
      break;
    }
    while (body[start] === 0x20 || body[start] === 0x09) {
      start += 1;
    }
    if (body[start] === 0x0d && body[start + 1] === 0x0a) {
      start += 2;
    }
    const next = delimiterAt(start);
    if (next < 0) {
      break;
    }
    // The part's content ends at the CRLF that precedes the next delimiter.
    let end = next;
    if (body[end - 2] === 0x0d && body[end - 1] === 0x0a) {
      end -= 2;
    }
    const split = body.indexOf('\r\n\r\n', start);
    if (split >= 0 && split < end) {
      const head = body.slice(start, split).toString('utf8');
      const disposition = /content-disposition:([^\r\n]*)/i.exec(head);
      const name = disposition &&
                   /\bname="([^"]*)"/i.exec(disposition[1]);
      const filename = disposition &&
                       /\bfilename="([^"]*)"/i.exec(disposition[1]);
      const contentType = /content-type:\s*([^\r\n]*)/i.exec(head);
      if (name) {
        parts.push({ name: name[1],
                     filename: filename ? filename[1] : null,
                     contentType: contentType ? contentType[1].trim() : '',
                     data: body.slice(split + 4, end) });
      }
    }
    at = next;
  }
  log.debug("Leaving multipartParts(). " + parts.length + " part(s).");
  return parts;
}

// ---------------------------------------------------------------------------
// THE VALUES OF A PARAMETER THAT IS ALLOWED TO APPEAR MORE THAN ONCE.
//
// `parseBody()` above builds a PLAIN OBJECT, so a repeated field keeps only its
// last value — `resource=a&resource=b` arrives as `b` and the first is silently
// gone. That is not a bug there and it is not going to be fixed there:
// sixty-odd call sites across fourteen modules read that object with
// `String(body.x)`, and giving them an array for a repeat would change what
// every one of them sees to fix the two parameters that need it.
//
// So the repetition is read HERE, from the raw body, beside the parsed one —
// and only by the callers whose specification says the parameter may repeat.
// Two of them do: RFC 8707 section 2's `resource` (repeating it asks for the
// "small set" of resource servers RFC 9700 section 2.3 allows) and RFC 8693
// section 2.1's `audience` and `resource` on a token exchange. Until 2026-08-26
// neither could actually be repeated at the token endpoint whatever the RFC
// said, because this function did not exist and `parseBody()` had already
// thrown the extras away. `parseResourceIndicators()` in `oauth2.js` had
// handled an array since it was written; nothing could ever hand it one.
//
// **THE AUTHORIZATION ENDPOINT NEEDS NONE OF THIS**, which is worth knowing
// before somebody looks for a bug there: it reads `req.query`, and express's
// query parser gives an array for a repeat already.
//
// `admin-ui/admin.ts`'s `listField()` is the same function, written first, for
// the console's checkbox columns. It is not called from here and this is not
// called from there — that module requires `oauth2.js` (rule 5), so nothing
// below it can require it back. Folding the two together is a change to make in
// that file, and the shape here is deliberately identical so that it is a
// one-line delegation when somebody does.
// ---------------------------------------------------------------------------
/**
 * Reads every value of a parameter that may repeat, such as RFC 8707's
 * `resource`, from a form or JSON body.
 *
 * @param req - the request
 * @param body - the parsed body, for JSON
 * @param name - the parameter
 * @returns every value, as strings
 */
function bodyValues(req, body, name) {
  log.debug("Entering bodyValues(). name=" + name);
  const type = String((req && req.headers &&
                       req.headers['content-type']) || '');
  if (/json/i.test(type)) {
    // A JSON body carries its own repetition, as an array. Read off the PARSED
    // object rather than the raw text, because that is where JSON.parse already
    // put it.
    const value = body ? body[name] : undefined;
    const out = Array.isArray(value) ? value.map(String)
              : (value === undefined || value === null || value === '' ? [] :
                 [String(value)]);
    log.debug("Leaving bodyValues(). " + out.length + " value(s) from a JSON " +
                                                      "body.");
    return out;
  }
  const raw = typeof req.body === 'string' ? req.body : '';
  const out = new URLSearchParams(raw).getAll(name);
  log.debug("Leaving bodyValues(). " + out.length + " value(s) from a form " +
                                                    "body.");
  return out;
}

/**
 * Sends an OAuth 2.0 error response: JSON `error` and `error_description`, with
 * `Cache-Control: no-store`.
 *
 * @param res - the response
 * @param status - the HTTP status
 * @param error - the error code
 * @param description - the error description
 * @param uri - optional; a page that says what to do (`error_uri`)
 */
function oauthError(res, status, error, description, uri) {
  // error-code: none — the helper's trace line, not a call to it.
  log.debug("Entering oauthError(). status=" + status + ", error=" + error);
  res.status(status).type('application/json').set('Cache-Control', 'no-store')
     .send(JSON.stringify({ error: error, error_description: description,
                            error_uri: uri || undefined }));
  // error-code: none — the helper's trace line, not a call to it.
  log.debug("Leaving oauthError().");
}

// ---------------------------------------------------------------------------
// THE POST-QUANTUM KEYS, GENERATED LAZILY AND KEPT.
//
// Eleven of them — ML-DSA at three sizes, SLH-DSA at two, and the six
// composite ML-DSA + traditional algorithms — and together they cost about
// **1.9 seconds**, nearly all of it one SLH-DSA-SHAKE keygen. That is twelve
// times the RSA key this service already makes at startup, PER REALM, and a
// realm exists to be cheap.
//
// So they are made on first use and cached, which is the opposite of the
// decision made for the EC keys a few lines up — those are microseconds and
// making them eagerly keeps the JWKS constant from the first request. Here the
// cost is real, so the first thing that actually wants a post-quantum key pays
// for it and everything else pays nothing.
//
// What that trades away is honest and small: the FIRST JWKS fetch on a realm
// generates all eleven, so it is slow once. A JWKS that grew a key later would
// be far worse — a client that cached it would be missing the key it needs —
// which is why the JWKS triggers the whole set rather than one at a time.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE PUBLISHED SET IN THE HSM, WHERE THE TOKEN OFFERS IT (#2220).
//
// A realm that keeps its signing keys in the HSM (`keys.signingKeyStore`
// `pkcs11`) made its RSA and curve keys there and these eleven in software
// until #2220. Now each of the five pure keys — ML-DSA-44, -65 and -87 and
// SLH-DSA-SHA2-128s and -SHAKE-128s — is made in the token when it lists
// PKCS#11 3.2's generation mechanism and CKM_ML_DSA or CKM_SLH_DSA with
// CKF_SIGN (`Pkcs11Token.canGenerate()`), and in software only when it does
// not. The composites stay in software, because no PKCS#11 mechanism signs
// one — except ML-DSA-87-ES384 and ML-DSA-65-ES384 since #2637, which are
// made in the token as TWO token keys under one reference where the realm
// turns `keys.pkcs11CompositeKeys` on (off by default) and the token can
// hold them (`crypto.js`, *Composite keys in the HSM*: CKM_ML_DSA with a
// context string, which pkcs11js 2.1.7 cannot pass, so with the shipped
// binding they are still made in software and STS-KEYS-0291 says why).
// `hsmKeyReport()` says which went where, per key.
//
// The private key of a key made in the token is its REFERENCE (a string,
// `pkcs11-key:v1:…`), which every signing door asks `isHsmKey()` of; the
// keystore stores it as the reference (`keystore.js`'s `pqKeys`). A
// generation the token refuses for want of the mechanism (STS-KEYS-0207) is
// made in software, logged, as a curve key is (`curveInSoftware()`).
// Anything else the HSM answers is thrown, as it is for every other key.
// ---------------------------------------------------------------------------
// The realm's token where its keys are in the HSM; null in software, or
// where the realm's store cannot be had (the classical keys refused that
// already, with STS-KEYS-0206, so the published set is not where it shows).
function pqHsmFor(keys) {
  log.debug("Entering pqHsmFor().");
  let hsm = null;
  try {
    hsm = hsmSigningFor(keys.realm);
  } catch (e) {
    log.debug("Caught in pqHsmFor(): " + ((e && e.message) || e));
    hsm = null;
  }
  log.debug("Leaving pqHsmFor(). " + (hsm ? hsm.uri : 'software'));
  return hsm;
}

// What `pq_jose.js` makes, from a key pair made in the token: the raw
// public key and the private key's reference.
function pqPairFromHsm(made) {
  log.debug("Entering pqPairFromHsm().");
  log.debug("Leaving pqPairFromHsm().");
  return { pub: Buffer.from(made.publicKey.raw),
           priv: made.privateKey.ref };
}

// A COMPOSITE OF THE PUBLISHED SET IN THE HSM (#2637): only where the
// realm asks (`keys.pkcs11CompositeKeys`, off by default) and only the two
// algorithms an HSM can hold as two token keys. A token that cannot hold
// one (STS-KEYS-0291) leaves the key in software, logged with the reason;
// asked and not had is said, never silent.
function pqCompositeInHsm(alg, hsm, realmId) {
  log.debug("Entering pqCompositeInHsm(). " + alg);
  if (!hsm || !stsCrypto.isHsmCompositeAlg(alg)) {
    log.debug("Leaving pqCompositeInHsm(). Not one.");
    return false;
  }
  const realm = realmForKeys(realmId);
  const asked = realms.run(realm, function () {
    return config.value('keys.pkcs11CompositeKeys') === true;
  });
  if (!asked) {
    log.debug("Leaving pqCompositeInHsm(). Not asked.");
    return false;
  }
  const problem = stsCrypto.hsmCompositeProblem(hsm.token, alg);
  if (problem) {
    realms.run(realm, function () {
      compositeInSoftware(alg, problem);
    });
    log.debug("Leaving pqCompositeInHsm(). The token cannot.");
    return false;
  }
  log.debug("Leaving pqCompositeInHsm(). In the HSM.");
  return true;
}

// A composite asked of the HSM and made in software: the token cannot hold
// one (STS-KEYS-0291), or a half could not be made and the other went with
// it (STS-KEYS-0294). Anything else is thrown, as for every other key.
function compositeInSoftware(alg, e) {
  log.debug("Entering compositeInSoftware(). " + alg);
  const code = errorCodes.codeOf(e);
  if (code !== 'STS-KEYS-0291' && code !== 'STS-KEYS-0294' &&
      code !== 'STS-KEYS-0207') {
    throw e;
  }
  log.warn(errorCodes.tag(code) + 'helpers: keys.pkcs11CompositeKeys is on ' +
           'and the "' + realms.currentId() + '" realm\'s ' + alg + ' key is ' +
           'made in software: ' + ((e && e.message) || e));
  log.debug("Leaving compositeInSoftware().");
}

// One key of the published set: in the token where it offers the
// algorithm, in software otherwise. Synchronous (`pqKeysFor()`'s door).
function pqPairFor(alg, hsm, realmId) {
  log.debug("Entering pqPairFor(). " + alg);
  if (pqCompositeInHsm(alg, hsm, realmId)) {
    try {
      const made = realms.run(realmForKeys(realmId), function () {
        return stsCrypto.generatePkcs11CompositeKeyPair(hsm.token, hsm.uri,
          alg, hsmLabel(alg.toLowerCase()));
      });
      log.debug("Leaving pqPairFor(). A composite in the HSM.");
      return pqPairFromHsm(made);
    } catch (e) {
      log.debug("Caught in pqPairFor(): " + ((e && e.message) || e));
      realms.run(realmForKeys(realmId), function () {
        compositeInSoftware(alg, e);
      });
    }
    log.debug("Leaving pqPairFor(). The composite in software.");
    return stsCrypto.generatePqJoseKey(alg);
  }
  const spec = { kty: 'AKP', alg: alg };
  if (hsm && hsm.token.canGenerate(spec)) {
    try {
      const made = realms.run(realmForKeys(realmId), function () {
        return stsCrypto.generatePkcs11KeyPair(hsm.token, hsm.uri, spec,
                                               hsmLabel(alg.toLowerCase()));
      });
      log.debug("Leaving pqPairFor(). In the HSM.");
      return pqPairFromHsm(made);
    } catch (e) {
      log.debug("Caught in pqPairFor(): " + ((e && e.message) || e));
      realms.run(realmForKeys(realmId), function () {
        curveInSoftware({ alg: alg }, e);
      });
    }
  }
  log.debug("Leaving pqPairFor(). Software.");
  return stsCrypto.generatePqJoseKey(alg);
}

// The same off the event loop: the token's async generation, or the
// child processes `pq_jose.js` makes the rest in.
function pqPairForAsync(alg, hsm, realmId) {
  log.debug("Entering pqPairForAsync(). " + alg);
  if (pqCompositeInHsm(alg, hsm, realmId)) {
    const label = realms.run(realmForKeys(realmId), function () {
      return hsmLabel(alg.toLowerCase());
    });
    log.debug("Leaving pqPairForAsync(). A composite in the HSM.");
    return stsCrypto.generatePkcs11CompositeKeyPairAsync(hsm.token, hsm.uri,
                                                         alg, label)
      .then(pqPairFromHsm, function (e) {
        log.debug("Caught in pqPairForAsync(): " + ((e && e.message) || e));
        realms.run(realmForKeys(realmId), function () {
          compositeInSoftware(alg, e);
        });
        return stsCrypto.generatePqJoseKeyAsync(alg);
      });
  }
  const spec = { kty: 'AKP', alg: alg };
  if (hsm && hsm.token.canGenerate(spec)) {
    const label = realms.run(realmForKeys(realmId), function () {
      return hsmLabel(alg.toLowerCase());
    });
    log.debug("Leaving pqPairForAsync(). In the HSM.");
    return stsCrypto.generatePkcs11KeyPairAsync(hsm.token, hsm.uri, spec,
                                                label)
      .then(pqPairFromHsm, function (e) {
        log.debug("Caught in pqPairForAsync(): " + ((e && e.message) || e));
        realms.run(realmForKeys(realmId), function () {
          curveInSoftware({ alg: alg }, e);
        });
        return stsCrypto.generatePqJoseKeyAsync(alg);
      });
  }
  log.debug("Leaving pqPairForAsync(). Software.");
  return stsCrypto.generatePqJoseKeyAsync(alg);
}

function pqKeysFor(keys) {
  log.debug("Entering pqKeysFor().");
  if (keys.pqKeys) {
    pqKeysCount.hit();
  } else {
    pqKeysCount.miss();
    const started = Date.now();
    const hsm = pqHsmFor(keys);
    keys.pqKeys = stsCrypto.PQ_JOSE_ALGS.map(function (alg) {
      return pqKeyFrom(alg, pqPairFor(alg, hsm, keys.realm));
    });
    log.info('The post-quantum signing keys were generated for the "' +
             keys.realm + '" realm: ' + keys.pqKeys.length + ' key(s) in ' +
             (Date.now() - started) + 'ms.');
    // And issued from this realm's JOSE Issuing CA, as every other key it
    // signs with is. Not awaited: this is a synchronous caller.
    certifyPqLater(keys.realm, keys.pqKeys);
    // A next key for each algorithm just made, in every mode (#1392). The
    // set's earlier units already have one; this mint skips those.
    scheduleNextGenerations(keys.realm);
  }
  log.debug("Leaving pqKeysFor(). " + keys.pqKeys.length + " key(s).");
  return keys.pqKeys;
}

// ---------------------------------------------------------------------------
// THE SAME ELEVEN KEYS, MADE IN CHILD PROCESSES.
//
// Nearly all of the ~1.9 seconds above is one SLH-DSA-SHAKE keygen, and it is
// spent on the FIRST JWKS FETCH of a realm — a request that, until the worker
// pool existed, stopped this whole service for two seconds while it was
// answered. See common/pq_native.js.
//
// TWO THINGS HERE ARE NOT DECORATION.
//
//   * `keys.pqKeysPromise` — the generation in flight. Without it two requests
//     arriving together each start eleven keygens, and the second set
//     overwrites the first: a client that fetched the JWKS in between then
//     holds keys that verify nothing. With it, the second caller waits on the
//     first caller's work.
//   * FIRST WRITER WINS on `keys.pqKeys`. The synchronous pqKeysFor() above is
//     still reachable — signingKeyFor() calls it for an ES256 signature, which
//     needs the key list and not the post-quantum half of it — so the two can
//     race. Whichever finishes first is the set this realm keeps and BOTH
//     return it, so the JWKS and the signature can never be from different
//     sets. The loser's work is thrown away, which costs a second of a child
//     process and nothing that anybody can observe.
//
// A failure clears the in-flight promise rather than remembering it, so a realm
// whose first attempt failed can be asked again instead of being permanently
// without post-quantum keys.
//
// **AND THE GENERATION BELONGS TO THE REALM, NOT TO THE SET THAT ASKED
// (2026-09-27, CI run 36369109378).** A set can be REPLACED while its eleven
// keys are being made: another node writes the realm's next generation, and
// `keystore.onAdopt()` drops this process's set so the next read rebuilds
// from the stored one. Until this date the finished keys landed on the set
// that asked, which nobody held any more; the rebuilt set had neither the
// keys nor the promise, so the next JWKS fetch started a second generation
// and waited for it. On the cluster suite that was nine and a half seconds
// more, a new realm's first sign-in's back-channel JWKS fetch ran out of its
// ten, and a FAPI 1.0 Advanced sign-in failed with a JARM response it could
// not verify. The post-quantum keys are a family of their own, independent
// of the RSA and curve keys the new generation replaced, so the fix is to
// put them where the realm is NOW: `pqGenerations` lets a rebuilt set join
// the generation already running, and a finished one goes on the set the
// realm holds when it finishes — published, written down and certified from
// there, under the rules below.
// ---------------------------------------------------------------------------
// A realm's id → its post-quantum generation in flight in this process, the
// promise of the eleven keys it makes.
const pqGenerations = new Map();

// The set a realm holds in this process NOW, for a generation that finished:
// the one in the cache, rebuilt from the store if the cache was just emptied
// by an adoption — but only for a realm that still exists, so that a
// generation finishing after its realm was removed does not bring a set back
// for it. `keys` itself where there is no other answer.
function pqTargetSet(keys) {
  log.debug("Entering pqTargetSet().");
  const id = keys.realm;
  const held = stsKeysFor.existing().get(id);
  if (held) {
    log.debug("Leaving pqTargetSet(). The cached set.");
    return held;
  }
  if (id !== undefined && realms.get(id)) {
    log.debug("Leaving pqTargetSet(). Rebuilt.");
    return stsKeysFor.of(id);
  }
  log.debug("Leaving pqTargetSet(). The set that asked.");
  return keys;
}

function pqKeysForAsync(keys) {
  log.debug("Entering pqKeysForAsync().");
  if (keys.pqKeys) {
    pqKeysCount.hit();
    log.debug("Leaving pqKeysForAsync(). Already made.");
    return Promise.resolve(keys.pqKeys);
  }
  if (keys.pqKeysPromise) {
    log.debug("Leaving pqKeysForAsync(). One is already in flight.");
    return keys.pqKeysPromise;
  }
  const started = Date.now();
  let generation = pqGenerations.get(keys.realm);
  if (generation) {
    pqKeysCount.hit();
  } else {
    pqKeysCount.miss();
    const hsm = pqHsmFor(keys);
    generation = Promise.all(stsCrypto.PQ_JOSE_ALGS.map(function (alg) {
      return pqPairForAsync(alg, hsm, keys.realm).then(function (pair) {
        return pqKeyFrom(alg, pair);
      });
    }));
    const running = generation;
    pqGenerations.set(keys.realm, running);
    running.then(function () {
      if (pqGenerations.get(keys.realm) === running) {
        pqGenerations.delete(keys.realm);
      }
    }, function (e) {
      // Reported by the caller's own chain below; this branch only frees the
      // slot, so a realm whose generation failed can be asked again.
      log.debug("Caught in pqKeysForAsync(): " + ((e && e.message) || e));
      if (pqGenerations.get(keys.realm) === running) {
        pqGenerations.delete(keys.realm);
      }
    });
  }
  keys.pqKeysPromise = generation.then(function (made) {
    // The set the realm holds now — this one, unless it was replaced while
    // the keys were being made (the block above this function).
    const target = pqTargetSet(keys);
    if (!target.pqKeys) {
      target.pqKeys = made;
      // AND OFFERED TO EVERY OTHER PROCESS. The set was published when it was
      // GENERATED, before these existed — so without this the shared blob keeps
      // the RSA and EC halves and every worker makes its own post-quantum keys,
      // which is what it did until 2026-09-07. `publishShared()` takes a richer
      // blob for a realm it already holds when the certificate matches; see the
      // enrichment branch there.
      // Whether this process's set is the one the realm keeps. `undefined`
      // where nothing was offered, which is "yes": there is nobody to lose to.
      let took;
      if (keys.realm) {
        took = keystore.publishShared(keys.realm, target);
        // ---------------------------------------------------------------
        // **AND WRITTEN DOWN, WHICH THEY WERE NOT UNTIL 2026-09-12.**
        //
        // The line above hands them to the other processes running NOW. This
        // one hands them to the next process to restore this realm from the
        // store — `serialise()` has carried them since 2026-09-07 and the
        // only writer was `remember()` at GENERATION time, which is before
        // these exist. So the stored blob never had them, every restore
        // generated eleven more, and the sibling channel refused the offer
        // because somebody else had got there first.
        //
        // It is a no-op in development mode, where `remember()` returns at
        // once because nothing persists — which is why this was invisible
        // until the dispatch mode started running with a real keystore.
        //
        // `remember()` and not a partial write: the store holds ONE blob per
        // realm and the whole of it is what a restore reads.
        //
        // **AND ONLY IF THIS PROCESS'S SET IS THE ONE BEING SHARED.**
        // `publishShared()` answers false when another process had already
        // established this realm's keys — first-generator-wins — and a loser
        // writing the set it is about to be told to discard would leave the
        // store holding keys no process is using. When the winner's blob
        // arrives, `adoptShared()` writes THAT down; the two together are why
        // the row converges on what everybody is signing with.
        // ---------------------------------------------------------------
        if (took !== false) {
          keystore.remember(keys.realm, target);
        }
      }
      // -----------------------------------------------------------------
      // **AND ISSUED FROM THIS REALM'S JOSE ISSUING CA (2026-09-13)** — by
      // the process whose set is the realm's, under the rule `remember()`
      // just followed and for its reason. A process that lost the race would
      // certify keys it is about to be told to discard, and the certificate
      // register is SHARED: its certificate would overwrite the winner's
      // slot with one over a key nobody signs with. The winner certifies; a
      // loser adopts the winner's keys and the winner's certificates both.
      // -----------------------------------------------------------------
      if (took !== false) {
        certifyPqLater(keys.realm, made);
      }
      log.info('The post-quantum signing keys were generated for the "' +
               keys.realm + '" realm: ' + made.length + ' key(s) in ' +
               (Date.now() - started) + 'ms, in worker processes, so this ' +
               'service went on answering throughout.' +
               (target !== keys ? ' The set that asked for them had been ' +
                'replaced meanwhile; they are on the one held now.' : ''));
      // The caller's promise waits for the next keys, so a JWKS fetched
      // from this generation publishes current and next together (#1392).
      // A process that lost the race adopts the winner's keys, which
      // already carry theirs.
      if (took !== false) {
        if (!keys.pqKeys) {
          keys.pqKeys = target.pqKeys;
        }
        return scheduleNextGenerations(keys.realm).then(function () {
          return target.pqKeys;
        });
      }
    }
    // The set that asked answers with the realm's keys too, so a caller
    // still holding it cannot publish a different post-quantum half.
    if (!keys.pqKeys) {
      keys.pqKeys = target.pqKeys;
    }
    return target.pqKeys;
  }).catch(function (err) {
    keys.pqKeysPromise = null;
    throw err;
  });
  log.debug("Leaving pqKeysForAsync(). Generating.");
  return keys.pqKeysPromise;
}

// ---------------------------------------------------------------------------
// A REALM'S ELEVEN KEYS ARE MADE WHEN THE REALM IS, NOT WHEN SOMEBODY FIRST
// ASKS FOR THEM — AND THIS IS THE FIX FOR A FAILURE THE WORKER POOL EXPOSED
// RATHER THAN CAUSED.
//
// **HALF-REVERSED ON 2026-08-30 — read the block after this function.** The
// eager warm-up is now the DEFAULT REALM's alone, called from `server.js`'s
// announce(); a realm created at runtime makes its keys on first use again.
// This block is kept as the argument for warming at all.
//
// One of these eleven is expensive out of all proportion to the rest: an
// SLH-DSA-SHAKE-128s KEY GENERATION is about 5.1 of the 5.8 seconds the whole
// set takes, and it is one indivisible job, so a pool of any size still waits
// for it. That put the first JWKS fetch of a realm at a little over five
// seconds — and `federation.outboundTimeoutMs` is FIVE, deliberately, because
// a browser is waiting on that request.
//
// It never failed, and the reason it never failed is the interesting part:
// while the generation was SYNCHRONOUS it blocked this process's event loop,
// so the timer enforcing that five-second budget could not fire until the
// keys were already made. The response always won a race the timeout was
// never allowed to run in. The moment the computation moved to a worker and
// the loop stayed free, the timer fired correctly at five seconds and aborted
// a fetch that was three tenths of a second from finishing — one federated
// sign-in in the parent project's suite, reporting "the JWKS could not be
// fetched", which is a sentence about a service that was working.
//
// So the keys are made when the realm is created, on libuv's thread pool, where
// nothing is waiting on them. That was not affordable before: eager generation
// used to mean 5.8 seconds of a stopped service per realm, which is why they
// were lazy in the first place. It is affordable now, and it is the whole point
// — the pool does not merely move the cost off the request that pays it, it
// makes paying it EARLY free.
//
// `stsKeysFor.of(id)` rather than `stsKeysFor()`: this runs from a change
// watcher, outside any request, so there is no ambient realm to read. See
// realms.js's keyed().
// ---------------------------------------------------------------------------
// ===========================================================================
// THE SIGNER GROUPS' KEYS (2026-09-26, #68) — `common/signer_groups.js` says
// what they are and why. Made LAZILY and OFF THE EVENT LOOP, exactly as the
// post-quantum keys above are and under the same four rules, because they are
// the same kind of material arriving at the same moment: after the set exists.
//
//   * FIRST WRITER WINS on `keys.signerGroups`, and one generation at a time
//     per process (`keys.signerGroupsPromise`).
//   * SHARED with every other process (`keystore.publishShared()`, whose
//     `enriches()` counts this member since the same change) and WRITTEN DOWN
//     (`keystore.remember()`) — only by the process whose set is the realm's.
//   * CERTIFIED by that process alone, each classical key WITH its ML-DSA
//     partner in one hybrid certificate (`pki.certifySignerGroups()`).
//   * NOT generated for a realm in the default model: `hybridGroupsOn()` is
//     read by the caller, and a realm that never asks holds none.
//
// **NO NEW RECIPE** (rcbj's rule of 2026-09-21): RSA through
// generateRsaPairAsync(), the curves through generateCurvePairAsync() over
// CURVE_KEY_SPECS' own rows, ML-DSA and SLH-DSA through
// `pq_jose.generateAsync()` — libuv's thread pool, which is what keeps an
// SLH-DSA key generation from stopping this service answering.
//
// The `kid` is `sts-g-<group>-<slot>-<hash of the public key>`: from the key's
// own material, like every kid here, and unable to collide with a
// per-algorithm key's (`sts-es256-…`, `sts-ml-dsa-65-…`), whose names the
// `privateMaterialFor()` maps are keyed by.
// ===========================================================================

function groupKidOf(groupId, slot, material) {
  log.debug("Entering groupKidOf().");
  log.debug("Leaving groupKidOf().");
  return 'sts-g-' + groupId + '-' + String(slot).toLowerCase() + '-' +
         stsCrypto.sha256Hex(Buffer.from(material)).slice(0, 8);
}

// One classical member: `{ group, slot, alg, kind, pairedSlot, privateKey,
// publicJwk }`, the shape `keystore.serialiseSignerGroups()` reads.
function classicalGroupMember(groupId, pair, keyPair) {
  log.debug("Entering classicalGroupMember(). " + groupId + '/' + pair.slot);
  const jwk = keyPair.publicKey.export({ format: 'jwk' });
  const material = JSON.stringify([jwk.kty, jwk.n || '', jwk.e || '',
                                   jwk.crv || '', jwk.x || '', jwk.y || '']);
  const alg = pair.jwsAlgs[0];
  log.debug("Leaving classicalGroupMember().");
  return {
    group: groupId, slot: signerGroups.slotOf(groupId, pair.slot), alg: alg,
    kind: pair.kind,
    pairedSlot: pair.pq ? signerGroups.slotOf(groupId, pair.pq.slot) : null,
    privateKey: keyPair.privateKey,
    publicJwk: Object.assign({ use: 'sig', alg: alg }, jwk,
      { kid: groupKidOf(groupId, pair.slot, material) })
  };
}

// One post-quantum member, from `pq_jose.generateAsync()`'s raw pair.
function pqGroupMember(groupId, slot, alg, pairedSlot, raw) {
  log.debug("Entering pqGroupMember(). " + groupId + '/' + slot);
  const kid = groupKidOf(groupId, slot,
                         Buffer.from(raw.pub).toString('base64'));
  log.debug("Leaving pqGroupMember().");
  return {
    group: groupId, slot: signerGroups.slotOf(groupId, slot), alg: alg,
    kind: 'pq', pairedSlot: pairedSlot, privateKey: raw.priv,
    publicJwk: stsCrypto.akpPublicJwk(alg, raw.pub, kid)
  };
}

// Every member of every group, generated concurrently.
function makeSignerGroupsAsync() {
  log.debug("Entering makeSignerGroupsAsync().");
  const jobs = [];
  signerGroups.GROUPS.forEach(function (grp) {
    signerGroups.PAIRS.forEach(function (pair) {
      if (pair.kind === 'rsa') {
        jobs.push(generateRsaPairAsync(3072, false).then(function (made) {
          return classicalGroupMember(grp.id, pair, made);
        }));
      } else if (pair.kind === 'curve') {
        // CURVE_KEY_SPECS' own row for the algorithm, through the one
        // asynchronous curve generator a standby key is minted by.
        const curveSpec = CURVE_KEY_SPECS.filter(function (spec) {
          return spec.alg === pair.slot && !spec.curve;
        })[0];
        jobs.push(generateCurvePairAsync(curveSpec)
          .then(function (made) {
            return classicalGroupMember(grp.id, pair, made);
          }));
      } else {
        jobs.push(stsCrypto.generatePqJoseKeyAsync(pair.slot)
          .then(function (raw) {
            return pqGroupMember(grp.id, pair.slot, pair.slot, null, raw);
          }));
      }
      if (pair.pq) {
        const pq = pair.pq;
        jobs.push(stsCrypto.generatePqJoseKeyAsync(pq.alg)
          .then(function (raw) {
            return pqGroupMember(grp.id, pq.slot, pq.alg,
                                 signerGroups.slotOf(grp.id, pair.slot), raw);
          }));
      }
    });
  });
  log.debug("Leaving makeSignerGroupsAsync(). " + jobs.length + " key(s).");
  return Promise.all(jobs);
}

// Hand the public halves to `pki.certifySignerGroups()` on the next turn —
// `certifyPqLater()`'s shape, and its reason: certification is asynchronous
// and never a precondition for signing.
function certifySignerGroupsLater(realmId, members) {
  log.debug("Entering certifySignerGroupsLater().");
  const publicHalves = (members || []).map(function (one) {
    return { group: one.group, slot: one.slot, alg: one.alg, kind: one.kind,
             pairedSlot: one.pairedSlot || null, publicJwk: one.publicJwk };
  });
  setImmediate(function () {
    let pki = null;
    try {
      pki = require('./pki');
    } catch (e) {
      log.debug("Caught in a callback in certifySignerGroupsLater(): " +
                ((e && e.message) || e));
      // No certificate authority in this process: the keys still sign.
      return;
    }
    // WHAT THE REALM HOLDS WHEN EACH CERTIFICATE IS ISSUED, rather than what
    // this process generated (2026-10-20): on a cluster another node's
    // members can win the store while the branch is awaited, and the
    // certificates over the loser's keys displaced the winner's.
    // pki.certifySignerGroups() argues it; the generated members stand in
    // only while nothing is held yet.
    const heldNow = function () {
      log.debug("Entering heldNow().");
      const held = keystore.signerGroupsHeldFor(realmId);
      log.debug("Leaving heldNow().");
      return (held && held.length) ? held : publicHalves;
    };
    Promise.resolve(pki.certifySignerGroups(realmId, heldNow))
      .then(function (done) {
        if (done && !done.ok && (done.errors || []).length) {
          log.debug('The "' + realmId + '" realm\'s signer groups were ' +
                    'not certified: ' + done.errors.join(' '));
        }
      }).catch(function (e) {
        log.error(errorCodes.tag('STS-CORE-0024') +
                  'The "' + realmId + '" realm\'s signer-group keys could ' +
                  'not be certified: ' + e.message + '. They still SIGN — ' +
                  'what they lack is a certificate chaining to this ' +
                  'service\'s Root.');
      });
  });
  log.debug("Leaving certifySignerGroupsLater().");
}

// ---------------------------------------------------------------------------
// THE SIGNER GROUPS ARE MINTED ONCE FOR THE CLUSTER (2026-10-23, the full
// run). `keystore.joinSignerGroups()` lets the first generator win between
// the processes of ONE node, through its shared copy; two nodes each found no
// groups stored, each made and stored its own (the store keeping the last),
// and each certified its own, so the JWKS a balancer answered alternated
// between two sets and one was never certified (sts_signer_groups in cluster
// mode waited three minutes for 28 certified keys). So the minting is a
// claim, as `oidfed/federation_keys.ts` mints its keys: the winner makes
// them, and a process that loses waits, bounded, for the winner's groups to
// be held here. A claim the store could not answer, or a wait that ends
// without them, makes them here, as before.
// ---------------------------------------------------------------------------
const SIGNER_GROUPS_MINT_SCOPE = 'keys.signer-groups-mint';
const SIGNER_GROUPS_WAIT_MS = CommonProperties.SIGNER_GROUPS_WAIT_MS;
const SIGNER_GROUPS_POLL_MS = CommonProperties.SIGNER_GROUPS_POLL_MS;

/**
 * Makes a key set's signer groups, or waits for another process's.
 *
 * @param keys - the realm's key set
 * @returns a promise of the groups made here, or of null where another
 *   process's are held now
 */
async function mintOrAwaitSignerGroups(keys) {
  log.debug("Entering mintOrAwaitSignerGroups().");
  let claimed = { ok: true };
  if (keys.realm !== undefined) {
    try {
      claimed = await require('../cluster/cluster_claims').claim({
        scope: SIGNER_GROUPS_MINT_SCOPE,
        value: String(keys.realm) + ':' + String(keys.kid || ''),
        realm: String(keys.realm), ttlMs: 60000 });
    } catch (e) {
      log.debug("Caught in mintOrAwaitSignerGroups(): " +
                ((e && e.message) || e));
      claimed = { ok: true };
    }
  }
  if (!claimed.ok && claimed.reason === 'used') {
    const deadline = Date.now() + SIGNER_GROUPS_WAIT_MS;
    while (Date.now() < deadline) {
      if ((keys.signerGroups || []).length) {
        log.debug("Leaving mintOrAwaitSignerGroups(). Minted elsewhere.");
        return null;
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, SIGNER_GROUPS_POLL_MS);
      });
    }
    log.warn(errorCodes.tag('STS-CORE-0163') + 'helpers: another process ' +
             'claimed the "' + keys.realm + '" realm\'s signer-group keys ' +
             'and they did not arrive within ' + SIGNER_GROUPS_WAIT_MS +
             'ms; they are made here.');
  }
  const made = await makeSignerGroupsAsync();
  log.debug("Leaving mintOrAwaitSignerGroups(). Made here.");
  return made;
}

// Puts groups on the set the realm holds NOW. A mint already in flight
// adopts that set out from under the caller, so assigning onto the object
// this call started from leaves the live set without groups (#1392).
// Never calls `afterNextMint` or `scheduleNextGenerations`: the caller is
// already inside the mint queue, and scheduling from here would wait on
// itself.
function installSignerGroups(keys, made, started) {
  log.debug("Entering installSignerGroups().");
  const id = realmKeyId(keys.realm);
  let live = keys;
  try {
    live = stsKeysFor.of(id);
  } catch (e) {
    log.debug("Caught in installSignerGroups(): " +
              ((e && e.message) || e));
    live = keys;
  }
  if (!(live.signerGroups || []).length) {
    live.signerGroups = made;
  }
  if (live !== keys) {
    keys.signerGroups = live.signerGroups;
  }
  // Shared, written down and certified under the rules
  // pqKeysForAsync() gives at length, and only by the winner.
  // JOINED to the held set rather than published as this process's
  // whole view of it — see keystore.joinSignerGroups() for the failure
  // that made the difference.
  const took = keystore.joinSignerGroups(id, live);
  if (took !== false) {
    certifySignerGroupsLater(keys.realm, made);
    log.info('The signer-group keys were generated for the "' +
             keys.realm + '" realm: ' + made.length + ' key(s) in ' +
             signerGroups.GROUPS.length + ' group(s), in ' +
             (Date.now() - started) + 'ms (keys.signerModel=' +
             signerGroups.HYBRID_MODEL + ').');
  }
  log.debug("Leaving installSignerGroups(). took=" + took);
  return took;
}

/**
 * Returns a key set's signer-group keys, making them on libuv's thread pool
 * where they do not exist yet; concurrent callers share one generation.
 *
 * @param keys - the realm's key set
 * @returns a promise of the group members
 */
function signerGroupsForAsync(keys) {
  log.debug("Entering signerGroupsForAsync().");
  if ((keys.signerGroups || []).length) {
    log.debug("Leaving signerGroupsForAsync(). Already made.");
    return Promise.resolve(keys.signerGroups);
  }
  if (keys.signerGroupsPromise) {
    log.debug("Leaving signerGroupsForAsync(). One is already in flight.");
    return keys.signerGroupsPromise;
  }
  const started = Date.now();
  keys.signerGroupsPromise = mintOrAwaitSignerGroups(keys).then(function (
      made) {
    if (made === null) {
      // Another node or worker minted them, and they are held now.
      return keys.signerGroups;
    }
    if ((keys.signerGroups || []).length) {
      return keys.signerGroups;
    }
    // A set with no realm is not filed under `default`: that id is a
    // realm, and this object is not its key set (#1392).
    if (keys.realm === undefined) {
      keys.signerGroups = made;
      certifySignerGroupsLater(keys.realm, made);
      log.info('The signer-group keys were generated for the "' +
               keys.realm + '" realm: ' + made.length + ' key(s) in ' +
               signerGroups.GROUPS.length + ' group(s), in ' +
               (Date.now() - started) + 'ms (keys.signerModel=' +
               signerGroups.HYBRID_MODEL + ').');
      return keys.signerGroups;
    }
    const id = realmKeyId(keys.realm);
    // After any mint already replacing this realm's set. The next mint
    // of the new units is scheduled once this join has returned, never
    // from inside it: that call would wait on itself (#1392).
    return afterNextMint(id, function () {
      return installSignerGroups(keys, made, started);
    }).then(function (took) {
      if (took === false) {
        return keys.signerGroups;
      }
      return scheduleNextGenerations(id).then(function () {
        return keys.signerGroups;
      });
    });
  }).catch(function (err) {
    keys.signerGroupsPromise = null;
    throw err;
  });
  log.debug("Leaving signerGroupsForAsync(). Generating.");
  return keys.signerGroupsPromise;
}

// Make a realm's signer-group keys ahead of the first signature — only when
// the realm is in the `hybrid-groups` model, read IN that realm. Never
// rejects: a failure is named, and a group signature falls back to the
// per-algorithm key until the keys exist (see groupSignerFor()).
/**
 * Generates a realm's signer-group keys ahead of the first signature, only
 * where the realm is in the `hybrid-groups` model. Never rejects.
 *
 * @param realmId - the realm
 * @returns a promise, resolving null where there is nothing to warm or it
 * failed
 */
function warmSignerGroups(realmId) {
  log.debug("Entering warmSignerGroups(). realm=" + realmId);
  const realm = realms.get(realmId);
  const on = realms.run(realm, function () {
    return signerGroups.hybridGroupsOn();
  });
  if (!on) {
    log.debug("Leaving warmSignerGroups(). The realm is per-algorithm.");
    return Promise.resolve(null);
  }
  let keys;
  try {
    keys = stsKeysFor.of(realmId);
  } catch (e) {
    log.debug("Caught in warmSignerGroups(): " + ((e && e.message) || e));
    log.debug("Leaving warmSignerGroups(). No keys for that realm.");
    return Promise.resolve(null);
  }
  log.debug("Leaving warmSignerGroups(). Generating.");
  return signerGroupsForAsync(keys).catch(function (err) {
    log.warn(errorCodes.tag('STS-CORE-0028') +
             'helpers: the signer-group keys for the "' + realmId +
             '" realm could not be generated (' + err.message + '); its ' +
             'group signatures use the per-algorithm keys until they are.');
    return null;
  });
}

/**
 * Generates a realm's post-quantum keys on libuv's thread pool ahead of the
 * first JWKS fetch. Never rejects; a failure is logged (STS-CORE-0028).
 *
 * @param realmId - the realm
 * @returns a promise, resolving null where there is nothing to warm or it
 * failed
 */
function warmPqKeys(realmId) {
  log.debug("Entering warmPqKeys(). realm=" + realmId);
  let keys;
  try {
    keys = stsKeysFor.of(realmId);
  } catch (e) {
    log.debug("Caught in warmPqKeys(): " + ((e && e.message) || e));
    // A realm that has gone between the change and this line. Nothing to warm
    // and nothing wrong: the next request to it would make its keys anyway.
    log.debug("Leaving warmPqKeys(). No keys for that realm.");
    return Promise.resolve(null);
  }
  log.debug("Leaving warmPqKeys(). Generating.");
  return pqKeysForAsync(keys).catch(function (err) {
    // Swallowed and named, because this is nobody's request: a realm whose
    // warm-up failed still makes its keys on the first JWKS fetch, the slow
    // way. A throw here would be an unhandled rejection from a watcher.
    log.warn(errorCodes.tag('STS-CORE-0028') +
             'helpers: the post-quantum keys for the "' + realmId +
             '" realm could not be generated ahead of time (' + err.message +
             '); the first JWKS fetch on it will make them instead.');
    return null;
  });
}

// ---------------------------------------------------------------------------
// THERE IS NO WATCHER ANY MORE, AND THAT REVERSES HALF OF `5d9b51b` ON
// EVIDENCE RATHER THAN ON TASTE (2026-08-30).
//
// It warmed every realm's eleven post-quantum keys as the realm was CREATED, on
// `realms.onChange(… 'create')`. The argument was the paragraph above and it is
// still correct as far as it goes: the thread pool makes paying early free, so
// pay early.
//
// What it did not account for is WHO CREATES REALMS HERE. In a deployment a
// realm is made by a person, once, and is then used. In this repository a
// realm is made by a TEST, constantly, used for a dozen assertions about the
// admin console or the management API, and removed — and not one of those
// realms ever signs a post-quantum token. Measured on one CI coverage run:
//
//     default                 11 keys in 43.9s   (wanted)
//     adminapi-mtgg0gs613jqe  11 keys in 58.9s   (never used)
//     console-mtgg0i6k1m2sj   11 keys in 71.5s   (never used)
//
// Over two minutes of both worker processes, under instrumentation, spent on
// key material nothing would ever ask for — on the same two cores the job that
// DOES sign is waiting for. Eager generation is free when the thread pool is
// idle and is not free when something else needs it.
//
// So the eager path is now the DEFAULT REALM ALONE, warmed from `announce()` in
// server.js once the port is open — the realm every process has, that every
// protocol answers in, and the one whose first JWKS fetch a person actually
// waits for. A realm created at runtime makes its keys on first use, the way
// every realm did before that commit: about 1.7 seconds on the thread pool, off
// the event loop, on a request nobody has made yet.
//
// **This is a latency optimisation and not a correctness one**, which is what
// makes it safe to narrow: no behaviour depends on when the keys exist, only
// on their existing by the time a JWKS is served, and `pqKeysForAsync()` is
// what guarantees that either way.
// ---------------------------------------------------------------------------

// Every signing key this realm can publish — the RSA one, the curve ones, and
// the post-quantum ones, which this call brings into being.
/**
 * Lists every signing key this realm can publish besides the RSA one: the curve
 * keys and the post-quantum keys, which this call brings into being.
 *
 * @returns the keys
 */
function allSigningKeys() {
  log.debug("Entering allSigningKeys().");
  const keys = stsKeysFor();
  const out = (keys.extraKeys || []).concat(pqKeysFor(keys));
  log.debug("Leaving allSigningKeys(). " + out.length + " key(s).");
  return out;
}

// The same list, with the post-quantum half generated on libuv's thread pool.
// It is what the JWKS endpoint calls, because that endpoint is the one that
// brings those eleven keys into being.
/**
 * The same list as `allSigningKeys()`, with the post-quantum keys generated in
 * libuv's thread pool; what the JWKS endpoint calls.
 *
 * @returns a promise of the keys
 */
function allSigningKeysAsync() {
  log.debug("Entering allSigningKeysAsync().");
  const keys = stsKeysFor();
  log.debug("Leaving allSigningKeysAsync().");
  return pqKeysForAsync(keys).then(function (pq) {
    // The set read AGAIN after the wait (2026-09-27): another node's
    // generation may have replaced it meanwhile, and a JWKS of the old
    // set's curve keys would lack the keys this realm now signs with.
    const now = stsKeysFor();
    return (now.extraKeys || []).concat(now.pqKeys || pq);
  });
}

// ---------------------------------------------------------------------------
// The two halves of signingKeyFor(), split so that the asynchronous twin below
// is the SAME decision made about the same list. What is checked before the
// list is needed — an unknown algorithm, an HMAC, the RSA key — is one
// function; picking the key out of the list is the other. Two copies of either
// would be two places for "which key signs which algorithm" to be answered,
// which is the very thing this function was written to have one of.
//
// It returns null when the answer is "the list decides", so that the caller
// knows whether it has to build the list at all — which for the asynchronous
// path is the difference between an RS256 signature that resolves immediately
// and one that waits on eleven post-quantum keygens it will not use.
// ---------------------------------------------------------------------------
function signingKeyWithoutList(alg) {
  log.debug("Entering signingKeyWithoutList(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (!spec) {
    log.debug("Leaving signingKeyWithoutList(). Unknown algorithm.");
    throw new Error('this service cannot sign with "' + alg + '"; it signs ' +
      'with ' + stsCrypto.JWS_SIGNING_ALGS.join(', ') + '.');
  }
  if (spec.family === 'hmac') {
    log.debug("Leaving signingKeyWithoutList(). HMAC has no key here.");
    throw new Error('an HS* signature is made with the client\'s own secret, ' +
      'which this service does not choose. Pass the secret to signJws() ' +
      'directly.');
  }
  if (spec.family === 'rsa') {
    log.debug("Leaving signingKeyWithoutList(). The service RSA key.");
    // `slot` is the name `pki.certifyKeySet()` files this key's certificate
    // under — one RSA key signs every RS* and PS* algorithm, so it is one slot.
    return { key: STS.privateKey, kid: STS.kid, slot: 'RS256' };
  }
  log.debug("Leaving signingKeyWithoutList(). The list decides.");
  return null;
}

function signingKeyFromList(alg, list) {
  log.debug("Entering signingKeyFromList(). alg=" + alg);
  const found = list.filter(function (one) {
    // The two EdDSA entries share an `alg`, so the CURVE decides between them
    // — `oauth2.eddsaCurve`, which defaults to Ed448 (#3753). Ed25519
    // stays selectable. RFC 8037 gives a client no member to ask with.
    if (one.alg !== alg) {
      return false;
    }
    if (alg !== 'EdDSA') {
      return true;
    }
    const wanted = String(config.value('oauth2.eddsaCurve') || 'Ed448');
    return (one.publicJwk.crv || 'Ed448') === wanted;
  })[0];
  if (!found) {
    // This is a defect here rather than anything the caller did: the algorithm
    // is in the table, so something advertises it, and no key was generated.
    log.debug("Leaving signingKeyFromList(). No key for " + alg + ".");
    throw new Error('this service names "' + alg + '" as a signing algorithm ' +
      'and has generated no key for it. That is a defect in makeStsKeys(), ' +
      'not in the request.');
  }
  log.debug("Leaving signingKeyFromList(). " + alg + ".");
  return { key: found.privateKey, kid: found.publicJwk.kid,
           slot: certificateSlotOf(found) };
}

// ---------------------------------------------------------------------------
// THE REGISTER SLOT A KEY'S CERTIFICATE IS FILED UNDER, which is
// `pki.certifyKeySet()`'s naming read back: a curve key is `<alg>:<crv>` —
// the two EdDSA keys share an `alg` — and a post-quantum key, whose AKP JWK has
// no curve, is its `alg`. Written once here so that a signer and the
// certificate header cannot disagree about which certificate is whose.
// ---------------------------------------------------------------------------
function certificateSlotOf(entry) {
  log.debug("Entering certificateSlotOf().");
  const jwk = (entry && entry.publicJwk) || {};
  log.debug("Leaving certificateSlotOf().");
  return jwk.kty !== 'AKP' && jwk.crv ? entry.alg + ':' + jwk.crv : entry.alg;
}

// ---------------------------------------------------------------------------
// `x5c` / `x5u` FOR ONE SIGNATURE (2026-09-13).
//
// `useCaseId` names a row of `common/jose_certificate_header.js`'s table; `alg`
// and `kid` name the key that is about to sign. The answer is the header
// members to merge — `{}` for an HMAC, for a key this realm does not hold, and
// for whatever that module decides gets nothing. The policy is all over there;
// what is here is the one thing only this file can answer, which of the
// ambient realm's keys a `kid` is and what its public half looks like.
//
// **THE PUBLIC KEY IS READ WITHOUT TOUCHING A PRIVATE ONE.** The RSA key's
// comes out of the certificate it was born with and the others' out of their
// public JWKs, so in product mode a header costs no decrypt — the signature
// beside it has already paid for one.
//
// Exported for the signers that call `stsCrypto.signJws()` directly —
// `signPublishedDocument()`, the OpenID4VCI credential signers and the Domain
// Linkage Credential — which merge it into their own `header`.
// ---------------------------------------------------------------------------
/**
 * Builds the `x5c` or `x5u` header members for one signature by the ambient
 * realm's key named by `kid`.
 *
 * The policy is `jose_certificate_header.js`'s; this finds the key and its
 * public half without touching a private key.
 *
 * @param useCaseId - a row of `jose_certificate_header.js`'s use cases
 * @param alg - the JWS algorithm
 * @param kid - the signing key's `kid`
 * @returns the header members to merge; `{}` for HMAC, a key this realm does
 * not hold, or a use case that gets nothing
 */
function certificateHeaderFor(useCaseId, alg, kid) {
  log.debug("Entering certificateHeaderFor(). use=" + useCaseId +
            ", alg=" + alg);
  const signer = useCaseId ? certificateSignerFor(alg, kid) : null;
  if (!signer) {
    log.debug("Leaving certificateHeaderFor(). Nothing to name.");
    return {};
  }
  log.debug("Leaving certificateHeaderFor().");
  return certificateHeader.headerFor(useCaseId, signer);
}

// WHICH OF THE AMBIENT REALM'S KEYS `kid` IS, as `jose_certificate_header.js`
// wants it described — or null for an HMAC, an unknown algorithm or a key this
// realm does not hold. `certificateHeaderFor()` and its asynchronous twin
// below share it, so they cannot disagree about whose certificate is whose.
function certificateSignerFor(alg, kid) {
  log.debug("Entering certificateSignerFor(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (!spec || spec.family === 'hmac' || !kid) {
    log.debug("Leaving certificateSignerFor(). Nothing to name.");
    return null;
  }
  const keys = stsKeysFor();
  let signer = null;
  // A PINNED KEY (#263): its certificate is its own slot's, `slot@kid`,
  // which is where `jose_certificate_header.js` finds it by that name.
  const pinnedView = pinnedSignerByKid(kid);
  if (pinnedView && pinnedView.useCase === 'jose') {
    const pinnedSpki = pinnedView.publicKeyPem;
    signer = {
      realm: keys.realm, slot: pinnedView.slot + '@' + kid, kid: kid,
      spkiPem: function () {
        log.debug("Entering spkiPem().");
        log.debug("Leaving spkiPem(). A pinned key.");
        return pinnedSpki;
      }
    };
  } else if (credentialSigner.isCredentialKid(kid)) {
    // A CREDENTIAL SIGNER (#1880): its certificate is its own slot's,
    // `vc-issuer:<key family>`, and its subjectPublicKeyInfo is this key.
    const own = credentialSigner.membersOf(keys).filter(function (one) {
      return one.publicJwk && one.publicJwk.kid === kid;
    })[0];
    if (own) {
      signer = {
        realm: keys.realm, slot: credentialSigner.pkiSlotOf(own.slot),
        kid: kid,
        spkiPem: function () {
          log.debug("Entering spkiPem().");
          log.debug("Leaving spkiPem(). A credential signer.");
          return credentialSigner.spkiPemOf(own);
        }
      };
    }
  } else if (kid === keys.kid) {
    signer = {
      realm: keys.realm, slot: 'RS256', kid: kid,
      spkiPem: function () {
        log.debug("Entering spkiPem().");
        log.debug("Leaving spkiPem().");
        return stsCrypto.publicKeyOf(keys.selfSignedCertPem || keys.certPem)
          .export({ type: 'spki', format: 'pem' });
      }
    };
  } else {
    const entry = (keys.extraKeys || []).concat(keys.pqKeys || [])
      .concat(groupMembersOf(keys))
      .filter(function (one) {
        return one && one.publicJwk && one.publicJwk.kid === kid;
      })[0];
    if (entry) {
      const publicJwk = entry.publicJwk;
      const entryAlg = entry.alg;
      // A signer-group key (#68) is filed under its group slot; a
      // partnered ML-DSA key's certificate is its partner's, whose
      // subjectPublicKeyInfo is NOT this key — so `headerFor()`'s key check
      // names no certificate for it, which is D5 in a header (RFC 7515
      // section 4.1.6: the first certificate MUST hold the signing key).
      signer = {
        realm: keys.realm,
        slot: entry.slot && signerGroups.isGroupSlot(entry.slot)
          ? entry.slot : certificateSlotOf(entry),
        kid: kid,
        spkiPem: function () {
          log.debug("Entering spkiPem().");
          if (publicJwk.kty === 'AKP') {
            log.debug("Leaving spkiPem(). Post-quantum.");
            return require('./pki').pqSubjectPublicKeyPem(entryAlg, publicJwk);
          }
          log.debug("Leaving spkiPem().");
          return stsCrypto.publicKeyFromJwk(publicJwk)
                          .export({ type: 'spki', format: 'pem' });
        }
      };
    }
  }
  if (!signer) {
    log.debug("Leaving certificateSignerFor(). Not a key of this realm.");
    return null;
  }
  log.debug("Leaving certificateSignerFor().");
  return signer;
}

// ---------------------------------------------------------------------------
// THE SAME, FOR A SIGNER THAT CAN WAIT — AND THAT DOES NOT TAKE "NOT CERTIFIED
// YET" FOR AN ANSWER (2026-11-04).
//
// `certificateHeaderFor()` answers `{}` for a key with no certificate, which
// is right where nothing is certified on purpose (`pki.autoBuild` off) and
// wrong where the certificate is simply not HERE yet. In a cluster a realm's
// key may be certified by another process or node a moment before this one
// signs, and the row reaches this process through the store; or — the defect
// `pki.certifyKeySetWhenBranched()` closes — nobody certified it at all. So
// where the use case asks for a header and the key has no certificate in this
// process, this (1) reads the realm's row from the store, then (2) asks for
// the key set to be certified (the branch first), each bounded by
// `CERTIFICATE_WAIT_MS` so a request is never held for a whole cluster build,
// and answers what is held then. Still nothing is logged under STS-PKI-0227,
// once per key, and the token is signed without the header — a signer that
// refused to issue over a header would be the tail wagging the dog, and a
// realm with `pki.autoBuild` off has nothing to wait for.
//
// The OpenID4VCI credential signers call it (`vci-credential`): SD-JWT VC
// section 3.5 finds an issuer's key by `x5c`, and a wallet that verifies a
// stored credential offline has no other way (`sts_eudi_wallet_portal`).
// ---------------------------------------------------------------------------
const CERTIFICATE_WAIT_MS = CommonProperties.CERTIFICATE_WAIT_MS;
const warnedUncertified = new Set();

function withinCertificateWait(promise) {
  log.debug("Entering withinCertificateWait().");
  let timer = null;
  const late = new Promise(function (resolve) {
    // A per-request bound, not periodic work (root CLAUDE.md, *Anything
    // periodic is a scheduler job*): cleared as soon as the work settles.
    timer = setTimeout(function () {
      resolve(null);
    }, CERTIFICATE_WAIT_MS);
  });
  log.debug("Leaving withinCertificateWait().");
  return Promise.race([Promise.resolve(promise).catch(function (e) {
    log.debug("Caught in withinCertificateWait(): " + ((e && e.message) || e));
    return null;
  }), late]).then(function (answer) {
    clearTimeout(timer);
    return answer;
  });
}

/**
 * Builds the `x5c` or `x5u` header members for one signature, as
 * `certificateHeaderFor()` does, but reads the store and asks for the key
 * set to be certified first where the use case wants a header and the key
 * has no certificate here yet.
 *
 * Never rejects; a key still uncertified is logged (STS-PKI-0227) and the
 * answer carries no header.
 *
 * @param useCaseId - a row of `jose_certificate_header.js`'s use cases
 * @param alg - the JWS algorithm
 * @param kid - the signing key's `kid`
 * @returns a promise of the header members to merge
 */
async function certificateHeaderForAsync(useCaseId, alg, kid) {
  log.debug("Entering certificateHeaderForAsync(). use=" + useCaseId);
  const signer = useCaseId ? certificateSignerFor(alg, kid) : null;
  if (!signer || !certificateHeader.awaitsCertificate(useCaseId, signer)) {
    log.debug("Leaving certificateHeaderForAsync(). Nothing to wait for.");
    return signer ? certificateHeader.headerFor(useCaseId, signer) : {};
  }
  let pki = null;
  try {
    pki = require('./pki');
  } catch (e) {
    log.debug("Caught in certificateHeaderForAsync(): " +
              ((e && e.message) || e));
    pki = null;
  }
  if (!pki || typeof pki.buildsRealmBranches !== 'function' ||
      !pki.buildsRealmBranches()) {
    // Nothing in this process certifies a runtime realm's keys — no
    // certificate authority, `pki.autoBuild` off, or an in-process caller
    // that never started one — so there is nothing to wait for.
    log.debug("Leaving certificateHeaderForAsync(). No builder here.");
    return certificateHeader.headerFor(useCaseId, signer);
  }
  // (1) Another process or node may have certified it already.
  await withinCertificateWait(keystore.refreshPki(signer.realm));
  if (certificateHeader.awaitsCertificate(useCaseId, signer)) {
    // (2) Nobody has: certify the set this process signs with.
    await withinCertificateWait(
      pki.certifyKeySetWhenBranched(signer.realm, stsKeysFor()));
  }
  if (certificateHeader.awaitsCertificate(useCaseId, signer)) {
    const once = String(signer.realm) + ' ' + signer.kid;
    if (!warnedUncertified.has(once)) {
      if (warnedUncertified.size >= 512) {
        warnedUncertified.clear();
      }
      warnedUncertified.add(once);
      log.warn(errorCodes.tag('STS-PKI-0227') + 'A "' + useCaseId + '" ' +
               'token in the "' + (signer.realm || 'default') + '" realm is ' +
               'signed with ' + signer.slot + ' key ' + signer.kid + ', which ' +
               'has no certificate here even after reading the store and ' +
               'asking for one, so it carries no x5c or x5u although ' +
               certificateHeader.useCase(useCaseId).setting + ' asks for one.');
    }
  }
  log.debug("Leaving certificateHeaderForAsync().");
  return certificateHeader.headerFor(useCaseId, signer);
}

// A caller's own header with the certificate members merged UNDER it — the
// caller's wins, so a signer that already sets one (none does today) is not
// overruled. `undefined` where there is nothing to merge, which keeps a
// signature whose use case is `none` byte for byte what it was.
function withCertificateHeader(header, useCaseId, alg, kid) {
  log.debug("Entering withCertificateHeader().");
  const extra = useCaseId ? certificateHeaderFor(useCaseId, alg, kid) : {};
  if (!Object.keys(extra).length) {
    log.debug("Leaving withCertificateHeader(). Nothing added.");
    return header;
  }
  log.debug("Leaving withCertificateHeader().");
  return Object.assign(extra, header || {});
}

// ---------------------------------------------------------------------------
// THE PUBLIC JWK OF THE AMBIENT REALM'S KEY NAMED BY AN INTERNAL `kid`, or
// null. The RSA key's comes out of the certificate it was born with and the
// others' are their own public JWKs, so no private key is touched —
// `certificateHeaderFor()`'s arrangement, and the same list it searches.
// ---------------------------------------------------------------------------
/**
 * Returns the public JWK of the ambient realm's key named by an internal `kid`,
 * current or standby, without touching a private key.
 *
 * @param kid - the internal `kid`
 * @returns the JWK, or null
 */
function publicJwkOfKid(kid) {
  log.debug("Entering publicJwkOfKid().");
  const keys = stsKeysFor();
  if (kid && kid === keys.kid) {
    const jwk = stsCrypto.publicKeyOf(keys.selfSignedCertPem || keys.certPem)
      .export({ format: 'jwk' });
    log.debug("Leaving publicJwkOfKid(). The RSA key.");
    return jwk;
  }
  // THE XML KEY AND EVERY STANDBY KEY TOO (2026-09-22, #42): a header naming
  // a `next` or retired key is still naming one of this realm's keys.
  const xml = keys.xmlKey;
  if (kid && xml && kid === xml.kid) {
    log.debug("Leaving publicJwkOfKid(). The XML key.");
    return stsCrypto.publicKeyOf(xml.selfSignedCertPem || xml.certPem)
                    .export({ format: 'jwk' });
  }
  const entry = (keys.extraKeys || []).concat(keys.pqKeys || [])
    .concat(standbyOf(keys)).concat(groupMembersOf(keys))
    .concat(kid && String(kid).indexOf('sts-pinned-') === 0
      ? pinnedSignersOf(keys) : [])
    // A credential signer (#1880), asked only for a kid that names one.
    .concat(credentialSigner.isCredentialKid(kid)
      ? credentialSigner.membersOf(keys) : [])
    .filter(function (one) {
      return one && one.publicJwk && one.publicJwk.kid === kid;
    })[0];
  log.debug("Leaving publicJwkOfKid(). " + (entry ? 'Found.' : 'None.'));
  return entry ? entry.publicJwk : null;
}

// The `kid` a header carries for the key with this internal `kid` —
// `keys.kidFormat`'s answer, in `common/jose_kid.js`. Exported for the
// signers that call `stsCrypto.signJws()` directly, which are the ones that
// also call `certificateHeaderFor()`: that function still takes the INTERNAL
// kid, because the internal kid is how a key is found in this service.
/**
 * Returns the `kid` a header carries for the ambient realm's key with this
 * internal `kid`, as `keys.kidFormat` decides.
 *
 * @param kid - the key's internal `kid`
 * @returns the `kid` to publish
 */
function publishedKidFor(kid) {
  log.debug("Entering publishedKidFor().");
  log.debug("Leaving publishedKidFor().");
  return joseKid.publishedKid(kid, function () {
    return publicJwkOfKid(kid);
  });
}

// Does a header's `kid` name the ambient realm's key with this internal kid,
// under either spelling. For the verifiers here that find their own key by
// `kid` (`ssf/ssf_events.js`, `oid4vc/vc_verifier.ts`).
/**
 * Tells whether a header's `kid` names the ambient realm's key with this
 * internal `kid`, under either spelling.
 *
 * @param headerKid - the `kid` from the header
 * @param internalKid - the key's internal `kid`
 * @returns true when it names the key
 */
function kidNamesKey(headerKid, internalKid) {
  log.debug("Entering kidNamesKey().");
  log.debug("Leaving kidNamesKey().");
  return joseKid.names(headerKid, internalKid, function () {
    return publicJwkOfKid(internalKid);
  });
}

// ---------------------------------------------------------------------------
// WHICH KEY SIGNS A GIVEN ALGORITHM — the one answer, for the whole service.
//
// `signJwt()` below signs RS256 with the service key, which is what almost
// everything here wants. This is for the places where a CLIENT chose the
// algorithm: a registered `userinfo_signed_response_alg`, a registered
// `id_token_signed_response_alg`, and anything else a specification lets a
// relying party ask for.
//
// It lives here rather than beside any one of those because the mapping from
// algorithm to key is a property of THIS SERVICE'S KEY MATERIAL and not of the
// endpoint doing the signing — it was written once inside the UserInfo
// endpoint and a second caller would have copied it.
//
// HMAC is deliberately not here: its key is the CLIENT'S secret, which this
// function has no way to know and no business holding. A caller wanting an
// HS\* signature passes the secret itself.
// ---------------------------------------------------------------------------
/**
 * Finds the key that signs an algorithm a client chose: a pinned key first,
 * then a signer-group key, then the realm's own.
 *
 * HMAC is not here; its key is the client's secret, which the caller passes
 * itself.
 *
 * @param alg - the JWS algorithm
 * @param useCaseId - the certificate-header use case, which decides the signer
 * group
 * @returns the signer: its key and `kid`
 * @throws Error when this realm holds no key for the algorithm
 */
function signingKeyFor(alg, useCaseId) {
  log.debug("Entering signingKeyFor(). alg=" + alg);
  // A post-quantum algorithm in a realm that has them off (2026-10-23).
  const refused = pqSignatureRefusal(alg);
  if (refused) {
    log.debug("Leaving signingKeyFor(). Post-quantum signing is off.");
    throw refused;
  }
  // A PINNED key first, where the realm signs with one (#263): the operator
  // chose it for this algorithm, over the group key as well.
  const pinned = pinnedJoseSigner(alg, true);
  if (pinned) {
    log.debug("Leaving signingKeyFor(). The pinned key.");
    return pinned;
  }
  // A signer-group key first, for a use case in a hybrid-groups realm (#68).
  const grouped = groupSignerFor(useCaseId, alg, true);
  if (grouped) {
    log.debug("Leaving signingKeyFor(). The " + grouped.slot + " key.");
    return grouped;
  }
  const direct = signingKeyWithoutList(alg);
  if (direct) {
    log.debug("Leaving signingKeyFor(). No list needed.");
    return direct;
  }
  log.debug("Leaving signingKeyFor(). " + alg + ".");
  return signingKeyFromList(alg, keyListFor(alg));
}

// ---------------------------------------------------------------------------
// THE LIST A CURVE SIGNATURE IS PICKED FROM IS THE CURVE KEYS ALONE
// (2026-09-28, CI run 36380417724).
//
// `allSigningKeys()` is the curve keys followed by the post-quantum ones, and
// its post-quantum half is MADE on first use — eleven key generations, SLH-DSA
// among them, SYNCHRONOUSLY, on this process's one thread. So the first ES256
// signature in a new realm stopped the whole service while keys it could not
// use were made: ten seconds on a CI runner, which a sign-in's connection timed
// out against (sts_mail's reset link, sts_kerberos_krbtgt_rotation). A curve
// algorithm can only ever be answered by a curve key, so it is looked up among
// those and the post-quantum keys are left for whoever asks for one — the JWKS,
// on libuv's thread pool (`pqKeysForAsync()`), or a post-quantum signature. The
// answer is the same key it always was.
// ---------------------------------------------------------------------------
/**
 * Lists this realm's curve signing keys (EC and EdDSA), without making its
 * post-quantum keys: what a caller wanting one of these uses, since the full
 * list generates the post-quantum half on this thread the first time.
 *
 * @returns the curve keys, as `allSigningKeys()` lists them
 */
function curveSigningKeys() {
  log.debug("Entering curveSigningKeys().");
  log.debug("Leaving curveSigningKeys().");
  return stsKeysFor().extraKeys || [];
}

function keyListFor(alg) {
  log.debug("Entering keyListFor(). alg=" + alg);
  const spec = stsCrypto.JWS_ALGS[alg];
  if (spec && spec.family !== 'pq') {
    log.debug("Leaving keyListFor(). The curve keys.");
    return curveSigningKeys();
  }
  log.debug("Leaving keyListFor(). Every key.");
  return allSigningKeys();
}

// The same key, with the post-quantum half of the list generated off the
// thread.
/**
 * The same key as `signingKeyFor()`, with any post-quantum key generated in the
 * libuv's thread pool.
 *
 * @param alg - the JWS algorithm
 * @param useCaseId - the certificate-header use case
 * @returns a promise of the signer
 */
function signingKeyForAsync(alg, useCaseId) {
  log.debug("Entering signingKeyForAsync(). alg=" + alg);
  // See signingKeyFor().
  const refused = pqSignatureRefusal(alg);
  if (refused) {
    log.debug("Leaving signingKeyForAsync(). Post-quantum signing is off.");
    return Promise.reject(refused);
  }
  const making = keySetInTheMaking();
  if (making) {
    log.debug("Leaving signingKeyForAsync(). The realm's keys come first.");
    return making.then(function () {
      return signingKeyForAsync(alg, useCaseId);
    });
  }
  let direct;
  try {
    // A pinned key first (#263), then a signer-group key (#68) — see
    // signingKeyFor().
    direct = pinnedJoseSigner(alg, true) ||
             groupSignerFor(useCaseId, alg, true) ||
             signingKeyWithoutList(alg);
  } catch (e) {
    log.debug("Leaving signingKeyForAsync(). Refused.");
    return Promise.reject(e);
  }
  if (direct) {
    log.debug("Leaving signingKeyForAsync(). No list needed.");
    return Promise.resolve(direct);
  }
  const spec = stsCrypto.JWS_ALGS[alg];
  if (spec && spec.family !== 'pq') {
    // The curve keys alone, and at once: see keyListFor().
    try {
      const curve = signingKeyFromList(alg, keyListFor(alg));
      log.debug("Leaving signingKeyForAsync(). A curve key.");
      return Promise.resolve(curve);
    } catch (e) {
      log.debug("Leaving signingKeyForAsync(). Refused.");
      return Promise.reject(e);
    }
  }
  log.debug("Leaving signingKeyForAsync(). Waiting on the key list.");
  const realmId = realms.currentId();
  return allSigningKeysAsync().then(function (list) {
    const signer = signingKeyFromList(alg, list);
    // The first signature under a key made a moment ago carries its
    // certificate too, where the use case asks for one: the list no longer
    // waits for it (#3251), so the signer does, within the usual limit.
    const named = useCaseId ? certificateSignerFor(alg, signer.kid) : null;
    return named && certificateHeader.awaitsCertificate(useCaseId, named)
      ? thenCertified(realmId, Promise.resolve(signer)) : signer;
  });
}

// Sign with whichever key the algorithm needs. `secret` is required for HS\*
// and ignored otherwise.
//
// `opts.header` is merged into the PROTECTED HEADER, and it is here for one
// caller with one need: RFC 8417 section 2.2 gives a Security Event Token
// `typ: "secevent+jwt"`, and a receiver that dispatches on the media type —
// and several do — drops one without it with no error anybody sees. It is
// passed straight through to `common/crypto.js`, which honours it on all
// three of its signing paths since 2026-08-31; before that the two
// hand-rolled ones ignored it, so the same call produced a different header
// depending on which algorithm was chosen.
//
// `opts.certificateHeader` names the use case whose setting decides whether
// the token carries `x5c` or `x5u` (2026-09-13) — see
// `certificateHeaderFor()`. A caller that names none gets neither, and
// `tests/jose_certificate_header.js` fails on a signing call that names none.
/**
 * Signs a JWT with whichever key the algorithm needs.
 *
 * @param payload - the claims
 * @param alg - the JWS algorithm
 * @param secret - the client secret, required for HS* and ignored otherwise
 * @param opts - `header`, merged into the protected header, and
 * `certificateHeader`, the use case whose setting decides `x5c` or `x5u`
 * @returns the compact JWS
 * @throws Error for HS* without a secret, or an algorithm this realm holds no
 * key for
 */
function signJwtAs(payload, alg, secret, opts) {
  log.debug("Entering signJwtAs().");
  const options = opts || {};
  log.debug("Entering signJwtAs(). alg=" + alg);
  // Ahead of the HMAC branch below: an HMAC signature uses no published key,
  // but the list says what this realm signs with, HS256 included (#1348).
  const refused = signatureRefusal(alg, options);
  if (refused) {
    log.debug("Leaving signJwtAs(). Refused by the policy.");
    throw refused;
  }
  const spec = stsCrypto.JWS_ALGS[alg];
  if (spec && spec.family === 'hmac') {
    if (!secret) {
      log.debug("Leaving signJwtAs(). No secret for an HMAC algorithm.");
      throw new Error(alg + ' is signed with the client_secret, and this ' +
        'client has none — a public client cannot use a symmetric algorithm.');
    }
    // No `kid`: the key is the client_secret, which is in no JWK Set, and a
    // kid pointing into the JWKS would send the client to the wrong key.
    log.debug("Leaving signJwtAs(). HMAC.");
    // certificate-header: none — an HMAC key is a client's secret and has no
    // certificate to name.
    return stsCrypto.signJws(payload, secret,
                             { algorithm: alg, header: options.header });
  }
  const signer = signingKeyFor(alg, options.certificateHeader);
  log.debug("Leaving signJwtAs(). " + alg + ".");
  return stsCrypto.signJws(payload, signer.key,
                           { algorithm: alg,
                             keyid: publishedKidFor(signer.kid),
                             header: withCertificateHeader(options.header,
                               options.certificateHeader, alg, signer.kid) });
}

// ---------------------------------------------------------------------------
// `signJwtAs()` AND `signJwt()` OFF THE EVENT LOOP FOR A KEY IN THE HSM
// (#1955 P8 follow-up, 2026-11-23; rcbj: "I do not want this activity to
// block the main event loop"). The same refusals, the same key, the same
// header and the same recording, in the same order; the signature is
// `stsCrypto.signJwsOffLoop()`'s, which for a software key IS `signJws()` —
// so a caller moved here from the synchronous door signs the same bytes —
// and for a realm key in the HSM is C_SignAsync. Every service caller of the
// synchronous two with a realm key is on these (the list is
// `common/CLAUDE.md`'s, *Keys in a hardware security module*). They are not
// `signJwtAsync()` / `signJwtAsAsync()`, which sign a software RSA or curve
// key on libuv: a different road their own callers chose.
// ---------------------------------------------------------------------------
/**
 * `signJwtAs()`, with an HSM key's signature made off the event loop.
 *
 * @param payload - the claims
 * @param alg - the JWS algorithm
 * @param secret - the client secret, for HS*
 * @param opts - as `signJwtAs()`
 * @returns a promise of the compact JWS
 */
function signJwtAsOffLoop(payload, alg, secret, opts) {
  log.debug("Entering signJwtAsOffLoop(). alg=" + alg);
  const options = opts || {};
  const spec = stsCrypto.JWS_ALGS[alg];
  let signer;
  try {
    const refused = signatureRefusal(alg, options);
    if (refused || (spec && spec.family === 'hmac')) {
      // A refusal, or an HMAC signature, which no HSM key makes: the
      // synchronous door's own answer.
      // certificate-header: none — `opts` is the caller's, use case and
      // all, handed on whole.
      const own = signJwtAs(payload, alg, secret, opts);
      log.debug("Leaving signJwtAsOffLoop(). signJwtAs().");
      return Promise.resolve(own);
    }
    signer = signingKeyFor(alg, options.certificateHeader);
  } catch (e) {
    log.debug("Caught in signJwtAsOffLoop(): " + ((e && e.message) || e));
    log.debug("Leaving signJwtAsOffLoop(). Refused.");
    return Promise.reject(e);
  }
  log.debug("Leaving signJwtAsOffLoop(). " + alg + ".");
  return stsCrypto.signJwsOffLoop(payload, signer.key,
    { algorithm: alg, keyid: publishedKidFor(signer.kid),
      header: withCertificateHeader(options.header,
                                    options.certificateHeader, alg,
                                    signer.kid) });
}

// ---------------------------------------------------------------------------
// THE SAME SIGNATURE, OFF THIS PROCESS'S THREAD, and the two call sites that
// use it are the two a CLIENT can point at a post-quantum algorithm: the ID
// Token (`id_token_signed_response_alg`) and the signed UserInfo response
// (`userinfo_signed_response_alg`). An SLH-DSA-SHAKE-128s token took 14.6 and
// 15.4 seconds on 2026-08-29, and for those seconds this service answered
// nobody — see common/pq_native.js.
//
// Everything else it can be asked for resolves with the value signJwtAs()
// computed, unchanged and not deferred: an HS256 or RS256 signature is
// microseconds, and an IPC round trip to save that would be a cost with no
// saving.
// ---------------------------------------------------------------------------
/**
 * The same signature as `signJwtAs()`, made on libuv's thread pool where the
 * algorithm is post-quantum; anything else resolves with the value computed
 * here.
 *
 * @param payload - the claims
 * @param alg - the JWS algorithm
 * @param secret - the client secret, for HS*
 * @param opts - as `signJwtAs()`
 * @returns a promise of the compact JWS
 */
function signJwtAsAsync(payload, alg, secret, opts) {
  log.debug("Entering signJwtAsAsync().");
  const options = opts || {};
  log.debug("Entering signJwtAsAsync(). alg=" + alg);
  // See signJwtAs().
  const refused = signatureRefusal(alg, options);
  if (refused) {
    log.debug("Leaving signJwtAsAsync(). Refused by the policy.");
    return Promise.reject(refused);
  }
  const spec = stsCrypto.JWS_ALGS[alg];
  if (spec && spec.family === 'hmac') {
    try {
      // certificate-header: none — an HMAC signature, which has no certificate.
      const signed = signJwtAs(payload, alg, secret,
                               { header: options.header });
      log.debug("Leaving signJwtAsAsync(). HMAC, in process.");
      return Promise.resolve(signed);
    } catch (e) {
      log.debug("Leaving signJwtAsAsync(). Refused.");
      return Promise.reject(e);
    }
  }
  log.debug("Leaving signJwtAsAsync(). " + alg + ".");
  return signingKeyForAsync(alg, options.certificateHeader)
    .then(function (signer) {
      return stsCrypto.signJwsAsync(payload, signer.key,
        { algorithm: alg, keyid: publishedKidFor(signer.kid),
          header: withCertificateHeader(options.header,
                                        options.certificateHeader, alg,
                                        signer.kid) });
    });
}

// --- token minting ----------------------------------------------------------
// Every OAuth token this server issues goes through here, so this is where each
// one is recorded: the claim set before it is signed, and the JWT after.
//
// `context` is optional and is NOT part of the token: nothing in it is signed,
// read back or sent anywhere. It is how a caller states what the payload cannot
// say — at present the browser sign-on session the token was issued under and
// the grant that issued it, neither of which appears in any claim, because
// OIDC's `sid` is for front-channel logout and adding claims to every token to
// make an admin page easier to draw would change what every client receives. A
// caller that passes nothing is unaffected, which is why the parameter is
// optional.
//
// `opts.certificateHeader` is `signJwtAs()`'s, for the RS256 key. It is a
// THIRD parameter rather than a member of `context`, because `context` is
// handed to the token registry whole and a header decision is not a fact about
// the token anybody should find recorded there.
//
// `opts.header` is merged into the protected header, `signJwtAs()`'s option
// for the same reason: RFC 9068 section 2.1 gives a JWT access token
// `typ: "at+jwt"`, and `oauth2.js`'s `accessToken()` is the caller that asks
// for it (2026-09-13). The refresh token signed here names none and keeps
// `typ: "JWT"`. `alg` and `kid` stay `crypto.js`'s to set.
//
// `opts.algorithm` (#139) is the JWS algorithm, RS256 when absent: FAPI 1.0
// Advanced signs with PS256, and `oauth2.accessTokenSigningAlg` chooses any
// classical algorithm this realm holds a key for. The key comes from
// `ownSignerFor()`, never from the post-quantum list, because this function is
// synchronous and the one every issued token is counted through.
/**
 * Signs a token this service issues, RS256 by default, and records it: every
 * OAuth token goes through here.
 *
 * @param payload - the claims
 * @param context - facts the payload cannot say, such as the session and the
 * grant, for the token registry; never signed or sent
 * @param opts - `algorithm`, `header` merged into the protected header, and
 * `certificateHeader`, the use case whose setting decides `x5c` or `x5u`
 * @returns the compact JWS
 */
function signJwt(payload, context, opts) {
  log.debug("Entering signJwt(). typ=" + (payload.typ || '(none)'));
  const plan = signJwtPlan(payload, opts);
  // certificate-header: none — the header is the plan's, which
  // signJwtPlan() built from the caller's own certificateHeader.
  const signed = stsCrypto.signJws(payload, plan.key, plan.options);
  signJwtRecorded(payload, context, signed);
  log.debug("Leaving signJwt().");
  return signed;
}

/**
 * `signJwt()`, with an HSM key's signature made off the event loop
 * (`signJwtAsOffLoop()`'s note): the same plan and the same recording.
 *
 * @param payload - the claims
 * @param context - as `signJwt()`'s, for the token registry
 * @param opts - as `signJwt()`'s
 * @returns a promise of the compact JWS
 */
function signJwtOffLoop(payload, context, opts) {
  log.debug("Entering signJwtOffLoop(). typ=" + (payload.typ || '(none)'));
  let plan;
  try {
    plan = signJwtPlan(payload, opts);
  } catch (e) {
    log.debug("Caught in signJwtOffLoop(): " + ((e && e.message) || e));
    log.debug("Leaving signJwtOffLoop(). Refused.");
    return Promise.reject(e);
  }
  log.debug("Leaving signJwtOffLoop().");
  // certificate-header: none — the header is the plan's, which
  // signJwtPlan() built from the caller's own certificateHeader.
  return stsCrypto.signJwsOffLoop(payload, plan.key, plan.options)
    .then(function (signed) {
      signJwtRecorded(payload, context, signed);
      return signed;
    });
}

// `signJwt()` up to the signature: the refusal, the signer, the header, and
// the artifact logged before signing. Throws what `signJwt()` threw.
function signJwtPlan(payload, opts) {
  log.debug("Entering signJwtPlan().");
  const alg = String((opts && opts.algorithm) ||
                     signaturePolicy.defaultJoseAlg());
  // Held to the same answer as signJwtAs() since #1368: a signature this realm
  // publishes no key for helps nobody.
  const refused = signatureRefusal(alg, opts);
  if (refused) {
    log.debug("Leaving signJwtPlan(). Refused by the policy.");
    throw refused;
  }
  // The use case's signer-group key where the realm is in that model (#68),
  // else the per-algorithm key.
  // A pinned key first where the realm signs with one (#263).
  const signer = pinnedJoseSigner(alg, false) ||
                 groupSignerFor(opts && opts.certificateHeader, alg, false) ||
                 ownSignerFor(alg);
  const certificateHeaderMembers = withCertificateHeader(
    (opts && opts.header) || undefined,
    opts && opts.certificateHeader, alg, signer.kid);
  // `opts.kidDid` (#129): a request object whose Client Identifier is a DID
  // names its key as a DID URL — the DID, `#`, and the key id its did:web
  // document lists the key under (`vc_did.ts`).
  const kid = (opts && opts.kidDid) ? opts.kidDid + '#' + signer.kid :
    publishedKidFor(signer.kid);
  logArtifact('OAuth token (' + (payload.typ || 'unknown') + ')', 'before ' +
      'signing',
              { header: Object.assign({ alg: alg, kid: kid },
                                      certificateHeaderMembers || {}),
                payload: payload });
  log.debug("Leaving signJwtPlan().");
  return { key: signer.key,
           options: { algorithm: alg, keyid: kid,
                      header: certificateHeaderMembers } };
}

// `signJwt()` after the signature: the artifact logged, and the token
// handed to the recorder.
function signJwtRecorded(payload, context, signed) {
  log.debug("Entering signJwtRecorded().");
  logArtifact('OAuth token (' + (payload.typ || 'unknown') + ')', 'after ' +
      'signing', signed);
  // Every token this service issues passes through here, which is what makes
  // the admin console's count a count and not an estimate. Wrapped because a
  // throw in the statistics would otherwise fail the request that was issuing
  // the token — the tail wagging the dog.
  if (jwtRecorder) {
    try {
      jwtRecorder(payload, signed, context || null);
    } catch (e) {
      log.error(errorCodes.tag('STS-CORE-0027') +
                'the JWT recorder threw and was ignored; the token itself is ' +
                'unaffected: ' + e.message);
    }
  }
  log.debug("Leaving signJwtRecorded().");
}

// ---------------------------------------------------------------------------
// `signJwt()` ON LIBUV'S THREAD POOL (2026-10-21, #820, rcbj's decision). The
// same signer, the same header, the same recording; the signature is made by
// `stsCrypto.signJwsAsync()`, which for an RSA or curve algorithm is node's
// `crypto.sign()` with a callback — off the event loop. A refresh signed two
// or three RS256 tokens on it, each holding every other request on the
// worker. A caller that can wait uses this; `signJwt()` stays for the ones
// that cannot.
// ---------------------------------------------------------------------------
/**
 * Signs and records a token this service issues, as `signJwt()` does, with
 * the signature made off the event loop.
 *
 * @param payload - the claims
 * @param context - as `signJwt()`'s, for the token registry
 * @param opts - as `signJwt()`'s
 * @returns a promise of the compact JWS
 */
function signJwtAsync(payload, context, opts) {
  log.debug("Entering signJwtAsync(). typ=" + (payload.typ || '(none)'));
  const alg = String((opts && opts.algorithm) ||
                     signaturePolicy.defaultJoseAlg());
  // See signJwt().
  const refused = signatureRefusal(alg, opts);
  if (refused) {
    log.debug("Leaving signJwtAsync(). Refused by the policy.");
    return Promise.reject(refused);
  }
  // A POST-QUANTUM ALGORITHM IS SIGNED HERE TOO SINCE #657: the key comes
  // from `signingKeyForAsync()`, which makes the realm's post-quantum keys on
  // libuv's thread pool where they are not made yet and refuses one while
  // keys.postQuantumSigning is off (STS-KEYS-0158). Every other algorithm
  // keeps `ownSignerFor()`'s key, which `signJwt()` signs with, so the two
  // doors cannot pick different keys for it.
  const pq = stsCrypto.isPqJwsAlg(alg);
  const making = keySetInTheMaking();
  if (making) {
    log.debug("Leaving signJwtAsync(). The realm's keys come first.");
    return making.then(function () {
      // certificate-header: none — `opts` is the caller's, use case and all.
      return signJwtAsync(payload, context, opts);
    });
  }
  let found;
  if (pq) {
    found = signingKeyForAsync(alg, opts && opts.certificateHeader);
  } else {
    try {
      found = Promise.resolve(pinnedJoseSigner(alg, false) ||
               groupSignerFor(opts && opts.certificateHeader, alg, false) ||
               ownSignerFor(alg));
    } catch (e) {
      log.debug("Leaving signJwtAsync(). No signer.");
      return Promise.reject(e);
    }
  }
  log.debug("Leaving signJwtAsync().");
  return found.then(function (signer) {
    const certificateHeaderMembers = withCertificateHeader(
      (opts && opts.header) || undefined,
      opts && opts.certificateHeader, alg, signer.kid);
    const kid = (opts && opts.kidDid) ? opts.kidDid + '#' + signer.kid :
      publishedKidFor(signer.kid);
    logArtifact('OAuth token (' + (payload.typ || 'unknown') + ')', 'before ' +
        'signing',
                { header: Object.assign({ alg: alg, kid: kid },
                                        certificateHeaderMembers || {}),
                  payload: payload });
    return stsCrypto.signJwsAsync(payload, signer.key,
                                  { algorithm: alg, keyid: kid,
                                    header: certificateHeaderMembers });
  }).then(function (signed) {
    logArtifact('OAuth token (' + (payload.typ || 'unknown') + ')',
                'after signing', signed);
    if (jwtRecorder) {
      try {
        jwtRecorder(payload, signed, context || null);
      } catch (e) {
        log.error(errorCodes.tag('STS-CORE-0027') +
                  'the JWT recorder threw and was ignored; the token ' +
                  'itself is unaffected: ' + e.message);
      }
    }
    return signed;
  });
}

/**
 * Sends an OpenID4VCI error response: JSON `error` and `error_description`.
 *
 * @param res - the response
 * @param status - the HTTP status
 * @param error - the error code
 * @param description - the error description
 */
function vciError(res, status, error, description) {
  // error-code: none — the helper's trace line, not a call to it.
  log.debug("Entering vciError(). status=" + status + ", error=" + error);
  res.status(status).type('application/json').send(JSON.stringify({
    error: error, error_description: description
  }));
  // error-code: none — the helper's trace line, not a call to it.
  log.debug("Leaving vciError().");
}

// ---------------------------------------------------------------------------
// THE URL THIS SERVICE IS BEING REACHED AT, which is the thing every issuer,
// every endpoint in both discovery documents and every DID here is built from.
//
// It comes off the REQUEST rather than out of configuration, which is what
// makes one process answer correctly as http://localhost:8081 from a host run,
// as http://sts:8081 on a compose network and through a published port without
// being told which. That has been true since the beginning and none of it
// changes here.
//
// What is new is the reverse-proxy case RFC 9700 section 2.6 is about. When
// something terminates TLS in front of this service, the socket sees http and
// the last hop's host, while the CLIENT used https and a different name — so a
// document built from the socket publishes URLs no client can use, and an
// `iss` no client will accept. `X-Forwarded-Proto` and `X-Forwarded-Host` are
// how a proxy says what the client used.
//
// **They are believed only when `global.trustProxy` says a proxy is there.**
// With nothing in front, those are ordinary request headers and any caller can
// set them — so believing them would let a client choose what this service
// thinks its own issuer and endpoints are. The setting is the whole of the
// difference and it is read per request, so it can be turned on without a
// restart when somebody puts a proxy in.
//
// `forwardedFrom()` is shared with dpop.js's htu derivation, which used to make
// this decision differently — it honoured the headers unconditionally — so that
// two functions in one service disagreed about whether a forwarded header was
// believable. One function now, and one setting.
// ---------------------------------------------------------------------------
/**
 * Tells whether forwarded headers are believed (`global.trustProxy`), read per
 * request.
 *
 * @returns true when a proxy is trusted
 */
function trustProxy() {
  log.debug("Entering trustProxy().");
  log.debug("Leaving trustProxy().");
  return !!config.value('global.trustProxy');
}

// The scheme and host a request should be understood as having arrived at:
// the forwarded ones where a proxy is trusted, the socket's otherwise. A
// comma-separated list takes its FIRST value, which is the client-facing hop —
// each proxy appends, so the left-hand end is the one furthest from here.
/**
 * Returns the scheme and host a request should be understood as having arrived
 * at: the forwarded ones where a proxy is trusted and the peer is believed, the
 * socket's otherwise.
 *
 * @param req - the request
 * @returns `{ proto, host, forwarded }`
 */
function forwardedFrom(req) {
  log.debug("Entering forwardedFrom().");
  const socketProto = (req && req.protocol) || 'http';
  const socketHost = (req && req.get && req.get('host')) || ('localhost:' +
      PORT);
  // AND FROM A PEER THE DEPLOYMENT VOUCHES FOR (2026-09-14, #46): with
  // `global.trustedProxies` set, a caller that reached this node directly —
  // past the load balancer — is answered from the socket, whatever it sent.
  if (!trustProxy() || !clientAddress.forwardedBelieved(req)) {
    log.debug("Leaving forwardedFrom().");
    return { proto: socketProto, host: socketHost, forwarded: false };
  }
  const headers = (req && req.headers) || {};
  const proto = String(headers['x-forwarded-proto'] || socketProto)
    .split(',')[0].trim().toLowerCase() || socketProto;
  const host = String(headers['x-forwarded-host'] || socketHost)
    .split(',')[0].trim() || socketHost;
  log.debug("Leaving forwardedFrom().");
  return {
    proto: proto, host: host,
    forwarded: !!(headers['x-forwarded-proto'] || headers['x-forwarded-host'])
  };
}

// ---------------------------------------------------------------------------
// IT INCLUDES THE TRUST REALM'S PATH PREFIX, AND THAT ONE LINE IS WHY EIGHTY
// CALL SITES ARE REALM-AWARE WITHOUT HAVING BEEN EDITED.
//
// Every issuer identifier, every RFC 8414 and OpenID Provider metadata
// document, every SAML entityID and metadata URL, every credential issuer
// identifier, every did:web, every DPoP `htu` and every redirect this service
// builds is `baseUrlOf(req)` with a path glued to it. Returning
// `http://host:8081/realm/acme` here rather than `http://host:8081` makes all
// of them name the realm the request arrived in — which is exactly what makes
// two realms two authorization servers rather than one served twice.
//
// It is EMPTY in the default realm, so this is the same string it always was.
// ---------------------------------------------------------------------------
//
// **`global.publicBaseUrl` PINS IT.** Left empty — the default — the base is
// read off the request, which is what lets one process answer correctly under
// every name it is reached by. Set, it is the base whatever `Host` a request
// carried: a caller can then no longer choose what this service believes its
// own issuer, its callback addresses and its WebAuthn origin are, which is the
// property a deployed identity provider needs and a mock reached by three
// container names does not. The realm prefix is still appended.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// AND SINCE #472 (2026-10-07) IT IS THE BASE OF ONE HOSTED APPLICATION.
//
// An administrator maps each hosted application — the console, the API, the
// portal, the sign-in service, each protocol — to listeners, and advertises
// it on one (`common/listener_map.js`). A URL is built on the advertised
// listener of the application it is FOR: that listener's `publicBaseUrl`, or
// for the main port `global.publicBaseUrl` or the request's own address, as
// before. So:
//
//   * `pinnedBaseUrl(app)` — the pinned base of one application, or of `*`
//     (every application not named) when no application is given, which is
//     what #99's realm listener was: a realm with its own listener maps `*`
//     to it. The 19 callers without a request ask it.
//   * `baseUrlOf(req, app)` — `app` defaults to the application the REQUEST
//     belongs to, so the hundreds of call sites that build a URL of their own
//     application were not edited. One that builds a URL of ANOTHER
//     application — the authorization endpoint's sign-in screen, the portal's
//     authorization server — names it, or uses:
//   * `urlOf(req, path)` — the whole URL of a path, on the base of the
//     application that path belongs to.
//
// A service with no custom listener answers exactly what it did: every
// application is on `main`, advertised there.
// ---------------------------------------------------------------------------
/**
 * Returns the base URL that overrides every request's own for one hosted
 * application: its advertised listener's `publicBaseUrl` (#472), or
 * `global.publicBaseUrl`, without trailing slashes or the realm prefix.
 *
 * @param app - the application's id; omitted, every application not named
 *   in `listeners.applications` (`*`)
 * @returns the pinned base, or '' when none is set
 */
function pinnedBaseUrl(app) {
  log.debug("Entering pinnedBaseUrl(). " + (app || '*'));
  const own = listenerMap.advertisedBase(app || null);
  const raw = own || String(config.value('global.publicBaseUrl') || '').trim();
  log.debug("Leaving pinnedBaseUrl().");
  return raw ? raw.replace(/\/+$/, '') : '';
}

/**
 * Which hosted application a request is for: its path, without the realm
 * prefix, classified by `common/hosted_applications.js`.
 *
 * @param req - the request
 * @returns the application's id, or null for a path no application claims
 */
function applicationOf(req) {
  log.debug("Entering applicationOf().");
  const raw = String((req && (req.originalUrl || req.url)) || '/')
    .split('?')[0];
  const match = realms.matchPath(raw);
  const found = hostedApplications.classify(match ? match.rest : raw);
  log.debug("Leaving applicationOf(). " + found);
  return found === hostedApplications.EVERYWHERE ? null : found;
}

/**
 * Returns the base URL a request should be answered under, the trust realm's
 * path prefix included.
 *
 * The base is that of one hosted application (#472): the request's own,
 * unless another is named. Its advertised listener's `publicBaseUrl` pins it,
 * or `global.publicBaseUrl` where that is the main port; otherwise it is read
 * off the request, forwarded headers only where a proxy is trusted — on the
 * main port's port when the request arrived on another listener.
 *
 * @param req - the request
 * @param app - optional; the application the URL is for
 * @returns the base URL, without a trailing slash
 */
function baseUrlOf(req, app) {
  log.debug("Entering baseUrlOf().");
  const which = app === undefined ? applicationOf(req) : app;
  const pinned = pinnedBaseUrl(which);
  if (pinned) {
    const base = pinned + realms.currentPrefix();
    log.debug("Leaving baseUrlOf(). base=" + base + " (pinned, " +
              (which || '*') + ")");
    return base;
  }
  const from = forwardedFrom(req);
  let proto = from.proto;
  let host = from.host;
  // THE MAIN PORT IS ADVERTISED AND THE REQUEST CAME ON ANOTHER LISTENER:
  // its own Host names that listener, so the main port is this host name on
  // the main port's port and scheme. `global.publicBaseUrl` is the way to
  // say it outright, and the Listeners page recommends it.
  if (req && listenerMap.listenerOf(req) !== listenerMap.MAIN) {
    const name = String(host).replace(/:\d+$/, '');
    proto = config.value('global.https') === true ? 'https' : 'http';
    host = name + ':' + PORT;
  }
  const base = proto + '://' + host + realms.currentPrefix();
  log.debug("Leaving baseUrlOf(). base=" + base +
            (from.forwarded ? " (from forwarded headers; global.trustProxy " +
                              "is on)" : ""));
  return base;
}

// ---------------------------------------------------------------------------
// THIS SERVICE'S OWN AUDIENCES (2026-12-29).
//
// An assertion another party signed — an RFC 7523 or RFC 7522 grant (and the
// RFC 7522 Recipient), an RFC 8693 assertion, a client assertion at the token
// endpoint, PAR, introspection or revocation, a JWT-SVID — names the server it
// was minted for, and it is accepted only when that server is THIS service.
// Every list those checks build starts from `baseUrlOf(req)`, so each entry is
// passed through `ownAudiences()`, which keeps it only where its origin is one
// of this service's own:
//
//   * the origin of a pinned base — `global.publicBaseUrl`, a listener's
//     `publicBaseUrl`, `global.mtlsBaseUrl` — or of a pinned `oauth2.issuer`;
//     with a base pinned, `baseUrlOf()` answers it whatever the Host was;
//   * otherwise, where `mode.takesAnyRequestHostAsOwn()` (development), the
//     base the request arrived under, whatever its host — one process
//     answering under every container name it is reached by;
//   * otherwise (product) a host this service names itself by: the listener
//     certificate's `tls.hostnames` (a `*.` entry covering one label) and
//     `tls.ips` (compared canonically), and the host of each pinned base, on
//     one of this service's ports — the scheme's default port only where it
//     listens there or a trusted proxy named the host.
//
// And in every mode, where no base is pinned, the Host a request carried —
// or the X-Forwarded-Host a trusted proxy sent, which is what
// `forwardedFrom()` reads — is a bare host[:port], and the scheme
// (X-Forwarded-Proto there) http or https, or the door refuses
// (STS-OAUTH-1132): a path, a user part or a second authority in it would
// make the base a URL somewhere else under a name this service answers to,
// and an origin comparison cannot see that. A trailing dot is allowed and
// compared without it.
// HTTP/2's `:authority` arrives here as `host`, and `http2_express.ts` has
// already refused a request whose two disagree.
// ---------------------------------------------------------------------------

// A host name, an IPv4 address or a bracketed IPv6 address, and an optional
// port: nothing else. Underscores are allowed because a container name may
// carry one, and one trailing dot because a fully qualified name may end in
// it (`localhost.` is `localhost`, and is compared without it).
const BARE_HOST = /^(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$/;

// The default port of each scheme a base may have.
const DEFAULT_PORTS = { 'http:': '80', 'https:': '443' };

/**
 * Says what is wrong with the host a request is understood as having arrived
 * at — its Host, or the X-Forwarded-Host a trusted proxy sent — when it is not
 * a bare host[:port], or with its scheme when that is not http or https.
 *
 * @param req - the request
 * @returns a sentence, or '' when the host is bare
 */
function hostHeaderProblem(req) {
  log.debug("Entering hostHeaderProblem().");
  const from = forwardedFrom(req);
  const host = String(from.host || '');
  // The scheme a trusted proxy names goes in front of the host, so it is
  // held to the same rule: one of the two, and nothing after it.
  if (['http', 'https'].indexOf(String(from.proto || '')) < 0) {
    log.debug("Leaving hostHeaderProblem(). Not a scheme.");
    return 'The request\'s scheme (' +
      JSON.stringify(String(from.proto || '').slice(0, 20)) + ') is not ' +
      'http or https, so nothing built from it can name this service as ' +
      'an assertion\'s audience.';
  }
  if (BARE_HOST.test(host)) {
    log.debug("Leaving hostHeaderProblem(). Bare.");
    return '';
  }
  log.debug("Leaving hostHeaderProblem(). Not a bare host.");
  return 'The request\'s host (' + JSON.stringify(host.slice(0, 80)) + ') ' +
    'is not a bare host[:port], so nothing built from it can name this ' +
    'service as an assertion\'s audience.';
}

/**
 * The origins this service is pinned to: `global.publicBaseUrl`, every
 * listener's `publicBaseUrl`, `global.mtlsBaseUrl` and a pinned
 * `oauth2.issuer`, in the ambient realm.
 *
 * @returns the origins
 */
function pinnedOrigins() {
  log.debug("Entering pinnedOrigins().");
  const out = [];
  const add = function (value) {
    log.debug("Entering add().");
    let origin = '';
    try {
      origin = value ? new URL(String(value)).origin : '';
    } catch (e) {
      // A setting that is not a URL pins no origin.
      log.debug("Caught in add(): " + ((e && e.message) || e));
      origin = '';
    }
    if (origin && origin !== 'null' && out.indexOf(origin) < 0) {
      out.push(origin);
    }
    log.debug("Leaving add().");
  };
  add(config.value('global.publicBaseUrl'));
  add(config.value('global.mtlsBaseUrl'));
  add(config.value('oauth2.issuer'));
  listenerMap.ownOrigins().forEach(add);
  log.debug("Leaving pinnedOrigins(). " + out.length);
  return out;
}

/**
 * The form a host is compared in: lower case, without IPv6 brackets or a
 * trailing dot, and an IP address in its canonical spelling (an IPv6
 * address compressed, an IPv4 address dotted), as the URL parser writes a
 * URL's own host.
 *
 * @param name - a host name or address, as configured or as a URL holds it
 * @returns the comparable form, or '' for nothing
 */
function hostKey(name) {
  log.debug("Entering hostKey().");
  let out = String(name || '').trim().toLowerCase()
    .replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (out && out.indexOf('*') < 0) {
    try {
      out = new URL('http://' + (out.indexOf(':') >= 0 ? '[' + out + ']' :
        out) + '/').hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
    } catch (e) {
      // Not a host the URL parser reads: compared as it was written.
      log.debug("Caught in hostKey(): " + ((e && e.message) || e));
    }
  }
  log.debug("Leaving hostKey().");
  return out;
}

/**
 * Whether a configured name covers a host: the same name, or, for an entry
 * `*.example.org`, a host that is one more label in front of it — the rule a
 * TLS client applies to a certificate's wildcard (RFC 6125 section 6.4.3).
 *
 * @param entry - the configured name, in `hostKey()`'s form
 * @param host - the host, in `hostKey()`'s form
 * @returns true when it covers it
 */
function nameCovers(entry, host) {
  log.debug("Entering nameCovers().");
  let covers = entry === host;
  if (!covers && entry.indexOf('*.') === 0) {
    const suffix = entry.slice(1);
    const label = host.slice(0, host.length - suffix.length);
    covers = host.length > suffix.length && host.endsWith(suffix) &&
      label.indexOf('.') < 0;
  }
  log.debug("Leaving nameCovers(). " + covers);
  return covers;
}

/**
 * Whether a URL's host is one this service names itself by, on one of its
 * ports: a host `tls.hostnames` (a wildcard entry included) or `tls.ips`
 * covers, or the host of a pinned origin; on `global.port`, the port the
 * request arrived on or a listener's port. A URL with no port is on the
 * scheme's default port, which counts only where this service listens on
 * it, or where a trusted proxy named the host: the proxy is then the one
 * listening.
 *
 * @param req - the request, or null for a caller that has none
 * @param url - the parsed URL
 * @param pinned - the pinned origins
 * @returns true when it is one of this service's own names
 */
function namesThisService(req, url, pinned) {
  log.debug("Entering namesThisService().");
  const names = [].concat(config.value('tls.hostnames') || [],
                          config.value('tls.ips') || [])
    .map(hostKey).filter(Boolean);
  pinned.forEach(function (origin) {
    names.push(hostKey(new URL(origin).hostname));
  });
  const host = hostKey(url.hostname);
  if (!names.some(function (entry) {
    return nameCovers(entry, host);
  })) {
    log.debug("Leaving namesThisService(). Not one of its names.");
    return false;
  }
  const ports = [String(PORT)];
  const local = req && req.socket && req.socket.localPort;
  if (local) {
    ports.push(String(local));
  }
  listenerMap.allListeners().forEach(function (one) {
    if (one && one.port) {
      ports.push(String(one.port));
    }
  });
  const from = req ? forwardedFrom(req) : null;
  if (from && from.forwarded) {
    // The proxy's own port, from the same X-Forwarded-Host value the base
    // is built from (`forwardedFrom()` takes the first), and only where
    // that header holds ONE value. With several, a value further out may
    // be a caller's, so only this service's own ports count, and the
    // scheme's default port where that first value names none (a CDN in
    // front of a balancer). With no X-Forwarded-Host the forwarded host is
    // the socket's own Host.
    const sent = String(((req.headers || {})['x-forwarded-host']) || '');
    const hops = sent.split(',').map(function (one) {
      return one.trim();
    }).filter(Boolean);
    const named = /:([0-9]{1,5})$/.exec(String(from.host || ''));
    if (hops.length <= 1) {
      ports.push(named ? named[1] : '');
    } else if (!named) {
      ports.push('');
    }
  }
  const port = url.port || DEFAULT_PORTS[url.protocol] || '';
  const own = ports.indexOf(port) >= 0 ||
    (!url.port && ports.indexOf('') >= 0);
  log.debug("Leaving namesThisService(). " + own);
  return own;
}

/**
 * Keeps, of the audiences an assertion check would accept as naming this
 * service, those that are this service's own (see above), and refuses a
 * request whose host is not a bare host[:port] where the base is read off
 * the request. Where a base is pinned the request's host builds nothing,
 * so it is not asked.
 *
 * @param req - the request the assertion arrived on, or null for a caller
 *   that has none
 * @param candidates - the audiences, each built from the request's base or
 *   a pinned issuer
 * @returns `{ ok: true, audiences }`, or `{ ok: false, errorCode,
 *   description }`
 */
function ownAudiences(req, candidates) {
  log.debug("Entering ownAudiences().");
  // With no request (a caller holding only a base) nothing is read off a
  // Host here, and the caller holds its own base to its own shape.
  const pinnedBase = req ? pinnedBaseUrl(applicationOf(req)) : '';
  const problem = (!req || pinnedBase) ? '' : hostHeaderProblem(req);
  if (problem) {
    log.debug("Leaving ownAudiences(). The host is not bare.");
    return { ok: false, errorCode: 'STS-OAUTH-1132', description: problem };
  }
  const listed = [].concat(candidates || []).map(String).filter(Boolean);
  const anyHost = mode.takesAnyRequestHostAsOwn();
  const pinned = pinnedOrigins();
  const kept = listed.filter(function (one) {
    let url = null;
    try {
      url = new URL(one);
    } catch (e) {
      // Not a URL, so not an address of this service.
      log.debug("Caught in ownAudiences(): " + ((e && e.message) || e));
      return false;
    }
    if (pinned.indexOf(url.origin) >= 0 || anyHost) {
      return true;
    }
    return namesThisService(req, url, pinned);
  });
  log.debug("Leaving ownAudiences(). " + kept.length + " of " +
            listed.length);
  return { ok: true, audiences: kept };
}

/**
 * A base URL moved to where one hosted application is advertised (#472), for
 * a caller that holds a base and no request — an issuer computed from the
 * base of the request that happened to ask. Unchanged where the application
 * is advertised on the main port.
 *
 * @param base - a base URL, the realm prefix included
 * @param app - the application the URL is for
 * @returns the base it is advertised on, the realm prefix included
 */
function rebaseTo(base, app) {
  log.debug("Entering rebaseTo(). " + app);
  if (listenerMap.isTrivial()) {
    log.debug("Leaving rebaseTo(). No custom listener.");
    return base;
  }
  const own = listenerMap.advertisedBase(app);
  if (own) {
    log.debug("Leaving rebaseTo(). On its listener.");
    return own + realms.currentPrefix();
  }
  // ADVERTISED ON THE MAIN PORT, AND THE BASE IS A CUSTOM LISTENER'S: the
  // main port's pinned base, or that host name on the main port.
  let origin = '';
  let host = '';
  try {
    const parsed = new URL(String(base || ''));
    origin = parsed.origin;
    host = parsed.hostname;
  } catch (e) {
    log.debug("Caught in rebaseTo(): " + ((e && e.message) || e));
    log.debug("Leaving rebaseTo(). Not a URL.");
    return base;
  }
  const custom = listenerMap.ownOrigins().indexOf(origin) >= 0;
  if (!custom) {
    log.debug("Leaving rebaseTo(). Already the main port's.");
    return base;
  }
  const main = String(config.value('global.publicBaseUrl') || '').trim()
    .replace(/\/+$/, '') ||
    (config.value('global.https') === true ? 'https' : 'http') + '://' +
    hostForUrl(host) + ':' + PORT;
  log.debug("Leaving rebaseTo(). The main port.");
  return main + String(base).slice(origin.length);
}

/**
 * The absolute URL of a path, on the base of the hosted application the path
 * belongs to (#472) — for a URL one application builds of another's.
 *
 * @param req - the request, or null outside one
 * @param path - a root-relative path, without the realm prefix
 * @returns the URL, the realm prefix included
 */
function urlOf(req, path) {
  log.debug("Entering urlOf(). " + path);
  const found = hostedApplications.classify(String(path || '/'));
  const app = found === hostedApplications.EVERYWHERE ? null : found;
  const base = req ? baseUrlOf(req, app)
                   : pinnedBaseUrl(app) + realms.currentPrefix();
  log.debug("Leaving urlOf().");
  return base + String(path || '');
}

/**
 * The absolute URL of a fixed path on the pinned public issuer (#1342).
 * `Host`, `X-Forwarded-Host`, a request parameter and any URL stored on a
 * handoff row are not inputs. The pin is the `publicBaseUrl` of the
 * listener the path's application is advertised on (#2478), else
 * `global.publicBaseUrl`, else `oauth2.issuer`. Empty when none is a URL,
 * so a caller fails closed rather than building a Location from the
 * request.
 *
 * @param path - a root-relative path, a query included when there is one,
 *   without the realm prefix
 * @param fragment - a server-minted fragment without the leading '#', or ''
 * @returns the URL, the realm prefix included, or '' when nothing is pinned
 */
function pinnedPublicUrl(path, fragment) {
  log.debug("Entering pinnedPublicUrl().");
  // THE LISTENER THE PATH'S APPLICATION IS ADVERTISED ON FIRST (#2478), as
  // `pinnedBaseUrl()` has it for every other URL this service builds
  // (#472): a sign-in screen moved to a custom listener is answered THERE,
  // so a redirect to the main port's pin would land the browser on a name
  // whose cookie is not the screen's. A listener's `publicBaseUrl` is an
  // operator's setting, not a request's, so it is a pin like the other
  // two; one that is not a URL is passed over rather than trusted.
  const pathOnly = String(path || '/').split(/[?#]/)[0] || '/';
  const found = hostedApplications.classify(pathOnly);
  let listenerBase = '';
  try {
    listenerBase = String(listenerMap.advertisedBase(
      found === hostedApplications.EVERYWHERE ? null : found) || '').trim();
  } catch (e) {
    // A map that cannot be read is no listener; the global pins follow.
    log.debug("Caught in pinnedPublicUrl(): " + ((e && e.message) || e));
    listenerBase = '';
  }
  let origin = '';
  if (listenerBase) {
    try {
      origin = new URL(listenerBase).origin;
    } catch (e) {
      log.debug("Caught in pinnedPublicUrl(): " + ((e && e.message) || e));
      origin = '';
    }
    if (origin === 'null') {
      origin = '';
    }
  }
  const pub = origin ? '' : String(config.value('global.publicBaseUrl') ||
                                   '').trim().replace(/\/+$/, '');
  if (pub) {
    try {
      origin = new URL(pub).origin;
    } catch (e) {
      // A pin that is not a URL is not a Location. The write rule refuses
      // storing the mutual-TLS base beside one; a value already in force
      // still must not be replaced by the request's Host.
      log.debug("Caught in pinnedPublicUrl(): " + ((e && e.message) || e));
      origin = '';
    }
  }
  if (!origin) {
    const issuer = String(config.value('oauth2.issuer') || '').trim();
    if (issuer) {
      try {
        origin = new URL(issuer).origin;
      } catch (e) {
        log.debug("Caught in pinnedPublicUrl(): " +
                  ((e && e.message) || e));
        origin = '';
      }
    }
  }
  if (!origin) {
    log.debug("Leaving pinnedPublicUrl(). Nothing pinned.");
    return '';
  }
  const frag = fragment ? '#' + String(fragment) : '';
  log.debug("Leaving pinnedPublicUrl().");
  return origin + realms.currentPrefix() + String(path || '') + frag;
}

// ---------------------------------------------------------------------------
// THE ADDRESS A LISTENER BINDS, AND THE ADDRESS THIS PROCESS DIALS ITSELF ON.
//
// Every socket family here used to bind the literal `0.0.0.0` whatever
// `global.host` said, so `STS_HOST=127.0.0.1` confined the HTTP port and left
// the KDC and both LDAP ports open on every interface — a setting
// that did half of what it claims is worse than none. `listenHost()` is what
// they bind now.
//
// `loopbackHost()` is its other half: the three places this service makes a
// request to ITSELF (the OpenID Connect back channel, the Shared Signals push
// to its own receivers) dialled `127.0.0.1` literally, which reaches nothing
// when the listener is bound to one interface address or to IPv6 only. A
// wildcard bind is reachable on loopback, so it answers loopback in the
// wildcard's own family; a specific address is dialled as itself.
// ---------------------------------------------------------------------------
/**
 * Returns the address every listener binds (`global.host`).
 *
 * @returns the address; `0.0.0.0` when unset
 */
function listenHost() {
  log.debug("Entering listenHost().");
  log.debug("Leaving listenHost().");
  return String(config.value('global.host') || '0.0.0.0');
}

/**
 * Returns the address this process dials itself on: loopback in the wildcard's
 * family for a wildcard bind, the bound address otherwise.
 *
 * @returns the address, without IPv6 brackets
 */
function loopbackHost() {
  log.debug("Entering loopbackHost().");
  const host = listenHost();
  if (host === '0.0.0.0' || host === '') {
    log.debug("Leaving loopbackHost().");
    return '127.0.0.1';
  }
  if (host === '::' || host === '[::]') {
    log.debug("Leaving loopbackHost().");
    return '::1';
  }
  log.debug("Leaving loopbackHost().");
  return host.replace(/^\[|\]$/g, '');
}

// A host as it goes into a URL: an IPv6 literal needs its brackets there and
// nowhere else.
/**
 * Brackets an IPv6 literal for use in a URL.
 *
 * @param host - the host
 * @returns the host as it goes into a URL
 */
function hostForUrl(host) {
  log.debug("Entering hostForUrl().");
  const h = String(host);
  log.debug("Leaving hostForUrl().");
  return h.indexOf(':') >= 0 && h[0] !== '[' ? '[' + h + ']' : h;
}


// Where the wallet lives, as a URL the BROWSER can use. Shared because the
// Credential Offer pages and the OID4VP request pages both hand the End-User
// back to it (oid4vp.walletUrl falls back to this one).
//
// A FUNCTION rather than the constant it used to be, and that is the shape
// every runtime-settable value takes here: a constant is read once at require
// time, so /admin/config could change the setting and every caller would go
// on using what it captured at startup.
/**
 * Returns where the wallet lives, as a URL the browser can use
 * (`oid4vci.walletUrl`).
 *
 * @returns the URL
 */
function walletBaseUrl() {
  log.debug("Entering walletBaseUrl().");
  log.debug("Leaving walletBaseUrl().");
  return config.value('oid4vci.walletUrl');
}

// Whoever signs in at the login screen, as the identity every token then
// describes.
//
// **IN DEVELOPMENT MODE IT IS A PERSONA AND SAYS SO**: a family name of `Mock`,
// an address at `sts.example` and `email_verified: true`, none of which is
// true of anybody — which is what a client exercising claim handling wants from
// a server that asks nobody for anything.
//
// **IN PRODUCT MODE IT INVENTS NOTHING** (`mode.inventsClaimValues()`). A
// relying party that links accounts on `email` because `email_verified` said so
// would be linking on a fact this service made up, and that is not a fidelity
// problem but an account-takeover one. So the persona fields are OMITTED here
// and the issuance sites fill them from the person's own directory entry,
// through the same claim-attribute resolver every other directory attribute
// reaches a token by. What stays is what this function genuinely knows: the
// name that authenticated, and the subject derived from it.
/**
 * Builds the claims this service knows about a person: the subject from the
 * directory and the username.
 *
 * In development mode it adds a persona (name, email, `email_verified`); in
 * product mode it invents nothing.
 *
 * @param username - the person; `mock-user` when absent
 * @returns the claims
 */
function userFor(username) {
  log.debug("Entering userFor(). username=" + username);
  const typed = String(username || 'mock-user');
  const sub = subjectForName(typed);
  // Once the directory holds the person, every protocol that reads the
  // session username sees the canonical uid, not the alias they typed
  // (#644). A name the directory does not hold keeps the typed string, so
  // a development sign-in of nobody still describes that name.
  const filed = sub ? nameForSubject(sub) : '';
  const name = filed || typed;
  const user = {
    // FROM THE DIRECTORY (2026-09-14), and '' where it holds nobody — see the
    // subject resolver above. Callers that ISSUE something to a person make
    // sure the entry exists first (`authn.startSession()`, the token grants),
    // so an empty value here is a preview, a lookup of somebody who is not
    // there, or a process with no directory.
    sub: sub,
    username: name,
    preferred_username: name
  };
  if (mode.inventsClaimValues()) {
    user.name = name + ' (mock)';
    user.given_name = name;
    user.family_name = 'Mock';
    user.email = realms.inventedMailOf(name);
    user.email_verified = true;
  }
  log.debug("Leaving userFor(). sub=" + user.sub);
  return user;
}

// ---------------------------------------------------------------------------
// THE ONE SPELLING OF A CERTIFICATE SUBJECT.
//
// Here rather than in `tls/tls_server.js`, where it was written, because FOUR
// callers now need the same string and two of them cannot reach that module.
// `scim_auth.js` and `spiffe_auth.js` require it directly and always could;
// `spiffe_ca.js` cannot, and the reason is rule 3e's test rather than a
// preference — `admin-ui/admin.ts` requires `spiffe_ca.js`, and `server.js`
// requires `admin.js` at 18 and `tls_server.js` at 20, so a require from that
// module would pull every `/tls*` route into the express router ahead of the
// console's and `GET /admin/sts-metadata` walks that router. A leaf in
// `helpers.js` moves no route and closes no cycle, which is what a shared
// spelling has to be.
//
// WHY THIS FORM AT ALL, and why it is not what a report shows. Node hands a
// subject back most-significant-first (`C=US, O=Example, CN=alice`) and
// `openssl x509 -subject` prints it that way too. A DN as LDAP and every RFC
// 4514 document writes it is the REVERSE — leaf first,
// `CN=alice,O=Example,C=US` — with no spaces after the commas, and THAT is the
// form this service files an identity under and the directory builds an entry
// from. One form used for both would be wrong in whichever direction it was
// wrong: a report that disagreed with openssl, or a DN nothing in LDAP would
// accept.
//
// TWO SPELLINGS OF ONE DN IS TWO PEOPLE ON /admin/users, which is the whole
// reason this is one function. A verified TLS client certificate, a client
// certificate at the SCIM endpoints, an X509-SVID at the SPIRE Server API and
// an X509-SVID this service has just MINTED all produce a subject, and any two
// of them that render it differently put two objects in the directory for one
// identity.
//
// IT TAKES BOTH SHAPES NODE PRODUCES, because node has two and this service
// meets both. `tls.TLSSocket#getPeerCertificate()` gives an OBJECT keyed by
// attribute type, with repeated types collapsed into an array (`OU=A,OU=B`
// arrives as `OU: ['A','B']`, and those are separate RDNs rather than one
// multi-valued RDN, so each becomes its own component here).
// `crypto.X509Certificate#subject` gives a STRING with one `type=value` per
// LINE, in the same most-significant-first order — which is what
// `spiffe_ca.js` has, because it reads back the certificate it just issued
// rather than one that arrived on a socket. Anything else is returned as it
// stands.
//
// Values are ESCAPED. A comma inside `O=Example\, Ltd` that went through
// unescaped would turn one RDN into two and name an object that does not exist.
// ---------------------------------------------------------------------------
/**
 * Escapes an attribute value for an RFC 4514 DN.
 *
 * @param value - the value
 * @returns the escaped value
 */
function escapeRdnValue(value) {
  log.debug("Entering escapeRdnValue().");
  const text = String(value == null ? '' : value);
  // RFC 4514 section 2.4: these are escaped anywhere, '#' only leading, and a
  // space only when it leads or trails.
  let out = text.replace(/([\\,+"<>;=])/g, '\\$1');
  if (out.indexOf('#') === 0) out = '\\' + out;
  out = out.replace(/^ /, '\\ ').replace(/ $/, '\\ ');
  log.debug("Leaving escapeRdnValue().");
  return out;
}

/**
 * Renders a certificate subject as an RFC 4514 DN string, least significant RDN
 * first and values escaped, so two spellings of one DN cannot become two
 * entries.
 *
 * @param dn - node's object form (`getPeerCertificate()`) or line-per-RDN
 * string form (`X509Certificate#subject`); a one-line string is returned as it
 * stands
 * @returns the DN
 */
function dnRfc4514(dn) {
  log.debug("Entering dnRfc4514().");
  if (!dn) {
    log.debug("Leaving dnRfc4514().");
    return '';
  }
  // crypto.X509Certificate's shape: one `type=value` per line. Split rather
  // than parsed, because node has already done the parsing — a value that
  // itself contains a newline is not representable in that output and so
  // cannot arrive here.
  if (typeof dn === 'string') {
    if (dn.indexOf('\n') < 0) {
      // A single-component subject, or something already in one line. Returned
      // as it stands rather than guessed at: a caller that already holds an
      // RFC 4514 string must get it back unchanged.
      log.debug("Leaving dnRfc4514().");
      return dn.trim();
    }
    log.debug("Leaving dnRfc4514().");
    return dn.split('\n').map(function (line) {
      const text = String(line).trim();
      const eq = text.indexOf('=');
      if (eq < 0) {
        return '';
      }
      return text.slice(0, eq) + '=' + escapeRdnValue(text.slice(eq + 1));
    }).filter(function (part) {
      return part !== '';
    }).reverse().join(',');
  }
  if (typeof dn !== 'object') {
    log.debug("Leaving dnRfc4514().");
    return String(dn);
  }
  const parts = [];
  Object.keys(dn).forEach(function (key) {
    const value = dn[key];
    (Array.isArray(value) ? value : [value]).forEach(function (one) {
      parts.push(key + '=' + escapeRdnValue(one));
    });
  });
  log.debug("Leaving dnRfc4514().");
  return parts.reverse().join(',');
}

// ---------------------------------------------------------------------------
// A SMALL COUNT AS THE WORD FOR IT, for the refusal sentences that name what
// they know: "Unknown action \"x\". The seven are: …".
//
// It exists because those sentences used to carry the number as prose beside a
// list built from a table, and the two parted company exactly where it hurts —
// `applicationsAction()` said "The six are" over seven actions after
// `refresh-metadata` was added, and `createApplication()` said "The eight are"
// over nine kinds after `kerberos-service` was. Neither is cosmetic: the parent
// project's tests/admin_api.js READS the first of those sentences to check that
// every console action has an /admin-api operation, so a list short by one
// turns that check off for the missing one.
//
// Beyond fifteen it hands back the digits, because "twenty-three" reads worse
// than "23" in a sentence somebody is scanning for a name.
// ---------------------------------------------------------------------------
const NUMBER_WORDS = ['zero', 'one', 'two', 'three', 'four', 'five', 'six',
                      'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve',
                      'thirteen', 'fourteen', 'fifteen'];

/**
 * Spells a small count as a word, for refusal sentences.
 *
 * @param count - the count
 * @returns the word for 0 to 15, the digits otherwise
 */
function numberWord(count) {
  log.debug("Entering numberWord().");
  const n = Number(count);
  if (!Number.isInteger(n) || n < 0 || n >= NUMBER_WORDS.length) {
    log.debug("Leaving numberWord().");
    return String(count);
  }
  log.debug("Leaving numberWord().");
  return NUMBER_WORDS[n];
}

// ---------------------------------------------------------------------------
// A RESPONSE OBJECT THAT RECORDS INSTEAD OF WRITING.
//
// It exists so that a handler which ANSWERS a request itself can be called by
// something that needs its VERDICT rather than its reply. There is exactly one
// such handler here and it is the reason this is shared:
// `dpop.presentedAccessToken()` is the single access-token check the protected
// endpoints in this service share — it carries the RFC 9449 proof and the
// 401/DPoP-Nonce handshake, the RFC 8705 certificate binding, the RFC 9700
// refusal of a token in a query string and the RFC 8707 audience check — and
// it writes an OAuth `{error, error_description}` body. A caller that owes its
// client a DIFFERENT error shape (SCIM's RFC 7644 section 3.12 Error object, or
// the Shared Signals Framework's `{err, description}`) hands it one of these
// and translates what it would have said.
//
// **THE HEADERS IT SET ARE KEPT VERBATIM AND THAT IS THE PART THAT MATTERS
// MOST.** DPoP-Nonce and the `use_dpop_nonce` challenge are how a client learns
// to retry, and dropping them leaves a conforming client unable to proceed with
// no error to point at.
//
// It was written inside `scim/scim_auth.ts` and moved here on 2026-08-31 when
// `ssf/ssf_auth.ts` became the second caller. A second copy of this would be a
// second thing to update, and it would be a version behind within a release —
// which is the argument that file already made about not writing a second
// access-token check.
// ---------------------------------------------------------------------------
/**
 * Makes a response object that records what a handler said instead of writing
 * it, headers kept verbatim, so a caller owing a different error shape can
 * translate the verdict.
 *
 * @returns `{ res, captured }`: the response object, and what it recorded as
 * `status`, `headers` and `body`
 */
function capturingResponse() {
  log.debug("Entering capturingResponse().");
  const captured = { status: 0, headers: {}, body: '' };
  const res = {
    set: function (name, value) {
      log.debug("Entering set().");
      captured.headers[name] = value;
      log.debug("Leaving set().");
      return res;
    },
    setHeader: function (name, value) {
      log.debug("Entering setHeader().");
      captured.headers[name] = value;
      log.debug("Leaving setHeader().");
      return res;
    },
    status: function (code) {
      log.debug("Entering status().");
      captured.status = code;
      log.debug("Leaving status().");
      return res;
    },
    type: function () {
      log.debug("Entering type().");
      log.debug("Leaving type().");
      return res;
    },
    send: function (body) {
      log.debug("Entering send().");
      captured.body = String(body === undefined ? '' : body);
      log.debug("Leaving send().");
      return res;
    },
    json: function (body) {
      log.debug("Entering json().");
      captured.body = JSON.stringify(body);
      log.debug("Leaving json().");
      return res;
    },
    end: function (body) {
      log.debug("Entering end().");
      captured.body = String(body === undefined ? '' : body);
      log.debug("Leaving end().");
      return res;
    }
  };
  log.debug("Leaving capturingResponse().");
  return { res: res, captured: captured };
}

// What the captured reply was trying to say, as one sentence. The body is
// whatever the handler wrote; today that is always JSON, and a change there
// must not turn a 401 into an exception here — so the raw text is a better
// answer than nothing.
/**
 * Reads what a captured reply was trying to say, as one sentence.
 *
 * @param captured - what `capturingResponse()` recorded
 * @returns its `error_description` or `error`, or the raw body when it is not
 * JSON
 */
function capturedDescription(captured) {
  log.debug("Entering capturedDescription().");
  try {
    const parsed = JSON.parse((captured && captured.body) || '{}');
    log.debug("Leaving capturedDescription(). JSON.");
    return String(parsed.error_description || parsed.error || '').trim();
  } catch (e) {
    log.debug("Caught in capturedDescription(): " + ((e && e.message) || e));
    log.debug("Leaving capturedDescription(). Not JSON.");
    return String((captured && captured.body) || '').trim();
  }
}

/**
 * The shared helpers every protocol module uses: the realm's signing keys and
 * their generations, JWT signing, the logger, request and URL helpers, subjects
 * and small XML and DN utilities.
 *
 * @namespace
 */
module.exports = {
  inParallel: inParallel,
  // THE KEY GENERATIONS (2026-09-22, #42): the one lookup every "is this ours"
  // check asks, the RSA keys that may decrypt, and the three acts a rotation
  // is made of — see the KEY GENERATIONS block.
  signingUnitsOf: signingUnitsOf,
  // Pinned signers (#263).
  pinnedSignersOf: pinnedSignersOf,
  pinnedPublishedJwks: pinnedPublishedJwks,
  x5cOf: x5cOf,
  x509DataXml: x509DataXml,
  xmlSignerKeyInfo: xmlSignerKeyInfo,
  pinnedJoseSigner: pinnedJoseSigner,
  joseSlotForAlg: joseSlotForAlg,
  standbyOf: standbyOf,
  realmKeyId: realmKeyId,
  ownRsaCertificates: ownRsaCertificates,
  ownCandidatesFor: ownCandidatesFor,
  isTransactionToken: isTransactionToken,
  TRANSACTION_TOKEN_TYPE: TRANSACTION_TOKEN_TYPE,
  verifyOwnJws: verifyOwnJws,
  verifyOwnCompactJws: verifyOwnCompactJws,
  verifyOwnXml: verifyOwnXml,
  holdsSigningKey: holdsSigningKey,
  ownRsaDecryptionKeys: ownRsaDecryptionKeys,
  decryptOwnElement: decryptOwnElement,
  keysInHsm: keysInHsm,
  decryptOwnElementOffLoop: decryptOwnElementOffLoop,
  allVerificationKeys: allVerificationKeys,
  allVerificationKeysAsync: allVerificationKeysAsync,
  xmlKeyFor: xmlKeyFor,
  ensureNextGenerations: ensureNextGenerations,
  replaceNextGenerations: replaceNextGenerations,
  dropNextGenerations: dropNextGenerations,
  // A realm's signing keys in the HSM (#1955 P8): which are, and which not.
  hsmKeyReport: hsmKeyReport,
  promoteGenerations: promoteGenerations,
  // One rotation, one generation (#2781).
  rotateKeySet: rotateKeySet,
  retireExpiredGenerations: retireExpiredGenerations,
  endRetiredGrace: endRetiredGrace,
  keySetIfMade: keySetIfMade,
  signingKeyFor: signingKeyFor,
  signingKeyForAsync: signingKeyForAsync,
  allSigningKeys: allSigningKeys,
  allSigningKeysAsync: allSigningKeysAsync,
  curveSigningKeys: curveSigningKeys,
  signJwtAs: signJwtAs,
  signJwtAsOffLoop: signJwtAsOffLoop,
  signJwtAsAsync: signJwtAsAsync,
  certificateHeaderFor: certificateHeaderFor,
  certificateHeaderForAsync: certificateHeaderForAsync,
  publishedKidFor: publishedKidFor,
  kidNamesKey: kidNamesKey,
  warmPqKeys: warmPqKeys,
  warmSignerGroups: warmSignerGroups,
  signerGroupsForAsync: signerGroupsForAsync,
  groupSignerFor: groupSignerFor,
  groupJwkEntries: groupJwkEntries,
  groupPublishedJwks: groupPublishedJwks,
  credentialSignerForAsync: credentialSignerForAsync,
  credentialPublishedJwks: credentialPublishedJwks,
  credentialVerificationKeys: credentialVerificationKeys,
  xmlSignatureChoice: xmlSignatureChoice,
  xmlCompositeKeyFor: xmlCompositeKeyFor,
  certifyXmlCompositeKey: certifyXmlCompositeKey,
  ownXmlSigningCertificates: ownXmlSigningCertificates,
  ownXmlEncryptionCertificates: ownXmlEncryptionCertificates,
  // For tests/signer_groups.js (#68): a token's header, and the public JWK
  // of one of this realm's keys by kid. Neither is a private key.
  peekJoseHeader: peekJoseHeader,
  publicJwkOfKid: publicJwkOfKid,
  prepareKeySet: prepareKeySet,
  prepareKeySets: prepareKeySets,
  runInPreparedRealm: runInPreparedRealm,
  log: log,
  logArtifact: logArtifact,
  headersOf: headersOf,
  bodyOf: bodyOf,
  PORT: PORT,
  HOST: HOST,
  STS: STS,
  resetStsKeys: resetStsKeys,
  xmlEscape: xmlEscape,
  genId: genId,
  firstByLocal: firstByLocal,
  textByLocal: textByLocal,
  iso: iso,
  baseUrlOf: baseUrlOf,
  pinnedBaseUrl: pinnedBaseUrl,
  ownAudiences: ownAudiences,
  hostHeaderProblem: hostHeaderProblem,
  applicationOf: applicationOf,
  urlOf: urlOf,
  pinnedPublicUrl: pinnedPublicUrl,
  rebaseTo: rebaseTo,
  // The sign-on session's cookie Domain (#472, `authn.cookieDomain`), as a
  // Set-Cookie attribute: `common/listener_map.js`'s.
  cookieDomainAttribute: listenerMap.cookieDomainAttribute,
  listenHost: listenHost,
  loopbackHost: loopbackHost,
  hostForUrl: hostForUrl,
  forwardedFrom: forwardedFrom,
  trustProxy: trustProxy,
  b64u: b64u,
  b64uDecode: b64uDecode,
  jsonFromB64u: jsonFromB64u,
  nowSec: nowSec,
  randomId: randomId,
  bbsKeyPair: bbsKeyPair,
  // A Federation Entity Key (#132), for `oidfed/federation_keys.ts`.
  makeFederationKey: makeFederationKey,
  FEDERATION_KEY_ALGS: FEDERATION_KEY_ALGS,
  bbsGenerations: bbsGenerations,
  bbsKidOf: bbsKidOf,
  BBS_UNIT: BBS_UNIT,
  walletBaseUrl: walletBaseUrl,
  parseBody: parseBody,
  multipartParts: multipartParts,
  // The repeated-parameter reader beside it. See its header for why parseBody()
  // is not the place.
  bodyValues: bodyValues,
  oauthError: oauthError,
  vciError: vciError,
  signJwt: signJwt,
  signJwtOffLoop: signJwtOffLoop,
  signJwtAsync: signJwtAsync,
  ownPublicJwkFor: ownPublicJwkFor,
  ownPublicJwkForAsync: ownPublicJwkForAsync,
  ownPublicKeyFor: ownPublicKeyFor,
  setJwtRecorder: setJwtRecorder,
  userFor: userFor,
  setSubjectResolver: setSubjectResolver,
  hasSubjectResolver: hasSubjectResolver,
  subjectForName: subjectForName,
  personIsEstablished: personIsEstablished,
  subjectForNameOrThrow: subjectForNameOrThrow,
  nameForSubjectOrThrow: nameForSubjectOrThrow,
  personKeyOf: personKeyOf,
  principalNameOf: principalNameOf,
  signInNameOf: signInNameOf,
  nameForSubject: nameForSubject,
  subjectIsGone: subjectIsGone,
  warmPeopleAsync: warmPeopleAsync,
  namesForSubjects: namesForSubjects,
  namesForSubjectsAsync: namesForSubjectsAsync,
  namesFellBack: namesFellBack,
  subjectsForNamesAsync: subjectsForNamesAsync,
  LEGACY_SUBJECT_PREFIX: LEGACY_SUBJECT_PREFIX,
  hasScope: hasScope,
  escapeRdnValue: escapeRdnValue,
  dnRfc4514: dnRfc4514,
  // The whole key set of ONE named realm, for the two callers that need a
  // realm's key while not in that realm: the console's realm list, which shows
  // each realm's kid, and the logout that has to know whose token it is looking
  // at. Everything else reads `STS` and gets the ambient realm's, which is what
  // it wanted.
  stsKeysFor: stsKeysFor,
  // The OpenID4VCI credential request-encryption key, which is a member of the
  // realm's key set since 2026-09-12 — see makeRequestEncryptionKey(). The
  // JWK builder is exported for `keystore.js`'s readers and the tests, so that
  // a key read back from a blob publishes exactly what a generated one does.
  requestEncryptionKeyFor: requestEncryptionKeyFor,
  refreshTokenKeysFor: refreshTokenKeysFor,
  rotateRefreshTokenKeys: rotateRefreshTokenKeys,
  retiredRefreshTokenKeysFor: retiredRefreshTokenKeysFor,
  // The request-decryption keys on a schedule (#2220).
  ENCRYPTION_KEY_KINDS: ENCRYPTION_KEY_KINDS,
  encryptionKeysHeld: encryptionKeysHeld,
  rotateEncryptionKeys: rotateEncryptionKeys,
  retiredEncryptionKeysFor: retiredEncryptionKeysFor,
  // The curve keys' table, for the credential signers' rotation (#2220).
  CURVE_KEY_SPECS: CURVE_KEY_SPECS,
  requestObjectKeysFor: requestObjectKeysFor,
  kemEncryptionKeysFor: kemEncryptionKeysFor,
  kemDecryptionKeyFor: kemDecryptionKeyFor,
  kemAlgsConfigured: kemAlgsConfigured,
  decryptableJweAlgs: decryptableJweAlgs,
  offeredJweAlgs: offeredJweAlgs,
  offeredJwsAlgs: offeredJwsAlgs,
  withoutPqSigningAlgs: withoutPqSigningAlgs,
  withoutPqSigningKeys: withoutPqSigningKeys,
  eddsaSigningOn: eddsaSigningOn,
  isEddsaJwsAlg: isEddsaJwsAlg,
  signableJwsAlgs: signableJwsAlgs,
  withoutEddsaSigningAlgs: withoutEddsaSigningAlgs,
  withoutEddsaSigningKeys: withoutEddsaSigningKeys,
  signingAlgAllowlist: signingAlgAllowlist,
  signingAlgListed: signingAlgListed,
  usableSigningAlg: usableSigningAlg,
  idTokenDefaultAlg: idTokenDefaultAlg,
  kidOf: kidOf,
  groupKidOf: groupKidOf,
  pqKeyFrom: pqKeyFrom,
  // One key of the published post-quantum set, in the token where it offers
  // the algorithm (#2220) — for the test that plays a token.
  pqPairFor: pqPairFor,
  pqPairForAsync: pqPairForAsync,
  curveKeyFrom: curveKeyFrom,
  listedSigningAlgs: listedSigningAlgs,
  withoutUnlistedSigningAlgs: withoutUnlistedSigningAlgs,
  narrowSigningAlgs: narrowSigningAlgs,
  publishedSigningAlgs: publishedSigningAlgs,
  webauthnAlgorithmsOffered: webauthnAlgorithmsOffered,
  withoutUnlistedSigningKeys: withoutUnlistedSigningKeys,
  browserDeviceKeysFor: browserDeviceKeysFor,
  vcApiKeysFor: vcApiKeysFor,
  vcApiKeyFor: vcApiKeyFor,
  vcApiCompositeKeyFor: vcApiCompositeKeyFor,
  VC_API_COMPOSITES: VC_API_COMPOSITES,
  browserDeviceSigner: browserDeviceSigner,
  browserDeviceVerifiers: browserDeviceVerifiers,
  makeRefreshTokenEncryptionKeys: makeRefreshTokenEncryptionKeys,
  makeRefreshTokenEncryptionKeysAsync: makeRefreshTokenEncryptionKeysAsync,
  requestEncryptionJwkOf: requestEncryptionJwkOf,
  VCI_REQUEST_ENC_ALG: VCI_REQUEST_ENC_ALG,
  // The count as a word, for the refusal sentences that name what they
  // know. See the block above it for the two sentences that went stale.
  numberWord: numberWord,
  // The recording response object and its one-sentence reading of what
  // the handler tried to say. See the block above them.
  capturingResponse: capturingResponse,
  capturedDescription: capturedDescription
};
